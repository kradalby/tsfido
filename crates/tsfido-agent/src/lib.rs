//! Agent logic: dials the hosts and drives each ceremony between a host, the
//! person who approves it and the security key.
//!
//! The embedding app brings the security key ([`KeyBackend`]) and the user
//! interface ([`Ui`]), starts an [`Agent`], and tells it what happens on the
//! machine: a key is plugged in, the network changed. Everything crosses this
//! boundary as a plain call that returns at once, so the app can use any event
//! loop.
//!
//! # Threads and power
//!
//! The agent uses blocking threads and no async runtime:
//!
//! - The core thread owns all state. It blocks on one channel, without a
//!   timeout unless a request is outstanding or a reconnect is pending.
//! - One thread for each connection dials and then blocks in `read`.
//! - The key thread blocks on its channel, and reads from the key only during
//!   an operation.
//!
//! An idle agent therefore has no timer, and no thread of it wakes up.

#![forbid(unsafe_code)]

pub mod config;
mod dial;
mod driver;
mod key;
#[cfg(feature = "test-agent")]
pub mod software_key;

use std::fmt;
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::thread;
use std::time::{Duration, Instant};

use rustix::time::{ClockId, clock_gettime};
use tsfido_proto::ceremony::{Action, Event, Token};
pub use tsfido_proto::ceremony::{POPUP_DWELL, Prompt};
pub use tsfido_proto::classify::RpId;
pub use tsfido_proto::ctaphid::Packet;
pub use tsfido_proto::wire::CloseReason;

pub use crate::config::{Config, HostAddress};
pub use crate::dial::Interface;
use crate::driver::{Driver, Input};
pub use crate::key::{KeyBackend, KeyHandle, KeyId, REPORT_SIZE, read_report};

/// What the agent shows to the person.
///
/// The agent calls these from its core thread, in order. They must return at
/// once: hand the work to the thread of the user interface.
pub trait Ui: Send + 'static {
    /// Opens the popup. There is at most one.
    fn ask(&mut self, question: Question);
    /// Asks for a touch of the key, in the open popup or in a new one.
    fn show_touch(&mut self, host: &str, prompt: &Prompt);
    /// Closes the popup.
    fn dismiss(&mut self);
    /// The state of a host changed.
    fn host_state(&mut self, host: &str, state: &HostState);
}

/// The state of the connection to a host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostState {
    Connecting,
    /// The host can use the key.
    Attached,
    /// The host refused or dropped the agent. It tries again later.
    Refused(CloseReason),
    /// There is no connection, and why. It tries again later.
    Offline(String),
    /// See [`Agent::pause`]. Also before the first [`Agent::resume`].
    Paused,
}

impl fmt::Display for HostState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HostState::Connecting => f.write_str("connecting"),
            HostState::Attached => f.write_str("attached"),
            HostState::Refused(reason) => write!(f, "refused: {reason}"),
            HostState::Offline(reason) => write!(f, "offline: {reason}"),
            HostState::Paused => f.write_str("paused"),
        }
    }
}

/// A popup that waits for a click. Dropping it denies.
#[derive(Debug)]
pub struct Question {
    /// The host as configured, never a name that the host sent.
    pub host: String,
    pub prompt: Prompt,
    popup: Token,
    approved: bool,
    inputs: Sender<Input>,
}

impl Question {
    /// Denies when the popup was open for less than [`POPUP_DWELL`], so do not
    /// take a click on Approve before.
    pub fn approve(mut self) {
        self.approved = true;
    }

    pub fn deny(self) {}

    /// Checks whether the ceremony sends the request to the key when the
    /// answer arrives after the given delay.
    ///
    /// # Panics
    /// If the ceremony does not ask or the caller has not answered.
    #[cfg(feature = "test-support")]
    pub fn for_test() -> (Self, impl FnOnce(Duration) -> bool) {
        use tsfido_proto::ceremony::{Ceremony, Origin};
        use tsfido_proto::ctap2;

        let mut ceremony = Ceremony::default();
        let now = Instant::now();
        let request = Event::Request {
            from: Origin {
                connection: 1,
                channel: 1,
            },
            id: 1,
            cbor: vec![ctap2::SELECTION],
        };
        let Some(Action::Ask { popup, prompt, .. }) = ceremony.handle(request, now).pop() else {
            panic!("expected a question");
        };
        let (inputs, replies) = mpsc::channel();
        let question = Self {
            host: "dev".into(),
            prompt,
            popup,
            approved: false,
            inputs,
        };
        let approved = move |elapsed| {
            let Input::Ceremony(answer) = replies.try_recv().unwrap() else {
                panic!("expected an answer");
            };
            match ceremony.handle(answer, now + elapsed).last() {
                Some(Action::Send { .. }) => true,
                Some(Action::Respond { cbor, .. }) if cbor == &[ctap2::ERR_OPERATION_DENIED] => {
                    false
                }
                other => panic!("unexpected decision {other:?}"),
            }
        };
        (question, approved)
    }
}

impl Drop for Question {
    fn drop(&mut self) {
        let popup = self.popup;
        let event = if self.approved {
            Event::Approved { popup }
        } else {
            Event::Denied { popup }
        };
        // An answer that comes too late is ignored by the ceremony.
        let _ = self.inputs.send(Input::Ceremony(event));
    }
}

/// Sees each event of the ceremony and what the agent does about it.
pub type Observer = Box<dyn FnMut(&Event, &[Action]) + Send>;

/// How to start an [`Agent`].
pub struct Options {
    pub hosts: Vec<HostAddress>,
    pub interface: Interface,
    /// For recording traces.
    pub observer: Option<Observer>,
}

/// The two clocks tick at slightly different speeds.
const CLOCK_TOLERANCE: Duration = Duration::from_millis(100);

/// Notices sleep. [`Instant`] stops while the machine sleeps, and the other
/// clock does not. Neither cares about changes of the time of day.
#[derive(Clone, Copy, Debug)]
struct Clock {
    /// Before and after reading the other clock, since the thread can be held
    /// up between two of these.
    awake: [Instant; 2],
    /// Since the start of the machine.
    all: Duration,
}

impl Clock {
    fn read() -> Self {
        #[cfg(target_os = "linux")]
        const CLOCK: ClockId = ClockId::Boottime;
        #[cfg(not(target_os = "linux"))]
        const CLOCK: ClockId = ClockId::Monotonic;
        let before = Instant::now();
        let all = clock_gettime(CLOCK).try_into().unwrap_or_default();
        Clock {
            awake: [before, Instant::now()],
            all,
        }
    }

    /// Whether the machine was asleep between two readings.
    fn slept_since(&self, last: &Clock) -> bool {
        let awake = self.awake[1].saturating_duration_since(last.awake[0]);
        self.all.saturating_sub(last.all) > awake + CLOCK_TOLERANCE
    }
}

/// A handle to the running agent. All methods return at once.
///
/// The agent runs until the process ends. That closes its connections, which
/// is all that the daemons need.
#[derive(Clone, Debug)]
pub struct Agent {
    inputs: Sender<Input>,
}

impl Agent {
    /// Starts the threads of the agent, paused. Set up whatever tells it about
    /// keys and the network, report the keys that are already plugged in with
    /// [`key_plugged`](Agent::key_plugged), and then [`resume`](Agent::resume)
    /// it. When something of that fails, just drop it: it stays away from the
    /// network.
    ///
    /// # Errors
    ///
    /// The system has no thread left.
    pub fn start(options: Options, keys: impl KeyBackend, ui: impl Ui) -> std::io::Result<Self> {
        let (inputs, received) = mpsc::channel();
        let key_thread = key::start(keys, inputs.clone())?;
        let mut driver = Driver::new(options, key_thread, Box::new(ui), inputs.clone());
        thread::Builder::new()
            .name("tsfido-core".into())
            .spawn(move || {
                driver.start();
                driver.clock = Clock::read();
                loop {
                    let input = match driver.deadline() {
                        None => received.recv().map_err(|_| RecvTimeoutError::Disconnected),
                        Some(deadline) => received
                            .recv_timeout(deadline.saturating_duration_since(Instant::now())),
                    };
                    if !step(&mut driver, Clock::read(), Instant::now(), input) {
                        return;
                    }
                }
            })?;
        Ok(Agent { inputs })
    }

    /// A security key was plugged in.
    pub fn key_plugged(&self, key: KeyId) {
        self.send(Input::KeyPlugged(key));
    }

    /// A security key was unplugged.
    pub fn key_unplugged(&self, key: KeyId) {
        self.send(Input::KeyUnplugged(key));
    }

    /// The machine goes to sleep, or woke up. Ends every popup, approval and
    /// request.
    pub fn slept(&self) {
        self.send(Input::Slept);
    }

    /// The network changed, or the machine woke up. Connects to all hosts
    /// again, since an attached one may be gone without a word.
    pub fn network_changed(&self) {
        self.send(Input::NetworkChanged);
    }

    /// Drops all connections and stays away from the network.
    pub fn pause(&self) {
        self.send(Input::Pause);
    }

    /// Connects to all hosts.
    pub fn resume(&self) {
        self.send(Input::Resume);
    }

    fn send(&self, input: Input) {
        // The core thread lives as long as the process.
        let _ = self.inputs.send(input);
    }
}

/// One turn of the core loop. Stops when the input channel closes.
fn step(
    driver: &mut Driver,
    clock: Clock,
    now: Instant,
    input: Result<Input, RecvTimeoutError>,
) -> bool {
    let last = std::mem::replace(&mut driver.clock, clock);
    // The system can report sleep after the first click on wake.
    if clock.slept_since(&last) {
        driver.handle(Input::Slept, now);
    }
    match input {
        Ok(input) => driver.handle(input, now),
        Err(RecvTimeoutError::Timeout) => driver.tick(now),
        Err(RecvTimeoutError::Disconnected) => return false,
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_clock_notices_sleep() {
        let ms = Duration::from_millis;
        let start = Instant::now();
        let clock = |before, after, all| Clock {
            awake: [start + ms(before), start + ms(after)],
            all: ms(all),
        };
        let first = clock(0, 0, 5000);
        for (name, second, slept) in [
            ("at once", clock(0, 0, 5000), false),
            ("awake", clock(50_000, 50_000, 55_000), false),
            ("a slower clock", clock(50_000, 50_000, 55_030), false),
            ("a long sleep", clock(10, 10, 905_000), true),
            ("a short sleep", clock(10, 10, 5300), true),
            // The thread was held up while it read the clocks.
            ("before", clock(10, 2000, 7000), false),
            ("after", clock(10, 2000, 5010), false),
        ] {
            assert_eq!(second.slept_since(&first), slept, "{name}");
        }
        let held_up = clock(0, 2000, 5000);
        assert!(!clock(2010, 2010, 7010).slept_since(&held_up));

        let first = Clock::read();
        thread::sleep(ms(20));
        let second = Clock::read();
        assert!(second.all > first.all);
        assert!(!second.slept_since(&first));
    }
}

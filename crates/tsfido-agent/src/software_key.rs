//! A FIDO2 security key in memory, for tests. It offers no protection: its
//! private keys live in the memory of the process.
//!
//! It implements the parts of CTAP 2.1 that Chromium and libfido2 use to
//! register and sign in, and PIN protocol 2.

mod authenticator;

use std::collections::VecDeque;
use std::io;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use tsfido_proto::ctap2;
use tsfido_proto::ctaphid::{Device, DeviceAction, KeyStatus, Packet};

use self::authenticator::{Authenticator, Failure};
use crate::key::{KeyBackend, KeyHandle, KeyId};

/// How long a key waits for a touch.
const TOUCH_TIMEOUT: Duration = Duration::from_secs(30);

/// The key and its USB port. Clones share both.
#[derive(Clone)]
pub struct SoftwareKey {
    shared: Arc<Shared>,
    touch: Option<Duration>,
}

struct Shared {
    state: Mutex<State>,
    /// The key was unplugged.
    unplugged: Condvar,
}

struct State {
    authenticator: Authenticator,
    plugged: Option<KeyId>,
    plugs: u64,
}

impl SoftwareKey {
    /// An unplugged key. The simulated person touches it after `touch`, or
    /// never.
    #[must_use]
    pub fn new(pin: Option<&str>, touch: Option<Duration>) -> Self {
        SoftwareKey {
            shared: Arc::new(Shared {
                state: Mutex::new(State {
                    authenticator: Authenticator::new(pin),
                    plugged: None,
                    plugs: 0,
                }),
                unplugged: Condvar::new(),
            }),
            touch,
        }
    }

    /// Plugs the key in, unless it is. Its credentials survive this.
    #[must_use]
    pub fn plug(&self) -> KeyId {
        let mut state = self.shared.lock();
        if let Some(id) = state.plugged {
            return id;
        }
        state.plugs += 1;
        let id = KeyId(state.plugs);
        state.plugged = Some(id);
        state.authenticator.power_up();
        id
    }

    /// Unplugs the key. An operation fails at once.
    #[must_use]
    pub fn unplug(&self) -> Option<KeyId> {
        let id = self.shared.lock().plugged.take();
        self.shared.unplugged.notify_all();
        id
    }
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl State {
    fn check(&self, id: KeyId) -> io::Result<()> {
        if self.plugged == Some(id) {
            Ok(())
        } else {
            Err(io::Error::other("the key was unplugged"))
        }
    }
}

impl KeyBackend for SoftwareKey {
    fn open(&mut self, key: KeyId) -> io::Result<Box<dyn KeyHandle>> {
        self.shared.lock().check(key)?;
        Ok(Box::new(Handle {
            shared: Arc::clone(&self.shared),
            touch: self.touch,
            id: key,
            device: Device::default(),
            packets: VecDeque::new(),
            waiting: None,
        }))
    }
}

struct Handle {
    shared: Arc<Shared>,
    touch: Option<Duration>,
    id: KeyId,
    device: Device,
    /// What the key has sent and nobody has read.
    packets: VecDeque<Packet>,
    /// The request that waits for a touch.
    waiting: Option<Waiting>,
}

struct Waiting {
    id: u32,
    request: Vec<u8>,
    touch_at: Option<Instant>,
    deadline: Instant,
}

impl Handle {
    fn perform(&mut self, actions: Vec<DeviceAction>, now: Instant) -> io::Result<()> {
        for action in actions {
            match action {
                DeviceAction::Send(packet) => self.packets.push_back(packet),
                DeviceAction::Request { id, cbor, .. } => self.execute(id, cbor, false, now)?,
                DeviceAction::Cancel { id, .. } => {
                    self.waiting = None;
                    if let Some(id) = id {
                        let reply = [ctap2::ERR_KEEPALIVE_CANCEL];
                        let actions = self.device.respond(id, &reply, now);
                        self.perform(actions, now)?;
                    }
                }
                DeviceAction::AgentLost
                | DeviceAction::TimedOut { .. }
                | DeviceAction::Reset { .. } => {
                    return Err(io::Error::other("the key hangs"));
                }
            }
        }
        Ok(())
    }

    fn execute(
        &mut self,
        id: u32,
        request: Vec<u8>,
        touched: bool,
        now: Instant,
    ) -> io::Result<()> {
        let result = {
            let mut state = self.shared.lock();
            state.check(self.id)?;
            state.authenticator.execute(&request, touched, now)
        };
        let actions = match result {
            Err(Failure::NeedsTouch) => {
                self.waiting = Some(Waiting {
                    id,
                    request,
                    touch_at: self.touch.map(|delay| now + delay),
                    deadline: now + TOUCH_TIMEOUT,
                });
                self.device.status(id, KeyStatus::UserPresenceNeeded, now)
            }
            Err(Failure::Status(status)) => self.device.respond(id, &[status], now),
            Ok(reply) => self.device.respond(id, &reply, now),
        };
        self.perform(actions, now)
    }

    /// Lets the time pass: touches, timeouts and keepalives.
    fn advance(&mut self, now: Instant) -> io::Result<()> {
        if let Some(waiting) = &self.waiting {
            // The deadline of `Device` is meant for an agent, not for this key.
            let _ = self
                .device
                .status(waiting.id, KeyStatus::UserPresenceNeeded, now);
            let touched = waiting.touch_at.is_some_and(|at| now >= at);
            if (touched || now >= waiting.deadline)
                && let Some(waiting) = self.waiting.take()
            {
                if touched {
                    return self.execute(waiting.id, waiting.request, true, now);
                }
                let reply = [ctap2::ERR_USER_ACTION_TIMEOUT];
                let actions = self.device.respond(waiting.id, &reply, now);
                return self.perform(actions, now);
            }
        }
        let actions = self.device.tick(now);
        self.perform(actions, now)
    }
}

impl KeyHandle for Handle {
    fn write(&mut self, report: &Packet) -> io::Result<()> {
        self.shared.lock().check(self.id)?;
        let now = Instant::now();
        let actions = self.device.receive(report, now);
        self.perform(actions, now)
    }

    fn read(&mut self, timeout: Duration) -> io::Result<Option<Packet>> {
        let end = Instant::now() + timeout;
        loop {
            let now = Instant::now();
            self.advance(now)?;
            if let Some(packet) = self.packets.pop_front() {
                return Ok(Some(packet));
            }
            if now >= end {
                return Ok(None);
            }
            let touch_at = self.waiting.as_ref().and_then(|waiting| waiting.touch_at);
            let wake = [self.device.deadline(), touch_at]
                .into_iter()
                .flatten()
                .fold(end, Instant::min);
            let state = self.shared.lock();
            state.check(self.id)?;
            let _ = self
                .shared
                .unplugged
                .wait_timeout(state, wake.saturating_duration_since(now));
        }
    }
}

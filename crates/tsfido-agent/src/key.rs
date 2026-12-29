//! The thread that talks to the security key.

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
use std::thread;
use std::time::{Duration, Instant};

use tsfido_proto::ceremony::{Event, Token};
use tsfido_proto::ctap2;
use tsfido_proto::ctaphid::{Host, HostAction, Packet};

use crate::Clock;
use crate::driver::Input;

/// How long a read may block during an operation, so that a cancel gets
/// through while the key is silent. Keys send a keepalive about as often.
const READ_SLICE: Duration = Duration::from_millis(100);

/// One plug-in of one key. The same key gets another number when it is plugged
/// in again. On macOS this is the registry entry ID of the `IOKit` service.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyId(pub u64);

/// The only size of a report that is supported. The specification allows others,
/// and the packets would then have to be cut in other places.
pub const REPORT_SIZE: usize = size_of::<Packet>();

/// Checks a report that a [`KeyHandle`] has read, given without the report ID.
///
/// # Errors
///
/// It has another size than [`REPORT_SIZE`].
pub fn read_report(report: &[u8]) -> io::Result<Packet> {
    report.try_into().map_err(|_| {
        io::Error::other(format!(
            "the key sent a report of {} bytes, not {REPORT_SIZE}",
            report.len()
        ))
    })
}

/// Access to the security keys of the machine.
pub trait KeyBackend: Send + 'static {
    /// Opens a key, shared with other programs. Called for the first request
    /// of a ceremony, never while idle.
    ///
    /// # Errors
    ///
    /// The key is gone or cannot be opened. The request then fails.
    fn open(&mut self, key: KeyId) -> io::Result<Box<dyn KeyHandle>>;
}

/// An open key. Dropping it closes the key. It stays on one thread.
pub trait KeyHandle {
    /// Writes one report, given without the report ID.
    ///
    /// # Errors
    ///
    /// The key is gone.
    fn write(&mut self, report: &Packet) -> io::Result<()>;

    /// Blocks until the key sends a report. `None` when none came in time.
    /// Called only during an operation.
    ///
    /// # Errors
    ///
    /// The key is gone.
    fn read(&mut self, timeout: Duration) -> io::Result<Option<Packet>>;
}

/// Lets the key thread write a request to the key. A cancel can wait behind a
/// blocking call or another command, and a sleep behind the notice of it, so the
/// thread looks here before each packet.
#[derive(Clone, Debug)]
pub(crate) struct Permit {
    revoked: Arc<AtomicBool>,
    /// After this nobody waits for the answer.
    pub until: Instant,
    /// A sleep after this ends the permit.
    since: Clock,
}

impl Permit {
    pub fn new(until: Instant, since: Clock) -> Self {
        Permit {
            revoked: Arc::default(),
            until,
            since,
        }
    }

    pub fn revoke(&self) {
        self.revoked.store(true, Ordering::Release);
    }

    pub fn check(&self, clock: &Clock) -> io::Result<()> {
        let why = if self.revoked.load(Ordering::Acquire) {
            "the operation was cancelled"
        } else if clock.awake[1] >= self.until {
            "the operation took too long"
        } else if clock.slept_since(&self.since) {
            "the machine was asleep during the operation"
        } else {
            return Ok(());
        };
        Err(io::Error::other(why))
    }
}

#[derive(Debug)]
pub(crate) enum Command {
    /// Without a key the operation fails.
    Send {
        operation: Token,
        key: Option<KeyId>,
        cbor: Vec<u8>,
        permit: Permit,
    },
    Cancel(Token),
    /// Drops the operation, if there is one, without an answer.
    Close,
}

struct Operation {
    token: Token,
    /// The request, until the key has given us a channel.
    unsent: Option<Vec<u8>>,
    permit: Permit,
}

struct Worker<B, C> {
    backend: B,
    clock: C,
    commands: Receiver<Command>,
    inputs: Sender<Input>,
    open: Option<(Box<dyn KeyHandle>, Host)>,
    operation: Option<Operation>,
}

pub(crate) fn start(
    backend: impl KeyBackend,
    inputs: Sender<Input>,
) -> io::Result<Sender<Command>> {
    start_with(backend, inputs, Clock::read)
}

fn start_with(
    backend: impl KeyBackend,
    inputs: Sender<Input>,
    clock: impl Fn() -> Clock + Send + 'static,
) -> io::Result<Sender<Command>> {
    let (sender, commands) = mpsc::channel();
    thread::Builder::new()
        .name("tsfido-key".into())
        .spawn(move || {
            let worker = Worker {
                backend,
                clock,
                commands,
                inputs,
                open: None,
                operation: None,
            };
            worker.run();
        })?;
    Ok(sender)
}

impl<B: KeyBackend, C: Fn() -> Clock> Worker<B, C> {
    fn run(mut self) {
        loop {
            let command = if self.operation.is_none() {
                self.commands.recv().map_err(|_| TryRecvError::Disconnected)
            } else {
                self.commands.try_recv()
            };
            let result = match command {
                Ok(Command::Send {
                    operation,
                    key,
                    cbor,
                    permit,
                }) => {
                    self.operation = Some(Operation {
                        token: operation,
                        unsent: Some(cbor),
                        permit,
                    });
                    self.send(key)
                }
                Ok(Command::Cancel(token)) => self.cancel(token),
                Ok(Command::Close) => {
                    self.close();
                    self.operation = None;
                    Ok(())
                }
                Err(TryRecvError::Empty) => self.receive(),
                Err(TryRecvError::Disconnected) => return,
            };
            if let Err(error) = result {
                log::warn!("security key: {error}");
                self.close();
                self.finish(|operation| Event::KeyFailed { operation });
            }
        }
    }

    /// Fails when the key must not get the request, or the rest of it.
    fn check(&self) -> io::Result<()> {
        self.operation
            .as_ref()
            .map_or(Ok(()), |operation| operation.permit.check(&(self.clock)()))
    }

    fn send(&mut self, key: Option<KeyId>) -> io::Result<()> {
        self.check()?;
        if self.open.is_some() {
            return self.perform(vec![HostAction::Ready]);
        }
        let key = key.ok_or_else(|| io::Error::other("no key is plugged in"))?;
        let mut handle = self.backend.open(key)?;
        let mut nonce = [0; 8];
        getrandom::fill(&mut nonce).map_err(io::Error::other)?;
        let (host, packet) = Host::new(nonce, Instant::now());
        // Opening can take a while.
        self.check()?;
        handle.write(&packet)?;
        self.open = Some((handle, host));
        Ok(())
    }

    fn cancel(&mut self, token: Token) -> io::Result<()> {
        let Some(operation) = self.operation.as_ref().filter(|o| o.token == token) else {
            return Ok(());
        };
        if operation.unsent.is_some() {
            return self.perform(vec![HostAction::Reply(vec![ctap2::ERR_KEEPALIVE_CANCEL])]);
        }
        let Some((_, host)) = &mut self.open else {
            return Ok(());
        };
        let actions = host.cancel(Instant::now());
        self.perform(actions)
    }

    /// Closes the key. One that still works on a request would go on blinking.
    fn close(&mut self) {
        if let Some((mut handle, mut host)) = self.open.take() {
            for action in host.cancel(Instant::now()) {
                if let HostAction::Cancel(packet) = action {
                    // The key may be gone.
                    let _ = handle.write(&packet);
                }
            }
        }
    }

    /// Waits for the key, during an operation.
    fn receive(&mut self) -> io::Result<()> {
        let Some((handle, host)) = &mut self.open else {
            return Err(io::Error::other("the key is not open"));
        };
        let wait = host.deadline().map_or(READ_SLICE, |deadline| {
            deadline
                .saturating_duration_since(Instant::now())
                .min(READ_SLICE)
        });
        let packet = handle.read(wait)?;
        self.end_early()?;
        let (Some((_, host)), Some(_)) = (&mut self.open, &self.operation) else {
            return Ok(());
        };
        let now = Instant::now();
        let mut actions = packet.map_or_else(Vec::new, |packet| host.receive(&packet, now));
        // Packets for other programs must not keep a deadline from passing.
        actions.extend(host.tick(now));
        self.perform(actions)
    }

    /// Does what a cancel does when the operation has lost its permit, without
    /// waiting for the command. Later calls do nothing more.
    fn end_early(&mut self) -> io::Result<()> {
        let Err(why) = self.check() else {
            return Ok(());
        };
        match (&mut self.open, &self.operation) {
            (Some((_, host)), Some(Operation { unsent: None, .. })) => {
                let actions = host.cancel(Instant::now());
                self.perform(actions)
            }
            _ => Err(why),
        }
    }

    fn perform(&mut self, actions: Vec<HostAction>) -> io::Result<()> {
        for action in actions {
            if matches!(action, HostAction::Send(_) | HostAction::Ready) {
                self.check()?;
            }
            let Some((handle, host)) = &mut self.open else {
                return Ok(());
            };
            match action {
                HostAction::Send(packet) | HostAction::Cancel(packet) => handle.write(&packet)?,
                HostAction::Ready => {
                    let unsent = self.operation.as_mut().and_then(|o| o.unsent.take());
                    if let Some(cbor) = unsent {
                        let actions = host.request(cbor, Instant::now());
                        self.perform(actions)?;
                    }
                }
                HostAction::Status(status) => {
                    if let Some(operation) = &self.operation {
                        let operation = operation.token;
                        let event = Event::KeyStatus { operation, status };
                        let _ = self.inputs.send(Input::Ceremony(event));
                    }
                }
                HostAction::Reply(reply) => {
                    self.finish(|operation| Event::KeyReply { operation, reply });
                }
                HostAction::Failed(error) => return Err(io::Error::other(error)),
            }
        }
        Ok(())
    }

    fn finish(&mut self, event: impl FnOnce(Token) -> Event) {
        if let Some(operation) = self.operation.take() {
            // The core thread lives as long as the process.
            let _ = self.inputs.send(Input::Ceremony(event(operation.token)));
        }
    }
}

#[cfg(test)]
#[path = "key_tests.rs"]
pub(crate) mod tests;

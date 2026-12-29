//! The state of the daemon: the attached agent and the virtual key. One thread
//! owns it and handles one [`Event`] at a time.
//!
//! The virtual key exists only while an agent is attached. It stays when the
//! same node connects again, because a browser that has it open would lose it.
//! Messages of an old
//! connection carry an old number and are dropped. Events of an old virtual key
//! need no such care: they come before anything that concerns the new one, whose
//! [`Device`] knows none of their channels.

use std::io::{self, Write};
use std::net::{IpAddr, SocketAddr};
use std::ops::ControlFlow;
use std::time::Instant;

use tsfido_proto::ctap2;
use tsfido_proto::ctaphid::{Device, DeviceAction, Packet};
use tsfido_proto::wire::{CloseReason, Message};

use crate::localapi::Node;
use crate::server::Connection;
use crate::uhid;

#[derive(Debug)]
pub enum Event {
    /// An agent that said hello and held the grant.
    Attach(Connection),
    Message {
        id: u64,
        message: Message,
    },
    /// The connection ended.
    Closed {
        id: u64,
        error: io::Error,
    },
    /// A browser wrote a packet.
    Packet(Packet),
    /// The last browser closed the virtual key.
    KeyClosed,
    /// What `tailscaled` says about the agent, see [`Daemon`].
    Checked {
        number: u64,
        node: io::Result<Node>,
    },
    /// The process has to end, because of a signal or an error.
    Stop(io::Result<()>),
}

/// `uhid` takes one event for each write. `check` gets a number and both ends
/// of a connection, and must not block. It looks up the peer and answers with
/// one [`Event::Checked`].
pub struct Daemon<U, C> {
    uhid: U,
    check: C,
    agent: Option<Connection>,
    /// A newer connection of the same node. It takes over when the agent has
    /// answered the outstanding request, or is lost.
    next: Option<Connection>,
    /// With the number that the agent gave to the real one.
    key: Option<(u64, Device)>,
    /// For the next real key.
    spare: Device,
    /// The outstanding request, until the check with this number is done.
    unsent: Option<(u64, Message)>,
    /// The number of the last check.
    checks: u64,
    /// There is one at a time, however fast the browser asks and cancels.
    checking: bool,
}

/// An error of any method means that `/dev/uhid` failed.
impl<U, C> Daemon<U, C>
where
    U: Write,
    C: Fn(u64, SocketAddr, IpAddr),
{
    pub fn new(uhid: U, check: C) -> Self {
        Daemon {
            uhid,
            check,
            agent: None,
            next: None,
            key: None,
            spare: Device::default(),
            unsent: None,
            checks: 0,
            checking: false,
        }
    }

    /// When to call [`tick`](Daemon::tick). `None` while idle.
    pub fn deadline(&self) -> Option<Instant> {
        self.key.as_ref()?.1.deadline()
    }

    pub fn tick(&mut self, now: Instant) -> io::Result<()> {
        self.device(now, |key| key.tick(now))?;
        if self.outstanding().is_none()
            && let Some(next) = self.next.take()
        {
            self.commit(next);
        }
        Ok(())
    }

    /// Breaks after [`Event::Stop`].
    pub fn handle(&mut self, event: Event, now: Instant) -> io::Result<ControlFlow<()>> {
        // An event that waited past a deadline must not find the state from
        // before it. A new connection takes over only after the event, which may
        // be its end. So does the next part of a reply, which the event may drop.
        // A new connection comes first: it saves the key from the end of the old
        // one.
        if !matches!(event, Event::Attach(_)) {
            self.device(now, |key| key.expire(now))?;
        }
        match event {
            Event::Attach(connection) => self.attach(connection),
            Event::Message { id, message } if self.is_attached(id) => self.message(message, now)?,
            Event::Closed { id, error } if self.is_attached(id) => {
                self.lose(&error.to_string())?;
            }
            // An agent waits quietly until it is attached.
            Event::Message { id, .. } | Event::Closed { id, .. }
                if self.next.as_ref().is_some_and(|next| next.id == id) =>
            {
                if let Some(next) = self.next.take() {
                    eprintln!("dropped the new connection from {}", next.peer);
                    next.close();
                }
            }
            Event::Message { .. } | Event::Closed { .. } => {}
            Event::Packet(packet) => self.device(now, |key| key.receive(&packet, now))?,
            Event::KeyClosed => self.device(now, Device::close)?,
            Event::Checked { number, node } => self.checked(number, node, now)?,
            Event::Stop(result) => {
                self.detach("the daemon stops", None)?;
                return result.map(ControlFlow::Break);
            }
        }
        // A steady stream of events must not hold up a deadline.
        self.tick(now).map(ControlFlow::Continue)
    }

    fn is_attached(&self, id: u64) -> bool {
        self.agent.as_ref().is_some_and(|agent| agent.id == id)
    }

    fn outstanding(&self) -> Option<u32> {
        self.key.as_ref()?.1.outstanding()
    }

    /// The next [`tick`](Daemon::tick) commits it, unless a request is
    /// outstanding.
    fn attach(&mut self, new: Connection) {
        if let Some(old) = &self.agent
            && old.node.stable_id != new.node.stable_id
        {
            let reason = CloseReason::Busy;
            eprintln!("refused {} from {}: {reason}", new.node.name, new.peer);
            new.refuse(reason);
        } else if let Some(other) = self.next.replace(new) {
            other.close();
        }
    }

    /// Moves to a new connection. When that is already gone, the old one stays.
    fn commit(&mut self, mut new: Connection) {
        if let Err(error) = new.send(&Message::Attached) {
            eprintln!("connection from {}: {error}", new.peer);
            return new.close();
        }
        eprintln!("attached {} from {}", new.node.name, new.peer);
        if let Some(old) = self.agent.replace(new) {
            eprintln!("replaced the connection from {}", old.peer);
            old.close();
        }
    }

    /// The connection of the agent is of no use any more.
    fn lose(&mut self, why: &str) -> io::Result<()> {
        let Some(next) = self.next.take() else {
            return self.detach(why, None);
        };
        if let Some(id) = self.outstanding() {
            self.log_request(id, why);
        }
        // Not through `perform`, which can lead back to here.
        if let Some(packet) = self.key.as_mut().and_then(|(_, key)| key.abandon()) {
            self.uhid.write_all(&uhid::input(&packet))?;
        }
        if let Some(old) = self.agent.take() {
            eprintln!("lost the connection from {}: {why}", old.peer);
            old.close();
        }
        self.commit(next);
        if self.agent.is_none() {
            self.remove_key(why)?;
        }
        Ok(())
    }

    /// Destroys the virtual key and ends all connections.
    fn detach(&mut self, why: &str, reason: Option<CloseReason>) -> io::Result<()> {
        self.remove_key(why)?;
        if let Some(next) = self.next.take() {
            next.close();
        }
        if let Some(agent) = self.agent.take() {
            eprintln!("detached {} from {}: {why}", agent.node.name, agent.peer);
            match reason {
                Some(reason) => agent.refuse(reason),
                None => agent.close(),
            }
        }
        Ok(())
    }

    fn remove_key(&mut self, why: &str) -> io::Result<()> {
        let Some((_, key)) = self.key.take() else {
            return Ok(());
        };
        self.spare = key.successor();
        self.unsent = None;
        if let Some(id) = key.outstanding() {
            self.log_request(id, why);
        }
        self.uhid.write_all(&uhid::destroy())
    }

    fn message(&mut self, message: Message, now: Instant) -> io::Result<()> {
        match message {
            Message::KeyPresent { key } => {
                if self
                    .key
                    .as_ref()
                    .is_some_and(|(present, _)| *present == key)
                {
                    return Ok(());
                }
                // Another key: a browser must not go on where it was.
                self.remove_key("another key is plugged in")?;
                self.uhid.write_all(&uhid::create())?;
                self.key = Some((key, std::mem::take(&mut self.spare)));
                Ok(())
            }
            Message::KeyAbsent => self.remove_key("the key was unplugged"),
            Message::Status { .. } | Message::Response { .. } | Message::Error { .. }
                if self.unsent.is_some() =>
            {
                Ok(())
            }
            Message::Status { id, status } => self.device(now, |key| key.status(id, status, now)),
            Message::Response { id, cbor } => {
                let outcome = match cbor.first() {
                    Some(0) => "success".into(),
                    status => format!("status {:#04x}", status.unwrap_or(&0)),
                };
                self.answer(id, &outcome, now, |key| key.respond(id, &cbor, now))
            }
            Message::Error { id, code } => {
                self.answer(id, &format!("{code:?}"), now, |key| key.fail(id, code, now))
            }
            Message::Hello { .. }
            | Message::Request { .. }
            | Message::Cancel { .. }
            | Message::Reset
            | Message::Authorised { .. }
            | Message::Attached
            | Message::Close { .. } => {
                self.detach("the agent sent a message that only daemons send", None)
            }
        }
    }

    /// Ends a request as the agent says, unless it has ended already.
    fn answer(
        &mut self,
        id: u32,
        outcome: &str,
        now: Instant,
        operation: impl FnOnce(&mut Device) -> Vec<DeviceAction>,
    ) -> io::Result<()> {
        if !self.is_outstanding(id) {
            return Ok(());
        }
        self.device(now, operation)?;
        self.log_request(id, outcome);
        Ok(())
    }

    fn is_outstanding(&self, id: u32) -> bool {
        self.outstanding() == Some(id)
    }

    /// Writes how a request ended. There is one such line for each.
    fn log_request(&self, id: u32, outcome: &str) {
        let node = self.agent.as_ref().map_or("", |agent| &agent.node.name);
        let line = format!("request {id} to {node}: {outcome}");
        eprintln!("{line}");
        #[cfg(test)]
        tests::LOG.with_borrow_mut(|log| log.push(line));
    }

    /// Runs an operation of the virtual key, if there is one, and does what it
    /// says.
    fn device(
        &mut self,
        now: Instant,
        operation: impl FnOnce(&mut Device) -> Vec<DeviceAction>,
    ) -> io::Result<()> {
        let Some((_, key)) = &mut self.key else {
            return Ok(());
        };
        let outstanding = key.outstanding();
        let actions = operation(key);
        self.perform(actions, outstanding, now)
    }

    /// `outstanding` is the request from before the actions.
    fn perform(
        &mut self,
        actions: Vec<DeviceAction>,
        outstanding: Option<u32>,
        now: Instant,
    ) -> io::Result<()> {
        for action in actions {
            // An earlier action failed and took the key with it.
            let Some((key, _)) = self.key else { break };
            match action {
                DeviceAction::Send(packet) => self.uhid.write_all(&uhid::input(&packet))?,
                DeviceAction::Request { id, channel, cbor } => {
                    self.checks += 1;
                    let request = Message::Request {
                        id,
                        channel,
                        key,
                        cbor,
                    };
                    self.unsent = Some((self.checks, request));
                    self.check();
                }
                DeviceAction::Cancel { channel, id } => {
                    if let Some(id) = id {
                        if !self.is_outstanding(id) {
                            self.log_request(id, "abandoned by the browser");
                        } else if self.unsent.take().is_some() {
                            // The agent never saw the request.
                            self.log_request(id, "cancelled by the browser");
                            let status = [ctap2::ERR_KEEPALIVE_CANCEL];
                            self.device(now, |key| key.respond(id, &status, now))?;
                        }
                    }
                    self.send(&Message::Cancel { channel, id })?;
                }
                DeviceAction::Reset { id } => {
                    if let Some(id) = id {
                        self.log_request(id, "abandoned by the browser");
                    }
                    self.send(&Message::Reset)?;
                }
                DeviceAction::AgentLost => {
                    let why = "the agent is silent";
                    if let Some(id) = outstanding {
                        self.log_request(id, why);
                    }
                    self.lose(why)?;
                }
                DeviceAction::TimedOut { channel, id } => {
                    self.log_request(id, "took too long");
                    let id = Some(id);
                    self.send(&Message::Cancel { channel, id })?;
                }
            }
        }
        Ok(())
    }

    /// Starts the check for the unsent request, unless another one runs.
    fn check(&mut self) {
        if let (Some((number, _)), Some(agent), false) = (&self.unsent, &self.agent, self.checking)
        {
            self.checking = true;
            (self.check)(*number, agent.peer, agent.local);
        }
    }

    /// Hands the unsent request to the agent, if it still holds the grant.
    fn checked(&mut self, number: u64, node: io::Result<Node>, now: Instant) -> io::Result<()> {
        self.checking = false;
        let Some((_, request)) = self.unsent.take_if(|(wanted, _)| *wanted == number) else {
            // That was for an earlier request.
            self.check();
            return Ok(());
        };
        let (Message::Request { id, .. }, Some(agent)) = (&request, &self.agent) else {
            return Ok(());
        };
        if !self.is_outstanding(*id) {
            return Ok(());
        }
        let refusal = match node {
            Ok(node) if node.granted && node.stable_id == agent.node.stable_id => None,
            Ok(_) => Some(CloseReason::GrantRemoved),
            Err(error) => {
                eprintln!("whois {}: {error}", agent.peer);
                Some(CloseReason::NotAuthorised)
            }
        };
        if let Some(reason) = refusal {
            return self.detach(&reason.to_string(), Some(reason));
        }
        if let Some((_, key)) = &mut self.key {
            key.sent(*id, now);
        }
        self.send(&request)
    }

    fn send(&mut self, message: &Message) -> io::Result<()> {
        match self.agent.as_mut().map(|agent| agent.send(message)) {
            Some(Err(error)) => self.lose(&error.to_string()),
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
#[path = "daemon_tests.rs"]
mod tests;

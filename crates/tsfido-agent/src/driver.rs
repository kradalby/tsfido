//! The state of the agent, owned by the core thread: the connections, the key
//! that is in use, and the ceremony between them.
//!
//! Each connection and each plug-in of a key has its own number, and so does
//! each popup and key operation (`Token`). Whatever arrives from an old one is
//! dropped here or in the ceremony.

use std::sync::mpsc::Sender;
use std::time::{Duration, Instant};

use tsfido_proto::ceremony::{Action, Ceremony, Event, KEY_TIMEOUT, Origin};
use tsfido_proto::ctap2;
use tsfido_proto::wire::{Message, VERSION};

use crate::config::HostAddress;
use crate::dial::{self, Interface, Link};
use crate::key::{Command, KeyId, Permit};
use crate::{Clock, HostState, Observer, Options, Question, Ui};

const FIRST_RETRY: Duration = Duration::from_secs(1);
const LAST_RETRY: Duration = Duration::from_mins(5);
/// A connection that lasted this long was a good one, so the next retry comes
/// quickly. A daemon that refuses us ends each one at once.
const GOOD_CONNECTION: Duration = Duration::from_mins(1);

/// How long a daemon may take to move over to a new connection. It waits for
/// the end of a request, so this counts only from there on.
const ATTACH_TIMEOUT: Duration = Duration::from_secs(10);

/// All that the core thread reacts to.
#[derive(Debug)]
pub(crate) enum Input {
    Dialed {
        connection: u64,
        /// The state after a failure.
        result: Result<Link, HostState>,
    },
    Message {
        connection: u64,
        message: Message,
    },
    Closed {
        connection: u64,
        error: String,
    },
    /// From the key thread or a popup.
    Ceremony(Event),
    /// The machine goes to sleep, or was asleep before the next input.
    Slept,
    KeyPlugged(KeyId),
    KeyUnplugged(KeyId),
    NetworkChanged,
    Pause,
    Resume,
}

struct Host {
    address: HostAddress,
    state: HostState,
    link: Option<Link>,
    attached_at: Option<Instant>,
    /// The connection that is being made. An attached host can have one too.
    dialing: Option<u64>,
    /// The connection that takes over from `link` as soon as the daemon says
    /// so, and when to give up on that.
    next: Option<(Link, Instant)>,
    /// Dial as soon as that is possible.
    dial_wanted: bool,
    retry_at: Option<Instant>,
    failures: u32,
}

impl Host {
    /// Whether a new connection is on its way.
    fn is_connecting(&self) -> bool {
        self.dialing.is_some() || self.next.is_some()
    }

    /// The daemon that it is, or will be, connected to.
    fn is_on(&self, daemon: u64) -> bool {
        let next = self.next.as_ref().map(|(link, _)| link);
        [self.link.as_ref(), next]
            .into_iter()
            .flatten()
            .any(|link| link.daemon == daemon)
    }
}

pub(crate) struct Driver {
    hosts: Vec<Host>,
    /// All keys that are plugged in.
    keys: Vec<KeyId>,
    /// The one in use.
    key: Option<KeyId>,
    ceremony: Ceremony,
    interface: Interface,
    paused: bool,
    last_connection: u64,
    observer: Option<Observer>,
    key_thread: Sender<Command>,
    /// Of the last operation.
    permit: Option<Permit>,
    /// Read before the current input. A sleep before that is known.
    pub clock: Clock,
    ui: Box<dyn Ui>,
    inputs: Sender<Input>,
}

impl Driver {
    pub fn new(
        options: Options,
        key_thread: Sender<Command>,
        ui: Box<dyn Ui>,
        inputs: Sender<Input>,
    ) -> Self {
        let host = |address| Host {
            address,
            state: HostState::Paused,
            link: None,
            attached_at: None,
            dialing: None,
            next: None,
            dial_wanted: false,
            retry_at: None,
            failures: 0,
        };
        Driver {
            hosts: options.hosts.into_iter().map(host).collect(),
            keys: Vec::new(),
            key: None,
            ceremony: Ceremony::default(),
            interface: options.interface,
            paused: true,
            last_connection: 0,
            observer: options.observer,
            key_thread,
            permit: None,
            clock: Clock::read(),
            ui,
            inputs,
        }
    }

    /// Shows the hosts. Dials them only after [`Input::Resume`].
    pub fn start(&mut self) {
        for host in &self.hosts {
            self.ui.host_state(&host.address.to_string(), &host.state);
        }
    }

    /// When to call [`tick`](Driver::tick). `None` while idle.
    pub fn deadline(&self) -> Option<Instant> {
        let hosts = self.hosts.iter();
        let times = hosts.flat_map(|host| [host.retry_at, host.next.as_ref().map(|next| next.1)]);
        times.flatten().chain(self.ceremony.deadline()).min()
    }

    pub fn tick(&mut self, now: Instant) {
        let actions = self.ceremony.tick(now);
        self.perform(actions, now);
        for index in 0..self.hosts.len() {
            let host = &mut self.hosts[index];
            if host.retry_at.is_some_and(|at| now >= at) {
                host.retry_at = None;
                host.dial_wanted = true;
            }
            if let Some((_, deadline)) = &mut host.next
                && now >= *deadline
            {
                if host.link.as_ref().is_some_and(|link| link.outstanding > 0) {
                    *deadline = now + ATTACH_TIMEOUT;
                } else {
                    let why = "the host does not attach us".into();
                    self.not_connected(index, HostState::Offline(why), now);
                }
            }
        }
        self.dial();
    }

    pub fn handle(&mut self, input: Input, now: Instant) {
        match input {
            Input::Dialed { connection, result } => self.dialed(connection, result, now),
            Input::Message {
                connection,
                message,
            } => self.message(connection, message, now),
            Input::Closed { connection, error } => {
                self.closed(connection, HostState::Offline(error), now);
            }
            Input::Ceremony(event) => self.ceremony(event, now),
            Input::Slept => self.ceremony(Event::Slept, now),
            Input::KeyPlugged(key) => {
                if !self.keys.contains(&key) {
                    self.keys.push(key);
                }
                self.keys_changed(now);
            }
            Input::KeyUnplugged(key) => {
                self.keys.retain(|other| *other != key);
                self.keys_changed(now);
            }
            Input::NetworkChanged => self.dial_all(),
            Input::Pause => self.pause(now),
            Input::Resume => {
                if self.paused {
                    self.paused = false;
                    self.dial_all();
                }
            }
        }
        // A steady stream of inputs must not hold up a deadline.
        self.tick(now);
    }

    fn dial_all(&mut self) {
        if self.paused {
            return;
        }
        for host in &mut self.hosts {
            host.failures = 0;
            host.retry_at = None;
            host.dial_wanted = true;
        }
    }

    /// Dials where that is wanted and possible. A host has one new connection
    /// at a time.
    fn dial(&mut self) {
        for index in 0..self.hosts.len() {
            let host = &mut self.hosts[index];
            if !host.dial_wanted || host.is_connecting() {
                continue;
            }
            self.last_connection += 1;
            let connection = self.last_connection;
            host.dial_wanted = false;
            host.retry_at = None;
            host.dialing = Some(connection);
            let address = host.address.clone();
            if host.link.is_none() {
                self.set_state(index, HostState::Connecting);
            }
            let started = dial::start(connection, address, self.interface, self.inputs.clone());
            if let Err(error) = started {
                let result = Err(HostState::Offline(error.to_string()));
                let _ = self.inputs.send(Input::Dialed { connection, result });
            }
        }
    }

    fn dialed(&mut self, connection: u64, result: Result<Link, HostState>, now: Instant) {
        let index = self
            .hosts
            .iter()
            .position(|host| host.dialing == Some(connection));
        // Otherwise the agent was paused, and dropping the link closes it.
        let Some(index) = index else { return };
        self.hosts[index].dialing = None;
        let mut link = match result {
            Ok(link) => link,
            Err(state) => return self.not_connected(index, state, now),
        };
        // Two connections to one daemon would replace each other for ever.
        let mut others = self.hosts.iter().enumerate();
        let twin = others.find(|(other, host)| *other != index && host.is_on(link.daemon));
        if let Some((_, twin)) = twin {
            let state = HostState::Offline(format!("same machine as {}", twin.address));
            return self.not_connected(index, state, now);
        }
        link.send(&Message::Hello { version: VERSION });
        self.hosts[index].next = Some((link, now + ATTACH_TIMEOUT));
    }

    /// The daemon has moved over to the new connection of a host.
    fn attached(&mut self, index: usize, now: Instant) {
        let Some((link, _)) = self.hosts[index].next.take() else {
            return;
        };
        self.unlink(index, now);
        let message = self.key_message();
        let host = &mut self.hosts[index];
        host.attached_at = Some(now);
        host.retry_at = None;
        // The new connection has just proved that the network works.
        host.dial_wanted = false;
        host.link.insert(link).send(&message);
        self.set_state(index, HostState::Attached);
    }

    fn key_message(&self) -> Message {
        match self.key {
            Some(KeyId(key)) => Message::KeyPresent { key },
            None => Message::KeyAbsent,
        }
    }

    fn message(&mut self, connection: u64, message: Message, now: Instant) {
        if let Some(index) = self.next(connection) {
            match message {
                Message::Attached => {}
                Message::Close { reason } => {
                    return self.not_connected(index, HostState::Refused(reason), now);
                }
                _ => {
                    let why = "the host did not say that we are attached".into();
                    return self.not_connected(index, HostState::Offline(why), now);
                }
            }
            self.attached(index, now);
        }
        let Some(index) = self.linked(connection) else {
            return;
        };
        if let Some(link) = &mut self.hosts[index].link {
            let _ = link.backlog.try_recv();
            match message {
                Message::Request { .. } => link.outstanding += 1,
                Message::Reset => self.settle(index, 0, now),
                _ => {}
            }
        }
        let origin = |channel| Origin {
            connection,
            channel,
        };
        match message {
            Message::Request {
                id,
                channel,
                key,
                cbor,
            } => {
                let from = origin(channel);
                if self.key != Some(KeyId(key)) {
                    // That key is gone, and the daemon has not heard of it yet.
                    // Another one must not get the request.
                    let cbor = vec![ctap2::ERR_OTHER];
                    return self.answer(from, &Message::Response { id, cbor }, now);
                }
                self.ceremony(Event::Request { from, id, cbor }, now);
            }
            Message::Cancel { channel, id } => {
                let from = origin(channel);
                self.ceremony(Event::Cancel { from, id }, now);
            }
            Message::Reset => self.ceremony(Event::Reset { connection }, now),
            Message::Close { reason } => self.closed(connection, HostState::Refused(reason), now),
            // The reader lets no other message through.
            _ => {}
        }
    }

    /// A connection has ended, and maybe that of a host.
    fn closed(&mut self, connection: u64, state: HostState, now: Instant) {
        if let Some(index) = self.next(connection) {
            return self.not_connected(index, state, now);
        }
        let Some(index) = self.linked(connection) else {
            return;
        };
        self.unlink(index, now);
        let host = &mut self.hosts[index];
        let attached_at = host.attached_at.take();
        if attached_at.is_some_and(|at| now.saturating_duration_since(at) >= GOOD_CONNECTION) {
            host.failures = 0;
        }
        if host.is_connecting() {
            // That is the retry.
            self.set_state(index, HostState::Connecting);
        } else {
            self.retry(index, now);
            self.set_state(index, state);
        }
    }

    /// A host got no new connection. The one that it has may still work.
    fn not_connected(&mut self, index: usize, state: HostState, now: Instant) {
        self.hosts[index].next = None;
        self.retry(index, now);
        if self.hosts[index].link.is_none() {
            self.set_state(index, state);
        }
    }

    /// Dials again later, or at once when the network has changed meanwhile.
    fn retry(&mut self, index: usize, now: Instant) {
        let host = &mut self.hosts[index];
        if host.dial_wanted {
            return;
        }
        let delay = FIRST_RETRY.saturating_mul(1 << host.failures.min(16));
        host.failures = host.failures.saturating_add(1);
        host.retry_at = Some(now + delay.min(LAST_RETRY));
    }

    fn unlink(&mut self, index: usize, now: Instant) {
        self.settle(index, 0, now);
        if let Some(link) = self.hosts[index].link.take() {
            let connection = link.connection;
            self.ceremony(Event::Disconnected { connection }, now);
        }
    }

    fn pause(&mut self, now: Instant) {
        self.paused = true;
        // A status for one host can be due when another one is let go.
        self.revoke();
        for index in 0..self.hosts.len() {
            self.unlink(index, now);
            let host = &mut self.hosts[index];
            host.dialing = None;
            host.next = None;
            host.dial_wanted = false;
            host.retry_at = None;
            self.set_state(index, HostState::Paused);
        }
    }

    /// Uses the first key that is plugged in. When that is another one than
    /// before, the daemons must show the browsers a new device.
    fn keys_changed(&mut self, now: Instant) {
        let key = self.keys.first().copied();
        if key == self.key {
            return;
        }
        self.key = key;
        // First, so that a browser gets its answer before the device goes.
        self.ceremony(Event::KeyChanged, now);
        let message = self.key_message();
        for link in self.hosts.iter_mut().filter_map(|host| host.link.as_mut()) {
            link.send(&message);
        }
    }

    fn ceremony(&mut self, event: Event, now: Instant) {
        let actions = match &mut self.observer {
            None => self.ceremony.handle(event, now),
            Some(observer) => {
                let actions = self.ceremony.handle(event.clone(), now);
                observer(&event, &actions);
                actions
            }
        };
        self.perform(actions, now);
    }

    fn perform(&mut self, actions: Vec<Action>, now: Instant) {
        // Before all else: a write to a host can block. A new operation in the
        // same list gets its permit only below.
        let ends = |action: &Action| matches!(action, Action::CancelKey { .. } | Action::CloseKey);
        if actions.iter().any(ends) {
            self.revoke();
        }
        for action in actions {
            match action {
                Action::Respond { to, id, cbor } => {
                    self.answer(to, &Message::Response { id, cbor }, now);
                }
                Action::Fail { to, id, code } => {
                    self.answer(to, &Message::Error { id, code }, now);
                }
                Action::Status { to, id, status } => {
                    if let Some(link) = self.link(to.connection) {
                        link.send(&Message::Status { id, status });
                    }
                }
                Action::Ask {
                    popup,
                    connection,
                    prompt,
                } => {
                    let question = Question {
                        host: self.name(connection),
                        prompt,
                        popup,
                        approved: false,
                        inputs: self.inputs.clone(),
                    };
                    self.ui.ask(question);
                }
                Action::ShowTouch { connection, prompt } => {
                    let host = self.name(connection);
                    self.ui.show_touch(&host, &prompt);
                }
                Action::Dismiss => self.ui.dismiss(),
                Action::Send { operation, cbor } => {
                    let permit = Permit::new(now + KEY_TIMEOUT, self.clock);
                    self.permit = Some(permit.clone());
                    self.command(Command::Send {
                        operation,
                        key: self.key,
                        cbor,
                        permit,
                    });
                }
                Action::CancelKey { operation } => self.command(Command::Cancel(operation)),
                Action::CloseKey => self.command(Command::Close),
            }
        }
    }

    /// Before the command that says the same, which the key thread reads only
    /// when it is done with a packet.
    fn revoke(&mut self) {
        if let Some(permit) = self.permit.take() {
            permit.revoke();
        }
    }

    fn command(&self, command: Command) {
        // The key thread lives as long as this one.
        let _ = self.key_thread.send(command);
    }

    fn answer(&mut self, to: Origin, message: &Message, now: Instant) {
        let Some(index) = self.linked(to.connection) else {
            return;
        };
        if let Some(link) = &mut self.hosts[index].link {
            link.send(message);
            let left = link.outstanding.saturating_sub(1);
            self.settle(index, left, now);
        }
    }

    /// Requests have ended, and this many are left. After the last one the
    /// daemon gets the whole time to move over: its word may be on the way when
    /// an earlier deadline passes.
    fn settle(&mut self, index: usize, left: usize, now: Instant) {
        let host = &mut self.hosts[index];
        let Some(link) = &mut host.link else { return };
        let ended = link.outstanding > 0 && left == 0;
        link.outstanding = left;
        if let Some((_, deadline)) = host.next.as_mut().filter(|_| ended) {
            *deadline = now + ATTACH_TIMEOUT;
        }
    }

    fn linked(&self, connection: u64) -> Option<usize> {
        self.hosts.iter().position(|host| {
            host.link
                .as_ref()
                .is_some_and(|link| link.connection == connection)
        })
    }

    /// The host that this is the new connection of.
    fn next(&self, connection: u64) -> Option<usize> {
        self.hosts.iter().position(|host| {
            host.next
                .as_ref()
                .is_some_and(|(link, _)| link.connection == connection)
        })
    }

    fn link(&mut self, connection: u64) -> Option<&mut Link> {
        let index = self.linked(connection)?;
        self.hosts[index].link.as_mut()
    }

    /// The configured name of the host of a connection.
    fn name(&self, connection: u64) -> String {
        self.linked(connection)
            .map_or_default(|index| self.hosts[index].address.to_string())
    }

    fn set_state(&mut self, index: usize, state: HostState) {
        let host = &mut self.hosts[index];
        if host.state != state {
            host.state = state;
            self.ui.host_state(&host.address.to_string(), &host.state);
        }
    }
}

#[cfg(test)]
#[path = "driver_tests.rs"]
mod tests;

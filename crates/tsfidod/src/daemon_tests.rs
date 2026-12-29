use std::cell::{Cell, RefCell};
use std::io::{ErrorKind, Read};
use std::net::{TcpListener, TcpStream};
use std::rc::Rc;
use std::time::Duration;

use tsfido_proto::ctaphid::{HidError, KeyStatus, MAX_MESSAGE};
use tsfido_proto::wire::{AGENT_TIMEOUT, Decoder, REQUEST_TIMEOUT, STATUS_INTERVAL};

use super::*;

const BROADCAST: u32 = 0xffff_ffff;
const KEY_PRESENT: Message = Message::KeyPresent { key: 1 };

thread_local! {
    /// The lines about requests.
    pub static LOG: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
}

/// What the daemon wrote to `/dev/uhid`, one entry for each write.
#[derive(Clone, Default)]
struct Kernel {
    writes: Rc<RefCell<Vec<Vec<u8>>>>,
    device: Rc<Cell<bool>>,
}

impl Write for Kernel {
    /// Like `uhid_char_write`, which knows only one device for each open file.
    fn write(&mut self, event: &[u8]) -> io::Result<usize> {
        let creates = event == uhid::create();
        if self.device.get() == creates {
            return Err(ErrorKind::InvalidInput.into());
        }
        self.device.set(creates || event != uhid::destroy());
        self.writes.borrow_mut().push(event.to_vec());
        Ok(event.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The other end of a connection.
struct Agent {
    stream: TcpStream,
    decoder: Decoder,
}

impl Agent {
    /// `None` when the daemon closed the connection.
    fn next(&mut self) -> Option<Message> {
        loop {
            if let Some(message) = self.decoder.next().unwrap() {
                return Some(message);
            }
            let mut buffer = [0; 1024];
            match self.stream.read(&mut buffer).unwrap() {
                0 => return None,
                len => self.decoder.push(&buffer[..len]),
            }
        }
    }

    /// The ID of the next message, which is a request.
    fn request(&mut self) -> u32 {
        match self.next() {
            Some(Message::Request { id, .. }) => id,
            other => panic!("{other:?} is not a request"),
        }
    }
}

type Check = Box<dyn Fn(u64, SocketAddr, IpAddr)>;

struct Machine {
    daemon: Daemon<Kernel, Check>,
    kernel: Kernel,
    /// The numbers of the checks that have no answer.
    checks: Rc<RefCell<Vec<u64>>>,
    /// `tailscaled` takes its time.
    hold_checks: bool,
    /// What `tailscaled` says about any peer. `None` when it is stopped.
    whois: Rc<RefCell<Option<Node>>>,
    now: Instant,
    connections: u64,
}

fn node(stable_id: &str) -> Node {
    Node {
        stable_id: stable_id.into(),
        name: format!("{stable_id}.example"),
        granted: true,
    }
}

fn packet(channel: u32, command: u8, payload: &[u8]) -> Packet {
    let mut packet = [0; 64];
    packet[..4].copy_from_slice(&channel.to_be_bytes());
    packet[4] = command | 0x80;
    packet[6] = u8::try_from(payload.len()).unwrap();
    packet[7..7 + payload.len()].copy_from_slice(payload);
    packet
}

impl Machine {
    fn new() -> Self {
        let kernel = Kernel::default();
        let checks = Rc::new(RefCell::new(Vec::new()));
        let wanted = Rc::clone(&checks);
        let check = move |number, peer: SocketAddr, local: IpAddr| {
            assert!(peer.ip().is_loopback() && local.is_loopback());
            wanted.borrow_mut().push(number);
        };
        Machine {
            daemon: Daemon::new(kernel.clone(), Box::new(check)),
            kernel,
            checks,
            hold_checks: false,
            whois: Rc::default(),
            now: Instant::now(),
            connections: 0,
        }
    }

    fn handle(&mut self, event: Event) {
        assert!(self.daemon.handle(event, self.now).unwrap().is_continue());
        if !self.hold_checks {
            self.answer_check();
        }
    }

    /// The answer of `tailscaled`, if it was asked.
    fn answer_check(&mut self) {
        let checks = self.checks.take();
        assert!(checks.len() <= 1, "two checks at a time");
        for number in checks {
            let node = self.whois.borrow().clone();
            let node = node.ok_or_else(|| io::Error::other("stopped"));
            self.handle(Event::Checked { number, node });
        }
    }

    fn connect(&mut self, stable_id: &str) -> Agent {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let agent = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        agent
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let (stream, peer) = listener.accept().unwrap();
        self.connections += 1;
        self.handle(Event::Attach(Connection {
            id: self.connections,
            peer,
            local: peer.ip(),
            node: node(stable_id),
            stream: stream.into(),
        }));
        Agent {
            stream: agent,
            decoder: Decoder::default(),
        }
    }

    fn closed(&mut self, id: u64) {
        let error = io::Error::other("gone");
        self.handle(Event::Closed { id, error });
    }

    fn message(&mut self, message: Message) {
        self.handle(Event::Message {
            id: self.connections,
            message,
        });
    }

    /// An agent with a key, and a browser that has channel 1.
    fn attached() -> (Self, Agent) {
        let mut machine = Machine::new();
        *machine.whois.borrow_mut() = Some(node("mac"));
        let mut agent = machine.connect("mac");
        assert_eq!(agent.next(), Some(Message::Attached));
        machine.message(KEY_PRESENT);
        assert_eq!(machine.written(), [uhid::create()]);
        machine.handle(Event::Packet(packet(BROADCAST, 0x06, &[9; 8])));
        assert_eq!(machine.replies(), [(BROADCAST, 0x06, 9)]);
        (machine, agent)
    }

    fn ask(&mut self) {
        self.handle(Event::Packet(packet(1, 0x10, &[0x04])));
    }

    fn written(&self) -> Vec<Vec<u8>> {
        self.kernel.writes.take()
    }

    /// Channel, command and first byte of what the browser got.
    fn replies(&self) -> Vec<(u32, u8, u8)> {
        replies(self.written())
    }
}

fn replies(written: Vec<Vec<u8>>) -> Vec<(u32, u8, u8)> {
    let reply = |event: Vec<u8>| {
        assert_eq!(event.len(), 4 + 2 + 64, "not a packet: {event:?}");
        let channel = u32::from_be_bytes(event[6..10].try_into().unwrap());
        (channel, event[10] & 0x7f, event[13])
    };
    written.into_iter().map(reply).collect()
}

#[test]
fn a_request_makes_a_round_trip() {
    let (mut machine, mut agent) = Machine::attached();
    assert_eq!(machine.daemon.deadline(), None, "a timer runs while idle");
    machine.ask();
    let request = agent.next().unwrap();
    let Message::Request {
        id,
        channel,
        key,
        cbor,
    } = request
    else {
        panic!("{request:?}");
    };
    assert_eq!((channel, key, cbor), (1, 1, vec![0x04]));
    assert!(machine.daemon.deadline().is_some());

    machine.message(Message::Status {
        id,
        status: KeyStatus::UserPresenceNeeded,
    });
    assert_eq!(machine.replies(), [(1, 0x3b, 2)]);
    machine.message(Message::Response {
        id,
        cbor: vec![0x27],
    });
    assert_eq!(machine.replies(), [(1, 0x10, 0x27)]);
    assert_eq!(machine.daemon.deadline(), None, "a timer runs while idle");
}

#[test]
fn the_virtual_key_mirrors_the_real_one() {
    let (mut machine, _agent) = Machine::attached();
    machine.message(KEY_PRESENT);
    assert_eq!(machine.written(), [[0; 0]; 0], "repeated");
    machine.message(Message::KeyAbsent);
    assert_eq!(machine.written(), [uhid::destroy()]);
    machine.message(Message::KeyAbsent);
    assert_eq!(machine.written(), [[0; 0]; 0], "repeated");
    machine.message(KEY_PRESENT);
    assert_eq!(machine.written(), [uhid::create()]);
    // Another key: a browser has to start over.
    machine.message(Message::KeyPresent { key: 2 });
    assert_eq!(machine.written(), [uhid::destroy(), uhid::create()]);
    machine.closed(1);
    assert_eq!(machine.written(), [uhid::destroy()]);
}

/// The agent answers a request of the old key when the browser has already asked
/// the new one.
#[test]
fn an_answer_for_an_earlier_key_ends_no_later_request() {
    // Replaced, or plugged in again. The number changes, but the daemon does not
    // rely on that for its own.
    for (absent, key) in [(false, 2), (true, 2), (true, 1)] {
        let (mut machine, mut agent) = Machine::attached();
        machine.ask();
        let old = agent.request();
        if absent {
            machine.message(Message::KeyAbsent);
        }
        machine.message(Message::KeyPresent { key });
        assert_eq!(machine.written(), [uhid::destroy(), uhid::create()]);
        machine.handle(Event::Packet(packet(BROADCAST, 0x06, &[9; 8])));
        machine.written();
        machine.ask();
        let request = agent.next();
        let Some(Message::Request { id, key: named, .. }) = request else {
            panic!("{request:?}");
        };
        assert_eq!(named, key);
        for late in [
            Message::Status {
                id: old,
                status: KeyStatus::UserPresenceNeeded,
            },
            Message::Response {
                id: old,
                cbor: vec![0],
            },
            Message::Error {
                id: old,
                code: HidError::ChannelBusy,
            },
        ] {
            machine.message(late);
            assert_eq!(machine.written(), [[0; 0]; 0]);
        }
        assert_eq!(machine.daemon.outstanding(), Some(id));
        machine.message(Message::Response { id, cbor: vec![0] });
        assert_eq!(machine.replies(), [(1, 0x10, 0)]);
    }
}

#[test]
fn each_request_needs_the_grant() {
    let without = Node {
        granted: false,
        ..node("mac")
    };
    for (whois, reason) in [
        (Some(without), CloseReason::GrantRemoved),
        // The address belongs to another node now.
        (Some(node("other")), CloseReason::GrantRemoved),
        (None, CloseReason::NotAuthorised),
    ] {
        let (mut machine, mut agent) = Machine::attached();
        *machine.whois.borrow_mut() = whois;
        machine.ask();
        assert_eq!(agent.next(), Some(Message::Close { reason }));
        assert_eq!(agent.next(), None);
        assert_eq!(machine.written(), [uhid::destroy()]);
        machine.ask();
        assert_eq!(machine.written(), [[0; 0]; 0], "the key is gone");
    }
}

#[test]
fn an_agent_cannot_answer_before_the_grant_check() {
    let (mut machine, mut agent) = Machine::attached();
    machine.hold_checks = true;
    machine.ask();
    let id = machine.daemon.outstanding().unwrap();
    let deadline = machine.daemon.deadline();
    for message in [
        Message::Status {
            id,
            status: KeyStatus::UserPresenceNeeded,
        },
        Message::Response { id, cbor: vec![0] },
        Message::Error {
            id,
            code: HidError::ChannelBusy,
        },
    ] {
        machine.message(message);
        assert_eq!(machine.written(), [[0; 0]; 0]);
        assert_eq!(machine.daemon.outstanding(), Some(id));
        assert_eq!(machine.daemon.deadline(), deadline);
    }
    machine.whois.borrow_mut().as_mut().unwrap().granted = false;
    machine.answer_check();
    assert_eq!(
        agent.next(),
        Some(Message::Close {
            reason: CloseReason::GrantRemoved
        })
    );
    assert_eq!(machine.written(), [uhid::destroy()]);
}

#[test]
fn a_slow_check_holds_up_only_the_request() {
    let (mut machine, mut agent) = Machine::attached();
    machine.hold_checks = true;
    machine.ask();
    // The browser hears from the key meanwhile, and can ask it for a channel.
    machine.now += Duration::from_millis(100);
    machine.daemon.tick(machine.now).unwrap();
    assert_eq!(machine.replies(), [(1, 0x3b, 1)]);
    machine.handle(Event::Packet(packet(BROADCAST, 0x06, &[9; 8])));
    assert_eq!(machine.replies(), [(BROADCAST, 0x06, 9)]);
    // Cancelled before the agent saw it.
    machine.handle(Event::Packet(packet(1, 0x11, &[])));
    assert_eq!(machine.replies(), [(1, 0x10, ctap2::ERR_KEEPALIVE_CANCEL)]);
    assert!(matches!(agent.next(), Some(Message::Cancel { .. })));
    // The next request waits for a check of its own.
    machine.ask();
    machine.answer_check();
    assert_eq!(machine.checks.borrow().len(), 1);
    machine.now += Duration::from_secs(2);
    machine.answer_check();
    agent.request();
    // The agent gets its whole time from here on.
    machine.now += Duration::from_secs(2);
    machine.daemon.tick(machine.now).unwrap();
    assert!(machine.daemon.agent.is_some());

    // A check that ends after the virtual key has gone does nothing.
    let (mut machine, _agent) = Machine::attached();
    machine.hold_checks = true;
    machine.ask();
    machine.message(Message::KeyAbsent);
    machine.message(KEY_PRESENT);
    machine.written();
    machine.answer_check();
    machine.ask();
    machine.answer_check();
    assert!(machine.daemon.unsent.is_none());
}

#[test]
fn another_node_is_refused() {
    let (mut machine, mut agent) = Machine::attached();
    let mut other = machine.connect("other");
    let reason = CloseReason::Busy;
    assert_eq!(other.next(), Some(Message::Close { reason }));
    assert_eq!(other.next(), None);
    // The first one still works.
    machine.ask();
    agent.request();
}

#[test]
fn the_same_node_replaces_its_connection() {
    let (mut machine, mut old) = Machine::attached();
    machine.ask();
    let id = old.request();
    let mut new = machine.connect("mac");
    // The request goes on where it is.
    let status = KeyStatus::UserPresenceNeeded;
    machine.handle(Event::Message {
        id: 1,
        message: Message::Status { id, status },
    });
    assert_eq!(machine.replies(), [(1, 0x3b, 2)]);
    machine.handle(Event::Message {
        id: 1,
        message: Message::Response { id, cbor: vec![0] },
    });
    assert_eq!(machine.replies(), [(1, 0x10, 0)]);
    assert_eq!(old.next(), None);
    assert_eq!(new.next(), Some(Message::Attached));

    // What the old connection still says has no effect.
    machine.handle(Event::Message {
        id: 1,
        message: Message::KeyAbsent,
    });
    machine.closed(1);
    machine.message(KEY_PRESENT);
    assert_eq!(machine.written(), [[0; 0]; 0], "the key stays");

    // The browser keeps its channel.
    machine.ask();
    assert_ne!(new.request(), id);
}

#[test]
fn a_new_connection_saves_the_key_of_a_lost_one() {
    let (mut machine, mut old) = Machine::attached();
    let lose: [fn(&mut Machine); 2] = [
        |machine| machine.closed(machine.connections - 1),
        |machine| {
            machine.now += AGENT_TIMEOUT;
            machine.daemon.tick(machine.now).unwrap();
        },
    ];
    for lose in lose {
        machine.ask();
        old.request();
        let mut new = machine.connect("mac");
        lose(&mut machine);
        assert_eq!(machine.replies(), [(1, 0x3f, 0x7f)], "the request fails");
        assert_eq!(old.next(), None);
        assert_eq!(new.next(), Some(Message::Attached));
        old = new;
    }
}

/// The end of the old connection waited behind the deadline of its request.
#[test]
fn an_old_connection_that_ends_at_a_deadline_does_not_take_the_key() {
    let closes = |machine: &mut Machine| machine.closed(1);
    let writes_fail = |machine: &mut Machine| {
        let old = machine.daemon.agent.as_ref().unwrap();
        old.stream.shutdown(std::net::Shutdown::Write).unwrap();
        machine.daemon.tick(machine.now).unwrap();
        machine.closed(1);
    };
    let ends: [fn(&mut Machine); 2] = [closes, writes_fail];
    for (alive, end) in [(false, ends[0]), (true, ends[0]), (true, ends[1])] {
        let (mut machine, mut old) = Machine::attached();
        machine.ask();
        let id = old.request();
        let mut new = machine.connect("mac");
        if alive {
            // Until the limit that holds for any agent.
            let last = machine.now + REQUEST_TIMEOUT;
            while machine.now + STATUS_INTERVAL < last {
                machine.now += STATUS_INTERVAL;
                let status = KeyStatus::Processing;
                machine.handle(Event::Message {
                    id: 1,
                    message: Message::Status { id, status },
                });
            }
            machine.now = last;
        } else {
            machine.now += AGENT_TIMEOUT;
        }
        end(&mut machine);
        // Not a create or a destroy, which `replies` does not take.
        let mut replies = machine.replies();
        assert_eq!(replies.pop(), Some((1, 0x3f, 0x7f)));
        assert!(replies.iter().all(|reply| *reply == (1, 0x3b, 1)));
        assert_eq!(new.next(), Some(Message::Attached));

        // The browser goes on with the channel that it has.
        machine.message(KEY_PRESENT);
        machine.ask();
        let id = new.request();
        machine.message(Message::Response { id, cbor: vec![0] });
        assert_eq!(machine.replies(), [(1, 0x10, 0)]);
    }
}

/// The old connection is silent, and the first event at the deadline is the new
/// one.
#[test]
fn a_new_connection_at_the_deadline_saves_the_key() {
    let (mut machine, mut old) = Machine::attached();
    machine.ask();
    old.request();
    machine.now += AGENT_TIMEOUT;
    let mut new = machine.connect("mac");
    assert_eq!(machine.replies(), [(1, 0x3f, 0x7f)], "the key stays");
    assert_eq!(old.next(), None);
    assert_eq!(new.next(), Some(Message::Attached));

    // The browser goes on with the channel that it has.
    machine.message(KEY_PRESENT);
    machine.ask();
    let id = new.request();
    machine.message(Message::Response { id, cbor: vec![0] });
    assert_eq!(machine.replies(), [(1, 0x10, 0)]);
}

/// The browser gives up on a long reply when the next part of it is due.
#[test]
fn a_reply_that_nobody_wants_stops_before_its_next_part() {
    let resync = Event::Packet(packet(1, 0x06, &[9; 8]));
    for (event, want) in [(resync, vec![(1, 0x06, 9)]), (Event::KeyClosed, Vec::new())] {
        let (mut machine, mut agent) = Machine::attached();
        machine.ask();
        let id = agent.request();
        let cbor = vec![0; MAX_MESSAGE];
        machine.message(Message::Response { id, cbor });
        machine.written();
        machine.now = machine.daemon.deadline().unwrap();
        machine.handle(event);
        assert_eq!(machine.replies(), want);
        assert_eq!(machine.daemon.deadline(), None);
    }
}

/// The daemon was held up, and `tailscaled` was not.
#[test]
fn a_check_that_waited_starts_no_request_that_is_over() {
    for ticks in [false, true] {
        let (mut machine, mut agent) = Machine::attached();
        machine.hold_checks = true;
        machine.ask();
        machine.now += REQUEST_TIMEOUT;
        if ticks {
            machine.daemon.tick(machine.now).unwrap();
        }
        machine.answer_check();
        assert_eq!(machine.replies(), [(1, 0x3f, 0x7f)]);
        let id = Some(1);
        assert_eq!(agent.next(), Some(Message::Cancel { channel: 1, id }));
        assert_eq!(machine.daemon.deadline(), None);

        // Before that limit the agent gets the request, and its whole time.
        machine.ask();
        machine.now += 2 * AGENT_TIMEOUT;
        if ticks {
            machine.daemon.tick(machine.now).unwrap();
        }
        machine.answer_check();
        assert_eq!(agent.request(), 2);
        machine.now += AGENT_TIMEOUT.checked_sub(Duration::from_millis(1)).unwrap();
        machine.daemon.tick(machine.now).unwrap();
        assert!(machine.daemon.agent.is_some());
        machine.now += Duration::from_millis(1);
        machine.daemon.tick(machine.now).unwrap();
        assert!(machine.daemon.agent.is_none(), "silent");
    }
}

#[test]
fn a_new_connection_that_ends_changes_nothing() {
    let (mut machine, mut agent) = Machine::attached();
    machine.ask();
    let id = agent.request();
    let respond = |machine: &mut Machine, id| {
        let message = Message::Response { id, cbor: vec![0] };
        machine.handle(Event::Message { id: 1, message });
        assert_eq!(machine.replies(), [(1, 0x10, 0)]);
    };
    // One goes away, one talks too early, and one is replaced.
    let mut early = machine.connect("mac");
    machine.message(KEY_PRESENT);
    assert_eq!(early.next(), None);
    machine.connect("mac");
    machine.closed(machine.connections);
    let mut replaced = machine.connect("mac");
    let last = machine.connect("mac");
    assert_eq!(replaced.next(), None);
    machine.closed(machine.connections);
    drop(last);
    respond(&mut machine, id);
    machine.ask();
    let id = agent.request();

    // One is dead when its turn comes.
    machine.connect("mac");
    let next = machine.daemon.next.as_ref().unwrap();
    next.stream.shutdown(std::net::Shutdown::Write).unwrap();
    respond(&mut machine, id);
    machine.ask();
    agent.request();
}

#[test]
fn a_silent_agent_is_dropped() {
    let (mut machine, mut agent) = Machine::attached();
    machine.ask();
    let id = agent.request();
    machine.now += AGENT_TIMEOUT;
    // Its late answer comes before the timer.
    machine.message(Message::Response { id, cbor: vec![0] });
    let mut written = machine.written();
    assert_eq!(written.pop(), Some(uhid::destroy()));
    assert_eq!(replies(written), [(1, 0x3f, 0x7f)]);
    assert_eq!(agent.next(), None);
    let log = LOG.take();
    assert_eq!(log, ["request 1 to mac.example: the agent is silent"]);
}

#[test]
fn a_request_has_one_line_in_the_log() {
    let (mut machine, mut agent) = Machine::attached();
    machine.ask();
    let id = agent.request();
    for _ in 0..2 {
        machine.message(Message::Response { id, cbor: vec![0] });
    }
    assert_eq!(LOG.take(), ["request 1 to mac.example: success"]);
}

#[test]
fn an_agent_that_never_answers_keeps_its_connection() {
    let (mut machine, mut agent) = Machine::attached();
    machine.ask();
    let id = agent.request();
    let status = KeyStatus::Processing;
    let end = machine.now + REQUEST_TIMEOUT;
    while machine.now < end {
        machine.now += STATUS_INTERVAL;
        machine.message(Message::Status { id, status });
    }
    let last = machine.replies().pop();
    assert_eq!(last, Some((1, 0x3f, 0x7f)), "the request fails");
    let cancel = Message::Cancel {
        channel: 1,
        id: Some(id),
    };
    assert_eq!(agent.next(), Some(cancel));
    assert_eq!(machine.daemon.deadline(), None);
    machine.ask();
    agent.request();
}

#[test]
fn a_browser_that_leaves_cancels_its_request() {
    let (mut machine, mut agent) = Machine::attached();
    machine.ask();
    let id = agent.request();
    machine.handle(Event::KeyClosed);
    assert_eq!(agent.next(), Some(Message::Reset));
    assert_eq!(machine.daemon.deadline(), None);
    machine.message(Message::Response { id, cbor: vec![0] });
    assert_eq!(machine.written(), [[0; 0]; 0], "nobody reads the reply");
}

#[test]
fn an_agent_that_breaks_the_protocol_is_dropped() {
    let (mut machine, mut agent) = Machine::attached();
    machine.message(Message::Hello { version: 1 });
    assert_eq!(machine.written(), [uhid::destroy()]);
    assert_eq!(agent.next(), None);
}

#[test]
fn an_agent_that_is_lost_during_a_resync_leaves_the_daemon_running() {
    let (mut machine, _agent) = Machine::attached();
    // Every write fails from here on.
    let agent = machine.daemon.agent.as_ref().unwrap();
    agent.stream.shutdown(std::net::Shutdown::Write).unwrap();
    // A resync cancels first and then answers the browser, whose key is gone.
    machine.handle(Event::Packet(packet(1, 0x06, &[9; 8])));
    assert_eq!(machine.written(), [uhid::destroy()]);
}

#[test]
fn stop_cleans_up() {
    let (mut machine, mut agent) = Machine::attached();
    let stopped = machine.daemon.handle(Event::Stop(Ok(())), machine.now);
    assert!(stopped.unwrap().is_break());
    assert_eq!(machine.written(), [uhid::destroy()]);
    assert_eq!(agent.next(), None);
}

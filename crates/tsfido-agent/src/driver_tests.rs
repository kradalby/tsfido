//! The driver with a clock of our own. The tests carry its inputs by hand.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::sync::mpsc::{self, Receiver};
use std::thread;

use tsfido_proto::ceremony::{POPUP_DWELL, Prompt};
use tsfido_proto::ctap2;
use tsfido_proto::ctaphid::KeyStatus;
use tsfido_proto::wire::{CloseReason, Decoder, STATUS_INTERVAL, VERSION};

use super::*;
use crate::key::tests::{Call, Key, init_reply};

const KEY_PRESENT: Message = Message::KeyPresent { key: 1 };

/// Hands the popups to the test.
struct Screen(Sender<Question>);

impl Ui for Screen {
    fn ask(&mut self, question: Question) {
        let _ = self.0.send(question);
    }
    fn show_touch(&mut self, _: &str, _: &Prompt) {}
    fn dismiss(&mut self) {}
    fn host_state(&mut self, _: &str, _: &HostState) {}
}

struct Bench {
    driver: Driver,
    inputs: Receiver<Input>,
    commands: Receiver<Command>,
    questions: Receiver<Question>,
    listener: TcpListener,
    now: Instant,
}

impl Bench {
    fn new() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let host = listener.local_addr().unwrap().to_string();
        Self::with(listener, &[&host])
    }

    fn with(listener: TcpListener, hosts: &[&str]) -> Self {
        let options = Options {
            hosts: hosts.iter().map(|host| host.parse().unwrap()).collect(),
            interface: Interface::Any,
            observer: None,
        };
        let (key_thread, commands) = mpsc::channel();
        let (screen, questions) = mpsc::channel();
        let (sender, inputs) = mpsc::channel();
        let mut driver = Driver::new(options, key_thread, Box::new(Screen(screen)), sender);
        driver.start();
        let now = Instant::now();
        driver.handle(Input::KeyPlugged(KeyId(1)), now);
        driver.handle(Input::NetworkChanged, now);
        assert_eq!(driver.hosts[0].dialing, None, "nobody told it to start");
        driver.handle(Input::Resume, now);
        Bench {
            driver,
            inputs,
            commands,
            questions,
            listener,
            now,
        }
    }

    fn attach(&mut self) -> TcpStream {
        let mut stream = greet(&self.listener, 1);
        self.input();
        self.take_over(&mut stream);
        assert_eq!(self.driver.hosts[0].state, HostState::Attached);
        stream
    }

    /// The daemon moves over to a connection.
    fn take_over(&mut self, stream: &mut TcpStream) {
        write(stream, &Message::Attached);
        self.input();
    }

    fn link(&self) -> Option<u64> {
        Some(self.driver.hosts[0].link.as_ref()?.connection)
    }

    /// Handles the next input.
    fn input(&mut self) {
        let input = self.inputs.recv_timeout(Duration::from_secs(20)).unwrap();
        self.driver.handle(input, self.now);
    }

    fn wait(&mut self, time: Duration) {
        self.now += time;
        self.driver.tick(self.now);
    }

    /// The pause until the next dial, after a failed one.
    fn retry_delay(&self) -> Duration {
        self.driver.deadline().unwrap() - self.now
    }
}

fn sign_in() -> Message {
    let mut cbor = vec![ctap2::GET_ASSERTION];
    let parameters = vec![
        (1.into(), "example.com".into()),
        (2.into(), vec![0; 32].into()),
    ];
    cbor.extend(tsfido_proto::cbor::encode(&tsfido_proto::cbor::Value::Map(
        parameters,
    )));
    Message::Request {
        id: 7,
        channel: 1,
        key: 1,
        cbor,
    }
}

fn write(stream: &mut TcpStream, message: &Message) {
    stream.write_all(&message.encode().unwrap()).unwrap();
}

/// Accepts the agent as a daemon with this number does.
fn greet(listener: &TcpListener, daemon: u64) -> TcpStream {
    let (mut stream, _) = listener.accept().unwrap();
    write(&mut stream, &Message::Hello { version: VERSION });
    write(&mut stream, &Message::Authorised { daemon });
    stream
}

fn read(stream: &mut TcpStream, decoder: &mut Decoder) -> Message {
    let mut buffer = [0; 256];
    loop {
        if let Some(message) = decoder.next().unwrap() {
            return message;
        }
        let len = stream.read(&mut buffer).unwrap();
        assert_ne!(len, 0);
        decoder.push(&buffer[..len]);
    }
}

#[test]
fn no_timer_runs_while_idle() {
    let mut bench = Bench::new();
    assert_eq!(bench.driver.deadline(), None, "while dialing");
    let mut stream = bench.attach();
    assert_eq!(bench.driver.deadline(), None, "while attached");

    stream.write_all(&sign_in().encode().unwrap()).unwrap();
    bench.input();
    assert!(bench.driver.deadline().is_some(), "with a popup");
    bench.questions.recv().unwrap().deny();
    bench.input();
    assert_eq!(bench.driver.deadline(), None, "after a request");

    drop(stream);
    bench.input();
    assert!(bench.driver.deadline().is_some(), "with a retry");
    bench.driver.handle(Input::Pause, bench.now);
    assert_eq!(bench.driver.deadline(), None, "while paused");
}

#[test]
fn without_a_key_there_is_no_popup() {
    let mut bench = Bench::new();
    let mut stream = bench.attach();
    bench
        .driver
        .handle(Input::KeyUnplugged(KeyId(1)), bench.now);
    // The daemon hears of the key only after it sent this.
    write(&mut stream, &sign_in());
    bench.input();
    assert!(bench.questions.try_recv().is_err());
    let mut decoder = Decoder::default();
    let messages = [(); 4].map(|()| read(&mut stream, &mut decoder));
    let answer = Message::Response {
        id: 7,
        cbor: vec![ctap2::ERR_OTHER],
    };
    assert_eq!(messages[1..], [KEY_PRESENT, Message::KeyAbsent, answer]);
    assert_eq!(bench.driver.deadline(), None);
}

/// Unplugged and plugged in again, or replaced, while a request was on its way.
#[test]
fn a_request_for_an_earlier_key_reaches_no_other() {
    let mut bench = Bench::new();
    let mut stream = bench.attach();
    let get_info = |id, key| Message::Request {
        id,
        channel: 1,
        key,
        cbor: vec![ctap2::GET_INFO],
    };
    let unplugged = Input::KeyUnplugged(KeyId(1));
    bench.driver.handle(unplugged, bench.now);
    bench.driver.handle(Input::KeyPlugged(KeyId(2)), bench.now);
    // One that would need a popup, and one that would not.
    write(&mut stream, &sign_in());
    write(&mut stream, &get_info(8, 1));
    for _ in 0..2 {
        bench.input();
    }
    assert!(bench.questions.try_recv().is_err());
    let sent = |command| matches!(command, Command::Send { .. });
    assert!(!bench.commands.try_iter().any(sent));
    let mut decoder = Decoder::default();
    let messages = [(); 6].map(|()| read(&mut stream, &mut decoder));
    let error = |id| Message::Response {
        id,
        cbor: vec![ctap2::ERR_OTHER],
    };
    let present = Message::KeyPresent { key: 2 };
    assert_eq!(
        messages[1..],
        [KEY_PRESENT, Message::KeyAbsent, present, error(7), error(8)]
    );
    // The new key works once the daemon knows it.
    write(&mut stream, &get_info(9, 2));
    bench.input();
    assert!(bench.commands.try_iter().any(sent));
}

#[test]
fn a_popup_times_out_and_sends_statuses_until_then() {
    let mut bench = Bench::new();
    let mut stream = bench.attach();
    stream.write_all(&sign_in().encode().unwrap()).unwrap();
    bench.input();
    let question = bench.questions.recv().unwrap();
    let mut decoder = Decoder::default();
    assert!(matches!(
        read(&mut stream, &mut decoder),
        Message::Hello { .. }
    ));
    assert_eq!(read(&mut stream, &mut decoder), KEY_PRESENT);
    for _ in 1..30 {
        assert!(bench.retry_delay() <= STATUS_INTERVAL);
        bench.wait(STATUS_INTERVAL);
        let want = Message::Status {
            id: 7,
            status: KeyStatus::Processing,
        };
        assert_eq!(read(&mut stream, &mut decoder), want);
    }
    bench.wait(STATUS_INTERVAL);
    let want = Message::Response {
        id: 7,
        cbor: vec![ctap2::ERR_USER_ACTION_TIMEOUT],
    };
    assert_eq!(read(&mut stream, &mut decoder), want);
    assert_eq!(bench.driver.deadline(), None);

    question.approve();
    bench.input();
    assert!(bench.commands.try_recv().is_err(), "sent after the timeout");
}

#[test]
fn sleep_precedes_the_next_click() {
    let mut bench = Bench::new();
    let mut stream = bench.attach();
    write(&mut stream, &sign_in());
    bench.input();
    let question = bench.questions.try_recv().unwrap();
    bench.wait(POPUP_DWELL);
    question.approve();

    let (events, seen) = mpsc::channel();
    bench.driver.observer = Some(Box::new(move |event, actions| {
        events.send((event.clone(), actions.to_vec())).unwrap();
    }));
    let mut clock = bench.driver.clock;
    clock.all += Duration::from_secs(5);
    let input = bench.inputs.try_recv().unwrap();
    assert!(crate::step(&mut bench.driver, clock, bench.now, Ok(input)));

    let (event, actions) = seen.try_recv().unwrap();
    assert_eq!(event, Event::Slept);
    assert!(matches!(
        &actions[..],
        [Action::Dismiss, Action::Respond { id: 7, cbor, .. }]
            if cbor == &[ctap2::ERR_USER_ACTION_TIMEOUT]
    ));
    let (event, actions) = seen.try_recv().unwrap();
    assert!(matches!(event, Event::Approved { .. }));
    assert_eq!(actions, []);
    assert_eq!(bench.driver.deadline(), None);
    assert!(bench.commands.try_recv().is_err());
}

#[test]
fn a_key_that_hangs_does_not_hold_the_request() {
    let mut bench = Bench::new();
    let mut stream = bench.attach();
    stream.write_all(&sign_in().encode().unwrap()).unwrap();
    bench.input();
    let question = bench.questions.recv().unwrap();
    bench.wait(POPUP_DWELL);
    question.approve();
    bench.input();
    let Ok(Command::Send { permit, .. }) = bench.commands.try_recv() else {
        panic!("nothing for the key");
    };
    assert!(permit.check(&Clock::read()).is_ok());
    // The thread of the key never says a word.
    while bench.now < permit.until {
        bench.wait(STATUS_INTERVAL);
    }
    assert!(permit.check(&Clock::read()).is_err(), "it may still start");
    let mut decoder = Decoder::default();
    let answer = loop {
        match read(&mut stream, &mut decoder) {
            Message::Response { id: 7, cbor } => break cbor,
            Message::Hello { .. } | KEY_PRESENT | Message::Status { .. } => {}
            other => panic!("{other:?}"),
        }
    };
    assert_eq!(answer, [ctap2::ERR_OTHER]);
    assert_eq!(bench.driver.deadline(), None);
}

/// The key thread may be in a call and see the command only later.
#[test]
fn whatever_ends_a_request_takes_its_permit() {
    let from = |message| Input::Message {
        connection: 1,
        message,
    };
    for end in [
        Input::Slept,
        Input::Pause,
        Input::KeyUnplugged(KeyId(1)),
        from(Message::Reset),
        from(Message::Cancel {
            channel: 1,
            id: Some(7),
        }),
        from(Message::Cancel {
            channel: 1,
            id: None,
        }),
    ] {
        let mut bench = Bench::new();
        let mut stream = bench.attach();
        assert_eq!(bench.link(), Some(1));
        write(&mut stream, &sign_in());
        bench.input();
        let question = bench.questions.recv().unwrap();
        bench.wait(POPUP_DWELL);
        question.approve();
        bench.input();
        let Ok(Command::Send { permit, .. }) = bench.commands.try_recv() else {
            panic!("nothing for the key");
        };
        assert!(permit.check(&Clock::read()).is_ok());
        let name = format!("{end:?}");
        bench.driver.handle(end, bench.now);
        assert!(permit.check(&Clock::read()).is_err(), "{name}");
    }
}

/// The daemon does not read, so the core is stuck in the write of a status that
/// is due. The key gives its channel just then.
#[test]
fn a_write_that_blocks_does_not_hold_up_the_end_of_a_request() {
    let from = |message| Input::Message {
        connection: 2,
        message,
    };
    for end in [
        Input::Slept,
        Input::Pause,
        Input::KeyUnplugged(KeyId(1)),
        from(Message::Reset),
        from(Message::Cancel {
            channel: 1,
            id: Some(7),
        }),
    ] {
        // A pause ends the connection without a request first.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let other = TcpListener::bind("127.0.0.1:0").unwrap();
        let hosts = [&listener, &other].map(|l| l.local_addr().unwrap().to_string());
        let mut bench = Bench::with(listener, &[&hosts[0], &hosts[1]]);
        let _first = bench.attach();
        let mut stream = greet(&other, 2);
        bench.input();
        bench.take_over(&mut stream);
        let (key, calls) = mpsc::channel();
        let key_thread = crate::key::start(Key(key), bench.driver.inputs.clone());
        bench.driver.key_thread = key_thread.unwrap();

        write(&mut stream, &sign_in());
        bench.input();
        let question = bench.questions.recv().unwrap();
        bench.wait(POPUP_DWELL);

        // TCP can take a few more bytes after a write that found no room. A
        // local socket that is full stays full.
        let (full, unread) = UnixStream::pair().unwrap();
        full.set_write_timeout(Some(Duration::from_millis(10)))
            .unwrap();
        for size in [4096, 1] {
            while (&full).write(&vec![0; size]).is_ok() {}
        }
        full.set_write_timeout(None).unwrap();
        let link = bench.driver.hosts[1].link.as_mut().unwrap();
        let _open = std::mem::replace(&mut link.stream, OwnedFd::from(full).into());

        question.approve();
        bench.input();
        let mut nonce = Vec::new();
        let channel = loop {
            match calls.recv_timeout(Duration::from_secs(10)).unwrap() {
                (Call::Read, answer) => break answer,
                (Call::Write(packet), _) => nonce = packet[7..15].to_vec(),
                (Call::Open, _) => {}
            }
        };

        let permit = bench.driver.permit.clone().unwrap();
        let name = format!("{end:?}");
        let now = bench.now + STATUS_INTERVAL;
        let core = thread::spawn(move || bench.driver.handle(end, now));
        // Before the key thread gives up on the channel.
        let give_up = Instant::now() + Duration::from_secs(1);
        while permit.check(&Clock::read()).is_ok() && Instant::now() < give_up {
            thread::sleep(Duration::from_millis(1));
        }
        channel.send(init_reply(&nonce)).unwrap();
        let ended = bench.inputs.recv_timeout(Duration::from_secs(5));
        assert!(calls.try_recv().is_err(), "{name}: the key got a request");
        let failed = matches!(ended, Ok(Input::Ceremony(Event::KeyFailed { .. })));
        assert!(failed, "{name}: {ended:?}");
        assert!(!core.is_finished(), "{name}: the write did not block");
        drop(unread);
        core.join().unwrap();
    }
}

#[test]
fn retries_slow_down_to_a_limit() {
    let mut bench = Bench::new();
    let mut delays = Vec::new();
    for _ in 0..11 {
        // A daemon that refuses must not look like a success.
        let mut stream = greet(&bench.listener, 1);
        bench.input();
        let reason = CloseReason::Busy;
        write(&mut stream, &Message::Close { reason });
        bench.input();
        assert_eq!(bench.driver.hosts[0].state, HostState::Refused(reason));
        delays.push(bench.retry_delay().as_secs());
        // The end of the connection that is already dropped.
        let delay = bench.retry_delay();
        while let Ok(input) = bench.inputs.recv_timeout(Duration::from_millis(50)) {
            bench.driver.handle(input, bench.now);
        }
        assert_eq!(bench.retry_delay(), delay);
        bench.wait(delay);
    }
    assert_eq!(delays, [1, 2, 4, 8, 16, 32, 64, 128, 256, 300, 300]);

    bench.driver.handle(Input::NetworkChanged, bench.now);
    drop(bench.attach());
    bench.input();
    assert_eq!(bench.retry_delay(), FIRST_RETRY);
}

#[test]
fn a_good_connection_resets_the_retries() {
    let mut bench = Bench::new();
    for _ in 0..3 {
        drop(bench.attach());
        bench.input();
        bench.wait(LAST_RETRY);
    }
    let stream = bench.attach();
    bench.wait(GOOD_CONNECTION);
    drop(stream);
    bench.input();
    assert_eq!(bench.retry_delay(), FIRST_RETRY);
}

#[test]
fn the_old_connection_works_until_the_daemon_moves() {
    let mut bench = Bench::new();
    let mut old = bench.attach();
    let first = bench.link();
    bench.driver.handle(Input::NetworkChanged, bench.now);
    let mut new = greet(&bench.listener, 1);
    bench.input();
    let mut decoder = Decoder::default();
    let hello = Message::Hello { version: VERSION };
    assert_eq!(read(&mut new, &mut decoder), hello);

    // A request that was on its way before the daemon saw that.
    write(&mut old, &sign_in());
    bench.input();
    let question = bench.questions.recv().unwrap();
    for _ in 0..2 {
        // The daemon waits for the answer, and the agent for the daemon.
        bench.wait(ATTACH_TIMEOUT);
    }
    question.deny();
    bench.input();
    assert_eq!(bench.link(), first);
    let mut answers = Decoder::default();
    let last = loop {
        match read(&mut old, &mut answers) {
            Message::Response { cbor, .. } => break cbor,
            Message::Hello { .. } | KEY_PRESENT | Message::Status { .. } => {}
            other => panic!("{other:?}"),
        }
    };
    assert_eq!(last, [ctap2::ERR_OPERATION_DENIED]);

    bench.take_over(&mut new);
    assert_ne!(bench.link(), first);
    assert_eq!(read(&mut new, &mut decoder), KEY_PRESENT);
    assert_eq!(old.read(&mut [0; 16]).unwrap(), 0, "still open");
    assert_eq!(bench.driver.deadline(), None);
}

/// The request ends just before the deadline, and the word of the daemon comes
/// just after it.
#[test]
fn a_daemon_gets_its_time_after_the_last_request() {
    let ends: [fn(&mut Bench, &mut TcpStream, Question); 3] = [
        |bench, _, question| {
            question.deny();
            bench.input();
        },
        |bench, old, _question| {
            write(old, &Message::Reset);
            bench.input();
        },
        // The daemon notices this later than the agent.
        |bench, old, _question| {
            old.shutdown(std::net::Shutdown::Both).unwrap();
            bench.input();
        },
    ];
    let ms = Duration::from_millis;
    for (index, end) in ends.iter().enumerate() {
        let mut bench = Bench::new();
        let mut old = bench.attach();
        let first = bench.link();
        bench.driver.handle(Input::NetworkChanged, bench.now);
        let mut new = greet(&bench.listener, 1);
        bench.input();
        write(&mut old, &sign_in());
        bench.input();
        let question = bench.questions.recv().unwrap();
        // The second deadline, since the first one passes during the request.
        bench.wait(ATTACH_TIMEOUT);
        bench.wait(ATTACH_TIMEOUT.checked_sub(ms(10)).unwrap());
        end(&mut bench, &mut old, question);
        bench.wait(ms(40));
        write(&mut new, &Message::Attached);
        while bench.driver.hosts[0].next.is_some() {
            bench.input();
        }
        assert!(bench.link().is_some(), "{index}");
        assert_ne!(bench.link(), first, "{index}");
        assert_eq!(bench.driver.hosts[0].state, HostState::Attached);
        assert_eq!(bench.driver.deadline(), None, "{index}");
    }
}

#[test]
fn a_daemon_that_does_not_move_keeps_the_old_connection() {
    let mut bench = Bench::new();
    let _old = bench.attach();
    let first = bench.link();
    bench.driver.handle(Input::NetworkChanged, bench.now);
    let _new = greet(&bench.listener, 1);
    bench.input();
    assert_eq!(bench.retry_delay(), ATTACH_TIMEOUT);
    bench.wait(ATTACH_TIMEOUT);
    assert_eq!(bench.link(), first);
    assert_eq!(bench.retry_delay(), FIRST_RETRY);

    // The same when it speaks out of turn or hangs up.
    for end in [Some(Message::Reset), None] {
        bench.wait(LAST_RETRY);
        let mut new = greet(&bench.listener, 1);
        while bench.driver.hosts[0].next.is_none() {
            bench.input();
        }
        match end {
            Some(message) => write(&mut new, &message),
            None => drop(new),
        }
        while bench.driver.hosts[0].next.is_some() {
            bench.input();
        }
        assert_eq!(bench.link(), first);
        assert_eq!(bench.driver.hosts[0].state, HostState::Attached);
    }
}

#[test]
fn a_connection_that_ends_during_a_redial_needs_no_other() {
    let mut bench = Bench::new();
    let old = bench.attach();
    bench.driver.handle(Input::NetworkChanged, bench.now);
    let mut new = greet(&bench.listener, 1);
    bench.input();
    drop(old);
    bench.input();
    assert_eq!(bench.link(), None);
    assert_eq!(bench.driver.hosts[0].state, HostState::Connecting);
    bench.take_over(&mut new);
    assert_eq!(bench.driver.hosts[0].state, HostState::Attached);
    assert_eq!(bench.driver.deadline(), None);
}

#[test]
fn a_network_change_during_a_dial_dials_once_more() {
    let mut bench = Bench::new();
    bench.driver.handle(Input::NetworkChanged, bench.now);
    let fail = |bench: &mut Bench| {
        let connection = bench.driver.hosts[0].dialing.unwrap();
        let result = Err(HostState::Offline("no route".into()));
        let input = Input::Dialed { connection, result };
        bench.driver.handle(input, bench.now);
        connection
    };
    let first = fail(&mut bench);
    // At once, and without a second retry that waits behind it.
    let second = bench.driver.hosts[0].dialing.unwrap();
    assert_ne!(first, second);
    assert_eq!(bench.driver.deadline(), None);
    fail(&mut bench);
    assert_eq!(bench.driver.hosts[0].dialing, None);
    assert_eq!(bench.retry_delay(), FIRST_RETRY);
}

#[test]
fn a_failed_redial_keeps_a_link_that_works() {
    let mut bench = Bench::new();
    let mut stream = bench.attach();
    for delay in [1, 2, 4] {
        bench.driver.handle(Input::NetworkChanged, bench.now);
        bench.driver.hosts[0].failures = delay / 2;
        let connection = bench.driver.hosts[0].dialing.unwrap();
        let result = Err(HostState::Offline("no such host".into()));
        let input = Input::Dialed { connection, result };
        bench.driver.handle(input, bench.now);
        assert_eq!(bench.driver.hosts[0].state, HostState::Attached);
        // The link may be dead without a word, so the agent tries again.
        assert_eq!(bench.retry_delay(), Duration::from_secs(delay.into()));
    }
    stream.write_all(&sign_in().encode().unwrap()).unwrap();
    while bench.questions.try_recv().is_err() {
        bench.input();
    }
}

#[test]
fn two_addresses_of_one_daemon_do_not_replace_each_other() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    // As the IPv4 and the IPv6 address of one machine. Each system has this
    // address, and not each one has the rest of 127.0.0.0/8 or IPv6.
    let other = TcpListener::bind("127.0.0.1:0").unwrap();
    let hosts = [&listener, &other].map(|l| l.local_addr().unwrap().to_string());
    let mut bench = Bench::with(listener, &[&hosts[0], &hosts[1]]);
    let first = bench.attach();
    let _second = greet(&other, 1);
    bench.input();
    let twin = HostState::Offline(format!("same machine as {}", hosts[0]));
    assert_eq!(bench.driver.hosts[1].state, twin);
    assert_eq!(bench.driver.hosts[0].state, HostState::Attached);

    // When the first address stops working, the second one takes over.
    drop(first);
    while bench.link().is_some() {
        bench.input();
    }
    bench.wait(FIRST_RETRY);
    let mut second = greet(&other, 1);
    while bench.driver.hosts[1].next.is_none() {
        bench.input();
    }
    write(&mut second, &Message::Attached);
    while bench.driver.hosts[1].state != HostState::Attached {
        bench.input();
    }

    // Another machine is no twin.
    let _first = greet(&bench.listener, 2);
    while bench.driver.hosts[0].next.is_none() {
        bench.input();
    }
}

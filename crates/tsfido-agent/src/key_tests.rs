//! The key thread with a key and a clock of our own.

use std::sync::{Mutex, PoisonError};

use tsfido_proto::ceremony::{Action, Ceremony, Origin};

use super::*;

const INIT: u8 = 0x86;
const CBOR: u8 = 0x90;
const CANCEL: u8 = 0x91;
const ERROR: u8 = 0xbf;
/// A bit more than the pause before a busy key gets a packet again.
const BUSY_RETRY: Duration = Duration::from_millis(120);
/// The longest wait for the key thread. Shorter than the silence after which
/// its `Host` sends a cancel by itself.
const PATIENCE: Duration = Duration::from_secs(10);

#[test]
fn only_full_reports_are_read() {
    assert_eq!(read_report(&[7; 64]).unwrap(), [7; 64]);
    for size in [0, 8, 63, 65] {
        assert!(read_report(&vec![0; size]).is_err(), "{size}");
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Call {
    Open,
    Write(Packet),
    Read,
}

/// Each call blocks until the test answers it, or drops the sender.
pub struct Key(pub Sender<(Call, Sender<Packet>)>);

impl Key {
    fn call(&self, call: Call) -> Option<Packet> {
        let (answer, answered) = mpsc::channel();
        let _ = self.0.send((call, answer));
        answered.recv().ok()
    }
}

impl KeyBackend for Key {
    fn open(&mut self, _: KeyId) -> io::Result<Box<dyn KeyHandle>> {
        self.call(Call::Open);
        Ok(Box::new(Key(self.0.clone())))
    }
}

impl KeyHandle for Key {
    fn write(&mut self, report: &Packet) -> io::Result<()> {
        self.call(Call::Write(*report));
        Ok(())
    }

    fn read(&mut self, _: Duration) -> io::Result<Option<Packet>> {
        Ok(self.call(Call::Read))
    }
}

fn packet(channel: u32, command: u8, payload: &[u8]) -> Packet {
    let mut packet = [0; 64];
    packet[..4].copy_from_slice(&channel.to_be_bytes());
    packet[4] = command;
    packet[6] = u8::try_from(payload.len()).unwrap();
    packet[7..7 + payload.len()].copy_from_slice(payload);
    packet
}

/// The answer to the `INIT` with this nonce. It opens channel 1.
pub fn init_reply(nonce: &[u8]) -> Packet {
    let mut reply = nonce.to_vec();
    reply.extend([0, 0, 0, 1, 2, 0, 0, 0, 0x04]);
    packet(0xffff_ffff, INIT, &reply)
}

/// Only a ceremony makes tokens.
fn token() -> Token {
    let from = Origin {
        connection: 1,
        channel: 1,
    };
    let request = Event::Request {
        from,
        id: 1,
        cbor: vec![ctap2::GET_INFO],
    };
    match Ceremony::default().handle(request, Instant::now())[..] {
        [Action::Send { operation, .. }] => operation,
        ref other => panic!("{other:?}"),
    }
}

struct Bench {
    commands: Sender<Command>,
    answers: Receiver<Input>,
    calls: Receiver<(Call, Sender<Packet>)>,
    clock: Arc<Mutex<Clock>>,
    operation: Token,
    permit: Permit,
    /// The fifth byte of each report that the key got: the command, or the
    /// number of a continuation.
    written: Vec<u8>,
    nonce: Vec<u8>,
}

impl Bench {
    fn new() -> Self {
        let (key, calls) = mpsc::channel();
        let (inputs, answers) = mpsc::channel();
        let start = Clock::read();
        let clock = Arc::new(Mutex::new(start));
        let read = Arc::clone(&clock);
        let read = move || *read.lock().unwrap_or_else(PoisonError::into_inner);
        Bench {
            commands: start_with(Key(key), inputs, read).unwrap(),
            answers,
            calls,
            clock,
            operation: token(),
            permit: Permit::new(start.awake[1] + Duration::from_mins(1), start),
            written: Vec::new(),
            nonce: Vec::new(),
        }
    }

    /// Hands over a request of three packets.
    fn send(&self) {
        let send = Command::Send {
            operation: self.operation,
            key: Some(KeyId(1)),
            cbor: vec![ctap2::GET_ASSERTION; 150],
            permit: self.permit.clone(),
        };
        self.commands.send(send).unwrap();
    }

    /// The next call of the key thread, which blocks until the sender is used
    /// or dropped.
    fn call(&mut self) -> (Call, Sender<Packet>) {
        let (call, answer) = self.calls.recv_timeout(PATIENCE).unwrap();
        self.record(&call);
        (call, answer)
    }

    fn record(&mut self, call: &Call) {
        if let Call::Write(packet) = call {
            self.written.push(packet[4]);
            if packet[4] == INIT {
                self.nonce = packet[7..15].to_vec();
            }
        }
    }

    /// Lets the thread go on until it reads.
    fn until_read(&mut self) -> Sender<Packet> {
        loop {
            if let (Call::Read, answer) = self.call() {
                return answer;
            }
        }
    }

    fn init_reply(&self) -> Packet {
        init_reply(&self.nonce)
    }

    /// How the operation ends. The key answers a cancel and nothing else.
    fn outcome(mut self) -> (Vec<u8>, Event) {
        let give_up = Instant::now() + PATIENCE;
        let event = loop {
            assert!(Instant::now() < give_up, "no end after {:?}", self.written);
            match self.answers.try_recv() {
                Ok(Input::Ceremony(Event::KeyStatus { .. })) | Err(TryRecvError::Empty) => {}
                Ok(Input::Ceremony(event)) => break event,
                other => panic!("{other:?}"),
            }
            let Ok((call, answer)) = self.calls.recv_timeout(Duration::from_millis(5)) else {
                continue;
            };
            self.record(&call);
            if call == Call::Read && self.written.last() == Some(&CANCEL) {
                let _ = answer.send(packet(1, CBOR, &[ctap2::ERR_KEEPALIVE_CANCEL]));
            }
        };
        // Whatever comes after the end counts too.
        drop(self.commands);
        for (call, _) in &self.calls {
            if let Call::Write(packet) = call {
                self.written.push(packet[4]);
            }
        }
        (self.written, event)
    }
}

type End = fn(&Bench);

/// Ways to end an operation while the key thread is in a call.
const ENDS: [(&str, End); 3] = [
    ("cancel", |bench| {
        bench.permit.revoke();
        let cancel = Command::Cancel(bench.operation);
        bench.commands.send(cancel).unwrap();
    }),
    // Nobody has told the core yet.
    ("sleep", |bench| {
        bench.clock.lock().unwrap().all += Duration::from_secs(5);
    }),
    ("expiry", |bench| {
        let mut clock = bench.clock.lock().unwrap();
        clock.awake = [bench.permit.until; 2];
        clock.all += Duration::from_mins(1);
    }),
];

/// A call that blocks, and the packet that lets it go on.
type Held = (Sender<Packet>, Packet);

/// Runs an operation up to the point where `reach` returns, ends it there, and
/// checks what the key got in all.
fn check(name: &str, want: &[u8], reach: fn(&mut Bench) -> Option<Held>) {
    for (end, lose) in ENDS {
        let mut bench = Bench::new();
        let held = reach(&mut bench);
        lose(&bench);
        match held {
            Some((answer, packet)) => {
                let _ = answer.send(packet);
            }
            None => bench.send(),
        }
        let (written, event) = bench.outcome();
        assert_eq!(written, want, "{name}, {end}");
        match event {
            Event::KeyFailed { .. } => {}
            Event::KeyReply { reply, .. } => assert_eq!(reply, [ctap2::ERR_KEEPALIVE_CANCEL]),
            other => panic!("{name}, {end}: {other:?}"),
        }
    }
}

#[test]
fn a_request_in_the_queue_does_not_start_after_its_end() {
    check("queued", &[], |_| None);
}

#[test]
fn a_request_does_not_start_when_its_end_comes_before_the_channel() {
    check("opening", &[], |bench| {
        bench.send();
        let (call, answer) = bench.call();
        assert_eq!(call, Call::Open);
        Some((answer, [0; 64]))
    });
    check("channel", &[INIT], |bench| {
        bench.send();
        let answer = bench.until_read();
        Some((answer, bench.init_reply()))
    });
}

#[test]
fn a_busy_key_is_not_asked_again_after_the_end() {
    check("channel", &[INIT], |bench| {
        bench.send();
        let busy = packet(0xffff_ffff, ERROR, &[6]);
        bench.until_read().send(busy).unwrap();
        let answer = bench.until_read();
        thread::sleep(BUSY_RETRY);
        Some((answer, busy))
    });
    check("request", &[INIT, CBOR, 0, 1], |bench| {
        bench.send();
        let answer = bench.until_read();
        answer.send(bench.init_reply()).unwrap();
        let busy = packet(1, ERROR, &[6]);
        bench.until_read().send(busy).unwrap();
        let answer = bench.until_read();
        thread::sleep(BUSY_RETRY);
        Some((answer, busy))
    });
}

#[test]
fn a_request_stops_between_its_packets() {
    check("first", &[INIT, CBOR, CANCEL], |bench| {
        bench.send();
        let answer = bench.until_read();
        answer.send(bench.init_reply()).unwrap();
        let (call, answer) = bench.call();
        assert!(matches!(call, Call::Write(packet) if packet[4] == CBOR));
        Some((answer, [0; 64]))
    });
}

#[test]
fn a_request_that_the_key_has_gets_one_cancel() {
    check("sent", &[INIT, CBOR, 0, 1, CANCEL], |bench| {
        bench.send();
        let answer = bench.until_read();
        answer.send(bench.init_reply()).unwrap();
        let keepalive = packet(1, 0xbb, &[2]);
        Some((bench.until_read(), keepalive))
    });
}

#[test]
fn a_request_with_a_permit_is_repeated_and_answered() {
    let mut bench = Bench::new();
    bench.send();
    let answer = bench.until_read();
    answer.send(bench.init_reply()).unwrap();
    let busy = packet(1, ERROR, &[6]);
    bench.until_read().send(busy).unwrap();
    let answer = bench.until_read();
    thread::sleep(BUSY_RETRY);
    drop(answer);
    let reply = packet(1, CBOR, &[ctap2::OK]);
    bench.until_read().send(reply).unwrap();
    let (written, event) = bench.outcome();
    assert_eq!(written, [INIT, CBOR, 0, 1, CBOR, 0, 1]);
    assert!(matches!(event, Event::KeyReply { reply, .. } if reply == [ctap2::OK]));
}

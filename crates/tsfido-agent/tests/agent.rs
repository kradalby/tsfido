//! The whole chain in one process: a browser, a daemon made of the parts that
//! the real one uses, the agent, a scripted person and the software key.

use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::{Duration, Instant};

use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{DerSignature, VerifyingKey};
use tsfido_agent::software_key::SoftwareKey;
use tsfido_agent::{
    Agent, CloseReason, HostState, Interface, Options, POPUP_DWELL, Prompt, Question, RpId, Ui,
};
use tsfido_proto::cbor::{self, Value};
use tsfido_proto::ctap2;
use tsfido_proto::ctaphid::{Device, DeviceAction, Host, HostAction, KeyStatus};
use tsfido_proto::wire::{Decoder, Message, VERSION};

const SITE: &str = "example.com";
/// Far longer than anything here takes.
const PATIENCE: Duration = Duration::from_secs(10);

/// What the person sees.
#[derive(Debug)]
enum Seen {
    Ask(Question),
    Touch(Prompt),
    Dismiss,
    State(String, HostState),
}

struct Screen(Sender<Seen>);

impl Ui for Screen {
    fn ask(&mut self, question: Question) {
        let _ = self.0.send(Seen::Ask(question));
    }

    fn show_touch(&mut self, _: &str, prompt: &Prompt) {
        let _ = self.0.send(Seen::Touch(prompt.clone()));
    }

    fn dismiss(&mut self) {
        let _ = self.0.send(Seen::Dismiss);
    }

    fn host_state(&mut self, host: &str, state: &HostState) {
        let _ = self.0.send(Seen::State(host.into(), state.clone()));
    }
}

/// The agent, its key and its person.
struct Desk {
    agent: Agent,
    key: SoftwareKey,
    screen: Receiver<Seen>,
}

impl Desk {
    fn new(listeners: &[&TcpListener], touch: Option<Duration>) -> Self {
        let hosts = listeners
            .iter()
            .map(|listener| listener.local_addr().unwrap().to_string().parse().unwrap())
            .collect();
        let options = Options {
            hosts,
            interface: Interface::Any,
            observer: None,
        };
        let (sender, screen) = mpsc::channel();
        let key = SoftwareKey::new(None, touch);
        let agent = Agent::start(options, key.clone(), Screen(sender)).unwrap();
        agent.key_plugged(key.plug());
        agent.resume();
        Desk { agent, key, screen }
    }

    /// The next thing on the screen other than a state.
    fn seen(&self) -> Seen {
        loop {
            match self.screen.recv_timeout(PATIENCE).expect("nothing seen") {
                Seen::State(..) => {}
                seen => return seen,
            }
        }
    }

    fn question(&self, want: &Prompt) -> Question {
        match self.seen() {
            Seen::Ask(question) if question.prompt == *want => question,
            other => panic!("{other:?} instead of {want:?}"),
        }
    }

    fn sees_touch(&self, want: &Prompt) {
        assert!(matches!(self.seen(), Seen::Touch(prompt) if prompt == *want));
    }

    fn sees_dismiss(&self) {
        assert!(matches!(self.seen(), Seen::Dismiss));
    }

    fn state(&self, want: impl Fn(&HostState) -> bool) -> String {
        let mut others = Vec::new();
        loop {
            match self.screen.recv_timeout(PATIENCE) {
                Ok(Seen::State(host, state)) if want(&state) => return host,
                Ok(Seen::State(_, state)) => others.push(state),
                other => panic!("{other:?} after {others:?}"),
            }
        }
    }
}

/// Approves when the popup takes it.
fn approve(question: Question) {
    std::thread::sleep(POPUP_DWELL);
    question.approve();
}

fn listen() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").unwrap()
}

/// A channel of the browser, and what came back on it.
struct Tab {
    host: Host,
    ready: bool,
    touch_wanted: bool,
    reply: Option<Vec<u8>>,
}

/// The daemon and the browsers that use its virtual key. It runs only inside
/// the methods.
struct Daemon {
    stream: TcpStream,
    decoder: Decoder,
    device: Device,
    tabs: Vec<Tab>,
    /// What the agent said about the key.
    keys: Vec<Message>,
    /// The key that it has.
    key: u64,
    statuses: usize,
    closed: bool,
}

impl Daemon {
    /// Accepts the agent and waits until it has a key.
    fn attach(listener: &TcpListener) -> Self {
        let mut daemon = Self::accept(listener);
        daemon.run_until(|daemon| matches!(daemon.keys[..], [Message::KeyPresent { .. }]));
        daemon
    }

    fn accept(listener: &TcpListener) -> Self {
        let (stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_millis(5)))
            .unwrap();
        let mut daemon = Daemon {
            stream,
            decoder: Decoder::default(),
            device: Device::default(),
            tabs: Vec::new(),
            keys: Vec::new(),
            key: 0,
            statuses: 0,
            closed: false,
        };
        daemon.write(&Message::Hello { version: VERSION });
        // Each one stands for another machine.
        let daemon_id = u64::from(daemon.stream.local_addr().unwrap().port());
        daemon.write(&Message::Authorised { daemon: daemon_id });
        daemon
    }

    fn write(&mut self, message: &Message) {
        let _ = self.stream.write_all(&message.encode().unwrap());
    }

    /// Closes as the contract in `wire` says, so that the reason arrives.
    fn refuse(mut self, reason: CloseReason) {
        self.write(&Message::Close { reason });
        self.stream.shutdown(Shutdown::Write).unwrap();
        self.run_until(|daemon| daemon.closed);
    }

    fn open_tab(&mut self) -> usize {
        let nonce = u64::try_from(self.tabs.len()).unwrap().to_be_bytes();
        let (host, packet) = Host::new(nonce, Instant::now());
        self.tabs.push(Tab {
            host,
            ready: false,
            touch_wanted: false,
            reply: None,
        });
        let actions = self.device.receive(&packet, Instant::now());
        self.device_actions(actions);
        let tab = self.tabs.len() - 1;
        assert!(self.tabs[tab].ready);
        tab
    }

    fn send(&mut self, tab: usize, request: &[u8]) {
        self.tabs[tab].reply = None;
        self.tabs[tab].touch_wanted = false;
        let actions = self.tabs[tab]
            .host
            .request(request.to_vec(), Instant::now());
        self.host_actions(tab, actions);
    }

    /// The browser exits, and with it all tabs.
    fn close_browser(&mut self) {
        self.tabs.clear();
        let actions = self.device.close();
        self.device_actions(actions);
    }

    fn cancel(&mut self, tab: usize) {
        let actions = self.tabs[tab].host.cancel(Instant::now());
        self.host_actions(tab, actions);
    }

    fn reply(&mut self, tab: usize) -> Vec<u8> {
        self.run_until(|daemon| daemon.tabs[tab].reply.is_some());
        self.tabs[tab].reply.take().unwrap()
    }

    /// Waits for a popup that a tab gets only after it asked again.
    fn question(&mut self, desk: &Desk, want: &Prompt) -> Question {
        let end = Instant::now() + PATIENCE;
        loop {
            match desk.screen.try_recv() {
                Ok(Seen::Ask(question)) if question.prompt == *want => return question,
                Ok(Seen::State(..)) => {}
                Ok(other) => panic!("{other:?} instead of {want:?}"),
                Err(_) => self.step(),
            }
            assert!(Instant::now() < end, "no popup");
        }
    }

    fn host_actions(&mut self, tab: usize, actions: Vec<HostAction>) {
        for action in actions {
            match action {
                HostAction::Send(packet) | HostAction::Cancel(packet) => {
                    let actions = self.device.receive(&packet, Instant::now());
                    self.device_actions(actions);
                }
                HostAction::Ready => self.tabs[tab].ready = true,
                HostAction::Status(status) => {
                    self.tabs[tab].touch_wanted |= status == KeyStatus::UserPresenceNeeded;
                }
                HostAction::Reply(reply) => self.tabs[tab].reply = Some(reply),
                HostAction::Failed(error) => panic!("tab {tab}: {error}"),
            }
        }
    }

    fn device_actions(&mut self, actions: Vec<DeviceAction>) {
        for action in actions {
            match action {
                DeviceAction::Send(packet) => {
                    for tab in 0..self.tabs.len() {
                        let actions = self.tabs[tab].host.receive(&packet, Instant::now());
                        self.host_actions(tab, actions);
                    }
                }
                DeviceAction::Request { id, channel, cbor } => {
                    self.write(&Message::Request {
                        id,
                        channel,
                        key: self.key,
                        cbor,
                    });
                    self.device.sent(id, Instant::now());
                }
                DeviceAction::Cancel { channel, id } => {
                    self.write(&Message::Cancel { channel, id });
                }
                DeviceAction::Reset { .. } => self.write(&Message::Reset),
                DeviceAction::AgentLost | DeviceAction::TimedOut { .. } => {
                    panic!("no answer for too long")
                }
            }
        }
    }

    fn run_until(&mut self, done: impl Fn(&Self) -> bool) {
        let end = Instant::now() + PATIENCE;
        while !done(self) {
            assert!(Instant::now() < end, "the daemon waits for nothing");
            self.step();
        }
    }

    fn step(&mut self) {
        let mut buffer = [0; 4096];
        match self.stream.read(&mut buffer) {
            Ok(0) => self.closed = true,
            Ok(len) => self.decoder.push(&buffer[..len]),
            Err(error) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
            Err(_) => self.closed = true,
        }
        while let Some(message) = self.decoder.next().unwrap() {
            let actions = match message {
                Message::Hello { version: VERSION } => {
                    self.write(&Message::Attached);
                    Vec::new()
                }
                Message::KeyPresent { .. } | Message::KeyAbsent => {
                    if let Message::KeyPresent { key } = message {
                        self.key = key;
                    }
                    self.keys.push(message);
                    Vec::new()
                }
                Message::Status { id, status } => {
                    self.statuses += 1;
                    self.device.status(id, status, Instant::now())
                }
                Message::Response { id, cbor } => self.device.respond(id, &cbor, Instant::now()),
                Message::Error { id, code } => self.device.fail(id, code, Instant::now()),
                other => panic!("{other:?} from the agent"),
            };
            self.device_actions(actions);
        }
        let actions = self.device.tick(Instant::now());
        self.device_actions(actions);
        for tab in 0..self.tabs.len() {
            let actions = self.tabs[tab].host.tick(Instant::now());
            self.host_actions(tab, actions);
        }
    }
}

fn site() -> RpId {
    RpId::new(SITE).unwrap()
}

fn sign_in() -> Prompt {
    Prompt::SignIn {
        site: site(),
        secret: false,
    }
}

fn register() -> Prompt {
    Prompt::Register(site())
}

fn map<K: Into<Value>, const N: usize>(entries: [(K, Value); N]) -> Value {
    Value::Map(entries.map(|(key, value)| (key.into(), value)).into())
}

fn request(command: u8, parameters: &Value) -> Vec<u8> {
    let mut request = vec![command];
    request.extend(cbor::encode(parameters));
    request
}

fn make_credential(user: u8) -> Vec<u8> {
    let algorithm = map([("alg", (-7).into()), ("type", "public-key".into())]);
    let parameters = map([
        (1, vec![1; 32].into()),
        (2, map([("id", SITE.into())])),
        (3, map([("id", vec![user].into()), ("name", "user".into())])),
        (4, Value::Array(vec![algorithm])),
        (7, map([("rk", true.into())])),
    ]);
    request(ctap2::MAKE_CREDENTIAL, &parameters)
}

const CLIENT_DATA_HASH: [u8; 32] = [2; 32];

fn get_assertion() -> Vec<u8> {
    let parameters = map([(1, SITE.into()), (2, CLIENT_DATA_HASH.to_vec().into())]);
    request(ctap2::GET_ASSERTION, &parameters)
}

fn probe() -> Vec<u8> {
    let parameters = map([
        (1, SITE.into()),
        (2, vec![2; 32].into()),
        (
            3,
            Value::Array(vec![map([
                ("id", vec![7; 16].into()),
                ("type", "public-key".into()),
            ])]),
        ),
        (5, map([("up", false.into())])),
    ]);
    request(ctap2::GET_ASSERTION, &parameters)
}

fn body(reply: &[u8]) -> Value {
    assert_eq!(reply[0], ctap2::OK, "{reply:02x?}");
    cbor::decode(&reply[1..]).unwrap()
}

fn bytes(map: &Value, key: i64) -> &[u8] {
    let Some(Value::Bytes(bytes)) = map.get(key) else {
        panic!("expected bytes at key {key}");
    };
    bytes
}

/// Registers a passkey for a user.
fn enroll(desk: &Desk, daemon: &mut Daemon, tab: usize, user: u8) -> Value {
    daemon.send(tab, &make_credential(user));
    approve(desk.question(&register()));
    let reply = body(&daemon.reply(tab));
    assert_eq!(reply.get(1), Some(&"packed".into()));
    desk.sees_touch(&register());
    desk.sees_dismiss();
    reply
}

/// One daemon with one tab.
fn setup(touch: Option<Duration>) -> (Desk, TcpListener, Daemon, usize) {
    let listener = listen();
    let desk = Desk::new(&[&listener], touch);
    let mut daemon = Daemon::attach(&listener);
    let tab = daemon.open_tab();
    (desk, listener, daemon, tab)
}

const AT_ONCE: Option<Duration> = Some(Duration::ZERO);

#[test]
fn get_info_is_forwarded_and_filtered() {
    let (_desk, _listener, mut daemon, tab) = setup(AT_ONCE);
    daemon.send(tab, &[ctap2::GET_INFO]);
    let info = body(&daemon.reply(tab));
    assert_eq!(
        info.get(1),
        Some(&Value::Array(vec!["FIDO_2_0".into(), "FIDO_2_1".into()]))
    );
    assert_eq!(info.get(4).unwrap().get("credMgmt"), None);
    assert_eq!(info.get(4).unwrap().get("rk"), Some(&true.into()));
}

#[test]
fn register_and_sign_in_after_approval() {
    let (desk, listener, mut daemon, tab) = setup(AT_ONCE);
    let registration = enroll(&desk, &mut daemon, tab, 1);
    // The public key follows the header, model ID and variable-length credential ID.
    let auth_data = bytes(&registration, 2);
    let (length, credential) = auth_data[37 + 16..].split_first_chunk().unwrap();
    let id_len = usize::from(u16::from_be_bytes(*length));
    let public_key = cbor::decode(&credential[id_len..]).unwrap();
    let mut point = vec![4];
    point.extend(bytes(&public_key, -2));
    point.extend(bytes(&public_key, -3));
    let key = VerifyingKey::from_sec1_bytes(&point).unwrap();

    daemon.send(tab, &get_assertion());
    let question = desk.question(&sign_in());
    assert_eq!(question.host, listener.local_addr().unwrap().to_string());
    approve(question);
    let reply = body(&daemon.reply(tab));
    let signature = DerSignature::try_from(bytes(&reply, 3)).expect("malformed sign-in signature");
    key.verify(&[bytes(&reply, 2), &CLIENT_DATA_HASH].concat(), &signature)
        .expect("invalid sign-in signature");
    let user = reply.get(4).unwrap();
    assert_eq!(user.get("id"), Some(&vec![1].into()));
    desk.sees_touch(&sign_in());
    desk.sees_dismiss();
}

#[test]
fn denial_reaches_the_browser() {
    let (desk, _listener, mut daemon, tab) = setup(AT_ONCE);
    daemon.send(tab, &get_assertion());
    desk.question(&sign_in()).deny();
    assert_eq!(daemon.reply(tab), [ctap2::ERR_OPERATION_DENIED]);
    desk.sees_dismiss();

    // A popup that goes away without a click denies too.
    daemon.send(tab, &get_assertion());
    drop(desk.question(&sign_in()));
    assert_eq!(daemon.reply(tab), [ctap2::ERR_OPERATION_DENIED]);
}

#[test]
fn a_waiting_popup_keeps_the_agent_alive() {
    let (desk, _listener, mut daemon, tab) = setup(AT_ONCE);
    daemon.send(tab, &get_assertion());
    let question = desk.question(&sign_in());
    // The daemon panics when the agent is silent for three seconds.
    let end = Instant::now() + Duration::from_secs(4);
    while Instant::now() < end {
        daemon.step();
    }
    assert!((3..=5).contains(&daemon.statuses), "{}", daemon.statuses);
    question.deny();
    assert_eq!(daemon.reply(tab), [ctap2::ERR_OPERATION_DENIED]);
}

#[test]
fn cancel_before_the_approval() {
    let (desk, _listener, mut daemon, tab) = setup(AT_ONCE);
    daemon.send(tab, &get_assertion());
    let question = desk.question(&sign_in());
    daemon.cancel(tab);
    assert_eq!(daemon.reply(tab), [ctap2::ERR_KEEPALIVE_CANCEL]);
    desk.sees_dismiss();
    // The click comes too late and must not count for the next popup.
    question.approve();
    daemon.send(tab, &get_assertion());
    desk.question(&sign_in()).deny();
    assert_eq!(daemon.reply(tab), [ctap2::ERR_OPERATION_DENIED]);
}

#[test]
fn cancel_during_the_touch() {
    let (desk, _listener, mut daemon, tab) = setup(None);
    daemon.send(tab, &make_credential(1));
    approve(desk.question(&register()));
    desk.sees_touch(&register());
    daemon.run_until(|daemon| daemon.tabs[tab].touch_wanted);
    daemon.cancel(tab);
    assert_eq!(daemon.reply(tab), [ctap2::ERR_KEEPALIVE_CANCEL]);
    desk.sees_dismiss();
    // The key is free again.
    daemon.send(tab, &[ctap2::GET_INFO]);
    body(&daemon.reply(tab));
}

#[test]
fn a_second_tab_waits_for_the_first() {
    let (desk, _listener, mut daemon, first) = setup(AT_ONCE);
    let second = daemon.open_tab();
    enroll(&desk, &mut daemon, first, 1);
    daemon.send(first, &probe());
    let question = desk.question(&Prompt::Probe(site()));
    daemon.send(second, &get_assertion());
    approve(question);
    assert_eq!(daemon.reply(first), [ctap2::ERR_NO_CREDENTIALS]);
    desk.sees_dismiss();

    // The approval of the first tab lives, so the second one is still held off.
    for _ in 0..100 {
        daemon.step();
    }
    assert_eq!(daemon.tabs[second].reply, None);
    assert!(desk.screen.try_recv().is_err());

    daemon.send(first, &get_assertion());
    for tab in [first, second] {
        approve(daemon.question(&desk, &sign_in()));
        body(&daemon.reply(tab));
        desk.sees_touch(&sign_in());
        desk.sees_dismiss();
    }
}

#[test]
fn the_next_browser_does_not_wait_for_the_last_one() {
    let (desk, _listener, mut daemon, first) = setup(AT_ONCE);
    for user in 1..=3 {
        enroll(&desk, &mut daemon, first, user);
    }
    // A probe leaves an approval behind, and a sign-in the other accounts.
    for (request, prompt, status) in [
        (probe(), Prompt::Probe(site()), ctap2::ERR_NO_CREDENTIALS),
        (get_assertion(), sign_in(), ctap2::OK),
    ] {
        let tab = daemon.open_tab();
        daemon.send(tab, &request);
        approve(desk.question(&prompt));
        assert_eq!(daemon.reply(tab)[0], status);
        // Another tab asks and is turned away, so it was the last to talk.
        let other = daemon.open_tab();
        daemon.send(other, &[ctap2::GET_INFO]);
        for _ in 0..20 {
            daemon.step();
        }
        assert_eq!(daemon.tabs[other].reply, None);
        daemon.close_browser();

        let tab = daemon.open_tab();
        let start = Instant::now();
        daemon.send(tab, &[ctap2::GET_INFO]);
        body(&daemon.reply(tab));
        assert!(start.elapsed() < Duration::from_secs(5));
        while !matches!(desk.seen(), Seen::Dismiss) {}
    }
}

#[test]
fn hosts_take_turns() {
    let listeners = [listen(), listen()];
    let desk = Desk::new(&[&listeners[0], &listeners[1]], AT_ONCE);
    let mut daemons = [Daemon::attach(&listeners[0]), Daemon::attach(&listeners[1])];
    for daemon in &mut daemons {
        daemon.open_tab();
        daemon.send(0, &get_assertion());
    }
    let first = desk.question(&sign_in());
    let name = first.host.clone();
    let owner = listeners
        .iter()
        .position(|listener| listener.local_addr().unwrap().to_string() == name)
        .unwrap();
    // The other host keeps asking and gets no popup.
    for _ in 0..50 {
        daemons[1 - owner].step();
    }
    first.deny();
    assert_eq!(daemons[owner].reply(0), [ctap2::ERR_OPERATION_DENIED]);
    desk.sees_dismiss();
    let second = daemons[1 - owner].question(&desk, &sign_in());
    assert_ne!(second.host, name);
}

#[test]
fn accounts_follow_with_get_next_assertion() {
    let (desk, _listener, mut daemon, tab) = setup(AT_ONCE);
    for user in 1..=3 {
        enroll(&desk, &mut daemon, tab, user);
    }
    daemon.send(tab, &get_assertion());
    approve(desk.question(&sign_in()));
    let reply = body(&daemon.reply(tab));
    assert_eq!(reply.get(5), Some(&3.into()));
    let mut users = vec![reply.get(4).unwrap().get("id").cloned()];
    for _ in 0..2 {
        daemon.send(tab, &[ctap2::GET_NEXT_ASSERTION]);
        let reply = body(&daemon.reply(tab));
        users.push(reply.get(4).unwrap().get("id").cloned());
    }
    assert_eq!(users, [3, 2, 1].map(|user| Some(vec![user].into())));
    daemon.send(tab, &[ctap2::GET_NEXT_ASSERTION]);
    assert_eq!(daemon.reply(tab), [ctap2::ERR_NOT_ALLOWED]);
}

#[test]
fn sleep_ends_the_request() {
    // During the popup, and during the touch.
    for approved in [false, true] {
        let (desk, _listener, mut daemon, tab) = setup(None);
        daemon.send(tab, &make_credential(1));
        let mut question = Some(desk.question(&register()));
        if approved {
            approve(question.take().unwrap());
            desk.sees_touch(&register());
            daemon.run_until(|daemon| daemon.tabs[tab].touch_wanted);
        }
        desk.agent.slept();
        assert_eq!(daemon.reply(tab), [ctap2::ERR_USER_ACTION_TIMEOUT]);
        desk.sees_dismiss();
        if let Some(question) = question {
            question.approve();
        }
        // The key is free again.
        daemon.send(tab, &[ctap2::GET_INFO]);
        body(&daemon.reply(tab));
    }
}

#[test]
fn unplugging_ends_the_request() {
    let (desk, _listener, mut daemon, tab) = setup(None);
    daemon.send(tab, &make_credential(1));
    approve(desk.question(&register()));
    daemon.run_until(|daemon| daemon.tabs[tab].touch_wanted);
    daemon.keys.clear();
    let old = desk.key.unplug().unwrap();
    desk.agent.key_unplugged(old);
    assert_eq!(daemon.reply(tab), [ctap2::ERR_OTHER]);
    daemon.run_until(|daemon| !daemon.keys.is_empty());

    desk.agent.key_plugged(desk.key.plug());
    // A late notice about the old plug-in changes nothing.
    desk.agent.key_unplugged(old);
    daemon.run_until(|daemon| daemon.keys.len() == 2);
    daemon.send(tab, &[ctap2::GET_INFO]);
    body(&daemon.reply(tab));
    assert!(matches!(
        daemon.keys[..],
        [Message::KeyAbsent, Message::KeyPresent { .. }]
    ));
}

#[test]
fn reconnects_after_the_daemon_closes() {
    let (desk, listener, daemon, _) = setup(AT_ONCE);
    desk.state(|state| *state == HostState::Attached);
    let first = daemon.keys.clone();
    drop(daemon);
    desk.state(|state| matches!(state, HostState::Offline(_)));
    let mut daemon = Daemon::attach(&listener);
    desk.state(|state| *state == HostState::Attached);
    // The same key, so the daemon may keep a device that it still has.
    assert_eq!(daemon.keys, first);

    // Another key meanwhile: the daemon must not keep the device.
    drop(daemon);
    desk.state(|state| matches!(state, HostState::Offline(_)));
    desk.agent.key_unplugged(desk.key.unplug().unwrap());
    desk.agent.key_plugged(desk.key.plug());
    daemon = Daemon::attach(&listener);
    assert_ne!(daemon.keys, first);
}

#[test]
fn a_closed_connection_dismisses_the_popup() {
    let (desk, listener, mut daemon, tab) = setup(AT_ONCE);
    daemon.send(tab, &get_assertion());
    let question = desk.question(&sign_in());
    drop(daemon);
    desk.sees_dismiss();
    question.approve();
    // The late click does nothing to the next connection.
    let mut daemon = Daemon::attach(&listener);
    let tab = daemon.open_tab();
    daemon.send(tab, &get_assertion());
    desk.question(&sign_in()).deny();
    assert_eq!(daemon.reply(tab), [ctap2::ERR_OPERATION_DENIED]);
}

#[test]
fn a_refusal_shows_its_reason() {
    for reason in [
        CloseReason::NotAuthorised,
        CloseReason::GrantRemoved,
        CloseReason::Busy,
    ] {
        let listener = listen();
        let desk = Desk::new(&[&listener], AT_ONCE);
        Daemon::accept(&listener).refuse(reason);
        let name = desk.state(|state| *state == HostState::Refused(reason));
        assert_eq!(name, listener.local_addr().unwrap().to_string());
    }
}

#[test]
fn a_network_change_replaces_the_connection() {
    let (desk, listener, mut old, _) = setup(AT_ONCE);
    desk.agent.network_changed();
    let mut new = Daemon::attach(&listener);
    assert_eq!(new.keys, old.keys, "the same key");
    old.run_until(|daemon| daemon.closed);
    let tab = new.open_tab();
    new.send(tab, &[ctap2::GET_INFO]);
    body(&new.reply(tab));
}

#[test]
fn pause_drops_the_connections() {
    let (desk, listener, mut daemon, _) = setup(AT_ONCE);
    desk.agent.pause();
    daemon.run_until(|daemon| daemon.closed);
    desk.state(|state| *state == HostState::Paused);
    desk.agent.network_changed();
    listener.set_nonblocking(true).unwrap();
    std::thread::sleep(Duration::from_millis(1500));
    assert!(listener.accept().is_err(), "dialed while paused");
    listener.set_nonblocking(false).unwrap();
    desk.agent.resume();
    Daemon::attach(&listener);
}

#[test]
fn another_protocol_is_refused() {
    let listener = listen();
    let desk = Desk::new(&[&listener], AT_ONCE);
    let (mut stream, _) = listener.accept().unwrap();
    let hello = Message::Hello {
        version: VERSION + 1,
    };
    stream.write_all(&hello.encode().unwrap()).unwrap();
    desk.state(|state| matches!(state, HostState::Offline(why) if why.contains("version")));

    let (mut stream, _) = listener.accept().unwrap();
    stream.write_all(b"HTTP/1.1 400 Bad Request\r\n").unwrap();
    desk.state(|state| matches!(state, HostState::Offline(why) if why.contains("frame")));
}

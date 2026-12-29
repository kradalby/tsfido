//! The listener, and one thread for each connection. The thread greets and
//! checks the agent, hands it to the daemon and then reads until the end.

use std::hash::{BuildHasher, Hasher, RandomState};
use std::io::{self, ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::fd::AsFd;
use std::sync::mpsc::SyncSender;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use socket2::{SockRef, TcpKeepalive};
use tsfido_proto::wire::{CloseReason, Decoder, Message, VERSION};

use crate::daemon::Event;
use crate::localapi::{LocalApi, Node};

const HELLO_TIMEOUT: Duration = Duration::from_secs(10);
/// An agent reads all the time, so only a dead or hostile one fills its
/// buffers. Shorter than the silence that ends a request.
const WRITE_TIMEOUT: Duration = Duration::from_secs(1);
/// How long a refused agent gets to read the reason.
const LINGER: Duration = Duration::from_secs(2);
/// Finds an agent that is gone. A shorter time would keep a laptop awake.
const KEEPALIVE: Duration = Duration::from_mins(10);
/// An agent has one connection, and another one while it reconnects.
const MAX_PER_PEER: usize = 4;
/// For all peers together. Each connection may need a second thread when it is
/// refused, and the services allow 64 tasks.
const MAX_CONNECTIONS: usize = 24;
/// Left over for the peer that was authorised last, so that other nodes cannot
/// keep it out.
const RESERVED: usize = MAX_PER_PEER;

/// An agent that may attach. The daemon writes to it, its thread reads.
#[derive(Debug)]
pub struct Connection {
    pub id: u64,
    pub peer: SocketAddr,
    pub local: IpAddr,
    pub node: Node,
    pub stream: Arc<TcpStream>,
}

impl Connection {
    pub fn send(&mut self, message: &Message) -> io::Result<()> {
        send(&self.stream, message)
    }

    /// Ends the connection without a word. This also ends its thread.
    pub fn close(self) {
        let _ = self.stream.shutdown(Shutdown::Both);
    }

    /// Ends the connection with a reason, without waiting for the agent.
    pub fn refuse(self, reason: CloseReason) {
        self.refuse_with(reason, |body| thread::Builder::new().spawn(body).map(drop));
    }

    fn refuse_with(
        self,
        reason: CloseReason,
        spawn: impl FnOnce(Box<dyn FnOnce() + Send>) -> io::Result<()>,
    ) {
        let stream = Arc::clone(&self.stream);
        let body = move || refuse(&stream, reason);
        if let Err(error) = spawn(Box::new(body)) {
            // Without a thread there is no time for the reason, but the
            // connection must not stay.
            eprintln!("connection from {}: {error}", self.peer);
            self.close();
        }
    }
}

fn send(mut stream: &TcpStream, message: &Message) -> io::Result<()> {
    stream.write_all(&message.encode().map_err(io::Error::other)?)
}

/// Sends the reason and waits until the agent has closed, see
/// [`tsfido_proto::wire`].
fn refuse(mut stream: &TcpStream, reason: CloseReason) {
    let deadline = Instant::now() + LINGER;
    let mut drain = || -> io::Result<()> {
        send(stream, &Message::Close { reason })?;
        stream.shutdown(Shutdown::Write)?;
        let mut buffer = [0; 4096];
        loop {
            // Fails when no time is left.
            stream.set_read_timeout(Some(deadline.saturating_duration_since(Instant::now())))?;
            if stream.read(&mut buffer)? == 0 {
                return Ok(());
            }
        }
    };
    let _ = drain();
    let _ = stream.shutdown(Shutdown::Both);
}

/// Listens on `host:port`. An empty host means all addresses. With `-`, standard
/// input is the listening socket.
pub fn listen(address: &str) -> io::Result<TcpListener> {
    if address == "-" {
        let listener = TcpListener::from(io::stdin().as_fd().try_clone_to_owned()?);
        if !SockRef::from(&listener).is_listener()? {
            return Err(io::Error::other("standard input does not listen"));
        }
        // systemd may have left it non-blocking.
        listener.set_nonblocking(false)?;
        return Ok(listener);
    }
    let Some(port) = address.strip_prefix(':') else {
        return TcpListener::bind(address);
    };
    let port: u16 = port
        .parse()
        .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "invalid port"))?;
    // Takes IPv4 too, unless the kernel has no IPv6.
    TcpListener::bind((Ipv6Addr::UNSPECIFIED, port))
        .or_else(|_| TcpListener::bind((Ipv4Addr::UNSPECIFIED, port)))
}

/// The connections that have a thread, by peer. Peers without a grant get a
/// thread too, and must not use up all that the service may have.
#[derive(Clone, Default)]
struct Peers(Arc<Mutex<Connected>>);

#[derive(Default)]
struct Connected {
    peers: Vec<IpAddr>,
    /// The peer that was authorised last.
    known: Option<IpAddr>,
}

impl Peers {
    /// `None` when there are too many connections.
    fn enter(&self, peer: IpAddr) -> Option<Slot> {
        // A local user has all of 127.0.0.0/8 to connect from.
        let peer = if peer.is_loopback() {
            Ipv4Addr::LOCALHOST.into()
        } else {
            peer
        };
        let mut connected = self.lock();
        let limit = if connected.known == Some(peer) {
            MAX_CONNECTIONS
        } else {
            MAX_CONNECTIONS - RESERVED
        };
        let peers = &mut connected.peers;
        if peers.len() >= limit
            || peers.iter().filter(|other| **other == peer).count() >= MAX_PER_PEER
        {
            return None;
        }
        peers.push(peer);
        Some(Slot(self.clone(), peer))
    }

    fn lock(&self) -> MutexGuard<'_, Connected> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Counts as a connection of the peer until it is dropped.
struct Slot(Peers, IpAddr);

impl Slot {
    fn authorised(&self) {
        self.0.lock().known = Some(self.1);
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let peers = &mut self.0.lock().peers;
        if let Some(at) = peers.iter().position(|peer| *peer == self.1) {
            peers.swap_remove(at);
        }
    }
}

/// Accepts connections for ever.
pub fn run(listener: &TcpListener, api: &Arc<LocalApi>, events: &SyncSender<Event>) {
    let peers = Peers::default();
    // The hasher has random keys, so this differs in each process.
    let daemon = RandomState::new().build_hasher().finish();
    for id in 0..=u64::MAX {
        let (stream, peer) = match listener.accept() {
            // A listener for both families shows IPv4 as mapped addresses.
            Ok((stream, peer)) => (
                stream,
                SocketAddr::new(peer.ip().to_canonical(), peer.port()),
            ),
            Err(error) => {
                eprintln!("accept: {error}");
                // Such as no file descriptor left, which does not pass at once.
                thread::sleep(Duration::from_secs(1));
                continue;
            }
        };
        let Some(slot) = peers.enter(peer.ip()) else {
            eprintln!("connection from {peer}: too many connections");
            continue;
        };
        let stream = Arc::new(stream);
        let (api, events) = (Arc::clone(api), events.clone());
        let started = thread::Builder::new()
            .name("tsfidod-agent".into())
            .spawn(move || {
                let authorised = || slot.authorised();
                if let Err(error) = serve(id, daemon, &stream, peer, &api, &events, authorised) {
                    eprintln!("connection from {peer}: {error}");
                }
            });
        if let Err(error) = started {
            eprintln!("connection from {peer}: {error}");
        }
    }
}

/// An error means that the daemon never heard of the connection.
fn serve(
    id: u64,
    daemon: u64,
    stream: &Arc<TcpStream>,
    peer: SocketAddr,
    api: &LocalApi,
    events: &SyncSender<Event>,
    authorised: impl FnOnce(),
) -> io::Result<()> {
    stream.set_nodelay(true)?;
    stream.set_write_timeout(Some(WRITE_TIMEOUT))?;
    stream.set_read_timeout(Some(HELLO_TIMEOUT))?;
    SockRef::from(stream).set_tcp_keepalive(&TcpKeepalive::new().with_time(KEEPALIVE))?;
    send(stream, &Message::Hello { version: VERSION })?;

    let local = stream.local_addr()?.ip().to_canonical();
    let node = match authorise(api, peer, local) {
        Ok(node) => node,
        Err(error) => {
            refuse(stream, CloseReason::NotAuthorised);
            return Err(io::Error::other(format!("refused: {error}")));
        }
    };

    authorised();
    send(stream, &Message::Authorised { daemon })?;

    let mut decoder = Decoder::default();
    match next_message(stream, &mut decoder)? {
        Message::Hello { version: VERSION } => {}
        Message::Hello { version } => {
            return Err(io::Error::other(format!(
                "the agent speaks version {version} of the protocol, not {VERSION}"
            )));
        }
        _ => return Err(io::Error::other("the agent did not say hello")),
    }
    stream.set_read_timeout(None)?;

    let connection = Connection {
        id,
        peer,
        local,
        node,
        stream: Arc::clone(stream),
    };
    // Sending fails only when the process ends.
    let _ = events.send(Event::Attach(connection));
    loop {
        match next_message(stream, &mut decoder) {
            Ok(message) => {
                let _ = events.send(Event::Message { id, message });
            }
            Err(error) => {
                let _ = events.send(Event::Closed { id, error });
                return Ok(());
            }
        }
    }
}

fn authorise(api: &LocalApi, peer: SocketAddr, local: IpAddr) -> io::Result<Node> {
    let own = api.own()?;
    if !own.addresses.contains(&local) {
        return Err(io::Error::other(format!(
            "{local} is not a Tailscale address of this node"
        )));
    }
    // Local users reach the address too, through the loopback interface. A
    // grant whose `src` covers this node must not let them in.
    if own.addresses.contains(&peer.ip()) {
        return Err(io::Error::other("the peer is this node"));
    }
    let node = api.whois(peer, local)?;
    if node.stable_id == own.stable_id {
        return Err(io::Error::other("the peer is this node"));
    }
    if !node.granted {
        return Err(io::Error::other(format!("{} has no grant", node.name)));
    }
    Ok(node)
}

fn next_message(mut stream: &TcpStream, decoder: &mut Decoder) -> io::Result<Message> {
    let mut buffer = [0; 4096];
    loop {
        if let Some(message) = decoder.next().map_err(io::Error::other)? {
            return Ok(message);
        }
        match stream.read(&mut buffer) {
            Ok(0) => return Err(io::Error::other("the agent closed the connection")),
            Ok(len) => decoder.push(&buffer[..len]),
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn listen_addresses() {
        for address in [":0", "127.0.0.1:0", "localhost:0"] {
            assert!(listen(address).is_ok(), "{address}");
        }
        // Standard input is no socket here.
        for address in ["", ":", ":port", ":65536", "127.0.0.1", "7717", "-"] {
            assert!(listen(address).is_err(), "{address}");
        }
    }

    #[test]
    fn an_empty_host_takes_ipv4() {
        let listener = listen(":0").unwrap();
        let port = listener.local_addr().unwrap().port();
        TcpStream::connect(("127.0.0.1", port)).unwrap();
        listener.accept().unwrap();
    }

    #[test]
    fn only_other_nodes_with_the_grant_are_let_in() {
        use crate::localapi::tests::{ok, queries};

        let status = ok(r#"{"TailscaleIPs": ["100.64.0.1", "fd7a::1"], "Self": {"ID": "own"}}"#);
        let whois = |id: &str, capabilities: &str| {
            ok(&format!(
                r#"{{"Node": {{"StableID": "{id}"}}, "CapMap": {capabilities}}}"#
            ))
        };
        let grant = r#"{"kradalby.no/cap/tsfido": [{}]}"#;
        let refused = |peer: &str, local: &str, replies: &[&str]| {
            let (peer, local) = (peer.parse().unwrap(), local.parse().unwrap());
            let result = queries(replies, |api| authorise(api, peer, local)).1;
            result.err().map(|error| error.to_string())
        };
        let mac = "100.64.0.2:50000";
        let own = "the peer is this node";
        assert_eq!(
            refused(mac, "100.64.0.1", &[&status, &whois("mac", grant)]),
            None
        );
        for (peer, local, whois, want) in [
            (mac, "100.64.0.1", Some(whois("mac", "{}")), "no grant"),
            (mac, "192.168.1.1", None, "not a Tailscale address"),
            ("100.64.0.1:50000", "100.64.0.1", None, own),
            // From the other address of this node.
            ("[fd7a::1]:50000", "100.64.0.1", None, own),
            // An address that only whois knows as ours.
            (mac, "100.64.0.1", Some(whois("own", grant)), own),
        ] {
            let mut replies = vec![status.as_str()];
            replies.extend(whois.as_deref());
            let error = refused(peer, local, &replies).unwrap();
            assert!(error.contains(want), "{peer} {local}: {error}");
        }
    }

    #[test]
    fn a_peer_gets_a_few_threads_only() {
        let peers = Peers::default();
        let local = |last| IpAddr::from([127, 0, 0, last]);
        let mut slots: Vec<_> = (1..=4).map(|last| peers.enter(local(last))).collect();
        assert!(slots.iter().all(Option::is_some));
        assert!(peers.enter(local(5)).is_none());
        assert!(peers.enter([100, 64, 0, 2].into()).is_some());
        slots.pop();
        assert!(peers.enter(local(5)).is_some());
    }

    #[test]
    fn many_peers_leave_room_for_the_agent() {
        let peers = Peers::default();
        let mac = IpAddr::from([100, 64, 0, 1]);
        peers.enter(mac).unwrap().authorised();
        let slots: Vec<_> = (0..=255)
            .filter_map(|last| peers.enter([100, 64, 1, last].into()))
            .collect();
        assert_eq!(slots.len(), MAX_CONNECTIONS - RESERVED);
        let own = [(); RESERVED].map(|()| peers.enter(mac));
        assert!(own.iter().all(Option::is_some));
        assert!(peers.enter(mac).is_none());
        drop(slots);
        assert_eq!(peers.lock().peers.len(), RESERVED);
    }

    #[test]
    fn a_refusal_without_a_thread_still_ends_the_connection() {
        let listener = listen("127.0.0.1:0").unwrap();
        let mut agent = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (stream, peer) = listener.accept().unwrap();
        // The thread that reads has the stream too.
        let stream = Arc::new(stream);
        let connection = Connection {
            id: 0,
            peer,
            local: peer.ip(),
            node: Node {
                stable_id: "mac".into(),
                name: "mac".into(),
                granted: true,
            },
            stream: Arc::clone(&stream),
        };
        connection.refuse_with(CloseReason::Busy, |_| Err(ErrorKind::WouldBlock.into()));
        agent
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        assert_eq!(agent.read(&mut [0; 16]).unwrap(), 0);
    }

    #[test]
    fn a_refused_agent_reads_the_reason() {
        let listener = listen("127.0.0.1:0").unwrap();
        let mut agent = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (stream, peer) = listener.accept().unwrap();
        // Unread bytes would turn a plain close into a reset.
        agent
            .write_all(&Message::Hello { version: VERSION }.encode().unwrap())
            .unwrap();
        let (events, received) = std::sync::mpsc::sync_channel(1);
        let api = LocalApi {
            socket: "/nonexistent/tailscaled.sock".into(),
        };
        let server = thread::spawn(move || serve(0, 1, &stream.into(), peer, &api, &events, || ()));
        let mut decoder = Decoder::default();
        assert_eq!(
            next_message(&agent, &mut decoder).unwrap(),
            Message::Hello { version: VERSION }
        );
        assert_eq!(
            next_message(&agent, &mut decoder).unwrap(),
            Message::Close {
                reason: CloseReason::NotAuthorised
            }
        );
        drop(agent);
        assert!(server.join().unwrap().is_err());
        assert!(received.try_recv().is_err(), "the daemon heard of it");
    }
}

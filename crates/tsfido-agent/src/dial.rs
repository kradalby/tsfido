//! Connections to the daemons. Each has one thread, which dials and then
//! reads until the connection ends.

use std::io::{self, ErrorKind, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::mpsc::{self, Receiver, Sender, SyncSender};
use std::thread;
use std::time::Duration;

use socket2::{Domain, Protocol, SockAddr, Socket, TcpKeepalive, Type};
use tsfido_proto::wire::{Decoder, Message, VERSION};

use crate::HostState;
use crate::config::HostAddress;
use crate::driver::Input;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const HELLO_TIMEOUT: Duration = Duration::from_secs(10);
/// A daemon reads all the time, so only a dead or hostile one fills its
/// buffers. Shorter than the silence that other daemons tolerate.
const WRITE_TIMEOUT: Duration = Duration::from_secs(1);
/// Finds a daemon that is gone. A shorter time would keep `tailscaled` awake.
const KEEPALIVE: Duration = Duration::from_mins(10);
/// Messages that may wait for the core thread. A flood then fills the buffers
/// of its sender and not our memory.
const BACKLOG: usize = 4;

/// Which way connections may take.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Interface {
    /// Only through the interface of Tailscale and to Tailscale addresses.
    Tailscale,
    /// Any way. For tests: whoever answers can ask for the key.
    Any,
}

/// A connection that the daemon has authorised. The daemon attaches it when it
/// gets our `Hello`. Dropping it closes it.
#[derive(Debug)]
pub(crate) struct Link {
    pub connection: u64,
    /// The random number of the daemon.
    pub daemon: u64,
    pub stream: TcpStream,
    /// Take one for each message that was handled.
    pub backlog: Receiver<()>,
    /// Requests that have no answer yet.
    pub outstanding: usize,
}

impl Link {
    pub fn send(&mut self, message: &Message) {
        let result = message
            .encode()
            .map_err(io::Error::other)
            .and_then(|frame| self.stream.write_all(&frame));
        if let Err(error) = result {
            log::warn!("write to host: {error}");
            // The reader still delivers what the daemon sent before, such as
            // the reason for closing, and then reports the end.
            let _ = self.stream.shutdown(Shutdown::Both);
        }
    }
}

impl Drop for Link {
    fn drop(&mut self) {
        // The reader has a clone of the socket, so closing ours is not enough.
        let _ = self.stream.shutdown(Shutdown::Both);
    }
}

/// Starts the thread of a connection. It sends `Dialed` once, and after a
/// success the messages and then `Closed`.
pub(crate) fn start(
    connection: u64,
    address: HostAddress,
    interface: Interface,
    inputs: Sender<Input>,
) -> io::Result<()> {
    thread::Builder::new()
        .name("tsfido-host".into())
        .spawn(move || {
            let (permits, backlog) = mpsc::sync_channel(BACKLOG);
            let dialed = dial(&address, interface).and_then(|(stream, decoder, daemon)| {
                let link = Link {
                    connection,
                    daemon,
                    stream: stream.try_clone().map_err(offline)?,
                    backlog,
                    outstanding: 0,
                };
                Ok((link, stream, decoder))
            });
            let (result, reader) = match dialed {
                Ok((link, stream, decoder)) => (Ok(link), Some((stream, decoder))),
                Err(error) => (Err(error), None),
            };
            let _ = inputs.send(Input::Dialed { connection, result });
            if let Some((stream, decoder)) = reader {
                let error = read(connection, &stream, decoder, &permits, &inputs);
                let _ = inputs.send(Input::Closed { connection, error });
            }
        })
        .map(drop)
}

fn offline(error: impl std::fmt::Display) -> HostState {
    HostState::Offline(error.to_string())
}

fn dial(
    address: &HostAddress,
    interface: Interface,
) -> Result<(TcpStream, Decoder, u64), HostState> {
    let addresses = (address.host.as_str(), address.port)
        .to_socket_addrs()
        .map_err(offline)?
        .filter(|address| interface == Interface::Any || is_tailscale(address.ip()));
    let mut last_error = "no Tailscale address".to_owned();
    for address in addresses {
        let stream = match connect(address, interface) {
            Ok(stream) => stream,
            Err(error) => {
                last_error = error.to_string();
                continue;
            }
        };
        let (decoder, daemon) = greet(&stream)?;
        return Ok((stream, decoder, daemon));
    }
    Err(offline(last_error))
}

fn connect(address: SocketAddr, interface: Interface) -> io::Result<TcpStream> {
    let socket = Socket::new(
        Domain::for_address(address),
        Type::STREAM,
        Some(Protocol::TCP),
    )?;
    if interface == Interface::Tailscale {
        bind_to_tailscale(&socket, address)?;
    }
    socket.connect_timeout(&SockAddr::from(address), CONNECT_TIMEOUT)?;
    socket.set_tcp_nodelay(true)?;
    socket.set_tcp_keepalive(&TcpKeepalive::new().with_time(KEEPALIVE))?;
    socket.set_write_timeout(Some(WRITE_TIMEOUT))?;
    Ok(socket.into())
}

/// Waits until the daemon has checked who we are. Also returns its number.
fn greet(stream: &TcpStream) -> Result<(Decoder, u64), HostState> {
    let mut decoder = Decoder::default();
    stream
        .set_read_timeout(Some(HELLO_TIMEOUT))
        .map_err(offline)?;
    match next_message(stream, &mut decoder).map_err(offline)? {
        Message::Hello { version: VERSION } => {}
        Message::Hello { version } => {
            return Err(offline(format!(
                "the host speaks version {version} of the protocol, not {VERSION}"
            )));
        }
        _ => return Err(offline("the host did not say hello")),
    }
    let daemon = match next_message(stream, &mut decoder).map_err(offline)? {
        Message::Authorised { daemon } => daemon,
        Message::Close { reason } => return Err(HostState::Refused(reason)),
        _ => return Err(offline("the host did not say that we may attach")),
    };
    stream.set_read_timeout(None).map_err(offline)?;
    Ok((decoder, daemon))
}

/// Reads until the connection ends, and returns why it did.
fn read(
    connection: u64,
    stream: &TcpStream,
    mut decoder: Decoder,
    permits: &SyncSender<()>,
    inputs: &Sender<Input>,
) -> String {
    loop {
        let message = match next_message(stream, &mut decoder) {
            Ok(message) => message,
            Err(error) => return error.to_string(),
        };
        if !matches!(
            message,
            Message::Attached
                | Message::Request { .. }
                | Message::Cancel { .. }
                | Message::Reset
                | Message::Close { .. }
        ) {
            return "the host sent a message that only agents send".into();
        }
        let input = Input::Message {
            connection,
            message,
        };
        if permits.send(()).is_err() || inputs.send(input).is_err() {
            return "dropped".into();
        }
    }
}

fn next_message(mut stream: &TcpStream, decoder: &mut Decoder) -> io::Result<Message> {
    let mut buffer = [0; 4096];
    loop {
        if let Some(message) = decoder.next().map_err(io::Error::other)? {
            return Ok(message);
        }
        match stream.read(&mut buffer) {
            Ok(0) => return Err(io::Error::other("the host closed the connection")),
            Ok(len) => decoder.push(&buffer[..len]),
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
}

/// Whether the address is in one of the ranges of Tailscale, `100.64.0.0/10`
/// and `fd7a:115c:a1e0::/48`.
fn is_tailscale(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => {
            let [a, b, ..] = address.octets();
            a == 100 && b & 0xc0 == 64
        }
        IpAddr::V6(address) => address.segments()[..3] == [0xfd7a, 0x115c, 0xa1e0],
    }
}

/// Keeps the connection off other networks: carriers use `100.64.0.0/10` too,
/// so a Tailscale address alone proves nothing.
#[cfg(target_os = "linux")]
fn bind_to_tailscale(socket: &Socket, _: SocketAddr) -> io::Result<()> {
    socket
        .bind_device(Some(b"tailscale0"))
        .map_err(|error| io::Error::new(error.kind(), format!("interface tailscale0: {error}")))
}

/// Like on Linux, but the name says only that it is some VPN. Others use
/// `100.64.0.0/10` too, so it must have an IPv6 address of Tailscale.
/// The macOS unit tests do not bind a socket to a real Tailscale interface.
#[cfg(target_os = "macos")]
fn bind_to_tailscale(socket: &Socket, address: SocketAddr) -> io::Result<()> {
    let index = if_addrs::get_if_addrs()?
        .into_iter()
        .find(|interface| {
            let ip = interface.ip();
            interface.name.starts_with("utun") && ip.is_ipv6() && is_tailscale(ip)
        })
        .and_then(|interface| std::num::NonZeroU32::new(interface.index?))
        .ok_or_else(|| io::Error::other("no interface has an IPv6 address of Tailscale"))?;
    if address.is_ipv4() {
        socket.bind_device_by_index_v4(Some(index))
    } else {
        socket.bind_device_by_index_v6(Some(index))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tailscale_ranges() {
        for (address, want) in [
            ("100.64.0.0", true),
            ("100.127.255.255", true),
            ("100.63.255.255", false),
            ("100.128.0.0", false),
            ("192.168.1.1", false),
            ("fd7a:115c:a1e0::1", true),
            ("fd7a:115c:a1e1::1", false),
            ("::1", false),
            ("::ffff:100.64.0.1", false),
        ] {
            assert_eq!(is_tailscale(address.parse().unwrap()), want, "{address}");
        }
    }

    #[test]
    fn other_addresses_are_not_dialed() {
        let error = dial(&"127.0.0.1".parse().unwrap(), Interface::Tailscale).unwrap_err();
        assert_eq!(error, offline("no Tailscale address"));
    }
}

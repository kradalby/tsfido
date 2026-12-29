//! Daemon that gives this machine a virtual FIDO2 key while an agent is
//! attached.
//!
//! Threads block until something happens, so an idle daemon never wakes up:
//!
//! - the main thread runs the [`daemon::Daemon`],
//! - one accepts connections, and each connection has one that reads,
//! - one reads `/dev/uhid`,
//! - one asks `tailscaled` about the agent before each request,
//! - one waits for signals.

mod daemon;
mod localapi;
mod server;
mod uhid;

use std::fs::OpenOptions;
use std::io::{self, ErrorKind, Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::mpsc::{self, RecvTimeoutError, SyncSender};
use std::thread;
use std::time::Instant;

use signal_hook::consts::{SIGINT, SIGTERM};
use signal_hook::iterator::Signals;
use tsfido_proto::DEFAULT_PORT;

use crate::daemon::{Daemon, Event};
use crate::localapi::LocalApi;

const USAGE: &str = "\
Usage: tsfidod [--listen <host:port>]

Gives this machine a virtual FIDO2 security key, backed by a key that is
plugged into another machine of the tailnet.

  --listen <host:port>  where agents connect; an empty host means all
                        addresses (default: :7717)
  --listen -            standard input is the listening socket, as systemd
                        gives it with StandardInput=socket

Environment:
  TSFIDO_TAILSCALED_SOCKET  (default: /var/run/tailscale/tailscaled.sock)
  TSFIDO_UHID               (default: /dev/uhid)
";

/// Events that may wait for the main thread. A flood then fills the buffers of
/// its sender and not our memory.
const BACKLOG: usize = 64;

/// `None` when the user asks for help.
fn parse(mut arguments: impl Iterator<Item = String>) -> Result<Option<String>, String> {
    let mut listen = format!(":{DEFAULT_PORT}");
    while let Some(argument) = arguments.next() {
        match argument.as_str() {
            "--help" | "-h" => return Ok(None),
            "--listen" => listen = arguments.next().ok_or("--listen needs a value")?,
            _ => return Err(format!("unknown argument {argument:?}")),
        }
    }
    Ok(Some(listen))
}

fn path(variable: &str, default: &str) -> PathBuf {
    std::env::var_os(variable).map_or_else(|| default.into(), PathBuf::from)
}

/// Adds what failed to an error.
fn context(what: impl std::fmt::Display) -> impl FnOnce(io::Error) -> io::Error {
    move |error| io::Error::new(error.kind(), format!("{what}: {error}"))
}

/// Reads events until that fails.
fn read_uhid(mut uhid: impl Read + Write, events: &SyncSender<Event>) -> io::Error {
    let mut buffer = [0; uhid::EVENT_SIZE];
    loop {
        let len = match uhid.read(&mut buffer) {
            Ok(0) => return ErrorKind::UnexpectedEof.into(),
            Ok(len) => len,
            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
            Err(error) => return error,
        };
        let event = match uhid::parse(&buffer[..len]) {
            Some(uhid::Event::Packet(packet)) => Event::Packet(packet),
            Some(uhid::Event::Close) => Event::KeyClosed,
            Some(uhid::Event::Reply(reply)) => {
                match uhid.write_all(&reply) {
                    // The main thread has destroyed the key meanwhile.
                    Err(error) if error.kind() != ErrorKind::InvalidInput => return error,
                    _ => continue,
                }
            }
            Some(uhid::Event::Other) => continue,
            None => {
                eprintln!("uhid: ignored a malformed event");
                continue;
            }
        };
        // Sending fails only when the process ends.
        let _ = events.send(event);
    }
}

fn run(listen: &str) -> io::Result<()> {
    // First, so that no signal ends the process without a clean stop.
    let mut signals = Signals::new([SIGINT, SIGTERM])?;
    let uhid_path = path("TSFIDO_UHID", "/dev/uhid");
    let uhid = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&uhid_path)
        .map_err(context(uhid_path.display()))?;
    let api = Arc::new(LocalApi {
        socket: path(
            "TSFIDO_TAILSCALED_SOCKET",
            "/var/run/tailscale/tailscaled.sock",
        ),
    });
    let listener = server::listen(listen).map_err(context(format!("listen on {listen:?}")))?;
    eprintln!("listening on {}", listener.local_addr()?);

    let (events, received) = mpsc::sync_channel(BACKLOG);
    let spawn = |name: &str, body: Box<dyn FnOnce() + Send>| {
        thread::Builder::new().name(name.into()).spawn(body)
    };
    let sender = events.clone();
    spawn(
        "tsfidod-signal",
        Box::new(move || {
            if signals.forever().next().is_some() {
                let _ = sender.send(Event::Stop(Ok(())));
            }
        }),
    )?;
    let sender = events.clone();
    let reader = uhid.try_clone()?;
    spawn(
        "tsfidod-uhid",
        Box::new(move || {
            let error = read_uhid(&reader, &sender);
            let _ = sender.send(Event::Stop(Err(context("uhid")(error))));
        }),
    )?;
    let sender = events.clone();
    let check_api = Arc::clone(&api);
    let (checks, wanted) = mpsc::channel::<(u64, SocketAddr, IpAddr)>();
    spawn(
        "tsfidod-check",
        Box::new(move || {
            for (number, peer, local) in wanted {
                let node = check_api.whois(peer, local);
                let _ = sender.send(Event::Checked { number, node });
            }
        }),
    )?;
    spawn(
        "tsfidod-accept",
        Box::new(move || server::run(&listener, &api, &events)),
    )?;

    let mut daemon = Daemon::new(uhid, move |number, peer, local| {
        // Fails only when the process ends.
        let _ = checks.send((number, peer, local));
    });
    loop {
        let event = match daemon.deadline() {
            None => received.recv().map_err(|_| RecvTimeoutError::Disconnected),
            Some(deadline) => {
                received.recv_timeout(deadline.saturating_duration_since(Instant::now()))
            }
        };
        match event {
            Ok(event) => {
                if daemon.handle(event, Instant::now())?.is_break() {
                    return Ok(());
                }
            }
            Err(RecvTimeoutError::Timeout) => daemon.tick(Instant::now())?,
            Err(RecvTimeoutError::Disconnected) => {
                return Err(io::Error::other("all threads ended"));
            }
        }
    }
}

fn main() -> ExitCode {
    let error = match parse(std::env::args().skip(1)) {
        Ok(None) => {
            print!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Ok(Some(listen)) => match run(&listen) {
            Ok(()) => return ExitCode::SUCCESS,
            Err(error) => error.to_string(),
        },
        Err(error) => format!("{error}\n\n{USAGE}"),
    };
    eprintln!("tsfidod: {error}");
    ExitCode::FAILURE
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A key on which a program asks for a report just before it is destroyed.
    struct Destroyed(Vec<Vec<u8>>);

    impl Read for Destroyed {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            let event = self.0.pop().ok_or(ErrorKind::BrokenPipe)?;
            buffer[..event.len()].copy_from_slice(&event);
            Ok(event.len())
        }
    }

    impl Write for Destroyed {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(ErrorKind::InvalidInput.into())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn an_empty_read_ends_the_reader() {
        let (events, _) = mpsc::sync_channel(1);
        let error = read_uhid(Destroyed(vec![vec![]]), &events);
        assert_eq!(error.kind(), ErrorKind::UnexpectedEof);
    }

    #[test]
    fn a_report_reply_to_a_destroyed_key_is_no_error() {
        let (events, received) = mpsc::sync_channel(1);
        // The last one is read first: UHID_GET_REPORT, then UHID_CLOSE.
        let queue = vec![
            5u32.to_ne_bytes().to_vec(),
            [9u32.to_ne_bytes(), [1, 2, 3, 4]].concat(),
        ];
        let error = read_uhid(Destroyed(queue), &events);
        assert_eq!(error.kind(), ErrorKind::BrokenPipe);
        assert!(matches!(received.try_recv(), Ok(Event::KeyClosed)));
    }
}

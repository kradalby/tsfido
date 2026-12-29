//! The `LocalAPI` of `tailscaled`: who is a peer, and may it attach a key.
//!
//! Every failure is an error, and the callers refuse the peer on an error.

use std::collections::HashMap;
use std::io::{self, ErrorKind, Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde::de::DeserializeOwned;
use socket2::{Domain, SockAddr, Socket, Type};
use tsfido_proto::CAPABILITY;

/// For a whole query. A request of a browser waits for one, and before that for
/// one that is still under way.
const TIMEOUT: Duration = Duration::from_secs(1);
/// Far above the replies of a large tailnet.
const MAX_REPLY: usize = 4 << 20;

/// A peer as `tailscaled` knows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Node {
    /// Stays the same when the node changes its address or its name.
    pub stable_id: String,
    /// For the log only.
    pub name: String,
    /// The peer holds the capability for the address it connected to.
    pub granted: bool,
}

#[derive(Deserialize)]
struct WhoIs {
    #[serde(rename = "Node")]
    node: WhoIsNode,
    #[serde(rename = "CapMap")]
    capabilities: Option<HashMap<String, serde_json::Value>>,
}

#[derive(Deserialize)]
struct WhoIsNode {
    #[serde(rename = "StableID")]
    stable_id: String,
    #[serde(rename = "Name", default)]
    name: String,
}

#[derive(Deserialize)]
struct Status {
    #[serde(rename = "TailscaleIPs")]
    addresses: Option<Vec<IpAddr>>,
    #[serde(rename = "Self")]
    node: StatusNode,
}

#[derive(Deserialize)]
struct StatusNode {
    /// The same kind as `StableID` of [`WhoIsNode`].
    #[serde(rename = "ID")]
    stable_id: String,
}

/// This machine as `tailscaled` knows it.
#[derive(Debug, PartialEq, Eq)]
pub struct Own {
    pub stable_id: String,
    /// Its Tailscale addresses. None when it is logged out.
    pub addresses: Vec<IpAddr>,
}

pub struct LocalApi {
    pub socket: PathBuf,
}

impl LocalApi {
    /// Asks about a peer that is connected to `local`.
    pub fn whois(&self, peer: SocketAddr, local: IpAddr) -> io::Result<Node> {
        let path = format!("whois?proto=tcp&addr={peer}&dst_ip={local}");
        let whois: WhoIs = self.get(&path)?;
        if whois.node.stable_id.is_empty() {
            return Err(io::Error::other("the peer has no StableID"));
        }
        Ok(Node {
            stable_id: whois.node.stable_id,
            name: whois.node.name.trim_end_matches('.').to_owned(),
            granted: whois
                .capabilities
                .is_some_and(|capabilities| capabilities.contains_key(CAPABILITY)),
        })
    }

    pub fn own(&self) -> io::Result<Own> {
        let status: Status = self.get("status?peers=false")?;
        Ok(Own {
            stable_id: status.node.stable_id,
            addresses: status.addresses.unwrap_or_default(),
        })
    }

    fn get<T: DeserializeOwned>(&self, path: &str) -> io::Result<T> {
        let deadline = Instant::now() + TIMEOUT;
        let left = || deadline.saturating_duration_since(Instant::now());
        // Connecting blocks when tailscaled does not accept. On Linux the
        // write timeout is the limit for that too.
        let socket = Socket::new(Domain::UNIX, Type::STREAM, None)?;
        socket.set_write_timeout(Some(TIMEOUT))?;
        socket.connect(&SockAddr::unix(&self.socket)?)?;
        let mut stream = UnixStream::from(socket);
        // A zero timeout is an error, which is right here and below.
        stream.set_write_timeout(Some(left()))?;
        // An HTTP/1.1 reply would be chunked.
        let request =
            format!("GET /localapi/v0/{path} HTTP/1.0\r\nHost: local-tailscaled.sock\r\n\r\n");
        stream.write_all(request.as_bytes())?;
        let mut reply = Vec::new();
        let mut buffer = [0; 8192];
        loop {
            stream.set_read_timeout(Some(left()))?;
            match stream.read(&mut buffer) {
                Ok(0) => return parse(&reply),
                Ok(len) if reply.len() + len > MAX_REPLY => {
                    return Err(io::Error::other("the reply is too long"));
                }
                Ok(len) => reply.extend_from_slice(&buffer[..len]),
                Err(error) if error.kind() == ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
        }
    }
}

/// Parses a whole HTTP/1.0 reply. One that was cut short is not valid JSON.
fn parse<T: DeserializeOwned>(reply: &[u8]) -> io::Result<T> {
    let end = reply
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or_else(|| io::Error::other("the reply has no body"))?;
    let status = reply.split(|byte| *byte == b'\r').next().unwrap_or(&[]);
    let mut words = status.split(|byte| *byte == b' ');
    if !words
        .next()
        .is_some_and(|word| word.starts_with(b"HTTP/1."))
        || words.next() != Some(b"200")
    {
        return Err(io::Error::other(format!(
            "tailscaled replied {:?}",
            String::from_utf8_lossy(status)
        )));
    }
    Ok(serde_json::from_slice(&reply[end + 4..])?)
}

#[cfg(test)]
pub mod tests {
    use std::os::unix::net::UnixListener;
    use std::thread;

    use super::*;

    const PEER: &str = "100.64.0.2:50000";
    const LOCAL: &str = "100.64.0.1";

    fn socket_path() -> PathBuf {
        let mut name = [0; 8];
        std::fs::File::open("/dev/urandom")
            .and_then(|mut file| file.read_exact(&mut name))
            .unwrap();
        let name = format!("tsfidod-test-{:016x}", u64::from_ne_bytes(name));
        std::env::temp_dir().join(name)
    }

    /// Runs queries against a `tailscaled` that gives these replies, and returns
    /// the request lines with the result. There must be one query for each.
    pub fn queries<T>(replies: &[&str], ask: impl FnOnce(&LocalApi) -> T) -> (Vec<String>, T) {
        let socket = socket_path();
        let listener = UnixListener::bind(&socket).unwrap();
        let replies: Vec<_> = replies.iter().map(ToString::to_string).collect();
        let server = thread::spawn(move || {
            let answer = |reply: String| {
                let (mut stream, _) = listener.accept().unwrap();
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    let mut byte = [0];
                    stream.read_exact(&mut byte).unwrap();
                    request.extend(byte);
                }
                stream.write_all(reply.as_bytes()).unwrap();
                let request = String::from_utf8(request).unwrap();
                request.lines().next().unwrap().to_owned()
            };
            replies.into_iter().map(answer).collect()
        });
        let api = LocalApi {
            socket: socket.clone(),
        };
        let result = ask(&api);
        std::fs::remove_file(socket).unwrap();
        (server.join().unwrap(), result)
    }

    fn whois(reply: &str) -> io::Result<Node> {
        queries(&[reply], |api| {
            api.whois(PEER.parse().unwrap(), LOCAL.parse().unwrap())
        })
        .1
    }

    pub fn ok(body: &str) -> String {
        format!("HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n{body}")
    }

    #[test]
    fn whois_names_both_ends_of_the_connection() {
        let reply = ok(r#"{"Node": {"StableID": "n1"}}"#);
        let (requests, _) = queries(&[&reply], |api| {
            api.whois(PEER.parse().unwrap(), LOCAL.parse().unwrap())
        });
        assert_eq!(
            requests,
            ["GET /localapi/v0/whois?proto=tcp&addr=100.64.0.2:50000&dst_ip=100.64.0.1 HTTP/1.0"]
        );
    }

    #[test]
    fn whois_reads_the_grant() {
        let node = |capabilities: &str| {
            let body = format!(
                r#"{{"Node": {{"ID": 1, "StableID": "n1", "Name": "mac.example."}}{capabilities}}}"#
            );
            whois(&ok(&body)).unwrap()
        };
        let granted = node(r#", "CapMap": {"kradalby.no/cap/tsfido": [{}]}"#);
        assert_eq!(
            granted,
            Node {
                stable_id: "n1".into(),
                name: "mac.example".into(),
                granted: true
            }
        );
        // tailscaled gives null for a capability without a value.
        assert!(node(r#", "CapMap": {"kradalby.no/cap/tsfido": null}"#).granted);
        assert!(!node("").granted);
        assert!(!node(r#", "CapMap": null"#).granted);
        assert!(!node(r#", "CapMap": {"kradalby.no/cap/tsfido2": [{}]}"#).granted);
    }

    #[test]
    fn unusable_replies_are_errors() {
        let body = r#"{"Node": {"StableID": "n1"}, "CapMap": {"kradalby.no/cap/tsfido": [{}]}}"#;
        for (name, reply) in [
            ("empty", String::new()),
            ("no body", "HTTP/1.0 200 OK\r\n".into()),
            (
                "unknown peer",
                format!("HTTP/1.0 404 Not Found\r\n\r\n{body}"),
            ),
            ("no status", format!("HTTP/1.0\r\n\r\n{body}")),
            ("not HTTP", format!("SSH-2.0 200 OK\r\n\r\n{body}")),
            ("cut short", ok(&body[..body.len() - 1])),
            (
                "chunked",
                format!(
                    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{body}\r\n0\r\n\r\n",
                    body.len()
                ),
            ),
            ("no node", ok("{}")),
            ("no StableID", ok(r#"{"Node": {"StableID": ""}}"#)),
        ] {
            assert!(whois(&reply).is_err(), "{name}");
        }
    }

    #[test]
    fn own_node() {
        let own = |reply: &str| queries(&[&ok(reply)], LocalApi::own).1;
        let status =
            r#"{"TailscaleIPs": ["100.64.0.1", "fd7a:115c:a1e0::1"], "Self": {"ID": "n1"}}"#;
        let want = Own {
            stable_id: "n1".into(),
            addresses: vec![LOCAL.parse().unwrap(), "fd7a:115c:a1e0::1".parse().unwrap()],
        };
        assert_eq!(own(status).unwrap(), want);
        let logged_out = r#"{"TailscaleIPs": null, "Self": {"ID": ""}}"#;
        assert_eq!(own(logged_out).unwrap().addresses, [] as [IpAddr; 0]);
        // Without it nothing tells a peer from this machine.
        assert!(own(r#"{"TailscaleIPs": ["100.64.0.1"]}"#).is_err());
    }

    #[test]
    fn a_tailscaled_that_hangs_costs_one_timeout() {
        for backlog in [0, 128] {
            let path = socket_path();
            let listener = Socket::new(Domain::UNIX, Type::STREAM, None).unwrap();
            listener.bind(&SockAddr::unix(&path).unwrap()).unwrap();
            listener.listen(backlog).unwrap();
            // With the short queue, the next one cannot even connect.
            let _first = UnixStream::connect(&path).unwrap();
            let api = LocalApi {
                socket: path.clone(),
            };
            let start = Instant::now();
            assert!(api.own().is_err());
            let took = start.elapsed();
            std::fs::remove_file(path).unwrap();
            assert!((TIMEOUT..TIMEOUT * 2).contains(&took), "{took:?}");
        }
    }

    #[test]
    fn a_stopped_tailscaled_is_an_error() {
        let api = LocalApi {
            socket: "/nonexistent/tailscaled.sock".into(),
        };
        assert!(api.own().is_err());
        assert!(
            api.whois(PEER.parse().unwrap(), LOCAL.parse().unwrap())
                .is_err()
        );
    }
}

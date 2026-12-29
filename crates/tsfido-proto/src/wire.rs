//! Frames between the daemon and the agent, inside one TCP connection.
//!
//! A frame is a big-endian `u16` length, then that many bytes: one type byte
//! and the body. Integers are big-endian. The layout of `Hello` never changes
//! between versions, so that a mismatch can always be recognised.
//!
//! Contract:
//!
//! - Each side sends [`Message::Hello`] first, and closes the connection when
//!   the first message of the peer is not a `Hello` with [`VERSION`]. The daemon
//!   sends it at once, and [`Authorised`](Message::Authorised) after it has
//!   checked the agent. The agent sends its `Hello` after that, when it wants to
//!   be attached.
//! - An agent that has a connection to the same daemon keeps it until the
//!   daemon says [`Attached`](Message::Attached) on the new one. The daemon does
//!   so when no request is outstanding, and then closes the old one. Until then
//!   the agent sends nothing after its `Hello`.
//! - Each side closes the connection on an [`Error`], and on a message that
//!   the peer may not send. [`Message`] names the direction of each.
//! - After a [`Close`](Message::Close) the daemon shuts down its sending side
//!   and reads until the agent closes, for a bounded time. Closing at once
//!   would reset the connection when a message of the agent is unread, and that
//!   can discard the reason.
//! - [`KeyPresent`](Message::KeyPresent) and [`KeyAbsent`](Message::KeyAbsent)
//!   say what is, not what changed: repeating one has no effect. An agent sends
//!   one of them at once when it is attached. The daemon keeps the virtual key
//!   of an earlier connection until then, and after that if it stands for the
//!   same real one.
//! - A `Request` names the `key` that it is for, as the agent announced it. The
//!   agent answers with an error when it has another one by now.
//! - `Request` and the messages that answer it share an `id`, which the daemon
//!   picks. It counts them up, also when the key changes, so a late answer does
//!   not meet one of the next requests. The count starts over after 32 bits.
//! - The daemon has one request outstanding at a time. It ends with one
//!   `Response` or `Error`, also after a `Cancel`, but not after a `Reset`.
//! - While a request is outstanding the agent sends a `Status` at least every
//!   [`STATUS_INTERVAL`]. After [`AGENT_TIMEOUT`] without one, the daemon
//!   drops the agent. After [`REQUEST_TIMEOUT`] the daemon ends the request and
//!   sends a `Cancel`, and ignores the answer.

use std::fmt;
use std::time::Duration;

use crate::ctaphid::{HidError, KeyStatus, MAX_MESSAGE};

pub const VERSION: u16 = 3;

/// Longest silence of an agent that works on a request.
pub const STATUS_INTERVAL: Duration = Duration::from_secs(1);

/// Silence after which the daemon gives up on an agent.
pub const AGENT_TIMEOUT: Duration = Duration::from_secs(3);

/// Limit for a request, however alive the agent is. Above what an agent needs
/// for the popup and then the key.
pub const REQUEST_TIMEOUT: Duration = Duration::from_mins(2);

/// Largest frame without its length: a `Request` with the longest message
/// that CTAPHID can carry.
const MAX_FRAME: usize = 1 + 4 + 4 + 8 + MAX_MESSAGE;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Message {
    /// Both directions, first.
    Hello { version: u16 },
    /// Daemon to agent: it may attach. `daemon` is another random number in each
    /// daemon, so that an agent notices two addresses of the same one.
    Authorised { daemon: u64 },
    /// Daemon to agent: requests come on this connection from now on.
    Attached,
    /// Agent to daemon: a security key is plugged in. `key` is another number
    /// after each time that one is plugged in.
    KeyPresent { key: u64 },
    /// Agent to daemon: no security key is plugged in.
    KeyAbsent,
    /// Daemon to agent: a CTAP2 command byte and its CBOR, from a virtual HID
    /// channel.
    Request {
        id: u32,
        channel: u32,
        /// See [`KeyPresent`](Message::KeyPresent).
        key: u64,
        cbor: Vec<u8>,
    },
    /// Agent to daemon: still working on the request.
    Status { id: u32, status: KeyStatus },
    /// Agent to daemon: a CTAP status byte and its CBOR.
    Response { id: u32, cbor: Vec<u8> },
    /// Agent to daemon: the request ends with a CTAPHID error.
    Error { id: u32, code: HidError },
    /// Daemon to agent: end the request and the approval of the channel.
    /// Without `id` there is no request, only state of the channel to clear.
    Cancel { channel: u32, id: Option<u32> },
    /// Daemon to agent: the last program closed the virtual key. Ends the
    /// request, without an answer, and all approvals of the connection.
    Reset,
    /// Daemon to agent: sent before the daemon refuses or drops the agent.
    Close { reason: CloseReason },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CloseReason {
    /// The peer has no grant, or that could not be checked.
    NotAuthorised,
    /// The grant was there and is gone.
    GrantRemoved,
    /// Another node is attached.
    Busy,
}

impl fmt::Display for CloseReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            CloseReason::NotAuthorised => "not authorised",
            CloseReason::GrantRemoved => "grant removed",
            CloseReason::Busy => "busy with another node",
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// A CTAP message that is empty or longer than [`MAX_MESSAGE`], or a frame
    /// that is empty or too long.
    Length,
    /// An unknown type or code, or a body that does not fit its type.
    Malformed,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Error::Length => "invalid frame length",
            Error::Malformed => "malformed frame",
        })
    }
}

impl std::error::Error for Error {}

impl Message {
    /// The whole frame, with its length.
    ///
    /// # Errors
    ///
    /// [`Error::Length`] when `cbor` is empty or longer than [`MAX_MESSAGE`].
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        if let Message::Request { cbor, .. } | Message::Response { cbor, .. } = self
            && !(1..=MAX_MESSAGE).contains(&cbor.len())
        {
            return Err(Error::Length);
        }
        let mut frame = vec![0, 0];
        match self {
            Message::Hello { version } => {
                frame.push(1);
                frame.extend(version.to_be_bytes());
            }
            Message::KeyPresent { key } => {
                frame.push(2);
                frame.extend(key.to_be_bytes());
            }
            Message::KeyAbsent => frame.push(3),
            Message::Request {
                id,
                channel,
                key,
                cbor,
            } => {
                frame.push(4);
                frame.extend(id.to_be_bytes());
                frame.extend(channel.to_be_bytes());
                frame.extend(key.to_be_bytes());
                frame.extend(cbor);
            }
            Message::Status { id, status } => {
                frame.push(5);
                frame.extend(id.to_be_bytes());
                frame.push(*status as u8);
            }
            Message::Response { id, cbor } => {
                frame.push(6);
                frame.extend(id.to_be_bytes());
                frame.extend(cbor);
            }
            Message::Error { id, code } => {
                frame.push(7);
                frame.extend(id.to_be_bytes());
                frame.push(*code as u8);
            }
            Message::Cancel { channel, id } => {
                frame.push(8);
                frame.extend(channel.to_be_bytes());
                frame.extend(id.iter().flat_map(|id| id.to_be_bytes()));
            }
            Message::Close { reason } => {
                frame.push(9);
                frame.push(match reason {
                    CloseReason::NotAuthorised => 1,
                    CloseReason::GrantRemoved => 2,
                    CloseReason::Busy => 3,
                });
            }
            Message::Reset => frame.push(10),
            Message::Authorised { daemon } => {
                frame.push(11);
                frame.extend(daemon.to_be_bytes());
            }
            Message::Attached => frame.push(12),
        }
        let len = u16::try_from(frame.len() - 2).map_err(|_| Error::Length)?;
        frame[..2].copy_from_slice(&len.to_be_bytes());
        Ok(frame)
    }

    /// Parses a frame without its length.
    fn decode(frame: &[u8]) -> Result<Self, Error> {
        let (kind, body) = frame.split_first().ok_or(Error::Length)?;
        let message = match (kind, body) {
            (1, _) => Message::Hello {
                version: u16::from_be_bytes(body.try_into().map_err(|_| Error::Malformed)?),
            },
            (2, _) => Message::KeyPresent {
                key: u64::from_be_bytes(body.try_into().map_err(|_| Error::Malformed)?),
            },
            (3, []) => Message::KeyAbsent,
            (4, _) => {
                let (id, rest) = split_u32(body)?;
                let (channel, rest) = split_u32(rest)?;
                let (key, cbor) = rest.split_first_chunk().ok_or(Error::Malformed)?;
                Message::Request {
                    id,
                    channel,
                    key: u64::from_be_bytes(*key),
                    cbor: ctap_message(cbor)?,
                }
            }
            (5, _) => {
                let (id, status) = split_code(body)?;
                Message::Status {
                    id,
                    status: KeyStatus::from_byte(status).ok_or(Error::Malformed)?,
                }
            }
            (6, _) => {
                let (id, cbor) = split_u32(body)?;
                Message::Response {
                    id,
                    cbor: ctap_message(cbor)?,
                }
            }
            (7, _) => {
                let (id, code) = split_code(body)?;
                Message::Error {
                    id,
                    code: HidError::from_byte(code).ok_or(Error::Malformed)?,
                }
            }
            (8, _) => {
                let (channel, rest) = split_u32(body)?;
                let id = match rest {
                    [] => None,
                    _ => match split_u32(rest)? {
                        (id, []) => Some(id),
                        _ => return Err(Error::Malformed),
                    },
                };
                Message::Cancel { channel, id }
            }
            (9, [reason]) => Message::Close {
                reason: match reason {
                    1 => CloseReason::NotAuthorised,
                    2 => CloseReason::GrantRemoved,
                    3 => CloseReason::Busy,
                    _ => return Err(Error::Malformed),
                },
            },
            (10, []) => Message::Reset,
            (11, _) => Message::Authorised {
                daemon: u64::from_be_bytes(body.try_into().map_err(|_| Error::Malformed)?),
            },
            (12, []) => Message::Attached,
            _ => return Err(Error::Malformed),
        };
        Ok(message)
    }
}

fn split_u32(body: &[u8]) -> Result<(u32, &[u8]), Error> {
    let (head, rest) = body.split_first_chunk().ok_or(Error::Malformed)?;
    Ok((u32::from_be_bytes(*head), rest))
}

fn split_code(body: &[u8]) -> Result<(u32, u8), Error> {
    match split_u32(body)? {
        (id, [code]) => Ok((id, *code)),
        _ => Err(Error::Malformed),
    }
}

fn ctap_message(cbor: &[u8]) -> Result<Vec<u8>, Error> {
    if (1..=MAX_MESSAGE).contains(&cbor.len()) {
        Ok(cbor.to_vec())
    } else {
        Err(Error::Length)
    }
}

/// Splits received bytes into messages.
///
/// Give it each read from the socket with [`push`](Decoder::push), then call
/// [`next`](Decoder::next) until it returns `Ok(None)`. It then holds less
/// than one frame.
#[derive(Debug, Default)]
pub struct Decoder {
    buffer: Vec<u8>,
}

impl Decoder {
    pub fn push(&mut self, bytes: &[u8]) {
        self.buffer.extend_from_slice(bytes);
    }

    /// The next whole message, or `None` when more bytes are needed.
    ///
    /// # Errors
    ///
    /// The stream is out of step after an error. Close the connection.
    #[expect(clippy::should_implement_trait, reason = "None is not the end")]
    pub fn next(&mut self) -> Result<Option<Message>, Error> {
        let Some((head, rest)) = self.buffer.split_first_chunk() else {
            return Ok(None);
        };
        let len = usize::from(u16::from_be_bytes(*head));
        if !(1..=MAX_FRAME).contains(&len) {
            return Err(Error::Length);
        }
        let Some(frame) = rest.get(..len) else {
            return Ok(None);
        };
        let message = Message::decode(frame)?;
        self.buffer.drain(..2 + len);
        Ok(Some(message))
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn decode_one(bytes: &[u8]) -> Result<Option<Message>, Error> {
        let mut decoder = Decoder::default();
        decoder.push(bytes);
        decoder.next()
    }

    #[test]
    fn layout_is_stable() {
        let cases: &[(Message, &[u8])] = &[
            (Message::Hello { version: 1 }, &[0, 3, 1, 0, 1]),
            (
                Message::KeyPresent { key: 1 },
                &[0, 9, 2, 0, 0, 0, 0, 0, 0, 0, 1],
            ),
            (Message::KeyAbsent, &[0, 1, 3]),
            (
                Message::Request {
                    id: 1,
                    channel: 2,
                    key: 3,
                    cbor: vec![4],
                },
                &[0, 18, 4, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 3, 4],
            ),
            (
                Message::Status {
                    id: 1,
                    status: KeyStatus::UserPresenceNeeded,
                },
                &[0, 6, 5, 0, 0, 0, 1, 2],
            ),
            (
                Message::Response {
                    id: 1,
                    cbor: vec![0x27],
                },
                &[0, 6, 6, 0, 0, 0, 1, 0x27],
            ),
            (
                Message::Error {
                    id: 1,
                    code: HidError::ChannelBusy,
                },
                &[0, 6, 7, 0, 0, 0, 1, 6],
            ),
            (
                Message::Cancel {
                    channel: 2,
                    id: None,
                },
                &[0, 5, 8, 0, 0, 0, 2],
            ),
            (
                Message::Cancel {
                    channel: 2,
                    id: Some(1),
                },
                &[0, 9, 8, 0, 0, 0, 2, 0, 0, 0, 1],
            ),
            (
                Message::Close {
                    reason: CloseReason::GrantRemoved,
                },
                &[0, 2, 9, 2],
            ),
            (Message::Reset, &[0, 1, 10]),
            (
                Message::Authorised { daemon: 1 },
                &[0, 9, 11, 0, 0, 0, 0, 0, 0, 0, 1],
            ),
            (Message::Attached, &[0, 1, 12]),
        ];
        for (message, bytes) in cases {
            assert_eq!(message.encode().as_deref(), Ok(*bytes), "{message:?}");
            assert_eq!(decode_one(bytes), Ok(Some(message.clone())));
        }
    }

    #[test]
    fn rejects_malformed_frames() {
        let cases: &[(&str, &[u8], Error)] = &[
            ("empty frame", &[0, 0], Error::Length),
            ("length above the limit", &[0xff, 0xff], Error::Length),
            ("unknown type", &[0, 1, 99], Error::Malformed),
            (
                "body on a message without one",
                &[0, 2, 3, 0],
                Error::Malformed,
            ),
            ("short hello", &[0, 2, 1, 0], Error::Malformed),
            (
                "request without cbor",
                &[0, 17, 4, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 3],
                Error::Length,
            ),
            (
                "request without a key",
                &[0, 10, 4, 0, 0, 0, 1, 0, 0, 0, 2, 4],
                Error::Malformed,
            ),
            (
                "response without status byte",
                &[0, 5, 6, 0, 0, 0, 1],
                Error::Length,
            ),
            (
                "unknown status",
                &[0, 6, 5, 0, 0, 0, 1, 9],
                Error::Malformed,
            ),
            (
                "unknown error code",
                &[0, 6, 7, 0, 0, 0, 1, 0x55],
                Error::Malformed,
            ),
            (
                "partial id in cancel",
                &[0, 7, 8, 0, 0, 0, 2, 0, 0],
                Error::Malformed,
            ),
            (
                "long cancel",
                &[0, 10, 8, 0, 0, 0, 2, 0, 0, 0, 1, 0],
                Error::Malformed,
            ),
            ("unknown close reason", &[0, 2, 9, 0], Error::Malformed),
        ];
        for (name, bytes, want) in cases {
            assert_eq!(decode_one(bytes), Err(*want), "{name}");
        }
    }

    #[test]
    fn carries_the_longest_ctap_message_and_no_longer() {
        let request = |len| Message::Request {
            id: 1,
            channel: 1,
            key: 1,
            cbor: vec![0; len],
        };
        let longest = request(MAX_MESSAGE);
        assert_eq!(decode_one(&longest.encode().unwrap()), Ok(Some(longest)));
        assert_eq!(request(MAX_MESSAGE + 1).encode(), Err(Error::Length));
        assert_eq!(request(0).encode(), Err(Error::Length));

        // A response has a shorter header, so only its own check stops this.
        let len = u16::try_from(1 + 4 + MAX_MESSAGE + 1).unwrap();
        let mut frame = len.to_be_bytes().to_vec();
        frame.push(6);
        frame.resize(2 + usize::from(len), 0);
        assert_eq!(decode_one(&frame), Err(Error::Length));
    }

    #[test]
    fn splits_a_stream_at_any_point() {
        let messages = [
            Message::Hello { version: VERSION },
            Message::KeyPresent { key: 7 },
            Message::Response {
                id: 7,
                cbor: vec![0; 300],
            },
        ];
        let stream: Vec<u8> = messages.iter().flat_map(|m| m.encode().unwrap()).collect();
        let mut decoder = Decoder::default();
        let mut got = Vec::new();
        for byte in stream {
            decoder.push(&[byte]);
            while let Some(message) = decoder.next().unwrap() {
                got.push(message);
            }
        }
        assert_eq!(got, messages);
    }

    proptest! {
        #[test]
        fn never_panics(chunks in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..40), 0..8)) {
            let mut decoder = Decoder::default();
            for chunk in chunks {
                decoder.push(&chunk);
                while let Ok(Some(message)) = decoder.next() {
                    prop_assert!(message.encode().is_ok());
                }
            }
        }

        /// Random lengths rarely match a body, so this one frames the body.
        #[test]
        fn accepted_frames_encode_to_the_same_bytes(kind in 0u8..16, body in proptest::collection::vec(any::<u8>(), 0..12)) {
            let len = u16::try_from(1 + body.len()).unwrap();
            let mut frame = len.to_be_bytes().to_vec();
            frame.push(kind);
            frame.extend(body);
            if let Ok(Some(message)) = decode_one(&frame) {
                prop_assert_eq!(message.encode(), Ok(frame));
            }
        }
    }
}

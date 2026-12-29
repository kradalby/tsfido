//! CTAPHID (CTAP 2.2, section 11.2), both roles, without I/O.
//!
//! [`Device`] is the virtual key of the daemon. [`Host`] talks to the real key
//! for the agent. Both take 64-byte packets and the current time, and return
//! what to do. The caller owns the clock:
//!
//! 1. Block for input, at most until `deadline()`. No deadline means that the
//!    machine is idle and no timer may run.
//! 2. On a packet call `receive`. When the deadline passes call `tick`. Input
//!    that comes after a deadline finds what the deadline left, whether `tick`
//!    was called or not.
//! 3. Carry out the returned actions in order.
//!
//! A packet excludes the HID report ID, which both `hidraw` and `hidapi` put
//! in front of an outgoing report as a zero byte.

use std::collections::VecDeque;
use std::fmt;
use std::time::{Duration, Instant};

use crate::ctap2;
use crate::wire::{AGENT_TIMEOUT, REQUEST_TIMEOUT};

/// Size of a HID report in both directions.
pub const PACKET_SIZE: usize = 64;

pub type Packet = [u8; PACKET_SIZE];

const INIT_DATA: usize = PACKET_SIZE - 7;
const CONT_DATA: usize = PACKET_SIZE - 5;

/// Longest message that fits in one initialization packet and 128
/// continuation packets.
pub const MAX_MESSAGE: usize = INIT_DATA + 128 * CONT_DATA;

const BROADCAST: u32 = 0xffff_ffff;

const PING: u8 = 0x01;
const INIT: u8 = 0x06;
const CBOR: u8 = 0x10;
const CANCEL: u8 = 0x11;
const KEEPALIVE: u8 = 0x3b;
const ERROR: u8 = 0x3f;

const PROTOCOL_VERSION: u8 = 2;
const CAPABILITY_CBOR: u8 = 0x04;
const CAPABILITY_NMSG: u8 = 0x08;

/// Wait for the next packet of a message.
const PACKET_TIMEOUT: Duration = Duration::from_millis(500);
/// Wait for all packets of a message.
const MESSAGE_TIMEOUT: Duration = Duration::from_secs(3);
/// The longest interval that the specification allows.
const KEEPALIVE_INTERVAL: Duration = Duration::from_millis(100);
/// Wait for a key to allocate a channel, and to answer a cancel.
const SHORT_REPLY_TIMEOUT: Duration = Duration::from_secs(3);
/// Silence after which a key that works on a request is given up. The same as
/// in Chromium.
const REPLY_TIMEOUT: Duration = Duration::from_secs(20);
/// Limit for a request, however many keepalives the key sends. Keys wait for a
/// touch for about 30 seconds.
const OPERATION_TIMEOUT: Duration = Duration::from_secs(60);
/// Pause before a request is repeated to a key that another program uses.
const BUSY_RETRY: Duration = Duration::from_millis(100);

/// `hidraw` keeps 63 reports for each program and then drops new ones without
/// a word. A message with more packets than this is not written at once.
const BURST: usize = 32;
/// How many packets of a long message go out in each [`BATCH_INTERVAL`]. This
/// is about the speed of a real key, which sends one packet in a millisecond.
/// A program may then stop reading for some 70 milliseconds.
const BATCH: usize = 8;
const BATCH_INTERVAL: Duration = Duration::from_millis(10);

/// Error codes of `CTAPHID_ERROR`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum HidError {
    InvalidCommand = 0x01,
    InvalidParameter = 0x02,
    InvalidLength = 0x03,
    InvalidSequence = 0x04,
    MessageTimeout = 0x05,
    ChannelBusy = 0x06,
    LockRequired = 0x0a,
    InvalidChannel = 0x0b,
    Other = 0x7f,
}

impl HidError {
    #[must_use]
    pub fn from_byte(byte: u8) -> Option<Self> {
        Some(match byte {
            0x01 => HidError::InvalidCommand,
            0x02 => HidError::InvalidParameter,
            0x03 => HidError::InvalidLength,
            0x04 => HidError::InvalidSequence,
            0x05 => HidError::MessageTimeout,
            0x06 => HidError::ChannelBusy,
            0x0a => HidError::LockRequired,
            0x0b => HidError::InvalidChannel,
            0x7f => HidError::Other,
            _ => return None,
        })
    }
}

/// What a key does while it works on a request: the byte of a
/// `CTAPHID_KEEPALIVE`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum KeyStatus {
    Processing = 1,
    UserPresenceNeeded = 2,
}

impl KeyStatus {
    #[must_use]
    pub fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            1 => Some(KeyStatus::Processing),
            2 => Some(KeyStatus::UserPresenceNeeded),
            _ => None,
        }
    }
}

/// Splits a message into packets. The payload is at most [`MAX_MESSAGE`].
fn fragment(channel: u32, command: u8, payload: &[u8]) -> Vec<Packet> {
    debug_assert!(payload.len() <= MAX_MESSAGE);
    let (first, rest) = payload.split_at(payload.len().min(INIT_DATA));
    let mut packet = [0; PACKET_SIZE];
    packet[..4].copy_from_slice(&channel.to_be_bytes());
    packet[4] = command | 0x80;
    let [.., high, low] = payload.len().to_be_bytes();
    packet[5] = high;
    packet[6] = low;
    packet[7..7 + first.len()].copy_from_slice(first);
    let mut packets = vec![packet];
    for (sequence, chunk) in (0u8..=127).zip(rest.chunks(CONT_DATA)) {
        let mut packet = [0; PACKET_SIZE];
        packet[..4].copy_from_slice(&channel.to_be_bytes());
        packet[4] = sequence;
        packet[5..5 + chunk.len()].copy_from_slice(chunk);
        packets.push(packet);
    }
    packets
}

enum Frame<'a> {
    Init {
        command: u8,
        len: usize,
        data: &'a [u8],
    },
    Continuation {
        sequence: u8,
        data: &'a [u8],
    },
}

fn parse(packet: &Packet) -> (u32, Frame<'_>) {
    let [c0, c1, c2, c3, kind, rest @ ..] = packet;
    let channel = u32::from_be_bytes([*c0, *c1, *c2, *c3]);
    let frame = if kind & 0x80 == 0 {
        Frame::Continuation {
            sequence: *kind,
            data: rest,
        }
    } else {
        Frame::Init {
            command: kind & 0x7f,
            len: usize::from(u16::from_be_bytes([rest[0], rest[1]])),
            data: &rest[2..],
        }
    };
    (channel, frame)
}

/// A message of which some packets are still missing.
#[derive(Debug)]
struct Partial {
    command: u8,
    len: usize,
    data: Vec<u8>,
    sequence: u8,
    packet_deadline: Instant,
    message_deadline: Instant,
}

impl Partial {
    /// `len` is at most [`MAX_MESSAGE`].
    fn new(command: u8, len: usize, data: &[u8], now: Instant) -> Self {
        Partial {
            command,
            len,
            data: data[..len.min(data.len())].to_vec(),
            sequence: 0,
            packet_deadline: now + PACKET_TIMEOUT,
            message_deadline: now + MESSAGE_TIMEOUT,
        }
    }

    fn is_complete(&self) -> bool {
        self.data.len() == self.len
    }

    /// False when the packet is out of order.
    fn add(&mut self, sequence: u8, data: &[u8], now: Instant) -> bool {
        if sequence != self.sequence {
            return false;
        }
        let missing = self.len - self.data.len();
        self.data
            .extend_from_slice(&data[..missing.min(data.len())]);
        self.sequence += 1;
        self.packet_deadline = now + PACKET_TIMEOUT;
        true
    }

    fn deadline(&self) -> Instant {
        self.packet_deadline.min(self.message_deadline)
    }
}

/// What the daemon has to do for the virtual key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeviceAction {
    /// Write a packet to the browser.
    Send(Packet),
    /// Forward a request to the agent.
    Request {
        id: u32,
        channel: u32,
        cbor: Vec<u8>,
    },
    /// Forward a cancel to the agent.
    Cancel { channel: u32, id: Option<u32> },
    /// Tell the agent that nobody uses the virtual key any more. The
    /// outstanding request, if there was one, needs no answer.
    Reset { id: Option<u32> },
    /// The agent was silent for [`AGENT_TIMEOUT`]. Drop it. The request has
    /// ended with an error.
    AgentLost,
    /// The request took [`REQUEST_TIMEOUT`], although the agent is alive. Tell
    /// the agent to end it. The browser has its error.
    TimedOut { channel: u32, id: u32 },
}

/// The device role: the virtual key.
///
/// It answers `INIT` and `PING` itself, reassembles `CBOR` requests and keeps
/// one request outstanding. The request ends with [`respond`](Device::respond)
/// or [`fail`](Device::fail). Both ignore an `id` that is not outstanding, so
/// late replies need no care.
///
/// Create one for each virtual key, the second one and later ones with
/// [`successor`](Device::successor). Keep it when the same node reconnects, and
/// end its [`outstanding`](Device::outstanding) request then.
#[derive(Debug)]
pub struct Device {
    /// Channels are allocated in order, so all below this one are valid.
    next_channel: u32,
    next_id: u32,
    state: DeviceState,
    /// The agent had a request, so it may hold an approval for some channel.
    /// Only the agent knows which: it turns away the others.
    used: bool,
}

#[derive(Debug)]
enum DeviceState {
    Idle,
    Receiving {
        channel: u32,
        partial: Partial,
    },
    Waiting(Outstanding),
    /// Writes the rest of a long message.
    Sending {
        channel: u32,
        packets: VecDeque<Packet>,
        next_at: Instant,
    },
}

#[derive(Debug)]
struct Outstanding {
    channel: u32,
    id: u32,
    status: KeyStatus,
    cancelled: bool,
    keepalive_at: Instant,
    /// Unset until the agent has the request. It is not silent before that.
    agent_deadline: Option<Instant>,
    /// Holds whatever the agent says.
    deadline: Instant,
}

impl Default for Device {
    fn default() -> Self {
        Device {
            next_channel: 1,
            next_id: 1,
            state: DeviceState::Idle,
            used: false,
        }
    }
}

impl Device {
    /// A device that takes the place of this one, for another key. It goes on
    /// counting the requests, so a late answer to this one does not fit there.
    #[must_use]
    pub fn successor(&self) -> Self {
        Device {
            next_id: self.next_id,
            ..Device::default()
        }
    }

    /// When to call [`tick`](Device::tick). `None` while idle.
    #[must_use]
    pub fn deadline(&self) -> Option<Instant> {
        match &self.state {
            DeviceState::Idle => None,
            DeviceState::Receiving { partial, .. } => Some(partial.deadline()),
            DeviceState::Waiting(request) => Some(
                request
                    .agent_deadline
                    .into_iter()
                    .fold(request.keepalive_at, Instant::min)
                    .min(request.deadline),
            ),
            DeviceState::Sending { next_at, .. } => Some(*next_at),
        }
    }

    /// The request that waits for the agent.
    #[must_use]
    pub fn outstanding(&self) -> Option<u32> {
        match &self.state {
            DeviceState::Waiting(request) => Some(request.id),
            _ => None,
        }
    }

    /// Handles a packet from the browser.
    pub fn receive(&mut self, packet: &Packet, now: Instant) -> Vec<DeviceAction> {
        let mut actions = self.expire(now);
        match parse(packet) {
            (channel, Frame::Init { command, len, data }) => {
                actions.extend(self.receive_init(channel, command, len, data, now));
            }
            (channel, Frame::Continuation { sequence, data }) => {
                actions.extend(self.receive_continuation(channel, sequence, data, now));
            }
        }
        actions
    }

    fn receive_init(
        &mut self,
        channel: u32,
        command: u8,
        len: usize,
        data: &[u8],
        now: Instant,
    ) -> Vec<DeviceAction> {
        let allocated = (1..self.next_channel).contains(&channel);
        match command {
            INIT if allocated || channel == BROADCAST => {
                return match data.first_chunk() {
                    Some(nonce) if len == nonce.len() => self.init(channel, *nonce),
                    _ => vec![error(channel, HidError::InvalidLength)],
                };
            }
            // Never answered, whether it cancels something or not.
            CANCEL => return self.cancel(channel),
            _ if !allocated => return vec![error(channel, HidError::InvalidChannel)],
            _ => {}
        }
        match &self.state {
            DeviceState::Receiving {
                channel: active, ..
            } if *active == channel => {
                self.state = DeviceState::Idle;
                return vec![error(channel, HidError::InvalidSequence)];
            }
            DeviceState::Idle => {}
            _ => return vec![error(channel, HidError::ChannelBusy)],
        }
        if !matches!(command, PING | CBOR) {
            return vec![error(channel, HidError::InvalidCommand)];
        }
        if len > MAX_MESSAGE || (command == CBOR && len == 0) {
            return vec![error(channel, HidError::InvalidLength)];
        }
        self.advance(channel, Partial::new(command, len, data, now), now)
    }

    fn receive_continuation(
        &mut self,
        channel: u32,
        sequence: u8,
        data: &[u8],
        now: Instant,
    ) -> Vec<DeviceAction> {
        match std::mem::replace(&mut self.state, DeviceState::Idle) {
            DeviceState::Receiving {
                channel: active,
                mut partial,
            } if active == channel => {
                if partial.add(sequence, data, now) {
                    self.advance(channel, partial, now)
                } else {
                    vec![error(channel, HidError::InvalidSequence)]
                }
            }
            // The specification says to ignore spurious continuations.
            other => {
                self.state = other;
                Vec::new()
            }
        }
    }

    fn advance(&mut self, channel: u32, partial: Partial, now: Instant) -> Vec<DeviceAction> {
        if !partial.is_complete() {
            self.state = DeviceState::Receiving { channel, partial };
            return Vec::new();
        }
        if partial.command == PING {
            return self.write(channel, PING, &partial.data, now);
        }
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        self.used = true;
        self.state = DeviceState::Waiting(Outstanding {
            channel,
            id,
            status: KeyStatus::Processing,
            cancelled: false,
            keepalive_at: now + KEEPALIVE_INTERVAL,
            agent_deadline: None,
            deadline: now + REQUEST_TIMEOUT,
        });
        vec![DeviceAction::Request {
            id,
            channel,
            cbor: partial.data,
        }]
    }

    /// Allocates a channel, or resynchronises one.
    fn init(&mut self, channel: u32, nonce: [u8; 8]) -> Vec<DeviceAction> {
        let mut actions = Vec::new();
        let assigned = if channel == BROADCAST {
            if self.next_channel == BROADCAST {
                return vec![error(channel, HidError::Other)];
            }
            self.next_channel += 1;
            self.next_channel - 1
        } else {
            actions.push(self.abort(channel));
            channel
        };
        let mut reply = [0; 17];
        reply[..8].copy_from_slice(&nonce);
        reply[8..12].copy_from_slice(&assigned.to_be_bytes());
        reply[12] = PROTOCOL_VERSION;
        reply[16] = CAPABILITY_CBOR | CAPABILITY_NMSG;
        actions.extend(send(fragment(channel, INIT, &reply)));
        actions
    }

    /// Drops whatever the channel has in progress, without an answer.
    fn abort(&mut self, channel: u32) -> DeviceAction {
        let (active, id) = match &self.state {
            DeviceState::Idle => (None, None),
            DeviceState::Receiving { channel, .. } | DeviceState::Sending { channel, .. } => {
                (Some(*channel), None)
            }
            DeviceState::Waiting(request) => (Some(request.channel), Some(request.id)),
        };
        if active == Some(channel) {
            self.state = DeviceState::Idle;
            DeviceAction::Cancel { channel, id }
        } else {
            DeviceAction::Cancel { channel, id: None }
        }
    }

    fn cancel(&mut self, channel: u32) -> Vec<DeviceAction> {
        match &mut self.state {
            DeviceState::Waiting(request) if request.channel == channel && !request.cancelled => {
                request.cancelled = true;
                vec![DeviceAction::Cancel {
                    channel,
                    id: Some(request.id),
                }]
            }
            _ => Vec::new(),
        }
    }

    /// The browser closed the device (`UHID_CLOSE`), so nobody reads an
    /// answer. This also frees the agent for the next channel, since a browser
    /// opens a new one each time.
    pub fn close(&mut self) -> Vec<DeviceAction> {
        let id = self.outstanding();
        self.state = DeviceState::Idle;
        std::mem::take(&mut self.used)
            .then_some(DeviceAction::Reset { id })
            .into_iter()
            .collect()
    }

    /// The agent gets the request now. Its silence counts from here on.
    pub fn sent(&mut self, id: u32, now: Instant) {
        if let DeviceState::Waiting(request) = &mut self.state
            && request.id == id
        {
            request.agent_deadline = Some(now + AGENT_TIMEOUT);
        }
    }

    /// Handles a `Status` of the agent.
    pub fn status(&mut self, id: u32, status: KeyStatus, now: Instant) -> Vec<DeviceAction> {
        let mut actions = self.expire(now);
        if let DeviceState::Waiting(request) = &mut self.state
            && request.id == id
        {
            request.agent_deadline = Some(now + AGENT_TIMEOUT);
            if request.status != status {
                request.status = status;
                request.keepalive_at = now + KEEPALIVE_INTERVAL;
                actions.extend(keepalive(request));
            }
        }
        actions
    }

    /// Ends the outstanding request with a CTAP status byte and its CBOR.
    pub fn respond(&mut self, id: u32, cbor: &[u8], now: Instant) -> Vec<DeviceAction> {
        let mut actions = self.expire(now);
        match self.finish(id) {
            Some(channel) if (1..=MAX_MESSAGE).contains(&cbor.len()) => {
                actions.extend(self.write(channel, CBOR, cbor, now));
            }
            Some(channel) => actions.push(error(channel, HidError::Other)),
            None => {}
        }
        actions
    }

    /// Ends the outstanding request with a CTAPHID error.
    pub fn fail(&mut self, id: u32, code: HidError, now: Instant) -> Vec<DeviceAction> {
        let mut actions = self.expire(now);
        actions.extend(self.finish(id).map(|channel| error(channel, code)));
        actions
    }

    /// Ends the outstanding request because the agent is gone. Returns the
    /// packet for the browser. No deadline counts any more, so this never asks
    /// to drop the agent.
    pub fn abandon(&mut self) -> Option<Packet> {
        let channel = self.finish(self.outstanding()?)?;
        Some(error_packet(channel, HidError::Other))
    }

    /// Writes a message to the browser, a long one in batches.
    fn write(
        &mut self,
        channel: u32,
        command: u8,
        payload: &[u8],
        now: Instant,
    ) -> Vec<DeviceAction> {
        let packets = fragment(channel, command, payload);
        if packets.len() <= BURST {
            return send(packets);
        }
        self.state = DeviceState::Sending {
            channel,
            packets: packets.into(),
            next_at: now,
        };
        self.write_batch(now)
    }

    fn write_batch(&mut self, now: Instant) -> Vec<DeviceAction> {
        let DeviceState::Sending {
            packets, next_at, ..
        } = &mut self.state
        else {
            return Vec::new();
        };
        if now < *next_at {
            return Vec::new();
        }
        *next_at = now + BATCH_INTERVAL;
        let batch = packets.drain(..BATCH.min(packets.len())).collect();
        if packets.is_empty() {
            self.state = DeviceState::Idle;
        }
        send(batch)
    }

    fn finish(&mut self, id: u32) -> Option<u32> {
        match &self.state {
            DeviceState::Waiting(request) if request.id == id => {
                let channel = request.channel;
                self.state = DeviceState::Idle;
                Some(channel)
            }
            _ => None,
        }
    }

    /// Handles the passing of [`deadline`](Device::deadline). Harmless when
    /// called early.
    pub fn tick(&mut self, now: Instant) -> Vec<DeviceAction> {
        let actions = self.expire(now);
        if let DeviceState::Waiting(request) = &mut self.state
            && now >= request.keepalive_at
        {
            request.keepalive_at = now + KEEPALIVE_INTERVAL;
            return keepalive(request);
        }
        if matches!(self.state, DeviceState::Sending { .. }) {
            return self.write_batch(now);
        }
        actions
    }

    /// Ends what took too long. Unlike [`tick`](Device::tick) it writes nothing
    /// that the next event may make useless.
    pub fn expire(&mut self, now: Instant) -> Vec<DeviceAction> {
        let actions = match &self.state {
            DeviceState::Receiving { channel, partial } if now >= partial.deadline() => {
                vec![error(*channel, HidError::MessageTimeout)]
            }
            DeviceState::Waiting(request) if request.agent_deadline.is_some_and(|at| now >= at) => {
                vec![
                    error(request.channel, HidError::Other),
                    DeviceAction::AgentLost,
                ]
            }
            DeviceState::Waiting(request) if now >= request.deadline => vec![
                error(request.channel, HidError::Other),
                DeviceAction::TimedOut {
                    channel: request.channel,
                    id: request.id,
                },
            ],
            _ => return Vec::new(),
        };
        self.state = DeviceState::Idle;
        actions
    }
}

fn send(packets: Vec<Packet>) -> Vec<DeviceAction> {
    packets.into_iter().map(DeviceAction::Send).collect()
}

fn error(channel: u32, code: HidError) -> DeviceAction {
    DeviceAction::Send(error_packet(channel, code))
}

fn error_packet(channel: u32, code: HidError) -> Packet {
    fragment(channel, ERROR, &[code as u8])[0]
}

fn keepalive(request: &Outstanding) -> Vec<DeviceAction> {
    send(fragment(
        request.channel,
        KEEPALIVE,
        &[request.status as u8],
    ))
}

/// What the agent has to do for the real key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostAction {
    /// Write a packet to the key. It is part of a request, or asks for a
    /// channel.
    Send(Packet),
    /// Write a packet to the key that ends the request. Unlike the others it is
    /// also written when nobody wants the answer any more.
    Cancel(Packet),
    /// The channel is open. [`Host::request`] may be called.
    Ready,
    /// The key is working on the request.
    Status(KeyStatus),
    /// The answer: a CTAP status byte and its CBOR, never empty. The next
    /// request may follow.
    Reply(Vec<u8>),
    /// The key cannot be used any more. Close it and drop this `Host`.
    Failed(HostError),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostError {
    /// The key stopped answering or took too long.
    Timeout,
    /// The key does not speak CTAP2.
    NoCbor,
    /// The key broke the CTAPHID rules.
    Protocol,
    /// The key answered with a CTAPHID error.
    Hid(u8),
}

impl fmt::Display for HostError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HostError::Timeout => f.write_str("the security key did not answer in time"),
            HostError::NoCbor => f.write_str("the security key does not support CTAP2"),
            HostError::Protocol => f.write_str("the security key sent an invalid answer"),
            HostError::Hid(code) => write!(f, "the security key sent CTAPHID error {code:#04x}"),
        }
    }
}

impl std::error::Error for HostError {}

/// The host role: one open handle of the real key.
///
/// Other programs may use the key at the same time. Their packets are visible
/// here and are ignored. A key that is busy with one of them gets the request
/// again after a pause.
#[derive(Debug)]
pub struct Host {
    channel: u32,
    state: HostState,
}

#[derive(Debug)]
enum HostState {
    Connecting {
        nonce: [u8; 8],
        /// Set while the key is busy with another program.
        retry_at: Option<Instant>,
        deadline: Instant,
    },
    Ready,
    Waiting(Exchange),
    Failed,
}

#[derive(Debug)]
struct Exchange {
    request: Vec<u8>,
    partial: Option<Partial>,
    /// Set while the key is busy with another program.
    retry_at: Option<Instant>,
    cancelled: bool,
    silence_deadline: Instant,
    operation_deadline: Instant,
}

impl Host {
    /// Starts to open a channel. Write the packet to the key, then wait for
    /// [`HostAction::Ready`]. The nonce must be random: it tells the answer
    /// from answers to other programs.
    #[must_use]
    pub fn new(nonce: [u8; 8], now: Instant) -> (Self, Packet) {
        let host = Host {
            channel: BROADCAST,
            state: HostState::Connecting {
                nonce,
                retry_at: None,
                deadline: now + SHORT_REPLY_TIMEOUT,
            },
        };
        (host, fragment(BROADCAST, INIT, &nonce)[0])
    }

    /// When to call [`tick`](Host::tick). `None` between requests.
    #[must_use]
    pub fn deadline(&self) -> Option<Instant> {
        match &self.state {
            HostState::Connecting {
                deadline, retry_at, ..
            } => Some(retry_at.map_or(*deadline, |at| at.min(*deadline))),
            HostState::Waiting(exchange) => Some(exchange.deadline()),
            HostState::Ready | HostState::Failed => None,
        }
    }

    /// Sends a CTAP2 request. Fails with [`HostError::Protocol`] when the
    /// channel is not ready or the request is empty or too long.
    pub fn request(&mut self, cbor: Vec<u8>, now: Instant) -> Vec<HostAction> {
        if !matches!(self.state, HostState::Ready) || !(1..=MAX_MESSAGE).contains(&cbor.len()) {
            return self.fail(HostError::Protocol);
        }
        let packets = write(fragment(self.channel, CBOR, &cbor));
        self.state = HostState::Waiting(Exchange {
            request: cbor,
            partial: None,
            retry_at: None,
            cancelled: false,
            silence_deadline: now + REPLY_TIMEOUT,
            operation_deadline: now + OPERATION_TIMEOUT,
        });
        packets
    }

    /// Asks the key to end the request. The request still ends with a `Reply`
    /// or with `Failed`.
    pub fn cancel(&mut self, now: Instant) -> Vec<HostAction> {
        let HostState::Waiting(exchange) = &mut self.state else {
            return Vec::new();
        };
        if exchange.retry_at.is_some() {
            // The key never took the request.
            self.state = HostState::Ready;
            return vec![HostAction::Reply(vec![ctap2::ERR_KEEPALIVE_CANCEL])];
        }
        if exchange.cancelled {
            return Vec::new();
        }
        exchange.cancelled = true;
        exchange.operation_deadline = exchange.operation_deadline.min(now + SHORT_REPLY_TIMEOUT);
        vec![self.cancel_packet()]
    }

    fn cancel_packet(&self) -> HostAction {
        HostAction::Cancel(fragment(self.channel, CANCEL, &[])[0])
    }

    /// Handles a packet from the key.
    pub fn receive(&mut self, packet: &Packet, now: Instant) -> Vec<HostAction> {
        if self.is_overdue(now) {
            return self.expire();
        }
        let (channel, frame) = parse(packet);
        if channel != self.channel {
            return Vec::new();
        }
        match &mut self.state {
            HostState::Connecting {
                nonce, retry_at, ..
            } => {
                // This may answer another program. Then the key gets the same
                // nonce twice, and the second answer comes on a channel that
                // nobody listens to any more.
                if matches!(frame, Frame::Init { command: ERROR, len: 1, data } if data[0] == HidError::ChannelBusy as u8)
                {
                    retry_at.get_or_insert(now + BUSY_RETRY);
                    return Vec::new();
                }
                let Some((assigned, capabilities)) = parse_init_reply(&frame, *nonce) else {
                    return Vec::new();
                };
                if matches!(assigned, 0 | BROADCAST) {
                    return self.fail(HostError::Protocol);
                }
                if capabilities & CAPABILITY_CBOR == 0 {
                    return self.fail(HostError::NoCbor);
                }
                self.channel = assigned;
                self.state = HostState::Ready;
                vec![HostAction::Ready]
            }
            HostState::Waiting(exchange) if exchange.retry_at.is_none() => {
                match exchange.receive(&frame, now) {
                    Ok(Some(HostAction::Reply(reply))) => {
                        self.state = HostState::Ready;
                        vec![HostAction::Reply(reply)]
                    }
                    Ok(action) => action.into_iter().collect(),
                    Err(error) => self.fail(error),
                }
            }
            _ => Vec::new(),
        }
    }

    /// Handles the passing of [`deadline`](Host::deadline). Harmless when
    /// called early.
    pub fn tick(&mut self, now: Instant) -> Vec<HostAction> {
        if self.is_overdue(now) {
            return self.expire();
        }
        match &mut self.state {
            HostState::Connecting {
                nonce, retry_at, ..
            } if retry_at.is_some_and(|at| now >= at) => {
                *retry_at = None;
                write(fragment(BROADCAST, INIT, nonce))
            }
            HostState::Waiting(exchange) if exchange.retry_at.is_some_and(|at| now >= at) => {
                exchange.retry_at = None;
                exchange.silence_deadline = now + REPLY_TIMEOUT;
                write(fragment(self.channel, CBOR, &exchange.request))
            }
            _ => Vec::new(),
        }
    }

    fn is_overdue(&self, now: Instant) -> bool {
        match &self.state {
            HostState::Connecting { deadline, .. } => now >= *deadline,
            HostState::Waiting(exchange) => now >= exchange.hard_deadline(),
            HostState::Ready | HostState::Failed => false,
        }
    }

    fn expire(&mut self) -> Vec<HostAction> {
        let mut actions = match &self.state {
            // Otherwise the key keeps blinking.
            HostState::Waiting(exchange) if !exchange.cancelled => vec![self.cancel_packet()],
            _ => Vec::new(),
        };
        actions.extend(self.fail(HostError::Timeout));
        actions
    }

    fn fail(&mut self, error: HostError) -> Vec<HostAction> {
        self.state = HostState::Failed;
        vec![HostAction::Failed(error)]
    }
}

impl Exchange {
    /// When the request fails.
    fn hard_deadline(&self) -> Instant {
        let partial = self.partial.as_ref().map(Partial::deadline);
        partial
            .into_iter()
            .fold(self.silence_deadline, Instant::min)
            .min(self.operation_deadline)
    }

    fn deadline(&self) -> Instant {
        self.retry_at
            .into_iter()
            .fold(self.hard_deadline(), Instant::min)
    }

    fn receive(
        &mut self,
        frame: &Frame<'_>,
        now: Instant,
    ) -> Result<Option<HostAction>, HostError> {
        let partial = match (frame, self.partial.take()) {
            (Frame::Init { command, len, data }, None) => match (*command, *len) {
                (KEEPALIVE, 1) => {
                    self.silence_deadline = now + REPLY_TIMEOUT;
                    // A status from a later specification is a sign of life.
                    let status = KeyStatus::from_byte(data[0]).unwrap_or(KeyStatus::Processing);
                    return Ok(Some(HostAction::Status(status)));
                }
                (ERROR, 1) if data[0] == HidError::ChannelBusy as u8 && !self.cancelled => {
                    self.retry_at = Some(now + BUSY_RETRY);
                    return Ok(None);
                }
                (ERROR, 1) => return Err(HostError::Hid(data[0])),
                (CBOR, 1..=MAX_MESSAGE) => Partial::new(CBOR, *len, data, now),
                _ => return Err(HostError::Protocol),
            },
            (Frame::Continuation { sequence, data }, Some(mut partial)) => {
                if !partial.add(*sequence, data, now) {
                    return Err(HostError::Protocol);
                }
                partial
            }
            _ => return Err(HostError::Protocol),
        };
        if partial.is_complete() {
            return Ok(Some(HostAction::Reply(partial.data)));
        }
        self.partial = Some(partial);
        Ok(None)
    }
}

fn write(packets: Vec<Packet>) -> Vec<HostAction> {
    packets.into_iter().map(HostAction::Send).collect()
}

/// The channel and the capabilities, if this answers the nonce.
fn parse_init_reply(frame: &Frame<'_>, nonce: [u8; 8]) -> Option<(u32, u8)> {
    match frame {
        // Later versions of the protocol may add fields.
        Frame::Init {
            command: INIT,
            len: 17..,
            data,
        } if data[..8] == nonce => Some((
            u32::from_be_bytes([data[8], data[9], data[10], data[11]]),
            data[16],
        )),
        _ => None,
    }
}

#[cfg(test)]
#[path = "ctaphid_tests.rs"]
mod tests;

//! Tests of the rules in CTAP 2.2, section 11.2. The packets are written from
//! the specification, not recorded.

use std::slice;

use proptest::prelude::*;

use super::*;

const NONCE: [u8; 8] = *b"nonce123";

fn ms(millis: u64) -> Duration {
    Duration::from_millis(millis)
}

fn packet(channel: u32, command: u8, payload: &[u8]) -> Packet {
    fragment(channel, command, payload)[0]
}

/// The messages in the packets that a machine wrote.
fn messages(packets: impl IntoIterator<Item = Packet>) -> Vec<(u32, u8, Vec<u8>)> {
    let now = Instant::now();
    let mut done = Vec::new();
    let mut open: Option<(u32, Partial)> = None;
    for packet in packets {
        let (channel, frame) = parse(&packet);
        let partial = match (frame, open.take()) {
            (Frame::Init { command, len, data }, None) => Partial::new(command, len, data, now),
            (Frame::Continuation { sequence, data }, Some((id, mut partial))) => {
                assert_eq!(id, channel);
                assert!(partial.add(sequence, data, now));
                partial
            }
            _ => panic!("packets out of order"),
        };
        if partial.is_complete() {
            done.push((channel, partial.command, partial.data));
        } else {
            open = Some((channel, partial));
        }
    }
    assert!(open.is_none(), "incomplete message");
    done
}

fn sent(actions: Vec<DeviceAction>) -> Vec<(u32, u8, Vec<u8>)> {
    messages(actions.into_iter().map(|action| match action {
        DeviceAction::Send(packet) => packet,
        other => panic!("unexpected {other:?}"),
    }))
}

fn hid_error(channel: u32, code: HidError) -> Vec<(u32, u8, Vec<u8>)> {
    vec![(channel, ERROR, vec![code as u8])]
}

/// A device with two channels, 1 and 2.
fn device(now: Instant) -> Device {
    let mut device = Device::default();
    for channel in [1, 2] {
        let actions = device.receive(&packet(BROADCAST, INIT, &NONCE), now);
        let [(BROADCAST, INIT, reply)] = &sent(actions)[..] else {
            panic!("no INIT reply");
        };
        assert_eq!(reply[..8], NONCE);
        assert_eq!(reply[8..12], u32::to_be_bytes(channel));
        // Protocol 2, and CBOR without MSG or WINK.
        assert_eq!((reply[12], reply[16], reply.len()), (2, 0x0c, 17));
    }
    device
}

/// Sends a request on channel 1, which the agent gets at once, and returns its
/// id.
fn start(device: &mut Device, now: Instant) -> u32 {
    let id = ask(device, now);
    device.sent(id, now);
    id
}

/// The same, but the agent does not have it yet.
fn ask(device: &mut Device, now: Instant) -> u32 {
    match &device.receive(&packet(1, CBOR, &[4]), now)[..] {
        [
            DeviceAction::Request {
                id,
                channel: 1,
                cbor,
            },
        ] if cbor == &[4] => *id,
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn fragments_have_the_specified_layout() {
    let payload: Vec<u8> = (0..=255).cycle().take(57 + 59 + 1).collect();
    let packets = fragment(0x0102_0304, CBOR, &payload);
    assert_eq!(packets.len(), 3);
    assert_eq!(packets[0][..8], [1, 2, 3, 4, 0x90, 0, 117, 0]);
    assert_eq!(packets[1][..6], [1, 2, 3, 4, 0, 57]);
    assert_eq!(packets[2][..7], [1, 2, 3, 4, 1, 116, 0]);
    assert_eq!(MAX_MESSAGE, 7609);
    assert_eq!(fragment(1, PING, &[0; MAX_MESSAGE]).len(), 129);
}

#[test]
fn device_echoes_ping_of_any_size() {
    let now = Instant::now();
    let mut device = device(now);
    for len in [0, 1, 57, 58, 116, 117, MAX_MESSAGE] {
        let payload = vec![7; len];
        let mut actions = Vec::new();
        for packet in fragment(1, PING, &payload) {
            assert_eq!(actions, []);
            actions = device.receive(&packet, now);
        }
        while let Some(deadline) = device.deadline() {
            actions.extend(device.tick(deadline));
        }
        assert_eq!(sent(actions), [(1, PING, payload)], "{len}");
        assert_eq!(device.deadline(), None);
    }
}

#[test]
fn device_rejects_bad_first_packets() {
    let now = Instant::now();
    let mut long = packet(1, CBOR, &[4]);
    long[5..7].copy_from_slice(&7610u16.to_be_bytes());
    let cases = [
        (
            "U2F message",
            packet(1, 0x03, &[0; 7]),
            1,
            HidError::InvalidCommand,
        ),
        ("wink", packet(1, 0x08, &[]), 1, HidError::InvalidCommand),
        ("lock", packet(1, 0x04, &[1]), 1, HidError::InvalidCommand),
        ("error", packet(1, ERROR, &[1]), 1, HidError::InvalidCommand),
        (
            "vendor command",
            packet(1, 0x40, &[]),
            1,
            HidError::InvalidCommand,
        ),
        (
            "empty CBOR",
            packet(1, CBOR, &[]),
            1,
            HidError::InvalidLength,
        ),
        ("too long", long, 1, HidError::InvalidLength),
        (
            "short nonce",
            packet(BROADCAST, INIT, &[0; 7]),
            BROADCAST,
            HidError::InvalidLength,
        ),
        (
            "long nonce",
            packet(1, INIT, &[0; 9]),
            1,
            HidError::InvalidLength,
        ),
        (
            "channel 0",
            packet(0, PING, &[]),
            0,
            HidError::InvalidChannel,
        ),
        (
            "channel never allocated",
            packet(3, CBOR, &[4]),
            3,
            HidError::InvalidChannel,
        ),
        (
            "INIT on such a channel",
            packet(3, INIT, &NONCE),
            3,
            HidError::InvalidChannel,
        ),
        (
            "ping on broadcast",
            packet(BROADCAST, PING, &[]),
            BROADCAST,
            HidError::InvalidChannel,
        ),
    ];
    for (name, packet, channel, code) in cases {
        let mut device = device(now);
        assert_eq!(
            sent(device.receive(&packet, now)),
            hid_error(channel, code),
            "{name}"
        );
        assert_eq!(device.deadline(), None, "{name}");
        start(&mut device, now);
    }
}

#[test]
fn device_checks_the_sequence() {
    let now = Instant::now();
    let packets = fragment(1, CBOR, &[4; 200]);
    let mut device = device(now);
    assert_eq!(
        device.receive(&packets[1], now),
        [],
        "spurious continuation"
    );
    device.receive(&packets[0], now);
    assert_eq!(
        sent(device.receive(&packets[2], now)),
        hid_error(1, HidError::InvalidSequence)
    );
    // The message is gone, so the right packet is now spurious.
    assert_eq!(device.receive(&packets[1], now), []);

    device.receive(&packets[0], now);
    assert_eq!(
        sent(device.receive(&packet(1, PING, &[]), now)),
        hid_error(1, HidError::InvalidSequence),
        "new message inside a message"
    );
    start(&mut device, now);
}

#[test]
fn device_keeps_a_message_when_another_channel_talks() {
    let now = Instant::now();
    let mut device = device(now);
    let request = vec![4; 100];
    let packets = fragment(1, CBOR, &request);
    device.receive(&packets[0], now);
    assert_eq!(
        sent(device.receive(&packet(2, CBOR, &[4]), now)),
        hid_error(2, HidError::ChannelBusy)
    );
    assert_eq!(device.receive(&fragment(2, CBOR, &request)[1], now), []);
    assert_eq!(device.receive(&packet(1, CANCEL, &[]), now), []);
    assert_eq!(
        device.receive(&packet(BROADCAST, INIT, &NONCE), now).len(),
        1
    );
    assert_eq!(
        device.receive(&packets[1], now),
        [DeviceAction::Request {
            id: 1,
            channel: 1,
            cbor: request
        }]
    );
}

#[test]
fn device_times_out_a_missing_fragment() {
    let now = Instant::now();
    let packets = fragment(1, CBOR, &[4; 200]);
    let mut device = device(now);
    device.receive(&packets[0], now);
    assert_eq!(device.deadline(), Some(now + ms(500)));
    assert_eq!(device.tick(now + ms(499)), []);
    let timeout = hid_error(1, HidError::MessageTimeout);
    assert_eq!(sent(device.tick(now + ms(500))), timeout);
    assert_eq!(device.deadline(), None);

    // The next packet can be faster than the timer of the caller.
    device.receive(&packets[0], now);
    assert_eq!(sent(device.receive(&packets[1], now + ms(500))), timeout);
}

#[test]
fn device_limits_the_time_for_a_whole_message() {
    let mut now = Instant::now();
    let start = now;
    let mut device = device(now);
    for packet in fragment(1, CBOR, &[4; MAX_MESSAGE]) {
        let actions = device.receive(&packet, now);
        if !actions.is_empty() {
            assert_eq!(sent(actions), hid_error(1, HidError::MessageTimeout));
            assert_eq!(now, start + ms(3200));
            return;
        }
        now += ms(400);
    }
    panic!("no timeout");
}

#[test]
fn device_answers_a_request_once() {
    let now = Instant::now();
    let mut device = device(now);
    let id = start(&mut device, now);
    assert_eq!(device.outstanding(), Some(id));
    assert_eq!(device.respond(id + 1, &[0], now), [], "unknown id");
    let reply = vec![0; 300];
    assert_eq!(sent(device.respond(id, &reply, now)), [(1, CBOR, reply)]);
    assert_eq!(device.respond(id, &[0], now), [], "late reply");
    assert_eq!(device.fail(id, HidError::Other, now), []);
    assert_eq!(device.deadline(), None);

    let next = start(&mut device, now);
    assert_ne!(next, id);
    assert_eq!(
        sent(device.fail(next, HidError::ChannelBusy, now)),
        hid_error(1, HidError::ChannelBusy)
    );
    let empty = start(&mut device, now);
    assert_eq!(
        sent(device.respond(empty, &[], now)),
        hid_error(1, HidError::Other)
    );
}

/// The queue that Linux keeps for each program that has the device open, see
/// `hidraw_report_event`.
#[test]
fn a_long_reply_fits_the_queue_of_a_slow_reader() {
    let start_time = Instant::now();
    let reply = vec![0; MAX_MESSAGE];
    let mut now = start_time;
    let mut device = device(now);
    let id = start(&mut device, now);
    let (mut queue, mut read) = (Vec::new(), Vec::new());
    let mut actions = device.respond(id, &reply, now);
    let mut wakes_at = now + ms(70);
    loop {
        for action in actions {
            let DeviceAction::Send(packet) = action else {
                panic!("unexpected {action:?}");
            };
            assert!(queue.len() < 63, "a packet is lost");
            queue.push(packet);
        }
        let Some(deadline) = device.deadline() else {
            break;
        };
        now = deadline;
        if now >= wakes_at {
            read.append(&mut queue);
            wakes_at = now + ms(70);
        }
        actions = device.tick(now);
    }
    read.append(&mut queue);
    assert_eq!(messages(read), [(1, CBOR, reply)]);
    assert!(now - start_time < ms(200), "{:?}", now - start_time);

    // A new request has to wait, and a resync ends the reply.
    let id = start(&mut device, now);
    device.respond(id, &[0; MAX_MESSAGE], now);
    assert_eq!(device.outstanding(), None);
    assert_eq!(
        sent(device.receive(&packet(1, CBOR, &[4]), now)),
        hid_error(1, HidError::ChannelBusy)
    );
    device.receive(&packet(1, INIT, &NONCE), now);
    assert_eq!(device.deadline(), None);
    start(&mut device, now);

    // What fits is not slowed down.
    let mut device = self::device(now);
    let id = start(&mut device, now);
    assert_eq!(device.respond(id, &[0; 1800], now).len(), 31);
    assert_eq!(device.deadline(), None);
}

#[test]
fn device_sends_keepalives_while_a_request_is_outstanding() {
    let now = Instant::now();
    let mut device = device(now);
    let id = start(&mut device, now);
    assert_eq!(device.deadline(), Some(now + ms(100)));
    assert_eq!(device.tick(now + ms(99)), []);
    assert_eq!(sent(device.tick(now + ms(100))), [(1, KEEPALIVE, vec![1])]);
    assert_eq!(device.deadline(), Some(now + ms(200)));
    // A change is sent at once, a repeated status is not.
    let touch = KeyStatus::UserPresenceNeeded;
    assert_eq!(
        sent(device.status(id, touch, now + ms(150))),
        [(1, KEEPALIVE, vec![2])]
    );
    assert_eq!(device.status(id, touch, now + ms(160)), []);
    assert_eq!(
        device.status(id + 1, KeyStatus::Processing, now + ms(160)),
        []
    );
    assert_eq!(sent(device.tick(now + ms(250))), [(1, KEEPALIVE, vec![2])]);
}

#[test]
fn device_gives_up_on_a_silent_agent() {
    let now = Instant::now();
    let mut device = device(now);
    let id = start(&mut device, now);
    device.status(id, KeyStatus::Processing, now + ms(1000));
    assert_eq!(sent(device.tick(now + ms(3999))), [(1, KEEPALIVE, vec![1])]);
    assert_eq!(device.deadline(), Some(now + ms(4000)));
    let mut actions = device.tick(now + ms(4000));
    assert_eq!(actions.pop(), Some(DeviceAction::AgentLost));
    assert_eq!(sent(actions), hid_error(1, HidError::Other));
    assert_eq!(device.deadline(), None);

    // The silence starts when the agent gets the request.
    let id = ask(&mut device, now);
    assert_eq!(
        sent(device.tick(now + ms(10_000))),
        [(1, KEEPALIVE, vec![1])]
    );
    device.sent(id, now + ms(10_000));
    assert_eq!(
        sent(device.tick(now + ms(12_999))),
        [(1, KEEPALIVE, vec![1])]
    );
    assert!(
        device
            .tick(now + ms(13_000))
            .contains(&DeviceAction::AgentLost)
    );
}

#[test]
fn device_ends_the_request_of_an_agent_that_is_gone() {
    let now = Instant::now();
    let mut device = device(now);
    assert_eq!(device.abandon(), None);
    start(&mut device, now);
    assert_eq!(messages(device.abandon()), hid_error(1, HidError::Other));
    assert_eq!(device.tick(now + REQUEST_TIMEOUT), []);
}

/// The caller was held up, and handles what waited before its timer.
#[test]
fn device_takes_nothing_after_a_deadline() {
    type Input = fn(&mut Device, u32, Instant) -> Vec<DeviceAction>;
    let now = Instant::now();
    let late = now + AGENT_TIMEOUT;
    let inputs: [Input; 4] = [
        |device, id, now| device.status(id, KeyStatus::UserPresenceNeeded, now),
        |device, id, now| device.respond(id, &[0], now),
        |device, id, now| device.fail(id, HidError::ChannelBusy, now),
        |device, _, now| device.receive(&packet(1, CANCEL, &[]), now),
    ];
    for (index, input) in inputs.iter().enumerate() {
        for late in [late, late + ms(1)] {
            let mut device = device(now);
            let id = start(&mut device, now);
            let mut actions = input(&mut device, id, late);
            assert_eq!(actions.pop(), Some(DeviceAction::AgentLost), "{index}");
            assert_eq!(sent(actions), hid_error(1, HidError::Other), "{index}");
            assert_eq!(device.outstanding(), None);
        }
    }
}

#[test]
fn device_limits_a_request_of_an_agent_that_lives() {
    let start_time = Instant::now();
    let mut device = device(start_time);
    let id = start(&mut device, start_time);
    let end = start_time + REQUEST_TIMEOUT;
    let mut now = start_time;
    while now < end {
        assert_eq!(device.status(id, KeyStatus::Processing, now), []);
        now += ms(1000);
    }
    assert_eq!(
        sent(device.tick(start_time + ms(119_999))),
        [(1, KEEPALIVE, vec![1])],
        "too early"
    );
    // One more sign of life changes nothing.
    let mut actions = device.status(id, KeyStatus::UserPresenceNeeded, end);
    assert_eq!(
        actions.pop(),
        Some(DeviceAction::TimedOut { channel: 1, id })
    );
    assert_eq!(sent(actions), hid_error(1, HidError::Other));
    assert_eq!(device.respond(id, &[0], end), [], "late reply");
    assert_eq!(device.deadline(), None);
}

#[test]
fn device_is_busy_while_a_request_is_outstanding() {
    let now = Instant::now();
    let mut device = device(now);
    let id = start(&mut device, now);
    for channel in [1, 2] {
        for command in [CBOR, PING] {
            assert_eq!(
                sent(device.receive(&packet(channel, command, &[4]), now)),
                hid_error(channel, HidError::ChannelBusy)
            );
        }
    }
    assert_eq!(device.outstanding(), Some(id));
}

#[test]
fn device_forwards_a_cancel_and_waits_for_the_answer() {
    let now = Instant::now();
    let mut device = device(now);
    let cancel = packet(1, CANCEL, &[]);
    assert_eq!(device.receive(&cancel, now), [], "nothing to cancel");
    let id = start(&mut device, now);
    assert_eq!(
        device.receive(&packet(2, CANCEL, &[]), now),
        [],
        "not its request"
    );
    assert_eq!(
        device.receive(&packet(9, CANCEL, &[]), now),
        [],
        "unknown channel"
    );
    assert_eq!(
        device.receive(&cancel, now),
        [DeviceAction::Cancel {
            channel: 1,
            id: Some(id)
        }]
    );
    assert_eq!(device.receive(&cancel, now), [], "second cancel");
    assert_eq!(
        sent(device.respond(id, &[ctap2::ERR_KEEPALIVE_CANCEL], now)),
        [(1, CBOR, vec![0x2d])]
    );
}

#[test]
fn device_resynchronises_with_init() {
    let now = Instant::now();
    let mut device = device(now);
    let id = start(&mut device, now);

    // Another channel does not disturb the request.
    let actions = device.receive(&packet(2, INIT, &NONCE), now);
    assert_eq!(
        actions[0],
        DeviceAction::Cancel {
            channel: 2,
            id: None
        }
    );
    assert_eq!(device.outstanding(), Some(id));

    let mut actions = device.receive(&packet(1, INIT, &NONCE), now);
    assert_eq!(
        actions.remove(0),
        DeviceAction::Cancel {
            channel: 1,
            id: Some(id)
        }
    );
    let [(1, INIT, reply)] = &sent(actions)[..] else {
        panic!("no INIT reply");
    };
    assert_eq!(reply[8..12], [0, 0, 0, 1], "keeps its channel");
    assert_eq!(device.respond(id, &[0], now), [], "late reply");
    start(&mut device, now);
}

#[test]
fn device_drops_a_partial_message_on_init() {
    let now = Instant::now();
    let mut device = device(now);
    device.receive(&fragment(1, CBOR, &[4; 100])[0], now);
    let actions = device.receive(&packet(1, INIT, &NONCE), now);
    assert_eq!(
        actions[0],
        DeviceAction::Cancel {
            channel: 1,
            id: None
        }
    );
    assert_eq!(device.deadline(), None);
}

#[test]
fn device_close_ends_the_request_and_the_approval() {
    let now = Instant::now();
    let mut device = device(now);
    assert_eq!(device.close(), [], "never used");
    let id = start(&mut device, now);
    assert_eq!(device.close(), [DeviceAction::Reset { id: Some(id) }]);
    assert_eq!(device.deadline(), None);
    assert_eq!(device.close(), [], "nothing new");

    let id = start(&mut device, now);
    device.respond(id, &[0], now);
    assert_eq!(device.close(), [DeviceAction::Reset { id: None }]);
}

#[test]
fn device_runs_out_of_channels() {
    let now = Instant::now();
    let mut device = Device {
        next_channel: BROADCAST - 1,
        ..Device::default()
    };
    let init = packet(BROADCAST, INIT, &NONCE);
    assert_eq!(sent(device.receive(&init, now))[0].1, INIT);
    assert_eq!(
        sent(device.receive(&init, now)),
        hid_error(BROADCAST, HidError::Other)
    );
}

const KEY_CHANNEL: u32 = 0xaabb_ccdd;

fn init_reply(nonce: [u8; 8], channel: u32, capabilities: u8, extra: usize) -> Packet {
    let mut reply = nonce.to_vec();
    reply.extend(channel.to_be_bytes());
    reply.extend([2, 5, 4, 3, capabilities]);
    reply.resize(17 + extra, 0);
    packet(BROADCAST, INIT, &reply)
}

fn host(now: Instant) -> Host {
    let (mut host, init) = Host::new(NONCE, now);
    assert_eq!(messages([init]), [(BROADCAST, INIT, NONCE.to_vec())]);
    let reply = init_reply(NONCE, KEY_CHANNEL, 0x05, 0);
    assert_eq!(host.receive(&reply, now), [HostAction::Ready]);
    assert_eq!(host.deadline(), None);
    host
}

fn written(actions: Vec<HostAction>) -> Vec<(u32, u8, Vec<u8>)> {
    messages(actions.into_iter().map(|action| match action {
        HostAction::Send(packet) | HostAction::Cancel(packet) => packet,
        other => panic!("unexpected {other:?}"),
    }))
}

fn waiting_host(now: Instant) -> Host {
    let mut host = host(now);
    let request = vec![2; 100];
    assert_eq!(
        written(host.request(request.clone(), now)),
        [(KEY_CHANNEL, CBOR, request)]
    );
    host
}

fn failed(error: HostError) -> Vec<HostAction> {
    vec![HostAction::Failed(error)]
}

#[test]
fn host_opens_a_channel() {
    let now = Instant::now();
    let (mut host, _) = Host::new(NONCE, now);
    let other_program = init_reply(*b"other...", 7, 0x04, 0);
    assert_eq!(host.receive(&other_program, now), []);
    assert_eq!(
        host.receive(&packet(BROADCAST, INIT, &NONCE), now),
        [],
        "short"
    );
    let longer = init_reply(NONCE, KEY_CHANNEL, 0x04, 10);
    assert_eq!(host.receive(&longer, now), [HostAction::Ready]);

    for (reply, error) in [
        (init_reply(NONCE, KEY_CHANNEL, 0x01, 0), HostError::NoCbor),
        (init_reply(NONCE, 0, 0x04, 0), HostError::Protocol),
        (init_reply(NONCE, BROADCAST, 0x04, 0), HostError::Protocol),
    ] {
        let (mut host, _) = Host::new(NONCE, now);
        assert_eq!(host.receive(&reply, now), failed(error));
    }

    let (mut host, _) = Host::new(NONCE, now);
    assert_eq!(host.deadline(), Some(now + ms(3000)));
    assert_eq!(host.tick(now + ms(3000)), failed(HostError::Timeout));
    assert_eq!(host.deadline(), None);
}

#[test]
fn host_reads_a_reply_between_packets_of_others() {
    let now = Instant::now();
    let mut host = waiting_host(now);
    let reply = vec![0; 200];
    let packets = fragment(KEY_CHANNEL, CBOR, &reply);
    let others = fragment(1, CBOR, &[1; 200]);
    let mut actions = Vec::new();
    for (own, other) in packets.iter().zip(&others) {
        assert_eq!(host.receive(other, now), []);
        assert_eq!(actions, []);
        actions = host.receive(own, now);
    }
    assert_eq!(actions, [HostAction::Reply(reply)]);
    assert_eq!(host.deadline(), None);
    assert_eq!(host.receive(&packets[0], now), [], "late packet");
    // getNextAssertion follows on the same channel.
    assert_eq!(
        written(host.request(vec![8], now)),
        [(KEY_CHANNEL, CBOR, vec![8])]
    );
}

#[test]
fn host_waits_as_long_as_the_key_sends_keepalives() {
    let start = Instant::now();
    let mut host = waiting_host(start);
    let keepalive = packet(KEY_CHANNEL, KEEPALIVE, &[2]);
    let mut now = start;
    while now < start + ms(59_000) {
        assert_eq!(host.tick(now), []);
        assert_eq!(
            host.receive(&keepalive, now),
            [HostAction::Status(KeyStatus::UserPresenceNeeded)]
        );
        now += ms(1000);
    }
    assert_eq!(host.deadline(), Some(start + ms(60_000)));
    let mut actions = host.tick(start + ms(60_000));
    assert_eq!(actions.pop(), Some(HostAction::Failed(HostError::Timeout)));
    assert_eq!(written(actions), [(KEY_CHANNEL, CANCEL, vec![])]);

    // A cancel at the end does not add time.
    let mut host = waiting_host(start);
    for second in 1..60 {
        host.receive(&keepalive, start + ms(second * 1000));
    }
    host.cancel(start + ms(59_000));
    assert_eq!(host.deadline(), Some(start + ms(60_000)));
}

/// The thread was held up, and finds the packet before it looks at the time.
#[test]
fn host_takes_nothing_after_a_deadline() {
    let now = Instant::now();
    let reply = fragment(KEY_CHANNEL, CBOR, &[0; 100]);
    let keepalive = packet(KEY_CHANNEL, KEEPALIVE, &[2]);
    for late in [ms(0), ms(1)] {
        for packet in [&reply[0], &keepalive] {
            let mut host = waiting_host(now);
            let actions = host.receive(packet, now + REPLY_TIMEOUT + late);
            assert_eq!(
                actions.last(),
                Some(&HostAction::Failed(HostError::Timeout))
            );
        }
        // The last fragment.
        let mut host = waiting_host(now);
        host.receive(&reply[0], now);
        let actions = host.receive(&reply[1], now + PACKET_TIMEOUT + late);
        assert_eq!(
            actions.last(),
            Some(&HostAction::Failed(HostError::Timeout))
        );
        // The channel.
        let (mut host, _) = Host::new(NONCE, now);
        let init = init_reply(NONCE, KEY_CHANNEL, 0x04, 0);
        let actions = host.receive(&init, now + SHORT_REPLY_TIMEOUT + late);
        assert_eq!(actions, failed(HostError::Timeout));
    }
}

#[test]
fn host_asks_a_busy_key_for_a_channel_again() {
    let now = Instant::now();
    let (mut host, init) = Host::new(NONCE, now);
    let busy = packet(BROADCAST, ERROR, &[HidError::ChannelBusy as u8]);
    let mut time = now;
    while time + BUSY_RETRY < now + SHORT_REPLY_TIMEOUT {
        assert_eq!(host.receive(&busy, time), []);
        // Not once for each program that the key turns away.
        assert_eq!(host.receive(&busy, time + ms(50)), []);
        time += BUSY_RETRY;
        assert_eq!(host.deadline(), Some(time));
        assert_eq!(host.tick(time), [HostAction::Send(init)]);
    }
    let mut lucky = host;
    let reply = init_reply(NONCE, KEY_CHANNEL, 0x04, 0);
    assert_eq!(lucky.receive(&reply, time), [HostAction::Ready]);
    assert_eq!(lucky.receive(&reply, time), [], "a second answer");

    let (mut host, _) = Host::new(NONCE, now);
    host.receive(&busy, now + ms(2950));
    assert_eq!(host.deadline(), Some(now + ms(3000)));
    assert_eq!(host.tick(now + ms(3000)), failed(HostError::Timeout));
}

#[test]
fn host_gives_up_on_a_silent_key() {
    let now = Instant::now();
    let mut host = waiting_host(now);
    assert_eq!(host.deadline(), Some(now + ms(20_000)));
    assert_eq!(
        host.tick(now + ms(20_000)).last(),
        Some(&HostAction::Failed(HostError::Timeout))
    );

    // A missing fragment is found sooner.
    let mut host = waiting_host(now);
    host.receive(&fragment(KEY_CHANNEL, CBOR, &[0; 100])[0], now);
    assert_eq!(host.deadline(), Some(now + ms(500)));
    assert_eq!(
        host.tick(now + ms(500)).last(),
        Some(&HostAction::Failed(HostError::Timeout))
    );
}

#[test]
fn host_cancels() {
    let now = Instant::now();
    let mut host = waiting_host(now);
    let cancel = HostAction::Cancel(packet(KEY_CHANNEL, CANCEL, &[]));
    assert_eq!(host.cancel(now), slice::from_ref(&cancel));
    assert_eq!(host.cancel(now), [], "second cancel");
    let reply = packet(KEY_CHANNEL, CBOR, &[0x2d]);
    assert_eq!(host.receive(&reply, now), [HostAction::Reply(vec![0x2d])]);
    assert_eq!(host.cancel(now), [], "nothing to cancel");

    // A key that ignores the cancel does not hold up the agent.
    let mut host = waiting_host(now);
    host.cancel(now);
    host.receive(&packet(KEY_CHANNEL, KEEPALIVE, &[2]), now + ms(2900));
    assert_eq!(host.tick(now + ms(3000)), failed(HostError::Timeout));

    // One that takes too long gets a cancel too.
    let mut host = waiting_host(now);
    let timeout = HostAction::Failed(HostError::Timeout);
    assert_eq!(host.tick(now + REPLY_TIMEOUT), [cancel, timeout]);
}

#[test]
fn host_repeats_a_request_to_a_busy_key() {
    let now = Instant::now();
    let mut host = waiting_host(now);
    let busy = packet(KEY_CHANNEL, ERROR, &[HidError::ChannelBusy as u8]);
    assert_eq!(host.receive(&busy, now), []);
    assert_eq!(host.deadline(), Some(now + ms(100)));
    assert_eq!(
        written(host.tick(now + ms(100))),
        [(KEY_CHANNEL, CBOR, vec![2; 100])]
    );
    host.receive(&busy, now + ms(110));
    assert_eq!(host.cancel(now + ms(120)), [HostAction::Reply(vec![0x2d])]);
    assert_eq!(host.deadline(), None);
}

#[test]
fn host_fails_on_errors_and_broken_replies() {
    let now = Instant::now();
    let packets = fragment(KEY_CHANNEL, CBOR, &[0; 200]);
    let mut long = packets[0];
    long[5..7].copy_from_slice(&7610u16.to_be_bytes());
    let cases = [
        (
            "error",
            vec![packet(KEY_CHANNEL, ERROR, &[1])],
            HostError::Hid(1),
        ),
        (
            "unknown error",
            vec![packet(KEY_CHANNEL, ERROR, &[0x55])],
            HostError::Hid(0x55),
        ),
        (
            "empty reply",
            vec![packet(KEY_CHANNEL, CBOR, &[])],
            HostError::Protocol,
        ),
        (
            "other command",
            vec![packet(KEY_CHANNEL, PING, &[0])],
            HostError::Protocol,
        ),
        ("too long", vec![long], HostError::Protocol),
        (
            "missing fragment",
            vec![packets[0], packets[2]],
            HostError::Protocol,
        ),
        ("continuation first", vec![packets[1]], HostError::Protocol),
        (
            "message in a message",
            vec![packets[0], packets[0]],
            HostError::Protocol,
        ),
    ];
    for (name, packets, error) in cases {
        let mut host = waiting_host(now);
        let actions: Vec<_> = packets.iter().flat_map(|p| host.receive(p, now)).collect();
        assert_eq!(actions, failed(error), "{name}");
        assert_eq!(host.receive(&packets[0], now), [], "{name}: stays failed");
    }
    assert_eq!(
        waiting_host(now).request(vec![4], now),
        failed(HostError::Protocol)
    );
    assert_eq!(host(now).request(vec![], now), failed(HostError::Protocol));
}

/// Random bytes that often hit an open channel and a known command.
fn any_packet(channel: u32) -> impl Strategy<Value = Packet> {
    let id = prop_oneof![4 => Just(channel), 1 => Just(BROADCAST), 1 => 0u32..4, 1 => any::<u32>()];
    let kind = prop_oneof![
        3 => proptest::sample::select(vec![PING, INIT, CBOR, CANCEL, KEEPALIVE, ERROR])
            .prop_map(|command| command | 0x80),
        2 => 0u8..4,
        1 => any::<u8>(),
    ];
    let len = prop_oneof![0u16..200, any::<u16>()];
    (id, kind, len, any::<[u8; 32]>()).prop_map(|(id, kind, len, data)| {
        let mut packet = [0; PACKET_SIZE];
        packet[..4].copy_from_slice(&id.to_be_bytes());
        packet[4] = kind;
        packet[5..7].copy_from_slice(&len.to_be_bytes());
        packet[7..39].copy_from_slice(&data);
        packet
    })
}

proptest! {
    #[test]
    fn device_never_panics(steps in proptest::collection::vec((any_packet(1), 0u64..700, 0u32..6), 0..60)) {
        let mut now = Instant::now();
        let mut device = device(now);
        for (packet, pause, id) in steps {
            now += ms(pause);
            device.tick(now);
            for action in device.receive(&packet, now) {
                if let DeviceAction::Request { cbor, .. } = action {
                    prop_assert!((1..=MAX_MESSAGE).contains(&cbor.len()));
                }
            }
            device.respond(id, &[0], now);
            // Nothing may wait without a limit.
            prop_assert!(device.deadline().is_none_or(|at| at <= now + ms(500)));
        }
    }

    #[test]
    fn host_never_panics(steps in proptest::collection::vec((any_packet(KEY_CHANNEL), 0u64..700), 0..60)) {
        let mut now = Instant::now();
        let mut host = waiting_host(now);
        for (packet, pause) in steps {
            now += ms(pause);
            host.tick(now);
            host.receive(&packet, now);
            if matches!(host.state, HostState::Ready) {
                host.request(vec![4], now);
            }
        }
    }

    #[test]
    fn fragments_reassemble(payload in proptest::collection::vec(any::<u8>(), 1..=MAX_MESSAGE)) {
        prop_assert_eq!(messages(fragment(5, CBOR, &payload)), vec![(5, CBOR, payload)]);
    }
}

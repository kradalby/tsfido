//! Events of `/dev/uhid` (`linux/uhid.h`), in both directions.
//!
//! The kernel reads and writes one whole event for each system call. It fills
//! what a short write leaves out with zeroes.

use tsfido_proto::ctaphid::{PACKET_SIZE, Packet};

const DESTROY: u32 = 1;
const CLOSE: u32 = 5;
const OUTPUT: u32 = 6;
const GET_REPORT: u32 = 9;
const GET_REPORT_REPLY: u32 = 10;
const CREATE2: u32 = 11;
const INPUT2: u32 = 12;
const SET_REPORT: u32 = 13;
const SET_REPORT_REPLY: u32 = 14;

/// Size of `struct uhid_event`.
pub const EVENT_SIZE: usize = 4 + 4376;

const BUS_USB: u16 = 3;
/// Test ID of pid.codes. `71-tsfido.rules` matches it.
const VENDOR: u32 = 0x1209;
const PRODUCT: u32 = 0x0001;
const NAME: &[u8] = b"tsfido virtual security key";

const EIO: u16 = 5;

/// Usage page 0xF1D0, one input and one output report of 64 bytes, no report
/// IDs.
const DESCRIPTOR: [u8; 34] = [
    0x06, 0xd0, 0xf1, 0x09, 0x01, 0xa1, 0x01, 0x09, 0x20, 0x15, 0x00, 0x26, 0xff, 0x00, 0x75, 0x08,
    0x95, 0x40, 0x81, 0x02, 0x09, 0x21, 0x15, 0x00, 0x26, 0xff, 0x00, 0x75, 0x08, 0x95, 0x40, 0x91,
    0x02, 0xc0,
];

/// What the kernel says about the virtual key.
#[derive(Debug, PartialEq, Eq)]
pub enum Event {
    /// A browser wrote a packet.
    Packet(Packet),
    /// The last browser closed the device.
    Close,
    /// A program waits for an answer: write this event back.
    Reply(Vec<u8>),
    /// Nothing to do.
    Other,
}

/// Creates the device.
pub fn create() -> Vec<u8> {
    let mut event = CREATE2.to_ne_bytes().to_vec();
    event.extend(NAME);
    // name[128], phys[64], uniq[64]
    event.resize(4 + 256, 0);
    let size = u16::try_from(DESCRIPTOR.len()).expect("the descriptor is short");
    event.extend(size.to_ne_bytes());
    event.extend(BUS_USB.to_ne_bytes());
    event.extend(VENDOR.to_ne_bytes());
    event.extend(PRODUCT.to_ne_bytes());
    // version, country
    event.extend([0; 8]);
    event.extend(DESCRIPTOR);
    event
}

pub fn destroy() -> Vec<u8> {
    DESTROY.to_ne_bytes().to_vec()
}

/// Sends a packet to the browser.
pub fn input(packet: &Packet) -> Vec<u8> {
    let mut event = INPUT2.to_ne_bytes().to_vec();
    let size = u16::try_from(PACKET_SIZE).expect("a packet is short");
    event.extend(size.to_ne_bytes());
    event.extend(packet);
    event
}

/// Parses what one read returned. `None` when it is malformed.
pub fn parse(event: &[u8]) -> Option<Event> {
    let (kind, body) = event.split_first_chunk()?;
    Some(match u32::from_ne_bytes(*kind) {
        CLOSE => Event::Close,
        OUTPUT => {
            // data[4096], size, type
            let (data, rest) = body.split_at_checked(4096)?;
            let size = usize::from(u16::from_ne_bytes(*rest.first_chunk()?));
            // hidraw puts the report ID in front, which is zero without IDs.
            match data.get(..size)? {
                [0, packet @ ..] => Event::Packet(packet.try_into().ok()?),
                _ => return None,
            }
        }
        // The key has no feature reports, and input goes through INPUT2.
        GET_REPORT => {
            let mut reply = error_reply(GET_REPORT_REPLY, body)?;
            reply.extend(0u16.to_ne_bytes());
            Event::Reply(reply)
        }
        SET_REPORT => Event::Reply(error_reply(SET_REPORT_REPLY, body)?),
        _ => Event::Other,
    })
}

/// Both requests start with the ID that the reply has to repeat.
fn error_reply(kind: u32, request: &[u8]) -> Option<Vec<u8>> {
    let id: &[u8; 4] = request.first_chunk()?;
    Some([&kind.to_ne_bytes()[..], id, &EIO.to_ne_bytes()].concat())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn output(size: u16, data: &[u8]) -> Vec<u8> {
        let mut event = OUTPUT.to_ne_bytes().to_vec();
        event.extend(data);
        event.resize(4 + 4096, 0);
        event.extend(size.to_ne_bytes());
        event.push(1);
        event.resize(EVENT_SIZE, 0);
        event
    }

    #[test]
    fn output_loses_its_report_id() {
        let mut report = vec![0];
        report.extend([7; PACKET_SIZE]);
        assert_eq!(
            parse(&output(65, &report)),
            Some(Event::Packet([7; PACKET_SIZE]))
        );
    }

    #[test]
    fn malformed_events_are_rejected() {
        for (name, event) in [
            ("empty", vec![]),
            ("short type", vec![6, 0]),
            ("output without a size", output(65, &[0])[..4100].to_vec()),
            ("short packet", output(64, &[0])),
            ("long packet", output(66, &[0])),
            ("no data", output(0, &[])),
            ("size above the buffer", output(u16::MAX, &[0])),
            ("report ID", output(65, &[1])),
            ("request without an ID", GET_REPORT.to_ne_bytes().to_vec()),
        ] {
            assert_eq!(parse(&event), None, "{name}");
        }
    }

    #[test]
    fn report_requests_get_an_error_with_their_id() {
        for (request, reply, size) in [
            (GET_REPORT, GET_REPORT_REPLY, 12),
            (SET_REPORT, SET_REPORT_REPLY, 10),
        ] {
            let mut event = request.to_ne_bytes().to_vec();
            event.extend([1, 2, 3, 4]);
            event.resize(EVENT_SIZE, 0);
            let Some(Event::Reply(answer)) = parse(&event) else {
                panic!("no reply to {request}");
            };
            assert_eq!(answer.len(), size);
            assert_eq!(answer[..4], reply.to_ne_bytes());
            assert_eq!(answer[4..8], [1, 2, 3, 4]);
            assert_eq!(answer[8..10], EIO.to_ne_bytes());
        }
    }

    #[test]
    fn create_has_the_layout_of_the_kernel() {
        let event = create();
        // The packed struct up to rd_data.
        assert_eq!(event.len(), 4 + 128 + 64 + 64 + 2 + 2 + 4 * 4 + 34);
        assert_eq!(event[260..262], 34u16.to_ne_bytes());
        assert_eq!(event[264..268], VENDOR.to_ne_bytes());
        assert_eq!(event[280..], DESCRIPTOR);
    }
}

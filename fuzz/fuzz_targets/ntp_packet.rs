//! `netget::server::ntp` — the decision whether a datagram is a client request
//! (`parse_ntp_request`), the reply built for one (`send_ntp_time_response` through the
//! protocol's own executor), and the raw-packet escape hatch's strict hex decoder
//! (`send_ntp_response`). All three are reached by one unauthenticated UDP datagram.
//!
//! What is asserted:
//!
//! 1. The verdict is deterministic, and a refusal names what is wrong with *these* bytes: a
//!    short datagram is refused as short, an accepted one is at least the 48-byte header with
//!    a defined version and a client mode.
//! 2. Every accepted request gets a 48-byte, mode 4 reply in the request's own version that
//!    carries the request's transmit timestamp back as its origin timestamp, whatever field
//!    values the (here, fuzzed) action asks for. Every timestamp is passed explicitly, so the
//!    target never reads the clock.
//! 3. The hex decoder never returns more bytes than the text can encode, and never fewer than
//!    the 48-byte header it promises.
//!
//! NTP does not nest: the header is fixed and nothing after it is interpreted. The corpus's
//! long axis is `extension_field_chain`, the header followed by 4 000 empty extension fields,
//! which reaches no decoder today and is there for the day one is written.

#![no_main]

use libfuzzer_sys::fuzz_target;
use netget::llm::actions::protocol_trait::{ActionResult, Server};
use netget::server::ntp::{parse_ntp_request, NtpRefusal, NTP_HEADER_LEN};
use netget::server::NtpProtocol;

fn timestamp(data: &[u8], offset: usize) -> u64 {
    let mut bytes = [0u8; 8];
    if let Some(slice) = data.get(offset..offset + 8) {
        bytes.copy_from_slice(slice);
    }
    // At least 2^32: below that the executor reads the number as Unix seconds and adds the
    // epoch offset, which is a different (tested) path and not what this target is about.
    u64::from_be_bytes(bytes) | (1 << 32)
}

fuzz_target!(|data: &[u8]| {
    let verdict = parse_ntp_request(data);
    assert_eq!(
        verdict,
        parse_ntp_request(data),
        "parse_ntp_request disagreed with itself"
    );

    match verdict {
        Ok(request) => {
            assert!(data.len() >= NTP_HEADER_LEN);
            assert!((1..=4).contains(&request.version));
            assert!(request.mode == 3 || (request.version == 1 && request.mode == 0));

            let protocol =
                NtpProtocol::for_request(Some(request.transmit_timestamp), request.version)
                    .received_at(timestamp(data, 32));
            let action = serde_json::json!({
                "type": "send_ntp_time_response",
                "leap_indicator": data[0] >> 6,
                "stratum": data[1],
                "poll": data[2],
                "precision": data[3] as i8,
                "root_delay": f64::from(u16::from_be_bytes([data[4], data[5]])) / 7.0,
                "root_dispersion": f64::from(u16::from_be_bytes([data[8], data[9]])) / 3.0,
                "reference_id": String::from_utf8_lossy(&data[12..16]),
                "reference_timestamp": timestamp(data, 16),
                "transmit_timestamp": timestamp(data, 24),
            });
            match protocol.execute_action(action) {
                Ok(ActionResult::Output(reply)) => {
                    assert_eq!(reply.len(), NTP_HEADER_LEN, "an NTP reply is 48 bytes");
                    assert_eq!(reply[0] & 0x07, 4, "a reply is mode 4");
                    assert_eq!(
                        (reply[0] >> 3) & 0x07,
                        request.version,
                        "the version is echoed"
                    );
                    assert_eq!(
                        u64::from_be_bytes(reply[24..32].try_into().unwrap()),
                        request.transmit_timestamp,
                        "the origin timestamp is the request's transmit timestamp"
                    );
                }
                other => panic!("send_ntp_time_response did not produce a packet: {other:?}"),
            }
        }
        Err(NtpRefusal::TooShort { len }) => {
            assert_eq!(len, data.len());
            assert!(len < NTP_HEADER_LEN);
        }
        Err(NtpRefusal::UnsupportedVersion { version }) => {
            assert!(data.len() >= NTP_HEADER_LEN);
            assert_eq!(version, (data[0] >> 3) & 0x07);
            assert!(!(1..=4).contains(&version));
        }
        Err(NtpRefusal::NotAClientRequest { mode }) => {
            assert!(data.len() >= NTP_HEADER_LEN);
            assert_eq!(mode, data[0] & 0x07);
        }
    }

    // The raw escape hatch, on the bytes as text.
    if let Ok(text) = std::str::from_utf8(data) {
        let protocol = NtpProtocol::new();
        let action = serde_json::json!({ "type": "send_ntp_response", "data": text });
        if let Ok(ActionResult::Output(bytes)) = protocol.execute_action(action) {
            assert!(
                bytes.len() >= NTP_HEADER_LEN,
                "a raw packet shorter than the header"
            );
            assert!(
                bytes.len() * 2 <= text.len(),
                "more bytes than the hex can encode"
            );
        }
    }
});

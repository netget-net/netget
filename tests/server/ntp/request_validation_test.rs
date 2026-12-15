//! Only an NTP client request is answered: a datagram shorter than the 48-byte header, a
//! version no specification defines, or any mode but a client request is dropped unanswered.
//!
//! The server used to answer every datagram. Two consequences, both reachable by a stranger
//! with a forged source address:
//!
//! - **Amplification.** A one-byte datagram drew a 48-byte reply, aimed wherever the source
//!   address said.
//! - **Reflection loops.** A mode 4 reply was answered as if it were a request, so two servers
//!   pointed at each other (or one pointed at itself through a spoofed source) exchanged
//!   packets forever; mode 6 and 7 are the control and private modes behind NTP's classic
//!   reflection attacks.
//!
//! The wire test sends each refused datagram followed by a valid request carrying a distinct
//! transmit timestamp, and requires the next reply to be that request's: an answer to the
//! refused datagram arrives first, or one round later, and names the wrong origin. Removing the
//! checks in `parse_ntp_request` fails it on the first refused datagram.
//!
//! LLM calls: 1 startup, 0 per request (no instruction, so every answer is the static one).

use crate::server::helpers::{start_netget_server, E2EResult, NetGetConfig};
use netget::server::ntp::{parse_ntp_request, NtpRefusal, NTP_HEADER_LEN};
use std::time::Duration;
use tokio::net::UdpSocket;

/// A 48-byte header with the given first byte and transmit timestamp.
fn header(first_byte: u8, transmit: u64) -> Vec<u8> {
    let mut packet = vec![0u8; NTP_HEADER_LEN];
    packet[0] = first_byte;
    packet[40..48].copy_from_slice(&transmit.to_be_bytes());
    packet
}

/// LI 0, the given version, the given mode.
fn first_byte(version: u8, mode: u8) -> u8 {
    ((version & 0x07) << 3) | (mode & 0x07)
}

#[test]
fn the_parser_accepts_client_requests_and_names_every_refusal() {
    let transmit = 0x0123_4567_89AB_CDEF;

    for version in 1..=4 {
        let request = parse_ntp_request(&header(first_byte(version, 3), transmit))
            .unwrap_or_else(|e| panic!("a version {version} client request was refused: {e:?}"));
        assert_eq!(request.version, version);
        assert_eq!(request.mode, 3);
        assert_eq!(request.transmit_timestamp, transmit);
    }
    // NTPv1 predates the mode field.
    assert!(parse_ntp_request(&header(first_byte(1, 0), transmit)).is_ok());

    // Extension fields and a MAC after the header are carried, not refused.
    let mut long = header(first_byte(4, 3), transmit);
    long.extend_from_slice(&[0u8; 68]);
    assert!(parse_ntp_request(&long).is_ok());

    // The bound itself: 47 bytes is refused, 48 is not.
    assert_eq!(
        parse_ntp_request(&header(first_byte(4, 3), transmit)[..47]),
        Err(NtpRefusal::TooShort { len: 47 })
    );
    assert_eq!(
        parse_ntp_request(&[first_byte(4, 3)]),
        Err(NtpRefusal::TooShort { len: 1 })
    );
    assert_eq!(parse_ntp_request(&[]), Err(NtpRefusal::TooShort { len: 0 }));

    for version in [0, 5, 6, 7] {
        assert_eq!(
            parse_ntp_request(&header(first_byte(version, 3), transmit)),
            Err(NtpRefusal::UnsupportedVersion { version })
        );
    }
    for mode in [0, 1, 2, 4, 5, 6, 7] {
        assert_eq!(
            parse_ntp_request(&header(first_byte(4, mode), transmit)),
            Err(NtpRefusal::NotAClientRequest { mode }),
            "mode {mode} must not be answered as a client request"
        );
    }
}

#[tokio::test]
async fn only_a_client_request_is_answered_on_the_wire() -> E2EResult<()> {
    let config =
        NetGetConfig::new_no_scripts("listen on port {AVAILABLE_PORT} via ntp").with_mock(|mock| {
            mock.on_instruction_containing("via ntp")
                .respond_with_actions(serde_json::json!([{
                    "type": "open_server",
                    "port": 0,
                    "base_stack": "NTP",
                    "instruction": ""
                }]))
                .expect_calls(1)
                .and()
                // No instruction: every answer is the static one, and a refused datagram
                // never reaches the model either.
                .on_event("ntp_request")
                .respond_with_actions(serde_json::json!([{ "type": "ignore_request" }]))
                .expect_calls(0)
                .and()
        });
    let server = start_netget_server(config).await?;
    let socket = UdpSocket::bind("127.0.0.1:0").await?;
    socket.connect(format!("127.0.0.1:{}", server.port)).await?;

    let refused: Vec<(&str, Vec<u8>)> = vec![
        ("an empty datagram", Vec::new()),
        ("one byte", vec![first_byte(4, 3)]),
        (
            "47 bytes, one short of the header",
            header(first_byte(4, 3), 0xAAAA_0000_0000_0047)[..47].to_vec(),
        ),
        (
            "a mode 4 server reply",
            header(first_byte(4, 4), 0xAAAA_0000_0000_0004),
        ),
        (
            "a mode 1 symmetric-active packet",
            header(first_byte(4, 1), 0xAAAA_0000_0000_0001),
        ),
        (
            "a mode 5 broadcast",
            header(first_byte(4, 5), 0xAAAA_0000_0000_0005),
        ),
        (
            "a mode 6 control query padded to 48 bytes",
            header(first_byte(2, 6), 0xAAAA_0000_0000_0006),
        ),
        (
            "a mode 7 private query padded to 48 bytes",
            header(first_byte(2, 7), 0xAAAA_0000_0000_0007),
        ),
        ("version 0", header(first_byte(0, 3), 0xAAAA_0000_0000_0010)),
        ("version 5", header(first_byte(5, 3), 0xAAAA_0000_0000_0050)),
    ];

    let mut buf = vec![0u8; 1024];
    for (round, (what, datagram)) in refused.iter().enumerate() {
        socket.send(datagram).await?;
        // A valid request right behind it, with a transmit timestamp nothing else carries.
        let transmit = 0x5EED_0000_0000_0000 | round as u64;
        socket.send(&header(first_byte(4, 3), transmit)).await?;

        let n = tokio::time::timeout(Duration::from_secs(15), socket.recv(&mut buf))
            .await
            .map_err(|_| format!("no reply to the valid request sent after {what}"))??;
        assert_eq!(n, 48, "after {what}: a {n}-byte reply");
        let origin = u64::from_be_bytes(buf[24..32].try_into().unwrap());
        assert_eq!(
            origin,
            transmit,
            "after {what}: the next reply is not the valid request's (origin {origin:#018x}) — \
             the refused datagram was answered. Reply: {}",
            hex::encode(&buf[..n])
        );
        assert_eq!(buf[0] & 0x07, 4, "the valid request's reply is mode 4");
    }

    server.wait_for_mocks(30).await;
    server.verify_mocks().await?;
    server.stop().await?;
    Ok(())
}

//! `MAX_FILE_BYTES` holds on the bytes that cross the wire, not only on what the handler gave.
//!
//! RFC 1350's block number is 16 bits, so a read transfer carries at most 65535 blocks.
//! `send_tftp_file` refuses a larger file, but netascii turns every LF into CR LF and every lone
//! CR into CR NUL, so a file the executor admitted could double on the way out; past 65535
//! blocks the block number wrapped to 0 and the client read a block it had already
//! acknowledged as the next one. `wire_file` is what the RRQ path serves, and it refuses that
//! file (the server answers `ERROR 0`).
//!
//! Model-free: the bound is a property of `netget::server::tftp::wire_file`.

use netget::llm::actions::protocol_trait::{ActionResult, Server};
use netget::server::tftp::actions::{TftpProtocol, MAX_FILE_BYTES};
use netget::server::tftp::{wire_file, BLOCK_SIZE};
use serde_json::json;

#[test]
fn the_file_bound_is_checked_after_netascii_encoding() {
    // Half the bound plus one LF: under it as given, over it as netascii.
    let lines = vec![b'\n'; MAX_FILE_BYTES / 2 + 1];
    assert!(lines.len() <= MAX_FILE_BYTES);
    // Compared by length: a failure must not print 33 MB of file.
    assert_eq!(
        wire_file(lines.clone(), "netascii").map(|w| w.len()),
        Err(2 * lines.len()),
        "a netascii file over 65535 blocks on the wire must be refused"
    );
    // The same bytes in octet mode cross as given.
    assert_eq!(
        wire_file(lines.clone(), "octet").map(|w| w.len()),
        Ok(lines.len())
    );

    // Both sides of the bound itself, on the wire: exactly MAX_FILE_BYTES is served, one more
    // byte is refused, in either mode.
    let text = vec![b'a'; MAX_FILE_BYTES];
    assert_eq!(
        wire_file(text.clone(), "netascii").map(|w| w.len()),
        Ok(MAX_FILE_BYTES)
    );
    assert_eq!(
        wire_file(text, "octet").map(|w| w.len()),
        Ok(MAX_FILE_BYTES)
    );
    let over = vec![b'a'; MAX_FILE_BYTES + 1];
    assert_eq!(
        wire_file(over.clone(), "NETASCII").map(|w| w.len()),
        Err(MAX_FILE_BYTES + 1)
    );
    assert_eq!(
        wire_file(over, "octet").map(|w| w.len()),
        Err(MAX_FILE_BYTES + 1)
    );
}

#[test]
fn a_data_action_bounds_the_payload_and_the_terminal_block_number() -> anyhow::Result<()> {
    let protocol = TftpProtocol::new();
    let data = |block: u32, length| {
        protocol.execute_action(json!({
            "type": "send_tftp_data",
            "block_number": block,
            "data": "a".repeat(length)
        }))
    };
    let last = u32::from(u16::MAX);
    for (number, length) in [(1, BLOCK_SIZE), (last, BLOCK_SIZE - 1)] {
        let ActionResult::Output(packet) = data(number, length)? else {
            panic!("TFTP DATA action must produce a packet");
        };
        assert_eq!(&packet[..2], &3u16.to_be_bytes());
        assert_eq!(&packet[2..4], &(number as u16).to_be_bytes());
        assert_eq!(packet[4..], vec![b'a'; length]);
    }

    for (number, length, reason) in [
        (0, 1, "starts at 1"),
        (1, BLOCK_SIZE + 1, "cannot exceed"),
        (last, BLOCK_SIZE, "must be short"),
        (last + 1, 1, "16 bits"),
    ] {
        let error = data(number, length)
            .expect_err("an out-of-range DATA action must not produce a packet");
        assert!(error.to_string().contains(reason), "{error}");
    }
    Ok(())
}

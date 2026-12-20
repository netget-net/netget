//! TFTP filename and mode fields and the netascii download encoder.
//!
//! The corpus contains RRQ and WRQ packets, a 512-byte request, and ordinary text
//! with mixed line endings. Requests exercise the two required terminators and
//! preserve the filename and mode. An independent netascii decoder checks that
//! encoding preserves the text after normalizing CR LF to LF.

#![no_main]

use libfuzzer_sys::fuzz_target;
use netget::server::tftp::{netascii_encode, TftpServer, BLOCK_SIZE};

fn check_request(packet: &[u8]) {
    let [0, 1 | 2, payload @ ..] = packet else {
        return;
    };
    let Some(fields) = payload.strip_suffix(&[0]) else {
        return;
    };
    let Ok(fields) = std::str::from_utf8(fields) else {
        return;
    };
    let Some((filename, mode)) = fields.split_once('\0') else {
        return;
    };
    if filename.is_empty()
        || !filename
            .chars()
            .all(|char| char.is_alphanumeric() || ".-_".contains(char))
        || !["octet", "netascii"]
            .iter()
            .any(|known| mode.eq_ignore_ascii_case(known))
    {
        return;
    }
    let (parsed_filename, parsed_mode) = TftpServer::parse_request(payload).expect("TFTP request");
    assert_eq!(parsed_filename, filename);
    assert_eq!(parsed_mode, mode);
    assert!(TftpServer::parse_request(fields.as_bytes()).is_err());
}

fn check_netascii(bytes: &[u8]) {
    let text: String = bytes
        .iter()
        .copied()
        .filter(|byte| byte.is_ascii_graphic() || b" \t\r\n".contains(byte))
        .map(char::from)
        .collect();
    let wire = netascii_encode(text.as_bytes());
    let mut bytes = wire.into_iter();
    let mut decoded = Vec::new();
    while let Some(byte) = bytes.next() {
        decoded.push(match byte {
            b'\r' => match bytes.next() {
                Some(b'\n') => b'\n',
                Some(0) => b'\r',
                other => panic!("invalid netascii CR sequence: {other:?}"),
            },
            b'\n' => panic!("bare LF in netascii"),
            byte => byte,
        });
    }
    assert_eq!(decoded, text.replace("\r\n", "\n").as_bytes());
}

fuzz_target!(|data: &[u8]| {
    // The listener can receive at most a DATA header and one block.
    let data = &data[..data.len().min(4 + BLOCK_SIZE)];
    check_request(data);
    check_netascii(data);
});

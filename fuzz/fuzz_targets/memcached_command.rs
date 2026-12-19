//! `netget::server::memcached::protocol` — the text-protocol framer (`parse_command`) the
//! connection loop drains its buffer with, and the reply filter that drops `VALUE` blocks for
//! keys the client did not ask for (`retain_requested_values`). Both are reached by the first
//! bytes of an unauthenticated TCP connection.
//!
//! The loop's contract, asserted here by draining the input exactly as `run_connection` does:
//!
//! 1. `Complete` and `Invalid` consume at least one byte and never more than is buffered, so
//!    the drain loop always makes progress and never slices past the end.
//! 2. `Incomplete` is returned only while the unfinished command is within the bounds the loop
//!    relies on instead of a buffer ceiling: a line without its CRLF of at most
//!    `MAX_COMMAND_LINE` (plus a pending CR), and a storage frame of at most its header plus a
//!    declared `<bytes>` of `MAX_VALUE_LEN`.
//! 3. A storage command's data block is exactly the `<bytes>` it declared, and every key is at
//!    most `MAX_KEY_LEN`.
//! 4. The same bytes parse the same way twice.
//!
//! The text protocol does not nest. Its depth bomb is the long axis instead:
//! `pipeline_flood` (20 000 pipelined `get`s in one read) and `line_at_bound` /
//! `line_past_bound` either side of `MAX_COMMAND_LINE`.

#![no_main]

use libfuzzer_sys::fuzz_target;
use netget::server::memcached::protocol::{
    encode_values, parse_command, retain_requested_values, Command, Parsed, ValueItem,
    MAX_COMMAND_LINE, MAX_KEY_LEN, MAX_VALUE_LEN,
};

fn same(a: &Parsed, b: &Parsed) -> bool {
    format!("{a:?}") == format!("{b:?}")
}

fuzz_target!(|data: &[u8]| {
    let mut rest = data;
    for _ in 0..4096 {
        let parsed = parse_command(rest);
        assert!(
            same(&parsed, &parse_command(rest)),
            "parse_command disagreed with itself"
        );
        match parsed {
            Parsed::Complete { command, consumed } => {
                assert!(
                    consumed > 0 && consumed <= rest.len(),
                    "consumed {consumed} of {}",
                    rest.len()
                );
                match &command {
                    Command::Retrieval { keys, .. } => {
                        assert!(!keys.is_empty());
                        assert!(keys.iter().all(|k| k.len() <= MAX_KEY_LEN));
                        // The reply filter, on a reply that answers those keys and one more.
                        let mut items: Vec<ValueItem> = keys
                            .iter()
                            .map(|k| ValueItem {
                                key: k.clone(),
                                flags: 0,
                                data: k.as_bytes().to_vec(),
                                cas_unique: None,
                            })
                            .collect();
                        items.push(ValueItem {
                            key: "not-requested".to_string(),
                            flags: 0,
                            data: b"x\r\nEND\r\n".to_vec(),
                            cas_unique: None,
                        });
                        let reply = encode_values(&items, false);
                        if let Some((kept, dropped)) = retain_requested_values(&reply, keys) {
                            assert!(kept.len() <= reply.len());
                            assert!(kept.ends_with(b"END\r\n"));
                            if !keys.iter().any(|k| k == "not-requested") {
                                assert_eq!(dropped, vec!["not-requested".to_string()]);
                            }
                        }
                    }
                    Command::Storage {
                        bytes, data, key, ..
                    } => {
                        assert_eq!(
                            *bytes,
                            data.len(),
                            "the data block is what <bytes> declared"
                        );
                        assert!(*bytes <= MAX_VALUE_LEN);
                        assert!(key.len() <= MAX_KEY_LEN);
                    }
                    _ => {}
                }
                rest = &rest[consumed..];
            }
            Parsed::Invalid { consumed, .. } => {
                assert!(
                    consumed > 0 && consumed <= rest.len(),
                    "consumed {consumed} of {}",
                    rest.len()
                );
                rest = &rest[consumed..];
            }
            Parsed::Incomplete => {
                match rest.windows(2).position(|w| w == b"\r\n") {
                    None => assert!(
                        rest.len() <= MAX_COMMAND_LINE + 1,
                        "{} bytes without a CRLF left incomplete",
                        rest.len()
                    ),
                    Some(line_end) => {
                        assert!(line_end <= MAX_COMMAND_LINE);
                        assert!(
                            rest.len() <= line_end + 2 + MAX_VALUE_LEN + 2,
                            "{} bytes buffered for one storage frame",
                            rest.len()
                        );
                    }
                }
                break;
            }
            Parsed::Fatal { .. } => break,
        }
        if rest.is_empty() {
            break;
        }
    }
});

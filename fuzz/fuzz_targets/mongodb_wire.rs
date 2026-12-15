//! `netget::server::mongodb` — the two message decoders the session runs on a body it has read:
//! `parse_op_msg_sections` (flagBits, the kind-0 body, kind-1 document sequences merged into the
//! command, the checksum) and `parse_op_query` (the legacy handshake every driver without a
//! declared API version opens with). Both are reached by the first message of an
//! unauthenticated connection.
//!
//! `bson_document` fuzzes the depth guard and `bson` as a pair; this target fuzzes what the
//! session builds around them, where every document — the body, each sequence member, an
//! OP_QUERY's query — goes through `scan_bson_document` before `bson` decodes it. Asserted:
//!
//! 1. Neither decoder panics or overflows, whatever the body (a `SIGSEGV` from `bson`'s
//!    recursion is the class this exists for).
//! 2. Both are deterministic.
//! 3. A decoded OP_MSG command re-encodes, and the command the model would see is no larger
//!    than the message it came from could account for.
//!
//! The first input byte picks the decoder, the rest is the message body. The corpus carries
//! `sequence_depth_bomb`, a document sequence whose one member is nested 20 000 deep — the
//! sequence member is scanned two levels shallower than the body, because merging puts it
//! inside an array inside the command — and `op_query_depth_bomb`, the same depth in an
//! OP_QUERY's query document.

#![no_main]

use libfuzzer_sys::fuzz_target;
use netget::server::mongodb::{parse_op_msg_sections, parse_op_query, ParsedOpMsg};

fuzz_target!(|data: &[u8]| {
    let Some((&selector, body)) = data.split_first() else {
        return;
    };
    if selector & 1 == 0 {
        let first = parse_op_msg_sections(body);
        let second = parse_op_msg_sections(body);
        match (&first, &second) {
            // Compared through `Debug`, not `==`: a document holding a NaN double is not equal
            // to itself, and that is BSON's float semantics, not nondeterminism.
            (Ok(a), Ok(b)) => assert_eq!(
                format!("{a:?}"),
                format!("{b:?}"),
                "parse_op_msg_sections disagreed with itself"
            ),
            (Err(_), Err(_)) => {}
            _ => panic!("parse_op_msg_sections disagreed with itself"),
        }
        if let Ok(ParsedOpMsg::Command(command)) = first {
            let mut encoded = Vec::new();
            command
                .to_writer(&mut encoded)
                .expect("a decoded command re-encodes");
            // Merging a sequence adds an array header and one index key per member; nothing
            // else is invented.
            assert!(
                encoded.len() <= body.len() * 4 + 64,
                "{} bytes of command from a {}-byte body",
                encoded.len(),
                body.len()
            );
        }
    } else {
        let first = parse_op_query(body);
        let second = parse_op_query(body);
        match (&first, &second) {
            (Ok(a), Ok(b)) => assert_eq!(a, b, "parse_op_query disagreed with itself"),
            (Err(_), Err(_)) => {}
            _ => panic!("parse_op_query disagreed with itself"),
        }
    }
});

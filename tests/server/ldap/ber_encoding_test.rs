//! The BER this server writes, and the one recursive thing it reads.
//!
//! **Encoding.** Two copies of the encoders exist (`src/server/ldap/mod.rs` for defaults and
//! errors, `actions.rs` for the model's answers) and both had the same three defects:
//!
//! - an INTEGER of 128 or more — every messageID past a client's 127th operation on one
//!   connection — and every negative one went out as four octets (`02 04 00 00 00 C8`), which
//!   X.690 §8.3.2 forbids;
//! - a resultCode of 128 or more was one octet, which BER reads as a negative ENUMERATED;
//! - a length of 16 MiB or more lost its top octet (the long form stopped at three).
//!
//! The executor's bytes are checked here through `actions.rs`, and `mod.rs`'s encoders directly.
//!
//! **Filter depth.** `render_filter` recurses once per nested `&`/`|`/`!` and stops at
//! `MAX_FILTER_DEPTH`. A search needs no bind, so this is reachable from a stranger's first
//! message; 60 000 levels fit under `MAX_LDAP_MESSAGE`. With the depth check removed this test
//! fails at the bound itself (32 levels render whole), before the bomb runs. The bomb is what the
//! missing check costs on the wire: recursion 60 000 deep, and a stack overflow is a `SIGSEGV`
//! that takes the whole process with it.

use netget::llm::actions::protocol_trait::{ActionResult, Server};
use netget::server::ldap::{
    decode_ldap_message, encode_ber_integer, encode_ber_length, parse_search_request,
    MAX_FILTER_DEPTH,
};
use netget::server::LdapProtocol;
use serde_json::json;

fn executed(action: serde_json::Value) -> Vec<u8> {
    match LdapProtocol::new().execute_action(action.clone()) {
        Ok(ActionResult::Output(bytes)) => bytes,
        other => panic!("{action} produced {other:?}"),
    }
}

#[test]
fn integers_are_minimal_two_complement() {
    for (value, want) in [
        (0, vec![0x02, 0x01, 0x00]),
        (127, vec![0x02, 0x01, 0x7F]),
        (128, vec![0x02, 0x02, 0x00, 0x80]),
        (200, vec![0x02, 0x02, 0x00, 0xC8]),
        (256, vec![0x02, 0x02, 0x01, 0x00]),
        (70_000, vec![0x02, 0x03, 0x01, 0x11, 0x70]),
        (i32::MAX, vec![0x02, 0x04, 0x7F, 0xFF, 0xFF, 0xFF]),
        (-1, vec![0x02, 0x01, 0xFF]),
        (-129, vec![0x02, 0x02, 0xFF, 0x7F]),
    ] {
        assert_eq!(encode_ber_integer(value), want, "INTEGER {value}");
    }
}

#[test]
fn lengths_use_every_octet_they_need() {
    assert_eq!(encode_ber_length(127), vec![0x7F]);
    assert_eq!(encode_ber_length(128), vec![0x81, 0x80]);
    assert_eq!(encode_ber_length(65_535), vec![0x82, 0xFF, 0xFF]);
    assert_eq!(encode_ber_length(65_536), vec![0x83, 0x01, 0x00, 0x00]);
    assert_eq!(
        encode_ber_length(16 * 1024 * 1024),
        vec![0x84, 0x01, 0x00, 0x00, 0x00],
        "16 MiB needs four length octets; three dropped its top byte"
    );
}

#[test]
fn the_model_answer_carries_a_minimal_message_id_the_decoder_reads_back() {
    for id in [1u32, 127, 128, 200, 70_000] {
        let bytes = executed(json!({
            "type": "ldap_delete_response",
            "message_id": id,
            "result_code": 0
        }));
        let want = encode_ber_integer(id as i32);
        assert!(bytes[1] < 0x80, "a short message has a short-form length");
        let at = 2;
        assert_eq!(
            &bytes[at..at + want.len()],
            &want[..],
            "messageID {id} on the wire: {bytes:02x?}"
        );
        let (decoded, tag, _) = decode_ldap_message(&bytes).expect("decodes");
        assert_eq!((decoded as u32, tag), (id, 0x6B));
    }
}

#[test]
fn a_result_code_past_127_is_not_negative() {
    let bytes = executed(json!({
        "type": "ldap_add_response",
        "message_id": 9,
        "result_code": 200
    }));
    let (_, _, op) = decode_ldap_message(&bytes).expect("decodes");
    assert_eq!(
        &op[..4],
        &[0x0A, 0x02, 0x00, 0xC8],
        "resultCode 200 as a minimal ENUMERATED: {bytes:02x?}"
    );
}

fn ber_len(n: usize) -> Vec<u8> {
    if n < 0x80 {
        vec![n as u8]
    } else {
        encode_ber_length(n)
    }
}

/// A SearchRequest's content octets around `filter`.
fn search(filter: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    for part in [
        &[0x04, 0x00][..],   // baseObject ""
        &[0x0A, 0x01, 0x02], // scope sub
        &[0x0A, 0x01, 0x00], // derefAliases
        &[0x02, 0x01, 0x00], // sizeLimit
        &[0x02, 0x01, 0x00], // timeLimit
        &[0x01, 0x01, 0x00], // typesOnly
    ] {
        body.extend_from_slice(part);
    }
    body.extend_from_slice(filter);
    body.extend_from_slice(&[0x30, 0x00]);
    body
}

/// `levels` nested `&` filters around `(uid=a)`.
fn nested(levels: usize) -> Vec<u8> {
    let mut filter = vec![0xA3, 0x08, 0x04, 0x03, b'u', b'i', b'd', 0x04, 0x01, b'a'];
    // Built inside out; each level prepends its header.
    let mut headers = Vec::with_capacity(levels);
    let mut size = filter.len();
    for _ in 0..levels {
        let mut header = vec![0xA0];
        header.extend(ber_len(size));
        size += header.len();
        headers.push(header);
    }
    let mut out = Vec::with_capacity(size);
    for header in headers.iter().rev() {
        out.extend_from_slice(header);
    }
    out.append(&mut filter);
    out
}

#[test]
fn a_filter_is_rendered_to_the_depth_bound_and_no_deeper() {
    // Every level inside the bound is rendered, and the comparison at the bottom with it.
    let inside = parse_search_request(&search(&nested(MAX_FILTER_DEPTH - 1)))
        .expect("parses")
        .filter;
    assert!(
        inside.contains("(uid=a)") && !inside.contains("(...)"),
        "{} levels must render whole: {inside}",
        MAX_FILTER_DEPTH - 1
    );

    // One level more and the bottom is elided rather than recursed into.
    let at_bound = parse_search_request(&search(&nested(MAX_FILTER_DEPTH)))
        .expect("parses")
        .filter;
    assert!(
        at_bound.contains("(...)") && !at_bound.contains("(uid=a)"),
        "{} levels must stop at the bound: {at_bound}",
        MAX_FILTER_DEPTH
    );
    assert_eq!(at_bound.matches("(&").count(), MAX_FILTER_DEPTH);

    // A depth bomb inside MAX_LDAP_MESSAGE: answered in bounded time and stack.
    let bomb = search(&nested(60_000));
    assert!(bomb.len() < netget::server::ldap::MAX_LDAP_MESSAGE);
    let started = std::time::Instant::now();
    let rendered = parse_search_request(&bomb).expect("parses").filter;
    assert_eq!(rendered.matches("(&").count(), MAX_FILTER_DEPTH);
    assert!(
        started.elapsed() < std::time::Duration::from_secs(5),
        "rendering a 60 000-level filter took {:?}",
        started.elapsed()
    );
}

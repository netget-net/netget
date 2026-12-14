//! `netget::server::ldap` — LDAPMessage framing, the envelope, and every request decoder the
//! session dispatches to: Bind, Search, Add, Modify and Delete. The name is historical: the
//! SearchRequest's filter renderer is the only recursive code in any LDAP request, and it is
//! what the target was written for.
//!
//! A search needs no bind, so a filter reaches `render_filter` from the first message of an
//! unauthenticated connection. The filter grammar is recursive (`&`, `|`, `!` each hold
//! filters) and `render_filter` recurses once per level, so the whole defence is its
//! `MAX_FILTER_DEPTH` check. The corpus carries `depth_bomb` — a 60,000-deep `(&(&(&…` inside a
//! real SearchRequest, well past the limit — and `at_depth_limit`, exactly 32 deep.
//!
//! The other four decoders do not recurse, but they walk attacker-chosen lengths
//! (`AttributeList`, `SET OF value`, a modify's `changes`), and each is reached before any
//! authentication: a bind is the first message of a session, and add, modify and delete are
//! parsed before the model is asked whether the peer may make them.
//!
//! The path is the server's own: `ldap_message_len` frames the stream (it is what refuses a
//! message over `MAX_LDAP_MESSAGE`), `decode_ldap_message` splits the envelope, and the
//! protocolOp's tag picks the decoder exactly as `LdapSession::handle_message` does. A framer
//! that reports a length past the buffer is an assertion here rather than a slice panic in the
//! session.

#![no_main]

use libfuzzer_sys::fuzz_target;
use netget::server::ldap::{
    decode_ldap_message, ldap_message_len, parse_add_request, parse_bind_request,
    parse_delete_request, parse_modify_request, parse_search_request,
};

const OP_BIND_REQUEST: u8 = 0x60;
const OP_SEARCH_REQUEST: u8 = 0x63;
const OP_MODIFY_REQUEST: u8 = 0x66;
const OP_ADD_REQUEST: u8 = 0x68;
const OP_DELETE_REQUEST: u8 = 0x4A;

fn search(op_value: &[u8]) {
    if let Ok(fields) = parse_search_request(op_value) {
        // The rendered filter is bounded by the input: a renderer that manufactured text out of
        // nothing would be a different bug, but it is the one this catches.
        assert!(fields.filter.len() <= 16 + op_value.len() * 16);
        // Deterministic: the same bytes render the same filter.
        assert_eq!(parse_search_request(op_value).ok(), Some(fields));
    }
}

/// Every decoder on the same content octets: deterministic, and never more output than input
/// can account for (each value the decoders produce is a slice of the input, lossily decoded).
fn every_request(tag: u8, op_value: &[u8]) {
    match tag {
        OP_BIND_REQUEST => {
            if let Ok(fields) = parse_bind_request(op_value) {
                assert!(fields.dn.len() <= op_value.len() * 3);
                assert_eq!(parse_bind_request(op_value).ok(), Some(fields));
            }
        }
        OP_SEARCH_REQUEST => search(op_value),
        OP_ADD_REQUEST => {
            if let Ok(fields) = parse_add_request(op_value) {
                assert!(fields.attributes.len() <= op_value.len());
                assert_eq!(parse_add_request(op_value).ok(), Some(fields));
            }
        }
        OP_MODIFY_REQUEST => {
            if let Ok(fields) = parse_modify_request(op_value) {
                // Each change is at least a two-byte SEQUENCE header.
                assert!(fields.changes.len() <= op_value.len() / 2);
                assert_eq!(parse_modify_request(op_value).ok(), Some(fields));
            }
        }
        OP_DELETE_REQUEST => {
            assert!(parse_delete_request(op_value).len() <= op_value.len() * 3);
        }
        _ => {}
    }
}

fuzz_target!(|data: &[u8]| {
    let mut rest = data;
    for _ in 0..16 {
        match ldap_message_len(rest) {
            Ok(Some(len)) => {
                assert!(
                    len > 0 && len <= rest.len(),
                    "ldap_message_len returned {len} for {} buffered bytes",
                    rest.len()
                );
                if let Ok((_id, tag, op_value)) = decode_ldap_message(&rest[..len]) {
                    every_request(tag, op_value);
                }
                rest = &rest[len..];
            }
            Ok(None) | Err(_) => break,
        }
    }

    // And each decoder on its own, so its walk is reachable without a well-formed envelope
    // around it: the first byte picks the decoder.
    if let Some((&selector, body)) = data.split_first() {
        let tag = [
            OP_BIND_REQUEST,
            OP_SEARCH_REQUEST,
            OP_ADD_REQUEST,
            OP_MODIFY_REQUEST,
            OP_DELETE_REQUEST,
        ][usize::from(selector) % 5];
        every_request(tag, body);
    }
    search(data);
});

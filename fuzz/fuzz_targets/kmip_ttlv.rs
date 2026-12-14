//! `netget::server::kmip::ttlv` — KMIP's Tag-Type-Length-Value codec, which both the KMIP
//! server (on the first bytes of a TLS connection, before any credential is checked) and the
//! KMIP client (on every response) decode a peer's message with. A Structure costs the peer
//! eight bytes a level and the decoder recurses once per level, so `MAX_DEPTH` is what stands
//! between one 256 KiB message and a stack overflow.
//!
//! Asserted:
//!
//! 1. `decode` never panics and never recurses past `MAX_DEPTH`; it is deterministic.
//! 2. What it accepts, `message_length` accepted on the first eight bytes, with the length the
//!    rest of the input has: the read loop sizes its buffer from that header alone.
//! 3. **What it accepts is no deeper than `MAX_DEPTH`** (walked iteratively here), and
//!    re-encoding is a fixed point: `decode(encode(m)) == m`.
//! 4. The server's request reading — `Version::from_item` on the header, and
//!    `wire::describe_attributes` on every batch item's payload, which walks both the KMIP 1.x
//!    and 2.x attribute forms — survives anything the codec accepted.
//!
//! The `depth_bomb` seed is 30 000 levels inside the size bound: removing `MAX_DEPTH` turns
//! it into a stack overflow.

#![no_main]

use libfuzzer_sys::fuzz_target;
use netget::server::kmip::ttlv::{self, Item, HEADER_BYTES, MAX_DEPTH};
use netget::server::kmip::wire::{self, tag, Version};

fn depth(item: &Item) -> usize {
    let mut deepest = 0;
    let mut stack = vec![(item, 1usize)];
    while let Some((it, d)) = stack.pop() {
        deepest = deepest.max(d);
        for child in it.items() {
            stack.push((child, d + 1));
        }
    }
    deepest
}

fuzz_target!(|data: &[u8]| {
    let decoded = ttlv::decode(data);
    assert_eq!(decoded, ttlv::decode(data), "decode is deterministic");
    let Ok(message) = decoded else {
        return;
    };
    let header: [u8; HEADER_BYTES] = data[..HEADER_BYTES].try_into().unwrap();
    assert_eq!(
        ttlv::message_length(&header),
        Ok(data.len() - HEADER_BYTES),
        "the header the read loop trusts agrees with the decode"
    );
    assert!(depth(&message) <= MAX_DEPTH);
    let again = ttlv::encode(&message);
    assert_eq!(
        ttlv::decode(&again).as_ref(),
        Ok(&message),
        "encode is a fixed point"
    );
    if let Some(header) = message.child(tag::REQUEST_HEADER) {
        let _ = header
            .child(tag::PROTOCOL_VERSION)
            .and_then(Version::from_item);
    }
    for batch in message.children(tag::BATCH_ITEM) {
        if let Some(payload) = batch.child(tag::REQUEST_PAYLOAD) {
            let _ = wire::describe_attributes(payload);
        }
    }
});

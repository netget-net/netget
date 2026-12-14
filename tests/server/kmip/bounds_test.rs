//! The TTLV codec's two bounds from both sides, in the codec and from the wire, and the
//! server's refusals: everything Rust answers without the handler, and what a model failure
//! looks like to the client. No peer: a raw TLS client sends TTLV built here.
use super::fixture::*;
use crate::helpers::pki::*;
use netget::server::kmip::ttlv::{self, Item, TtlvError, Value, MAX_DEPTH, MAX_MESSAGE_BYTES};
use netget::server::kmip::wire::{op, reason, status, tag, Version};
use serde_json::json;

/// `levels` Structures, each holding the next; the innermost is empty.
fn nested(levels: usize) -> Item {
    let mut item = Item::structure(tag::ATTRIBUTES, vec![]);
    for _ in 1..levels {
        item = Item::structure(tag::ATTRIBUTES, vec![item]);
    }
    item
}

/// A Query request whose payload carries a Structure nested so that the whole message is
/// exactly `depth` deep (message, batch item, payload, then the nesting).
fn query_at_depth(depth: usize) -> Item {
    request(
        V1_4,
        vec![(
            op::QUERY,
            vec![Item::enumeration(tag::QUERY_FUNCTION, 1), nested(depth - 3)],
        )],
    )
}

#[test]
fn depth_bound_in_the_codec() {
    let at = ttlv::encode(&nested(MAX_DEPTH));
    assert!(ttlv::decode(&at).is_ok(), "MAX_DEPTH itself decodes");
    let over = ttlv::encode(&nested(MAX_DEPTH + 1));
    assert_eq!(ttlv::decode(&over), Err(TtlvError::TooDeep));
}

#[test]
fn a_nesting_bomb_is_refused_quickly_and_costs_no_stack() {
    // 30 000 levels in 240 000 bytes: inside the size bound, so only the depth bound stands
    // between it and the stack.
    let bytes = nesting_bomb(30_000);
    assert!(bytes.len() - 8 <= MAX_MESSAGE_BYTES);
    let started = std::time::Instant::now();
    assert_eq!(ttlv::decode(&bytes), Err(TtlvError::TooDeep));
    assert!(started.elapsed() < std::time::Duration::from_millis(100));
}

#[test]
fn size_bound_in_the_codec() {
    let header = |length: u32| {
        let mut h = [0x42, 0x00, 0x78, 0x01, 0, 0, 0, 0];
        h[4..].copy_from_slice(&length.to_be_bytes());
        h
    };
    assert_eq!(
        ttlv::message_length(&header(MAX_MESSAGE_BYTES as u32)),
        Ok(MAX_MESSAGE_BYTES)
    );
    assert_eq!(
        ttlv::message_length(&header(MAX_MESSAGE_BYTES as u32 + 1)),
        Err(TtlvError::TooLarge(MAX_MESSAGE_BYTES as u64 + 1))
    );
    assert_eq!(
        ttlv::message_length(&header(u32::MAX)),
        Err(TtlvError::TooLarge(u64::from(u32::MAX)))
    );
    // An item that declares more than its parent holds is refused before its padding is added.
    let mut lie = ttlv::encode(&Item::structure(
        tag::REQUEST_MESSAGE,
        vec![Item::text(tag::VENDOR_IDENTIFICATION, "x")],
    ));
    lie[12..16].copy_from_slice(&u32::MAX.to_be_bytes());
    assert_eq!(ttlv::decode(&lie), Err(TtlvError::Truncated));
    lie[12..16].copy_from_slice(&9u32.to_be_bytes());
    assert_eq!(ttlv::decode(&lie), Err(TtlvError::Truncated));
    lie[12..16].copy_from_slice(&8u32.to_be_bytes());
    assert!(ttlv::decode(&lie).is_ok(), "eight bytes fit");
}

#[test]
fn every_type_round_trips_and_fixed_lengths_are_enforced() {
    let message = Item::structure(
        tag::REQUEST_MESSAGE,
        vec![
            Item::new(tag::BATCH_COUNT, Value::Integer(-7)),
            Item::new(tag::LOCATED_ITEMS, Value::LongInteger(1 << 40)),
            Item::new(tag::KEY_MATERIAL, Value::BigInteger(vec![1; 16])),
            Item::new(tag::OPERATION, Value::Enumeration(0x1e)),
            Item::new(tag::STATE, Value::Boolean(true)),
            Item::text(tag::NAME_VALUE, "naïve"),
            Item::bytes(tag::KEY_MATERIAL, vec![0xab; 13]),
            Item::new(tag::TIME_STAMP, Value::DateTime(1_700_000_000)),
            Item::new(tag::MAXIMUM_ITEMS, Value::Interval(60)),
            Item::new(tag::TIME_STAMP, Value::DateTimeExtended(-1)),
        ],
    );
    let bytes = ttlv::encode(&message);
    assert_eq!(bytes.len() % 8, 0);
    assert_eq!(ttlv::decode(&bytes), Ok(message));
    // An Integer that claims eight bytes.
    let mut bad = ttlv::encode(&Item::structure(
        tag::REQUEST_MESSAGE,
        vec![Item::integer(tag::BATCH_COUNT, 1)],
    ));
    bad[15] = 8;
    assert!(matches!(
        ttlv::decode(&bad),
        Err(TtlvError::BadLength { .. })
    ));
}

#[tokio::test(flavor = "multi_thread")]
async fn depth_bound_from_the_wire_both_sides() {
    let state = state();
    let f = kmip_server(&state, "", policy(), json!({})).await;
    let mut raw = Raw::connect(&f).await;
    let r = raw.call(&query_at_depth(MAX_DEPTH)).await;
    assert_eq!(result(&r, 0).0, status::SUCCESS, "MAX_DEPTH is served");
    let r = raw.call(&query_at_depth(MAX_DEPTH + 1)).await;
    let (st, why, text, _) = result(&r, 0);
    assert_eq!(
        (st, why),
        (status::OPERATION_FAILED, Some(reason::INVALID_MESSAGE))
    );
    assert!(text.contains("nested deeper than 16"), "{text}");
    // The bomb: refused, and the connection still serves the next request.
    raw.send_bytes(&nesting_bomb(25_000)).await;
    let (_, why, _, _) = result(&raw.read().await.unwrap(), 0);
    assert_eq!(why, Some(reason::INVALID_MESSAGE));
    let r = raw.call(&query_at_depth(4)).await;
    assert_eq!(result(&r, 0).0, status::SUCCESS);
    state.remove_server(f.sid).await;
}

/// A Query whose payload is padded with a Byte String so the message declares `length`.
fn query_of_length(length: usize) -> Vec<u8> {
    let bare = ttlv::encode(&request(V1_4, vec![(op::QUERY, vec![])]));
    // The pad item's header is eight bytes; its value fills the rest exactly.
    let pad = length - (bare.len() - 8) - 8;
    let message = request(
        V1_4,
        vec![(
            op::QUERY,
            vec![Item::bytes(tag::KEY_MATERIAL, vec![0; pad])],
        )],
    );
    let bytes = ttlv::encode(&message);
    assert_eq!(bytes.len() - 8, length);
    bytes
}

#[tokio::test(flavor = "multi_thread")]
async fn size_bound_from_the_wire_both_sides() {
    let state = state();
    let f = kmip_server(&state, "", policy(), json!({})).await;
    let mut raw = Raw::connect(&f).await;
    let r = raw.call_bytes(&query_of_length(MAX_MESSAGE_BYTES)).await;
    assert_eq!(
        result(&r, 0).0,
        status::SUCCESS,
        "the bound itself is served"
    );
    // One step over (lengths are whole eight-byte units): refused from the header alone,
    // before any of the body is sent, and the connection is closed.
    let over = query_of_length(MAX_MESSAGE_BYTES + 8);
    raw.send_bytes(&over[..8]).await;
    let r = raw.read().await.expect("a refusal before the body");
    let (st, why, text, _) = result(&r, 0);
    assert_eq!(
        (st, why),
        (status::OPERATION_FAILED, Some(reason::INVALID_MESSAGE))
    );
    assert!(text.contains("over the 262144-byte limit"), "{text}");
    assert!(raw.read().await.is_none(), "the connection is closed");
    state.remove_server(f.sid).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn what_rust_refuses_without_the_handler() {
    let state = state();
    let f = kmip_server(&state, "", policy(), json!({})).await;
    let mut raw = Raw::connect(&f).await;
    let activate = Item::text(tag::UNIQUE_IDENTIFIER, "uid-a");
    let r = raw
        .call(&request(
            V1_4,
            vec![
                (0x12, vec![activate]),
                (op::CREATE, vec![Item::enumeration(tag::OBJECT_TYPE, 0x04)]),
                (op::GET, vec![]),
                (
                    op::GET,
                    vec![
                        Item::text(tag::UNIQUE_IDENTIFIER, "uid-a"),
                        Item::enumeration(tag::KEY_FORMAT_TYPE, 0x07),
                    ],
                ),
            ],
        ))
        .await;
    assert_eq!(result(&r, 0).1, Some(reason::OPERATION_NOT_SUPPORTED));
    assert!(result(&r, 0).2.contains("activate"), "{:?}", result(&r, 0));
    assert_eq!(
        result(&r, 1).1,
        Some(reason::INVALID_FIELD),
        "a private key"
    );
    assert_eq!(
        result(&r, 2).1,
        Some(reason::INVALID_FIELD),
        "no identifier"
    );
    assert_eq!(result(&r, 3).1, Some(reason::KEY_FORMAT_TYPE_NOT_SUPPORTED));

    let unknown = Version { major: 3, minor: 0 };
    let r = raw.call(&request(unknown, vec![(op::QUERY, vec![])])).await;
    assert_eq!(result(&r, 0).1, Some(reason::INVALID_MESSAGE));
    // Discover Versions answers whatever version it was asked in.
    let r = raw
        .call(&request(
            unknown,
            vec![(
                op::DISCOVER_VERSIONS,
                vec![V2_0.item(), Version { major: 9, minor: 9 }.item()],
            )],
        ))
        .await;
    let (st, _, _, payload) = result(&r, 0);
    assert_eq!(st, status::SUCCESS);
    let versions: Vec<_> = payload
        .children(tag::PROTOCOL_VERSION)
        .filter_map(Version::from_item)
        .collect();
    assert_eq!(versions, vec![V2_0]);

    let mut wrong_count = request(V1_4, vec![(op::QUERY, vec![])]);
    if let Value::Structure(items) = &mut wrong_count.value {
        items[0] = Item::structure(
            tag::REQUEST_HEADER,
            vec![V1_4.item(), Item::integer(tag::BATCH_COUNT, 2)],
        );
    }
    let r = raw.call(&wrong_count).await;
    assert_eq!(result(&r, 0).1, Some(reason::INVALID_MESSAGE));

    // ID Placeholder: a Get without an identifier after a Create gets the created key.
    let r = raw
        .call(&request(
            V2_0,
            vec![
                (
                    op::CREATE,
                    vec![
                        Item::enumeration(tag::OBJECT_TYPE, 0x02),
                        Item::structure(
                            tag::ATTRIBUTES,
                            vec![netget::server::kmip::wire::name_item("placeholder")],
                        ),
                    ],
                ),
                (op::GET, vec![]),
            ],
        ))
        .await;
    let (st, _, _, payload) = result(&r, 1);
    assert_eq!(st, status::SUCCESS, "{r:?}");
    assert_eq!(
        payload
            .child(tag::UNIQUE_IDENTIFIER)
            .and_then(Item::as_text),
        Some("uid-placeholder")
    );
    state.remove_server(f.sid).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unreachable_model_or_a_silent_handler_never_answers_success() {
    // No handler and a model that refuses connections.
    let state = state();
    let f = kmip_server(&state, "Create keys", vec![], json!({})).await;
    let mut raw = Raw::connect(&f).await;
    let r = raw
        .call(&request(
            V1_4,
            vec![(op::GET, vec![Item::text(tag::UNIQUE_IDENTIFIER, "uid-a")])],
        ))
        .await;
    let (st, why, text, payload) = result(&r, 0);
    assert_eq!(
        (st, why),
        (status::OPERATION_FAILED, Some(reason::GENERAL_FAILURE))
    );
    assert_eq!(text, "request could not be processed");
    assert!(payload.items().is_empty());
    state.remove_server(f.sid).await;

    // A static handler with no action: the handler said nothing, so nothing is issued.
    let state = crate::helpers::pki::state();
    let silent = vec![json!({"event_pattern": "*", "handler": {"type": "static", "actions": []}})];
    let f = kmip_server(&state, "", silent, json!({})).await;
    let mut raw = Raw::connect(&f).await;
    let r = raw
        .call(&request(
            V1_4,
            vec![(
                op::DESTROY,
                vec![Item::text(tag::UNIQUE_IDENTIFIER, "uid-a")],
            )],
        ))
        .await;
    let (st, why, text, _) = result(&r, 0);
    assert_eq!(
        (st, why),
        (status::OPERATION_FAILED, Some(reason::GENERAL_FAILURE))
    );
    assert_eq!(text, "the key server could not decide this request");
    state.remove_server(f.sid).await;
}

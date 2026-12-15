//! The legacy OP_QUERY handshake and OP_MSG `moreToCome`, from a raw socket.
//!
//! A driver with no server API declared opens every connection with `isMaster` over OP_QUERY
//! (2004) and expects an OP_REPLY (1). The server used to close the connection on any opcode but
//! OP_MSG, so pymongo, the Node driver and every other default-configured driver failed to
//! connect. An unacknowledged write (`w: 0`) sets OP_MSG's `moreToCome` bit, which is a
//! *required* flag: the server used to refuse it and close; now it handles the write and writes
//! nothing back. These tests pin both from the bytes, with no model: `hello` and the handshake
//! are answered in Rust, and a `*` static handler answers every other command with an empty
//! cursor.
//!
//! Verified by removal: without the OP_QUERY branch the first two tests read EOF; with the
//! `reply_wanted` gate removed the third reads the `find` reply where the `hello` reply belongs.

use std::time::Duration;

use netget::cli::management::ServerForm;
use netget::state::app_state::AppState;
use netget::state::ServerId;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

async fn start_server() -> (AppState, u16) {
    let state = AppState::new_with_options(false, "http://127.0.0.1:1".to_string());
    state
        .set_llm_client(netget::llm::OllamaClient::new(
            "http://127.0.0.1:1".to_string(),
        ))
        .await;
    let (tx, _rx) = mpsc::unbounded_channel();
    let id: ServerId = ServerForm {
        protocol: "mongodb".to_string(),
        port: Some(0),
        instruction: Some(String::new()),
        event_handlers: Some(vec![serde_json::json!({
            "event_pattern": "*",
            "handler": {
                "type": "static",
                "actions": [ { "type": "find_response", "documents": [] } ]
            }
        })]),
        ..Default::default()
    }
    .create(&state, tx)
    .await
    .expect("create mongodb server");
    for _ in 0..200 {
        if let Some(addr) = state.get_server(id).await.and_then(|s| s.local_addr) {
            return (state, addr.port());
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    panic!("MongoDB server never bound a port");
}

fn header(len: usize, request_id: i32, op_code: i32) -> Vec<u8> {
    let mut out = (len as i32).to_le_bytes().to_vec();
    out.extend_from_slice(&request_id.to_le_bytes());
    out.extend_from_slice(&0i32.to_le_bytes());
    out.extend_from_slice(&op_code.to_le_bytes());
    out
}

fn bson(doc: bson::Document) -> Vec<u8> {
    let mut out = Vec::new();
    doc.to_writer(&mut out).unwrap();
    out
}

/// OP_QUERY: flags · fullCollectionName · numberToSkip · numberToReturn · query.
fn op_query(request_id: i32, collection: &str, query: bson::Document) -> Vec<u8> {
    let mut body = 0i32.to_le_bytes().to_vec();
    body.extend_from_slice(collection.as_bytes());
    body.push(0);
    body.extend_from_slice(&0i32.to_le_bytes());
    body.extend_from_slice(&(-1i32).to_le_bytes());
    body.extend(bson(query));
    let mut msg = header(16 + body.len(), request_id, 2004);
    msg.extend(body);
    msg
}

fn op_msg(request_id: i32, flags: u32, doc: bson::Document) -> Vec<u8> {
    let body = bson(doc);
    let mut msg = header(16 + 4 + 1 + body.len(), request_id, 2013);
    msg.extend_from_slice(&flags.to_le_bytes());
    msg.push(0);
    msg.extend(body);
    msg
}

/// Read one reply: (responseTo, opCode, OP_REPLY responseFlags or OP_MSG flagBits, document).
async fn read_reply(stream: &mut TcpStream) -> (i32, i32, i32, bson::Document) {
    let mut head = [0u8; 16];
    tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut head))
        .await
        .expect("a reply within 10s")
        .expect("read reply header (EOF means the connection was closed)");
    let len = i32::from_le_bytes(head[0..4].try_into().unwrap()) as usize;
    let response_to = i32::from_le_bytes(head[8..12].try_into().unwrap());
    let op_code = i32::from_le_bytes(head[12..16].try_into().unwrap());
    let mut body = vec![0u8; len - 16];
    tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut body))
        .await
        .expect("reply body within 10s")
        .expect("read reply body");
    let flags = i32::from_le_bytes(body[0..4].try_into().unwrap());
    let doc = match op_code {
        1 => {
            assert_eq!(
                i32::from_le_bytes(body[16..20].try_into().unwrap()),
                1,
                "an OP_REPLY to a command returns exactly one document"
            );
            bson::Document::from_reader(&body[20..]).expect("OP_REPLY document")
        }
        2013 => {
            assert_eq!(body[4], 0, "kind-0 section");
            bson::Document::from_reader(&body[5..]).expect("OP_MSG document")
        }
        other => panic!("unexpected reply opCode {other}"),
    };
    (response_to, op_code, flags, doc)
}

#[tokio::test]
async fn the_legacy_is_master_handshake_is_answered_with_an_op_reply_and_the_session_continues() {
    let (_state, port) = start_server().await;
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();

    // pymongo's shape: wrapped in $query with a read preference.
    s.write_all(&op_query(
        7,
        "admin.$cmd",
        bson::doc! {"$query": {"isMaster": 1, "helloOk": true}, "$readPreference": {"mode": "primaryPreferred"}},
    ))
    .await
    .unwrap();
    let (to, op, flags, doc) = read_reply(&mut s).await;
    assert_eq!(
        (to, op, flags),
        (7, 1, 0),
        "an OP_REPLY to request 7: {doc:?}"
    );
    assert_eq!(doc.get_i32("ok").ok(), Some(1), "{doc:?}");
    assert_eq!(doc.get_i32("maxWireVersion").ok(), Some(17), "{doc:?}");
    assert_eq!(doc.get_bool("helloOk").ok(), Some(true), "{doc:?}");

    // The Node driver's shape: unwrapped `hello`. Then OP_MSG on the same connection.
    s.write_all(&op_query(8, "admin.$cmd", bson::doc! {"hello": 1}))
        .await
        .unwrap();
    let (to, op, _, _) = read_reply(&mut s).await;
    assert_eq!((to, op), (8, 1));
    s.write_all(&op_msg(9, 0, bson::doc! {"find": "c", "$db": "test"}))
        .await
        .unwrap();
    let (to, op, _, doc) = read_reply(&mut s).await;
    assert_eq!((to, op), (9, 2013), "{doc:?}");
    assert_eq!(doc.get_i32("ok").ok(), Some(1), "{doc:?}");
}

#[tokio::test]
async fn any_other_op_query_is_refused_as_mongodb_refuses_it_and_the_connection_stays_open() {
    let (_state, port) = start_server().await;
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();

    s.write_all(&op_query(
        11,
        "test.$cmd",
        bson::doc! {"find": "c", "filter": {}},
    ))
    .await
    .unwrap();
    let (to, op, flags, doc) = read_reply(&mut s).await;
    assert_eq!(
        (to, op, flags),
        (11, 1, 2),
        "QueryFailure set on an OP_REPLY: {doc:?}"
    );
    assert_eq!(doc.get_i32("code").ok(), Some(352), "{doc:?}");
    assert_eq!(doc.get_i32("ok").ok(), Some(0), "{doc:?}");
    assert!(
        doc.get_str("$err")
            .is_ok_and(|e| e.contains("Unsupported OP_QUERY command: find")),
        "{doc:?}"
    );

    s.write_all(&op_msg(12, 0, bson::doc! {"hello": 1, "$db": "admin"}))
        .await
        .unwrap();
    let (to, op, _, _) = read_reply(&mut s).await;
    assert_eq!(
        (to, op),
        (12, 2013),
        "the connection carries on after the refusal"
    );
}

#[tokio::test]
async fn a_more_to_come_request_is_handled_and_not_answered() {
    let (_state, port) = start_server().await;
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();

    // moreToCome (bit 1) on an unacknowledged insert, then a hello.
    s.write_all(&op_msg(
        21,
        2,
        bson::doc! {"insert": "logs", "documents": [{"e": 1}], "writeConcern": {"w": 0}, "$db": "test"},
    ))
    .await
    .unwrap();
    s.write_all(&op_msg(22, 0, bson::doc! {"hello": 1, "$db": "admin"}))
        .await
        .unwrap();
    let (to, _, _, doc) = read_reply(&mut s).await;
    assert_eq!(
        to, 22,
        "the first reply on the wire must answer the hello; a reply to the moreToCome insert \
         would be read by a driver as the answer to its next command: {doc:?}"
    );
    assert_eq!(
        doc.get_bool("isWritablePrimary").ok(),
        Some(true),
        "{doc:?}"
    );

    // An unknown required flag bit is still refused by closing.
    s.write_all(&op_msg(23, 1 << 4, bson::doc! {"hello": 1, "$db": "admin"}))
        .await
        .unwrap();
    let mut rest = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), s.read_to_end(&mut rest))
        .await
        .expect("closed within 10s")
        .ok();
    assert!(
        rest.is_empty(),
        "an unknown required bit must not be answered: {rest:?}"
    );
}

//! `MAX_MESSAGE_SIZE` and `BODY_READ_TIMEOUT`, driven from the wire on both sides.
//!
//! `messageLength` is the one size a MongoDB peer declares, and the server allocates the body
//! from it. Three assertions:
//!
//! 1. **The bound itself is served**: an OP_MSG of exactly `MAX_MESSAGE_SIZE` bytes is read,
//!    decoded and answered (`ok: 1`).
//! 2. **`bound + 1` is refused from its header**: sixteen bytes declaring one byte more close
//!    the connection with nothing written, long before `BODY_READ_TIMEOUT` — the body is never
//!    allocated or waited for. A length below sixteen is refused the same way.
//! 3. **A stalled body is cut off at `BODY_READ_TIMEOUT`**: a header and part of its body,
//!    then silence, is closed near 30 s, not held for the life of the process.
//!
//! Verified by removal: without the range check, case 2 waits out the body deadline and fails
//! its 10 s window; without the body deadline, case 3 is still open at its 60 s window.
//! No model: `hello` is answered in Rust and a `*` static handler answers everything else.

use std::time::Duration;

use netget::cli::management::ServerForm;
use netget::server::mongodb::MAX_MESSAGE_SIZE;
use netget::state::app_state::AppState;
use netget::state::ServerId;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

/// `src/server/mongodb/mod.rs::BODY_READ_TIMEOUT`.
const BODY_READ_TIMEOUT: Duration = Duration::from_secs(30);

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

fn header(len: i32, request_id: i32) -> Vec<u8> {
    let mut out = len.to_le_bytes().to_vec();
    out.extend_from_slice(&request_id.to_le_bytes());
    out.extend_from_slice(&0i32.to_le_bytes());
    out.extend_from_slice(&2013i32.to_le_bytes());
    out
}

/// An OP_MSG `find` of exactly `total` bytes, padded with a string in a field the event does not
/// carry — so what is measured is the wire bound, not the shared JSON budget an event must fit,
/// which refuses a 48 MB filter on its own terms.
fn find_of_size(total: usize, request_id: i32) -> Vec<u8> {
    let bare = |pad: usize| {
        let doc = bson::doc! {"find": "c", "filter": {}, "pad": "x".repeat(pad), "$db": "test"};
        let mut body = Vec::new();
        doc.to_writer(&mut body).unwrap();
        body
    };
    // 16 header + 4 flags + 1 section kind + the document.
    let overhead = 16 + 4 + 1 + bare(0).len();
    let body = bare(total - overhead);
    let mut msg = header(total as i32, request_id);
    msg.extend_from_slice(&0u32.to_le_bytes());
    msg.push(0);
    msg.extend(body);
    assert_eq!(msg.len(), total);
    msg
}

#[tokio::test]
async fn a_message_of_exactly_the_bound_is_answered() {
    let (_state, port) = start_server().await;
    let s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let (mut rd, mut wr) = s.into_split();
    let msg = find_of_size(MAX_MESSAGE_SIZE as usize, 31);
    let writer = tokio::spawn(async move { wr.write_all(&msg).await.map(|_| wr) });

    let mut head = [0u8; 16];
    tokio::time::timeout(Duration::from_secs(60), rd.read_exact(&mut head))
        .await
        .expect("a message of exactly MAX_MESSAGE_SIZE was not answered within 60s")
        .expect("the connection was closed: a message at the bound was refused");
    let len = i32::from_le_bytes(head[0..4].try_into().unwrap()) as usize;
    assert_eq!(i32::from_le_bytes(head[8..12].try_into().unwrap()), 31);
    let mut body = vec![0u8; len - 16];
    rd.read_exact(&mut body).await.unwrap();
    let doc = bson::Document::from_reader(&body[5..]).unwrap();
    assert_eq!(doc.get_i32("ok").ok(), Some(1), "{doc:?}");
    writer.await.unwrap().unwrap();
}

#[tokio::test]
async fn a_header_declaring_one_byte_over_the_bound_is_refused_without_reading_on() {
    for declared in [MAX_MESSAGE_SIZE + 1, 15, -1] {
        let (_state, port) = start_server().await;
        let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        s.write_all(&header(declared, 41)).await.unwrap();
        let started = std::time::Instant::now();
        let mut rest = Vec::new();
        tokio::time::timeout(Duration::from_secs(10), s.read_to_end(&mut rest))
            .await
            .unwrap_or_else(|_| {
                panic!(
                    "a header declaring {declared} bytes was not refused within 10s — the \
                     server is waiting for a body it should never have allocated"
                )
            })
            .ok();
        assert!(
            rest.is_empty(),
            "a refused length is closed with nothing written: {rest:?}"
        );
        assert!(started.elapsed() < BODY_READ_TIMEOUT / 3);
    }
}

#[tokio::test]
async fn a_body_that_stalls_is_cut_off_at_the_body_deadline() {
    let (_state, port) = start_server().await;
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    // A header declaring 1 000 bytes, and 100 of them.
    s.write_all(&header(1_000, 51)).await.unwrap();
    s.write_all(&[0u8; 100]).await.unwrap();
    let started = std::time::Instant::now();
    let mut rest = Vec::new();
    tokio::time::timeout(BODY_READ_TIMEOUT * 2, s.read_to_end(&mut rest))
        .await
        .expect("a stalled body was still holding the connection at twice BODY_READ_TIMEOUT")
        .ok();
    let elapsed = started.elapsed();
    assert!(
        rest.is_empty(),
        "nothing is written to a stalled peer: {rest:?}"
    );
    assert!(
        elapsed >= BODY_READ_TIMEOUT / 2,
        "closed after {elapsed:?}: that is not the body deadline"
    );
}

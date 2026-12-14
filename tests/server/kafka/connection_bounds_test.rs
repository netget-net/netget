//! The connection cap and the read deadlines on a running broker, driven from the wire.
//!
//! | bound | asserted |
//! |---|---|
//! | `MAX_CONNECTIONS` (256) | 256 silent peers are admitted and stay open; the 257th reads EOF at once; closing one admits another |
//! | `FIRST_REQUEST_READ_TIMEOUT` (30 s, `first_byte_timeout_secs`) | at the default: open at 25 s, closed by 40 s. Set to 2 s: open at 1 s, closed by 2 s + slack; a request stalled part-way is closed the same way |
//! | `IDLE_BETWEEN_REQUESTS_TIMEOUT` (600 s, `idle_timeout_secs`) | set to 2 s after an answered request: open at 1 s, closed by 2 s + slack, and the first-request bound (set long) is not what closed it |
//! | the deadline covers the read only | a Metadata request parked for a person for 3x the idle bound keeps its connection, and the answer arrives |
//!
//! Both deadlines' declared defaults are read from `get_startup_parameters()` and compared with
//! the numbers here: the defaults name the constants the code falls back to
//! (`startup_param_defaults_test` holds that), so moving a constant by one fails here.
//!
//! **How each was proved to fail without its bound**: replacing `accept_bounded` with a bare
//! `accept()` admits the 257th peer, which then reads nothing and the EOF assertion times out;
//! `MAX_CONNECTIONS` 255 refuses the 256th; removing the `timeout` around either read leaves the
//! silent peers open past their windows.

use std::time::{Duration, Instant};

use netget::llm::actions::protocol_trait::Protocol as _;
use netget::server::kafka::kafka_protocol::messages::{
    ApiKey, ApiVersionsRequest, MetadataRequest, MetadataResponse,
};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use super::support::{broker, frame, read_frame};

/// `src/server/kafka/mod.rs`'s numbers, duplicated on purpose.
const MAX_CONNECTIONS: usize = 256;
const FIRST_REQUEST_SECS: u64 = 30;
const IDLE_SECS: u64 = 600;

/// EOF within `window`, and how long it took; `None` if the connection was still open.
async fn time_to_eof(peer: &mut TcpStream, window: Duration) -> Option<Duration> {
    let started = Instant::now();
    let mut sink = Vec::new();
    match tokio::time::timeout(window, peer.read_to_end(&mut sink)).await {
        Ok(_) => Some(started.elapsed()),
        Err(_) => None,
    }
}

fn api_versions() -> Vec<u8> {
    frame(ApiKey::ApiVersions, 3, 1, &ApiVersionsRequest::default())
}

#[test]
fn the_declared_deadline_defaults_are_kafkas() {
    let params = netget::server::KafkaProtocol::new().get_startup_parameters();
    let default = |name: &str| {
        params
            .iter()
            .find(|p| p.name == name)
            .unwrap_or_else(|| panic!("{name} is not declared"))
            .default
            .clone()
    };
    assert_eq!(
        default("first_byte_timeout_secs"),
        Some(json!(FIRST_REQUEST_SECS))
    );
    assert_eq!(default("idle_timeout_secs"), Some(json!(IDLE_SECS)));
}

#[tokio::test]
async fn the_connection_past_256_is_closed_and_the_slot_comes_back() {
    let (state, id, port) = broker(vec![], json!({"first_byte_timeout_secs": 600})).await;
    let mut held = Vec::with_capacity(MAX_CONNECTIONS);
    for i in 0..MAX_CONNECTIONS {
        held.push(
            TcpStream::connect(("127.0.0.1", port))
                .await
                .unwrap_or_else(|e| panic!("connection {i} of the cap failed: {e}")),
        );
    }
    // A connect succeeds once the kernel queues it; wait until the accept loop has taken all
    // of them, so the next one races nothing.
    let admitted = tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            let n = state
                .get_server(id)
                .await
                .map(|s| s.connections.len())
                .unwrap_or(0);
            if n >= MAX_CONNECTIONS {
                break n;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the broker never admitted 256 connections");
    assert_eq!(admitted, MAX_CONNECTIONS);

    let mut over = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("the listener must still accept — a cap is not a closed socket");
    assert!(
        time_to_eof(&mut over, Duration::from_secs(20))
            .await
            .is_some(),
        "the 257th connection was neither refused nor closed"
    );

    // Every admitted peer is still open: a silent one would be read as EOF here if the cap were
    // lower than 256.
    for (i, peer) in held.iter_mut().enumerate() {
        let mut byte = [0u8; 1];
        assert!(
            tokio::time::timeout(Duration::from_millis(20), peer.read(&mut byte))
                .await
                .is_err(),
            "admitted connection {i} was closed"
        );
    }

    drop(held.pop());
    let mut back = false;
    for _ in 0..100 {
        let mut candidate = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        if time_to_eof(&mut candidate, Duration::from_millis(300))
            .await
            .is_none()
        {
            back = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(back, "closing an admitted connection never freed its slot");
    state.remove_server(id).await;
}

#[tokio::test]
async fn a_silent_peer_is_closed_at_the_default_30_second_first_request_bound() {
    let (state, id, port) = broker(vec![], json!({})).await;
    let mut peer = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    assert!(
        time_to_eof(&mut peer, Duration::from_secs(25))
            .await
            .is_none(),
        "closed before 25s; the default first-request bound is 30s"
    );
    assert!(
        time_to_eof(&mut peer, Duration::from_secs(15))
            .await
            .is_some(),
        "still open 40s after connecting with nothing sent; the default bound is 30s"
    );
    state.remove_server(id).await;
}

#[tokio::test]
async fn first_byte_timeout_secs_closes_a_silent_peer_and_a_stalled_request() {
    let (state, id, port) = broker(
        vec![],
        json!({"first_byte_timeout_secs": 2, "idle_timeout_secs": 600}),
    )
    .await;

    let mut silent = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    assert!(time_to_eof(&mut silent, Duration::from_secs(1))
        .await
        .is_none());
    let elapsed = time_to_eof(&mut silent, Duration::from_secs(20))
        .await
        .expect("a silent peer outlived first_byte_timeout_secs=2");
    assert!(elapsed < Duration::from_secs(5), "closed after {elapsed:?}");

    // A size prefix announcing 100 bytes, then 10 of them, then nothing.
    let mut stalled = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    stalled.write_all(&100i32.to_be_bytes()).await.unwrap();
    stalled.write_all(&[0u8; 10]).await.unwrap();
    let elapsed = time_to_eof(&mut stalled, Duration::from_secs(20))
        .await
        .expect("a request stalled part-way outlived first_byte_timeout_secs=2");
    assert!(
        elapsed >= Duration::from_millis(1500) && elapsed < Duration::from_secs(6),
        "closed after {elapsed:?}"
    );
    state.remove_server(id).await;
}

#[tokio::test]
async fn idle_timeout_secs_closes_a_peer_silent_after_its_answer() {
    let (state, id, port) = broker(
        vec![],
        json!({"first_byte_timeout_secs": 600, "idle_timeout_secs": 2}),
    )
    .await;
    let mut peer = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    peer.write_all(&api_versions()).await.unwrap();
    assert!(
        read_frame(&mut peer).await.is_some(),
        "ApiVersions was not answered"
    );
    let answered = Instant::now();
    assert!(time_to_eof(&mut peer, Duration::from_secs(1))
        .await
        .is_none());
    time_to_eof(&mut peer, Duration::from_secs(20))
        .await
        .expect("a peer silent after its answer outlived idle_timeout_secs=2");
    let elapsed = answered.elapsed();
    assert!(
        elapsed >= Duration::from_millis(1500) && elapsed < Duration::from_secs(6),
        "closed {elapsed:?} after the answer"
    );
    state.remove_server(id).await;
}

#[tokio::test]
async fn a_request_parked_for_a_person_keeps_its_connection_past_the_idle_bound() {
    let (state, id, port) = broker(
        vec![json!({"event_pattern": "kafka_metadata_request",
                    "handler": {"type": "manual", "timeout_secs": 600}})],
        json!({"first_byte_timeout_secs": 2, "idle_timeout_secs": 2}),
    )
    .await;
    let mut peer = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    peer.write_all(&frame(ApiKey::Metadata, 9, 5, &MetadataRequest::default()))
        .await
        .unwrap();

    let intercept = tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            if let Some(i) = state.list_intercepts().await.into_iter().next() {
                break i;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the Metadata request was never parked");
    // Three times both deadlines.
    tokio::time::sleep(Duration::from_secs(6)).await;
    state
        .resolve_intercept(
            intercept.id,
            vec![json!({"type": "metadata_response", "topics": [{"name": "parked"}]})],
        )
        .await
        .expect("the parked request was withdrawn: its connection was closed while it waited");
    let body = read_frame(&mut peer)
        .await
        .expect("the connection closed before the person's answer was written");
    let mut cursor = std::io::Cursor::new(body.as_slice());
    use netget::server::kafka::kafka_protocol::messages::ResponseHeader;
    use netget::server::kafka::kafka_protocol::protocol::Decodable;
    let header =
        ResponseHeader::decode(&mut cursor, ApiKey::Metadata.response_header_version(9)).unwrap();
    assert_eq!(header.correlation_id, 5);
    let response = MetadataResponse::decode(&mut cursor, 9).unwrap();
    assert_eq!(
        response.topics[0]
            .name
            .as_ref()
            .map(|n| n.to_string())
            .as_deref(),
        Some("parked")
    );
    state.remove_server(id).await;
}

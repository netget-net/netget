//! The raw UDP server's two bounds, both sides of each.
//!
//! - **The receive buffer** is 65,535 bytes, which no datagram can exceed: the largest UDP
//!   payload over IPv4 is 65,507 bytes. So there is no `bound + 1` to send; what is tested is
//!   that the largest datagram the network can carry arrives whole and is reported whole.
//! - **`MAX_TRACKED_DATAGRAMS`** rows: each datagram is a row in the server's state, and nothing
//!   in a non-interactive run ever removed one. At the bound every row is kept; one datagram
//!   past it, the oldest row goes and the total stays at the bound.
//!
//! No model: the endpoint is a dead port and a static rule answers every datagram.

use std::time::Duration;

use netget::cli::management::ServerForm;
use netget::server::udp::MAX_TRACKED_DATAGRAMS;
use netget::state::app_state::AppState;
use netget::state::ServerId;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

async fn start(state: &AppState, actions: serde_json::Value) -> (ServerId, u16) {
    let (tx, _rx) = mpsc::unbounded_channel();
    let id = ServerForm {
        protocol: "udp".to_string(),
        port: Some(0),
        host: Some("127.0.0.1".to_string()),
        instruction: Some(String::new()),
        event_handlers: Some(vec![serde_json::json!({
            "event_pattern": "udp_datagram_received",
            "handler": {"type": "static", "actions": actions}
        })]),
        ..Default::default()
    }
    .create(state, tx)
    .await
    .expect("create udp server");
    for _ in 0..300 {
        if let Some(addr) = state.get_server(id).await.and_then(|s| s.local_addr) {
            return (id, addr.port());
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    panic!("the UDP server never bound a port");
}

async fn new_state() -> AppState {
    let state = AppState::new_with_options(false, "http://127.0.0.1:1".to_string());
    state
        .set_llm_client(netget::llm::OllamaClient::new(
            "http://127.0.0.1:1".to_string(),
        ))
        .await;
    state
}

#[tokio::test]
async fn the_largest_datagram_the_network_carries_arrives_whole() {
    const LARGEST: usize = 65_507;
    let state = new_state().await;
    let (_id, port) = start(
        &state,
        serde_json::json!([{
            "type": "send_udp_response",
            "data": "len={{event.data_length}}",
            "encoding": "text"
        }]),
    )
    .await;

    // macOS caps an unconfigured UDP send at 9,216 bytes; a send buffer this size lifts it.
    let raw = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, None).unwrap();
    raw.set_send_buffer_size(1 << 20).unwrap();
    raw.bind(
        &"127.0.0.1:0"
            .parse::<std::net::SocketAddr>()
            .unwrap()
            .into(),
    )
    .unwrap();
    raw.set_nonblocking(true).unwrap();
    let peer = UdpSocket::from_std(raw.into()).unwrap();
    peer.send_to(&vec![b'u'; LARGEST], ("127.0.0.1", port))
        .await
        .expect("send the largest IPv4 UDP payload");

    let mut buf = [0u8; 64];
    let (n, _) = tokio::time::timeout(Duration::from_secs(10), peer.recv_from(&mut buf))
        .await
        .expect("the server answers the largest datagram")
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&buf[..n]),
        format!("len={LARGEST}"),
        "the server saw a different length than was sent: the datagram was cut"
    );
}

async fn rows(state: &AppState, id: ServerId) -> Vec<u32> {
    let server = state.get_server(id).await.expect("server");
    let mut ids: Vec<u32> = server.connections.keys().map(|c| c.as_u32()).collect();
    ids.sort_unstable();
    ids
}

async fn wait_for_rows(state: &AppState, id: ServerId, expected: usize) -> Vec<u32> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        let now = rows(state, id).await;
        if now.len() >= expected {
            return now;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the server holds {} rows, expected {expected}",
            now.len()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn datagram_rows_stop_at_the_bound_and_the_oldest_goes_first() {
    let state = new_state().await;
    let (id, port) = start(&state, serde_json::json!([{"type": "ignore_datagram"}])).await;
    let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();

    // Exactly the bound, in batches small enough that no socket buffer overflows.
    let mut sent = 0;
    while sent < MAX_TRACKED_DATAGRAMS {
        let batch = 64.min(MAX_TRACKED_DATAGRAMS - sent);
        for _ in 0..batch {
            peer.send_to(b"d", ("127.0.0.1", port)).await.unwrap();
        }
        sent += batch;
        wait_for_rows(&state, id, sent).await;
    }
    let at_bound = rows(&state, id).await;
    assert_eq!(
        at_bound.len(),
        MAX_TRACKED_DATAGRAMS,
        "every datagram up to the bound keeps its row"
    );

    // One past it: still the bound, and the oldest row is the one that went.
    peer.send_to(b"d", ("127.0.0.1", port)).await.unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let now = rows(&state, id).await;
        if now.first() != at_bound.first() {
            assert_eq!(
                now.len(),
                MAX_TRACKED_DATAGRAMS,
                "the row count went past the bound"
            );
            assert!(
                now.last() > at_bound.last(),
                "the newest datagram has a row"
            );
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "one datagram past the bound, the oldest row is still there and the server holds {} \
             rows",
            now.len()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

//! How a raw TCP connection ends, and the bounds on what it may queue, driven from the wire.
//!
//! - A peer that half-closes while its request is being answered gets that answer and every
//!   answer queued behind it, then the server's FIN. The FIN used to drop the queue at once.
//! - A peer that resets its connection is a closed connection in the server's state. The read
//!   error path used to forget only its own map entry, so the row stayed `Active` for the life
//!   of the server.
//! - `MAX_QUEUED_BYTES` (8 MiB) queued behind an answer in flight is still answered, and one
//!   byte more closes the connection. Both sides, timed.
//! - `IDLE_BETWEEN_MESSAGES_TIMEOUT` (set to 2 s through `idle_timeout_secs`) closes a peer that
//!   has gone quiet after an exchange — and not before.
//! - The same bound is the write deadline: a peer that stops reading is closed once an answer
//!   has waited that long for room, and a slow reader inside it gets the whole answer.
//!
//! The answer in flight is always a `manual` rule's parked event, released by the test, so the
//! order of events on the wire is the test's to decide. No model: the endpoint is a dead port
//! and every other event is answered by a static rule.

use std::time::Duration;

use netget::cli::management::ServerForm;
use netget::server::tcp::MAX_QUEUED_BYTES;
use netget::state::app_state::AppState;
use netget::state::server::ConnectionStatus;
use netget::state::ServerId;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

async fn new_state() -> AppState {
    let state = AppState::new_with_options(false, "http://127.0.0.1:1".to_string());
    state
        .set_llm_client(netget::llm::OllamaClient::new(
            "http://127.0.0.1:1".to_string(),
        ))
        .await;
    state
}

/// A server whose `HOLD` read is parked for the test and whose every other read is answered
/// `ACK\n` by a static rule. Returns the status stream so a test can wait for a log line.
async fn start(
    state: &AppState,
    startup_params: Option<serde_json::Value>,
) -> (ServerId, u16, mpsc::UnboundedReceiver<String>) {
    let (tx, rx) = mpsc::unbounded_channel();
    let id = ServerForm {
        protocol: "tcp".to_string(),
        port: Some(0),
        host: Some("127.0.0.1".to_string()),
        instruction: Some(String::new()),
        startup_params,
        event_handlers: Some(vec![
            serde_json::json!({
                "event_pattern": "tcp_data_received",
                "match": {"data": "HOLD"},
                "handler": {"type": "manual", "timeout_secs": 120}
            }),
            serde_json::json!({
                "event_pattern": "tcp_data_received",
                "handler": {"type": "static", "actions": [
                    {"type": "send_tcp_data", "data": "ACK\n", "encoding": "utf8"}
                ]}
            }),
        ]),
        ..Default::default()
    }
    .create(state, tx)
    .await
    .expect("create tcp server");
    for _ in 0..300 {
        if let Some(addr) = state.get_server(id).await.and_then(|s| s.local_addr) {
            return (id, addr.port(), rx);
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    panic!("the TCP server never bound a port");
}

/// Wait for the `HOLD` event to be parked and return its intercept id.
async fn parked(state: &AppState) -> u64 {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(i) = state.list_intercepts().await.into_iter().next() {
            return i.id;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the HOLD read was never parked"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn release(actions: &str) -> Vec<serde_json::Value> {
    vec![serde_json::json!({"type": "send_tcp_data", "data": actions, "encoding": "utf8"})]
}

async fn wait_for_line(rx: &mut mpsc::UnboundedReceiver<String>, needle: &str) {
    let found = tokio::time::timeout(Duration::from_secs(10), async {
        while let Some(line) = rx.recv().await {
            if line.contains(needle) {
                return;
            }
        }
    })
    .await;
    assert!(found.is_ok(), "the server never logged `{needle}`");
}

/// The one live row's status, once the server has one.
async fn status_of_only_connection(state: &AppState, id: ServerId) -> Option<ConnectionStatus> {
    let server = state.get_server(id).await?;
    server.connections.values().next().map(|c| c.status.clone())
}

async fn wait_until_closed(state: &AppState, id: ServerId, why: &str) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        if status_of_only_connection(state, id).await == Some(ConnectionStatus::Closed) {
            return;
        }
        assert!(tokio::time::Instant::now() < deadline, "{why}");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

#[tokio::test]
async fn a_half_closed_peer_gets_every_answer_and_then_the_servers_fin() {
    let state = new_state().await;
    let (id, port, mut rx) = start(&state, None).await;
    let mut peer = TcpStream::connect(("127.0.0.1", port)).await.unwrap();

    peer.write_all(b"HOLD").await.unwrap();
    let intercept = parked(&state).await;
    // Queued behind the parked answer, then the FIN.
    peer.write_all(b"next").await.unwrap();
    peer.shutdown().await.unwrap();
    wait_for_line(&mut rx, "half-closed").await;

    state
        .resolve_intercept(intercept, release("HELD\n"))
        .await
        .expect("the parked answer can still be delivered: the peer is still reading");

    let mut received = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), peer.read_to_end(&mut received))
        .await
        .expect("the server closes once everything the peer sent is answered")
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&received),
        "HELD\nACK\n",
        "both the answer in flight and the read queued behind it reach a half-closed peer"
    );
    wait_until_closed(&state, id, "the connection is closed in the server's state").await;
}

#[tokio::test]
async fn a_peer_that_resets_its_connection_is_closed_in_the_servers_state() {
    let state = new_state().await;
    let (id, port, _rx) = start(&state, None).await;
    let mut peer = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    peer.write_all(b"hello").await.unwrap();
    let mut ack = [0u8; 4];
    peer.read_exact(&mut ack).await.unwrap();
    assert_eq!(&ack, b"ACK\n");
    assert_eq!(
        status_of_only_connection(&state, id).await,
        Some(ConnectionStatus::Active)
    );

    // SO_LINGER 0: dropping the socket sends RST, not FIN.
    socket2::SockRef::from(&peer)
        .set_linger(Some(Duration::ZERO))
        .unwrap();
    drop(peer);

    wait_until_closed(
        &state,
        id,
        "a reset connection stayed `Active` in the server's state: the read-error path never \
         closed its row",
    )
    .await;
}

/// Queue exactly `queued` bytes behind the parked `HOLD` answer on a new connection. Returns
/// the peer, the intercept, and how long the server took to read it all (or close).
async fn queue_behind_parked(
    state: &AppState,
    id: ServerId,
    port: u16,
    queued: usize,
) -> (TcpStream, u64, Duration) {
    let mut peer = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    peer.write_all(b"HOLD").await.unwrap();
    let intercept = parked(state).await;

    let started = std::time::Instant::now();
    // Not text, so the queue is rendered as hex: the largest event a queue of this size makes.
    let chunk = vec![0xffu8; 64 * 1024];
    let mut sent = 0;
    while sent < queued {
        let n = chunk.len().min(queued - sent);
        if peer.write_all(&chunk[..n]).await.is_err() {
            break;
        }
        sent += n;
    }
    // A finished write only means the kernel took the bytes. Wait until the server has read
    // all of them, or closed the connection.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        let server = state.get_server(id).await.expect("server");
        let conn = server
            .connections
            .values()
            .max_by_key(|c| c.id.as_u32())
            .expect("connection tracked");
        if conn.status == ConnectionStatus::Closed || conn.bytes_received as usize >= 4 + sent {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the server read {} of {} bytes and never closed the connection",
            conn.bytes_received,
            4 + sent
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    (peer, intercept, started.elapsed())
}

#[tokio::test]
async fn the_queue_bound_keeps_the_bound_itself_and_closes_one_byte_past_it() {
    let state = new_state().await;
    let (id, port, mut rx) = start(&state, None).await;

    // Exactly the bound: kept, and answered once the parked answer is released.
    let (mut peer, intercept, took) = queue_behind_parked(&state, id, port, MAX_QUEUED_BYTES).await;
    assert!(
        took < Duration::from_secs(15),
        "queueing {MAX_QUEUED_BYTES} bytes took {took:?}: the queue does work per read that \
         grows with its length"
    );
    let mut probe = [0u8; 16];
    assert!(
        tokio::time::timeout(Duration::from_millis(500), peer.read(&mut probe))
            .await
            .is_err(),
        "the server answered or closed with exactly MAX_QUEUED_BYTES queued, which the bound \
         allows"
    );
    state
        .resolve_intercept(intercept, release("HELD\n"))
        .await
        .expect("release the parked answer");
    let mut answer = vec![0u8; 9];
    tokio::time::timeout(Duration::from_secs(20), peer.read_exact(&mut answer))
        .await
        .expect("the queued bytes are answered")
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&answer),
        "HELD\nACK\n",
        "a queue of exactly the bound is answered"
    );
    drop(peer);

    // One byte past it: the connection is closed with a FIN, and the log says why.
    let (mut peer, _intercept, _) =
        queue_behind_parked(&state, id, port, MAX_QUEUED_BYTES + 1).await;
    let mut rest = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), peer.read_to_end(&mut rest))
        .await
        .expect("one byte past the bound closes the connection")
        .unwrap();
    assert!(
        rest.is_empty(),
        "nothing is written to a peer closed for queueing too much: {rest:?}"
    );
    wait_for_line(&mut rx, "decision=queue_overflow").await;
}

#[tokio::test]
async fn a_peer_quiet_past_the_idle_bound_is_closed_and_not_before() {
    const IDLE: Duration = Duration::from_secs(2);
    let state = new_state().await;
    let (_id, port, _rx) = start(
        &state,
        Some(serde_json::json!({"idle_timeout_secs": IDLE.as_secs()})),
    )
    .await;
    let mut peer = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    peer.write_all(b"hello").await.unwrap();
    let mut ack = [0u8; 4];
    peer.read_exact(&mut ack).await.unwrap();

    let started = std::time::Instant::now();
    let mut rest = Vec::new();
    tokio::time::timeout(IDLE + Duration::from_secs(30), peer.read_to_end(&mut rest))
        .await
        .expect("a peer silent after its exchange is closed at the idle bound")
        .unwrap();
    assert!(
        started.elapsed() >= IDLE / 2,
        "closed after {:?}: that is not the {IDLE:?} idle bound, it is something else ending the \
         connection",
        started.elapsed()
    );
}

#[tokio::test]
async fn a_failed_answer_is_a_fin_with_nothing_written_and_a_tagged_log() {
    let state = new_state().await;
    let (tx, mut rx) = mpsc::unbounded_channel();
    // The rule answers the first read and fails every one after it, as a model outage would.
    let id = ServerForm {
        protocol: "tcp".to_string(),
        port: Some(0),
        host: Some("127.0.0.1".to_string()),
        instruction: Some(String::new()),
        event_handlers: Some(vec![serde_json::json!({
            "event_pattern": "tcp_data_received",
            "handler": {"type": "static", "actions": [
                {"type": "send_tcp_data", "data": "ok\n", "encoding": "utf8"}
            ]},
            "faults": [{"fail": "unavailable", "after_n": 1}]
        })]),
        ..Default::default()
    }
    .create(&state, tx)
    .await
    .expect("create tcp server");
    let mut port = None;
    for _ in 0..300 {
        if let Some(addr) = state.get_server(id).await.and_then(|s| s.local_addr) {
            port = Some(addr.port());
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    let port = port.expect("the TCP server never bound a port");
    let mut peer = TcpStream::connect(("127.0.0.1", port)).await.unwrap();

    // The control: the first read is answered.
    peer.write_all(b"first").await.unwrap();
    let mut ok = [0u8; 3];
    peer.read_exact(&mut ok).await.unwrap();
    assert_eq!(&ok, b"ok\n");

    // The second fails: raw TCP has no error frame, so the honest answer is a FIN, at once.
    peer.write_all(b"second").await.unwrap();
    let mut rest = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), peer.read_to_end(&mut rest))
        .await
        .expect("a failed answer half-closes at once instead of leaving the peer waiting")
        .unwrap();
    assert!(
        rest.is_empty(),
        "nothing derived from the failure reaches the wire: {:?}",
        String::from_utf8_lossy(&rest)
    );
    wait_for_line(&mut rx, "decision=fail_closed_llm_error").await;
}

/// What the `BIG` rule answers: far more than a 4 KiB receive window and the server's send
/// buffer hold between them, so the write blocks until the peer reads.
const BIG_ANSWER: usize = 4 * 1024 * 1024;

/// A server that answers every read with [`BIG_ANSWER`] bytes from a static rule.
async fn start_big(
    state: &AppState,
    idle: Duration,
) -> (ServerId, u16, mpsc::UnboundedReceiver<String>) {
    let (tx, rx) = mpsc::unbounded_channel();
    let id = ServerForm {
        protocol: "tcp".to_string(),
        port: Some(0),
        host: Some("127.0.0.1".to_string()),
        instruction: Some(String::new()),
        startup_params: Some(serde_json::json!({"idle_timeout_secs": idle.as_secs()})),
        event_handlers: Some(vec![serde_json::json!({
            "event_pattern": "tcp_data_received",
            "handler": {"type": "static", "actions": [
                {"type": "send_tcp_data", "data": "x".repeat(BIG_ANSWER), "encoding": "utf8"}
            ]}
        })]),
        ..Default::default()
    }
    .create(state, tx)
    .await
    .expect("create tcp server");
    for _ in 0..300 {
        if let Some(addr) = state.get_server(id).await.and_then(|s| s.local_addr) {
            return (id, addr.port(), rx);
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    panic!("the TCP server never bound a port");
}

/// A peer with a 4 KiB receive window, so an answer it does not read fills it at once.
fn small_window_peer(port: u16) -> TcpStream {
    let socket = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap();
    socket.set_recv_buffer_size(4096).unwrap();
    let addr: std::net::SocketAddr = ([127, 0, 0, 1], port).into();
    socket.connect(&addr.into()).unwrap();
    socket.set_nonblocking(true).unwrap();
    TcpStream::from_std(socket.into()).unwrap()
}

#[tokio::test]
async fn a_peer_that_stops_reading_is_closed_at_the_idle_bound() {
    const IDLE: Duration = Duration::from_secs(2);
    let state = new_state().await;
    let (id, port, mut rx) = start_big(&state, IDLE).await;
    let mut peer = small_window_peer(port);
    peer.write_all(b"BIG").await.unwrap();
    let started = std::time::Instant::now();

    // The peer never reads. The answer cannot be written, and the answering task's busy
    // marking keeps the read deadlines away, so only a write deadline can end this.
    let deadline = tokio::time::Instant::now() + IDLE * 2 + Duration::from_secs(15);
    loop {
        if status_of_only_connection(&state, id).await == Some(ConnectionStatus::Closed) {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "a peer that stopped reading still holds its connection after {:?}: a write \
             blocked on its full window is bounded by nothing",
            started.elapsed()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        started.elapsed() >= IDLE / 2,
        "closed after {:?}: that is not the {IDLE:?} bound",
        started.elapsed()
    );
    wait_for_line(&mut rx, "decision=fail_closed_peer_not_reading").await;
    drop(peer);
}

#[tokio::test]
async fn a_peer_that_reads_its_answer_inside_the_bound_gets_all_of_it() {
    const IDLE: Duration = Duration::from_secs(4);
    let state = new_state().await;
    let (id, port, _rx) = start_big(&state, IDLE).await;
    let mut peer = small_window_peer(port);
    peer.write_all(b"BIG").await.unwrap();

    // A slow reader, but one inside the bound: it starts reading a second in.
    tokio::time::sleep(Duration::from_secs(1)).await;
    let mut answer = vec![0u8; BIG_ANSWER];
    tokio::time::timeout(Duration::from_secs(20), peer.read_exact(&mut answer))
        .await
        .expect("the whole answer reaches a peer that reads it")
        .unwrap();
    assert!(answer.iter().all(|&b| b == b'x'));
    assert_eq!(
        status_of_only_connection(&state, id).await,
        Some(ConnectionStatus::Active),
        "the write deadline closed a peer that was reading"
    );
}

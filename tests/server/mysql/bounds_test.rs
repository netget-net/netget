//! The MySQL server's connection bounds, driven from the wire on both sides.
//!
//! | bound | inside it | past it |
//! |---|---|---|
//! | `first_byte_timeout_secs` (`HANDSHAKE_RESPONSE_TIMEOUT`, 30s) | a client that answered the greeting is served | a peer that took the greeting and said nothing is closed |
//! | `idle_timeout_secs` (`IDLE_BETWEEN_COMMANDS_TIMEOUT`, 600s) | commands spaced inside the window, for longer than the window in total, are answered | a silent session is closed |
//! | `MAX_CONNECTIONS` (256) | the 256th connection runs a query | the 257th reads ERR 1040, SQLSTATE 08004 |
//!
//! The defaults are not waited out: each test passes a short value through the startup parameter
//! that replaces the constant, which is the same code path. `packet_limit::MAX_PACKET_BYTES` and
//! the long-data bounds are `packet_limit_test.rs` and `prepared_params_test.rs`.
//!
//! No model: the LLM endpoint is a dead port and every query is answered by a script.

use std::time::{Duration, Instant};

use mysql_async::prelude::Queryable;
use netget::cli::management::ServerForm;
use netget::state::app_state::AppState;
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use tokio::sync::mpsc;

/// `SELECT 1` answers 1. mysql_async asks for `@@max_allowed_packet` (and friends) while it
/// connects and sizes every later packet by the answer, so a system variable is answered with
/// what a server would say rather than with the same `1`.
const SCRIPT: &str = r#"import json, re, sys
q = str(json.load(sys.stdin)["event"].get("query", ""))
names = re.findall(r"@@([A-Za-z_.]+)", q)
if names:
    actions = [{"type": "mysql_query_response",
                "columns": [{"name": "@@" + n, "type": "VARCHAR"} for n in names],
                "rows": [["67108864" if "packet" in n else "28800" for n in names]]}]
else:
    actions = [{"type": "mysql_query_response",
                "columns": [{"name": "n", "type": "INT"}], "rows": [[1]]}]
print(json.dumps({"actions": actions}))"#;

async fn start_server(startup_params: Option<serde_json::Value>) -> (AppState, u16) {
    let state = AppState::new_with_options(false, "http://127.0.0.1:1".to_string());
    state
        .set_llm_client(netget::llm::OllamaClient::new(
            "http://127.0.0.1:1".to_string(),
        ))
        .await;
    let (tx, _rx) = mpsc::unbounded_channel();
    let server_id = ServerForm {
        protocol: "mysql".to_string(),
        port: Some(0),
        instruction: Some(String::new()),
        startup_params,
        event_handlers: Some(vec![serde_json::json!({
            "event_pattern": "mysql_query",
            "handler": {"type": "script", "language": "python", "code": SCRIPT}
        })]),
        ..Default::default()
    }
    .create(&state, tx)
    .await
    .expect("create mysql server");
    for _ in 0..300 {
        if let Some(s) = state.get_server(server_id).await {
            if let Some(addr) = s.local_addr {
                return (state, addr.port());
            }
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    panic!("MySQL server never bound a port");
}

async fn client(port: u16) -> mysql_async::Conn {
    let opts = mysql_async::OptsBuilder::default()
        .ip_or_hostname("127.0.0.1")
        .tcp_port(port)
        .user(Some("root"))
        .pass(Some(""))
        .prefer_socket(false);
    tokio::time::timeout(Duration::from_secs(20), mysql_async::Conn::new(opts))
        .await
        .expect("mysql_async connect timed out")
        .expect("mysql_async connect")
}

async fn select_one(conn: &mut mysql_async::Conn) -> Result<Option<i64>, String> {
    tokio::time::timeout(
        Duration::from_secs(10),
        conn.query_first::<i64, _>("SELECT 1"),
    )
    .await
    .map_err(|_| "timed out".to_string())?
    .map_err(|e| e.to_string())
}

/// Read until the server closes; how long that took.
async fn time_to_close(tcp: &mut TcpStream, limit: Duration) -> Option<Duration> {
    let started = Instant::now();
    let mut sink = Vec::new();
    tokio::time::timeout(limit, tcp.read_to_end(&mut sink))
        .await
        .ok()
        .map(|_| started.elapsed())
}

#[tokio::test]
async fn a_peer_silent_after_the_greeting_is_closed_at_first_byte_timeout_secs() {
    let bound = Duration::from_secs(3);
    let (_state, port) = start_server(Some(
        serde_json::json!({"first_byte_timeout_secs": bound.as_secs()}),
    ))
    .await;

    let mut silent = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect");
    let mut answered = client(port).await;

    // The window ends well inside the 30 s default, so a server that ignored the parameter and
    // fell back to `HANDSHAKE_RESPONSE_TIMEOUT` fails here rather than passing late.
    let closed = time_to_close(&mut silent, bound + Duration::from_secs(10)).await;
    let elapsed = closed.expect(
        "a peer that never answered the greeting was not closed at first_byte_timeout_secs",
    );
    assert!(
        elapsed >= bound / 2,
        "closed after {elapsed:?}, before the bound - something else closed it"
    );
    assert_eq!(
        select_one(&mut answered).await,
        Ok(Some(1)),
        "the client that answered the greeting must still be served"
    );
}

#[tokio::test]
async fn a_silent_session_is_closed_at_idle_timeout_secs_and_commands_inside_it_are_answered() {
    let bound = Duration::from_secs(3);
    let (_state, port) = start_server(Some(
        serde_json::json!({"idle_timeout_secs": bound.as_secs()}),
    ))
    .await;
    let mut conn = client(port).await;

    // Four commands a second apart: longer than the bound in total, never idle for it.
    let started = Instant::now();
    for _ in 0..4 {
        assert_eq!(select_one(&mut conn).await, Ok(Some(1)));
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    assert!(started.elapsed() > bound);

    tokio::time::sleep(bound * 3).await;
    assert!(
        select_one(&mut conn).await.is_err(),
        "a session silent for three times idle_timeout_secs was still open"
    );
}

#[tokio::test]
async fn the_257th_connection_reads_err_1040_and_the_256th_is_served() {
    let (_state, port) = start_server(None).await;
    let cap = netget::server::accept_bounded::DEFAULT_MAX_CONNECTIONS;

    let mut held = Vec::with_capacity(cap);
    for _ in 0..cap - 1 {
        held.push(
            TcpStream::connect(("127.0.0.1", port))
                .await
                .expect("connect"),
        );
    }
    let mut last = client(port).await;
    assert_eq!(
        select_one(&mut last).await,
        Ok(Some(1)),
        "the connection at the cap must be served"
    );

    let mut refused = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect");
    let mut reply = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(10), refused.read_to_end(&mut reply)).await;
    // header(4) | 0xFF | error code u16 LE | '#' SQLSTATE
    assert!(
        reply.len() > 12 && reply[4] == 0xFF && reply[5..7] == 1040u16.to_le_bytes(),
        "the connection past MAX_CONNECTIONS must read ERR 1040; got {reply:02x?}"
    );
    assert_eq!(&reply[7..13], b"#08004", "wrong SQLSTATE: {reply:02x?}");
    drop(held);
}

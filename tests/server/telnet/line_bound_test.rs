//! `MAX_LINE_BYTES` on both sides, and NVT's `CR NUL`, driven from the wire.
//!
//! The bound is on the line, not on how the reads split it. It used to be checked only while no
//! newline was buffered, so a line of 8193 bytes written in one piece — whose newline arrived in
//! the same read as its last bytes — was handed to the handler, while the same line trickled in
//! was refused. Here the line one past the bound is written in one piece, the case that used to
//! get through, and the walk to each answer is timed.
//!
//! No model: the LLM endpoint is a dead port and the handler is a script that reports the length
//! and hex of what it was given. Loopback only.

use std::time::{Duration, Instant};

use netget::cli::management::ServerForm;
use netget::server::telnet::MAX_LINE_BYTES;
use netget::state::app_state::AppState;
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
    let script = r#"import json, sys
data = json.load(sys.stdin)
m = str(data["event"].get("message", ""))
line = "len=%d" % len(m) if len(m) > 64 else "hex=" + m.encode("utf-8").hex()
print(json.dumps({"actions": [{"type": "send_telnet_line", "line": line}]}))"#;
    let (tx, _rx) = mpsc::unbounded_channel();
    let server_id = ServerForm {
        protocol: "telnet".to_string(),
        port: Some(0),
        instruction: Some(String::new()),
        event_handlers: Some(vec![serde_json::json!({
            "event_pattern": "telnet_message_received",
            "handler": {"type": "script", "language": "python", "code": script}
        })]),
        ..Default::default()
    }
    .create(&state, tx)
    .await
    .expect("create telnet server");
    for _ in 0..300 {
        if let Some(s) = state.get_server(server_id).await {
            if let Some(addr) = s.local_addr {
                return (state, addr.port());
            }
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    panic!("Telnet server never bound a port");
}

/// Read until `needle` appears, the peer closes, or 20 seconds pass.
async fn read_until(tcp: &mut TcpStream, needle: &str) -> String {
    let mut seen = Vec::new();
    let mut buf = [0u8; 4096];
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        match tokio::time::timeout(deadline - Instant::now(), tcp.read(&mut buf)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
            Ok(Ok(n)) => {
                seen.extend_from_slice(&buf[..n]);
                if String::from_utf8_lossy(&seen).contains(needle) {
                    break;
                }
            }
        }
    }
    String::from_utf8_lossy(&seen).into_owned()
}

#[tokio::test]
async fn a_line_of_exactly_the_bound_is_answered_and_one_byte_more_is_refused() {
    let (_state, port) = start_server().await;
    let mut tcp = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect");

    let mut at_bound = vec![b'A'; MAX_LINE_BYTES];
    at_bound.extend_from_slice(b"\r\n");
    let started = Instant::now();
    tcp.write_all(&at_bound).await.expect("write");
    let seen = read_until(&mut tcp, "len=").await;
    assert!(
        seen.contains(&format!("len={MAX_LINE_BYTES}")),
        "a line of exactly MAX_LINE_BYTES was not handed to the handler whole: {seen:?}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(15),
        "the line at the bound took {:?}",
        started.elapsed()
    );

    // One byte more, in one write, so its newline arrives in the read that also carries the
    // bytes past the bound — the shape the old check let through.
    let mut past = vec![b'A'; MAX_LINE_BYTES + 1];
    past.push(b'\n');
    let started = Instant::now();
    tcp.write_all(&past).await.expect("write");
    let seen = read_until(&mut tcp, "line too long").await;
    assert!(
        seen.contains("[netget] line too long"),
        "a line of MAX_LINE_BYTES + 1 was not refused: {seen:?}"
    );
    assert!(
        !seen.contains("len="),
        "the line past the bound reached the handler: {seen:?}"
    );
    assert!(started.elapsed() < Duration::from_secs(15));
}

/// `CR NUL` is RFC 854's bare carriage return, and `telnet(1)` sends it for a `\r` in its input:
/// the `NUL` is framing, so the handler sees `a\rb`, not `a\r\0b`.
#[tokio::test]
async fn cr_nul_reaches_the_handler_as_a_bare_carriage_return() {
    let (_state, port) = start_server().await;
    let mut tcp = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect");
    tcp.write_all(b"a\r\x00b\r\n").await.expect("write");
    let seen = read_until(&mut tcp, "hex=").await;
    assert!(
        seen.contains("hex=610d62\r\n"),
        "the handler was not given `a\\rb` for `a CR NUL b`: {seen:?}"
    );
}

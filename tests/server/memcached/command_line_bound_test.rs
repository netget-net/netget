//! `protocol::MAX_COMMAND_LINE` driven from the wire, on both sides of the bound.
//!
//! A command line is the one thing a memcached peer sends that has no declared length, so the
//! server must find its end or give up. Three assertions:
//!
//! 1. **The bound itself is served**: a `get` line of exactly `MAX_COMMAND_LINE` bytes reaches
//!    the model (the LLM endpoint is dead, so the answer is the fail-closed `SERVER_ERROR`), and
//!    the connection stays open for the next command.
//! 2. **`bound + 1` is refused**: upstream memcached's `CLIENT_ERROR line too long`, then EOF,
//!    whether the line arrives whole with its CRLF or without one.
//! 3. **The tail of an over-long line is never run as a command.** Before the fix the server
//!    dropped what it had buffered once it passed the bound and carried on reading, so the rest
//!    of the same line — here `version` after the padding — was parsed as the next command.
//!    Only one line may come back.
//!
//! Verified by removal: with either check in `parse_command` removed, case 2 or 3 fails.

use std::time::Duration;

use netget::cli::management::ServerForm;
use netget::server::memcached::protocol::MAX_COMMAND_LINE;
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
        protocol: "memcached".to_string(),
        port: Some(0),
        instruction: Some(String::new()),
        ..Default::default()
    }
    .create(&state, tx)
    .await
    .expect("create memcached server");
    for _ in 0..200 {
        if let Some(addr) = state.get_server(id).await.and_then(|s| s.local_addr) {
            return (state, addr.port());
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    panic!("Memcached server never bound a port");
}

/// A valid `get` line of exactly `len` bytes, CRLF not included.
fn get_line(len: usize) -> String {
    let mut line = String::from("get");
    while line.len() < len {
        let room = len - line.len() - 1;
        let mut key = room.min(250);
        if room - key == 1 {
            key -= 1;
        }
        line.push(' ');
        line.push_str(&"k".repeat(key));
    }
    assert_eq!(line.len(), len);
    line
}

/// One CRLF-terminated reply line.
async fn read_line(peer: &mut TcpStream) -> String {
    let mut got = Vec::new();
    let mut byte = [0u8; 1];
    while !got.ends_with(b"\r\n") {
        let n = tokio::time::timeout(Duration::from_secs(30), peer.read(&mut byte))
            .await
            .expect("no reply within 30s")
            .expect("read");
        assert!(
            n > 0,
            "EOF after {:?}",
            String::from_utf8_lossy(&got)
        );
        got.push(byte[0]);
    }
    String::from_utf8_lossy(&got).into_owned()
}

async fn read_to_eof(peer: &mut TcpStream) -> String {
    let mut rest = Vec::new();
    tokio::time::timeout(Duration::from_secs(30), peer.read_to_end(&mut rest))
        .await
        .expect("the connection was not closed within 30s")
        .ok();
    String::from_utf8_lossy(&rest).into_owned()
}

/// `MAX_KEY_LEN` on both sides, for a retrieval key and a storage key: 250 bytes is a key,
/// 251 is refused — and a refused storage header still consumes its data block.
#[test]
fn a_key_of_exactly_max_key_len_is_accepted_and_one_byte_more_is_refused() {
    use netget::server::memcached::protocol::{parse_command, Parsed, MAX_KEY_LEN};
    for len in [MAX_KEY_LEN, MAX_KEY_LEN + 1] {
        let key = "k".repeat(len);
        let get = format!("get {key}\r\n");
        let set = format!("set {key} 0 0 2\r\nhi\r\n");
        for line in [&get, &set] {
            match (len == MAX_KEY_LEN, parse_command(line.as_bytes())) {
                (true, Parsed::Complete { consumed, .. }) => assert_eq!(consumed, line.len()),
                (false, Parsed::Invalid { message, consumed }) => {
                    assert!(message.contains("key is"), "{message}");
                    assert_eq!(consumed, line.len(), "the whole frame is dropped");
                }
                (_, other) => panic!("a {len}-byte key in {:?}: {other:?}", &line[..4]),
            }
        }
    }
}

#[tokio::test]
async fn a_line_of_exactly_the_bound_is_served_and_the_session_continues() {
    let (_state, port) = start_server().await;
    let mut peer = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    peer.write_all(format!("{}\r\n", get_line(MAX_COMMAND_LINE)).as_bytes())
        .await
        .unwrap();
    let reply = read_line(&mut peer).await;
    assert!(
        reply.starts_with("SERVER_ERROR") && !reply.contains("line too long"),
        "a line of exactly MAX_COMMAND_LINE bytes must reach the model (whose endpoint is dead, \
         so SERVER_ERROR); got {reply:?}"
    );
    peer.write_all(b"version\r\n").await.unwrap();
    let next = read_line(&mut peer).await;
    assert!(
        next.starts_with("SERVER_ERROR"),
        "the session must continue after a line at the bound; got {next:?}"
    );
}

#[tokio::test]
async fn one_byte_over_the_bound_is_refused_with_line_too_long() {
    let (_state, port) = start_server().await;
    let mut peer = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    peer.write_all(format!("{}\r\n", get_line(MAX_COMMAND_LINE + 1)).as_bytes())
        .await
        .unwrap();
    let all = read_to_eof(&mut peer).await;
    assert!(
        all.starts_with("CLIENT_ERROR line too long") && all.matches("\r\n").count() == 1,
        "a line of MAX_COMMAND_LINE + 1 bytes must get exactly one CLIENT_ERROR line too long \
         and then EOF; got {all:?}"
    );
}

#[tokio::test]
async fn an_unterminated_line_past_the_bound_is_refused_and_its_tail_never_runs() {
    let (_state, port) = start_server().await;
    let mut peer = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    // No CRLF yet: the refusal must come from the bytes alone.
    let mut padding = "a".repeat(MAX_COMMAND_LINE);
    padding.push_str(" version");
    peer.write_all(padding.as_bytes()).await.unwrap();
    let refusal = read_line(&mut peer).await;
    assert!(
        refusal.starts_with("CLIENT_ERROR line too long"),
        "an unterminated line past MAX_COMMAND_LINE must be refused before its CRLF arrives; \
         got {refusal:?}"
    );
    // The rest of the same line, then a command: neither may be answered.
    let _ = peer.write_all(b"\r\nversion\r\n").await;
    let rest = read_to_eof(&mut peer).await;
    assert!(
        rest.is_empty(),
        "the tail of an over-long line was run as a command: {rest:?}"
    );
}

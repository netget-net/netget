//! What an SMTP client gets when the LLM backend fails: a 4xx, never silence and never a 2xx.
//!
//! SMTP already has the right vocabulary for "the backend is unavailable, come back later":
//! the 4xx class (RFC 5321 §4.2.1) means a transient failure, and a sending MTA that receives
//! one requeues the message instead of bouncing it. Two places can fail:
//!
//! * the greeting, where the server owes the client a 220 - answered with 421 and a close,
//!   which RFC 5321 §3.1 defines precisely as "I am declining this session";
//! * any command afterwards - answered with 451.
//!
//! Both are refusals. That is deliberate: a failure must never be able to look like acceptance,
//! or an outage would silently report mail as delivered.

use crate::server::helpers::{start_netget_server, E2EResult, NetGetConfig};
use netget::cli::management::ServerForm;
use netget::llm::RateLimiterConfig;
use netget::state::{AppState, ServerId};
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

use super::connection_bounds_test::new_state;

async fn read_line(reader: &mut BufReader<tokio::net::tcp::OwnedReadHalf>) -> E2EResult<String> {
    let mut line = String::new();
    let n = tokio::time::timeout(Duration::from_secs(20), reader.read_line(&mut line))
        .await
        .map_err(|_| {
            "No SMTP reply within 20s - the server went silent, which is the exact defect these \
             tests exist to catch"
        })??;
    if n == 0 {
        return Err("SMTP connection closed without a reply".into());
    }
    Ok(line)
}

/// The greeting itself fails: the client must get 421 rather than wait for a 220 that never
/// comes.
#[tokio::test]
async fn test_smtp_answers_421_when_greeting_llm_fails() -> E2EResult<()> {
    let prompt = "listen on port {AVAILABLE_PORT} via smtp. Accept mail for example.com";

    let server_config = NetGetConfig::new_no_scripts(prompt).with_mock(|mock| {
        mock.on_instruction_containing("via smtp")
            .respond_with_actions(serde_json::json!([
                {
                    "type": "open_server",
                    "port": 0,
                    "base_stack": "SMTP",
                    "instruction": "Accept mail for example.com"
                }
            ]))
            .expect_calls(1)
            .and()
        // No rule for `smtp_command`, so even CONNECTION_ESTABLISHED fails.
    });

    let server = start_netget_server(server_config).await?;
    tokio::time::sleep(Duration::from_millis(500)).await;

    let stream = TcpStream::connect(format!("127.0.0.1:{}", server.port)).await?;
    let (read_half, _write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);

    let greeting = read_line(&mut reader).await?;
    println!("SMTP greeting: {}", greeting.trim());
    assert!(
        greeting.starts_with("421 "),
        "expected 421 (service not available) instead of a 220 that cannot be honoured, got: {greeting}"
    );

    // 421 means the connection closes; the next read must be EOF, not a hang.
    let mut trailing = String::new();
    let n = tokio::time::timeout(Duration::from_secs(10), reader.read_line(&mut trailing))
        .await
        .map_err(|_| "the server did not close the connection after 421")??;
    assert_eq!(n, 0, "expected EOF after 421, got: {trailing}");

    // Wait for the exchange the mocks describe, rather than trusting a fixed
    // sleep to have covered it. Under load the last event routinely lands after
    // the sleep expires, and the test reports it as never having happened.
    server.wait_for_mocks(30).await;
    server.verify_mocks().await?;
    server.stop().await?;
    Ok(())
}

async fn start_with_exhausted_budget(
    event_handlers: Option<Vec<serde_json::Value>>,
) -> E2EResult<(AppState, ServerId, SocketAddr)> {
    let state = new_state().await;
    state.set_ollama_model(Some("fixture-model".into())).await;
    state
        .configure_rate_limiter(RateLimiterConfig {
            token_limit: Some(0),
            ..Default::default()
        })
        .await?;
    let (tx, _rx) = mpsc::unbounded_channel();
    let id = ServerForm {
        protocol: "smtp".into(),
        host: Some("127.0.0.1".into()),
        port: Some(0),
        instruction: Some("Answer SMTP commands.".into()),
        event_handlers,
        ..Default::default()
    }
    .create(&state, tx)
    .await?;
    let addr = state
        .get_server(id)
        .await
        .and_then(|server| server.local_addr)
        .expect("SMTP server bound before create returned");
    Ok((state, id, addr))
}

#[tokio::test]
async fn test_smtp_answers_421_4_3_2_when_greeting_backend_is_at_capacity() -> E2EResult<()> {
    let (state, id, addr) = start_with_exhausted_budget(None).await?;
    let stream = TcpStream::connect(addr).await?;
    let (read_half, _write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);
    assert_eq!(
        read_line(&mut reader).await?,
        "421 4.3.2 Service not available, backend at capacity\r\n"
    );
    let mut trailing = String::new();
    let read = tokio::time::timeout(Duration::from_secs(10), reader.read_line(&mut trailing))
        .await
        .map_err(|_| "the server did not close the connection after overload")??;
    assert_eq!(read, 0, "expected EOF after overload, got: {trailing:?}");

    state.remove_server(id).await;
    Ok(())
}

#[tokio::test]
async fn test_smtp_answers_451_4_3_2_when_command_backend_is_at_capacity() -> E2EResult<()> {
    let (state, id, addr) = start_with_exhausted_budget(Some(vec![serde_json::json!({
        "event_pattern": "smtp_command",
        "match": {"command": "CONNECTION_ESTABLISHED"},
        "handler": {"type": "static", "actions": [{
            "type": "send_smtp_greeting", "hostname": "mx.test.invalid"
        }]},
    })]))
    .await?;
    let (read_half, mut write_half) = TcpStream::connect(addr).await?.into_split();
    let mut reader = BufReader::new(read_half);
    assert_eq!(
        read_line(&mut reader).await?,
        "220 mx.test.invalid ESMTP Service Ready\r\n"
    );

    write_half.write_all(b"NOOP\r\n").await?;
    assert_eq!(
        read_line(&mut reader).await?,
        "451 4.3.2 Backend at capacity, try again later\r\n"
    );
    write_half.write_all(b"HELO peer.test.invalid\r\n").await?;
    assert_eq!(
        read_line(&mut reader).await?,
        "250 mx.test.invalid greets peer.test.invalid\r\n"
    );

    state.remove_server(id).await;
    Ok(())
}

/// The greeting succeeds and a later command fails: the client must get 451, and the session
/// must stay usable.
#[tokio::test]
async fn test_smtp_answers_451_when_command_llm_fails() -> E2EResult<()> {
    let prompt = "listen on port {AVAILABLE_PORT} via smtp. Greet then accept mail";

    let server_config = NetGetConfig::new_no_scripts(prompt).with_mock(|mock| {
        mock.on_instruction_containing("via smtp")
            .respond_with_actions(serde_json::json!([
                {
                    "type": "open_server",
                    "port": 0,
                    "base_stack": "SMTP",
                    "instruction": "Greet then accept mail"
                }
            ]))
            .expect_calls(1)
            .and()
            // Only the greeting is answered. Every command after it fails.
            .on_event("smtp_command")
            .and_event_data_contains("command", "CONNECTION_ESTABLISHED")
            .respond_with_actions(serde_json::json!([
                {
                    "type": "send_smtp_greeting",
                    "hostname": "mail.example.com",
                    "message": "ESMTP NetGet"
                }
            ]))
            .expect_calls(1)
            .and()
    });

    let server = start_netget_server(server_config).await?;
    tokio::time::sleep(Duration::from_millis(500)).await;

    let stream = TcpStream::connect(format!("127.0.0.1:{}", server.port)).await?;
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);

    let greeting = read_line(&mut reader).await?;
    println!("SMTP greeting: {}", greeting.trim());
    assert!(
        greeting.starts_with("220 "),
        "expected the mocked 220 greeting, got: {greeting}"
    );

    // MAIL, not EHLO: NetGet answers EHLO itself, so it never reaches the failing backend.
    write_half
        .write_all(b"MAIL FROM:<sender@client.example.com>\r\n")
        .await?;
    write_half.flush().await?;

    let reply = read_line(&mut reader).await?;
    println!("SMTP MAIL reply: {}", reply.trim());
    assert!(
        reply.starts_with("451 "),
        "expected a 451 transient failure, got: {reply}"
    );
    assert!(
        !reply.starts_with('2'),
        "a backend failure must never be reported as success: {reply}"
    );

    // Wait for the exchange the mocks describe, rather than trusting a fixed
    // sleep to have covered it. Under load the last event routinely lands after
    // the sleep expires, and the test reports it as never having happened.
    server.wait_for_mocks(30).await;
    server.verify_mocks().await?;
    server.stop().await?;
    Ok(())
}

/// The greeting answered with no banner and no refusal: a 421 and a close, as for a backend
/// failure. The client may not speak before it has read a greeting, so writing nothing left both
/// ends waiting on each other until the read timeout.
#[tokio::test]
async fn test_smtp_answers_421_when_the_greeting_is_left_unanswered() -> E2EResult<()> {
    let prompt = "listen on port {AVAILABLE_PORT} via smtp. Accept mail for example.com";

    let server_config = NetGetConfig::new_no_scripts(prompt).with_mock(|mock| {
        mock.on_instruction_containing("via smtp")
            .respond_with_actions(serde_json::json!([
                {
                    "type": "open_server",
                    "port": 0,
                    "base_stack": "SMTP",
                    "instruction": "Accept mail for example.com"
                }
            ]))
            .expect_calls(1)
            .and()
            .on_event("smtp_command")
            .and_event_data_contains("command", "CONNECTION_ESTABLISHED")
            .respond_with_actions(serde_json::json!([]))
            .expect_calls(1)
            .and()
    });

    let server = start_netget_server(server_config).await?;
    let stream = TcpStream::connect(format!("127.0.0.1:{}", server.port)).await?;
    let (read_half, _write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);

    let greeting = read_line(&mut reader).await?;
    assert!(
        greeting.starts_with("421 4.3.0 "),
        "expected a 421 refusing the session, got: {greeting}"
    );
    let mut trailing = String::new();
    let n = tokio::time::timeout(Duration::from_secs(10), reader.read_line(&mut trailing))
        .await
        .map_err(|_| "the server did not close the connection after its 421")??;
    assert_eq!(n, 0, "expected EOF after the 421, got: {trailing}");

    server.wait_for_mocks(30).await;
    server.verify_mocks().await?;
    server.stop().await?;
    Ok(())
}

/// A 354 answers `DATA` and nothing else. Given to `MAIL` it would tell the client to send its
/// message while the client sends its next command, and switch the session to reading that
/// command as message text; it is refused with 451 and the session stays in command mode, so
/// the `RCPT` after it is answered as a command.
#[tokio::test]
async fn test_smtp_refuses_a_354_to_anything_but_data() -> E2EResult<()> {
    let prompt = "listen on port {AVAILABLE_PORT} via smtp. Accept mail for example.com";

    let server_config = NetGetConfig::new_no_scripts(prompt).with_mock(|mock| {
        mock.on_instruction_containing("via smtp")
            .respond_with_actions(serde_json::json!([
                {
                    "type": "open_server",
                    "port": 0,
                    "base_stack": "SMTP",
                    "instruction": "Accept mail for example.com"
                }
            ]))
            .expect_calls(1)
            .and()
            .on_event("smtp_command")
            .and_event_data_contains("command", "CONNECTION_ESTABLISHED")
            .respond_with_actions(serde_json::json!([
                {"type": "send_smtp_greeting", "hostname": "mail.example.com", "message": "ESMTP"}
            ]))
            .expect_calls(1)
            .and()
            .on_event("smtp_command")
            .and_event_data_contains("command", "MAIL FROM")
            .respond_with_actions(serde_json::json!([{"type": "send_smtp_start_data"}]))
            .expect_calls(1)
            .and()
            .on_event("smtp_command")
            .and_event_data_contains("command", "RCPT TO")
            .respond_with_actions(serde_json::json!([{"type": "send_smtp_ok"}]))
            .expect_calls(1)
            .and()
    });

    let server = start_netget_server(server_config).await?;
    let stream = TcpStream::connect(format!("127.0.0.1:{}", server.port)).await?;
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);
    assert!(read_line(&mut reader).await?.starts_with("220 "));

    write_half
        .write_all(b"MAIL FROM:<sender@client.example.com>\r\n")
        .await?;
    let reply = read_line(&mut reader).await?;
    assert!(
        reply.starts_with("451 "),
        "a 354 to MAIL must be refused, got: {reply}"
    );

    write_half
        .write_all(b"RCPT TO:<alice@example.com>\r\n")
        .await?;
    let reply = read_line(&mut reader).await?;
    assert!(
        reply.starts_with("250"),
        "RCPT must be answered as a command, not read as message text: {reply}"
    );

    server.wait_for_mocks(30).await;
    server.verify_mocks().await?;
    server.stop().await?;
    Ok(())
}

/// A reply field holding a line break, or an error with a success code, is refused by the
/// executor and answered 451: `"OK\r\n250 forged"` would put a second reply on the wire that the
/// client reads as the answer to its next command, and `send_smtp_error` with code 250 would be
/// an acceptance written by the action that exists to refuse.
#[tokio::test]
async fn test_smtp_refuses_a_reply_that_would_split_or_accept() -> E2EResult<()> {
    let prompt = "listen on port {AVAILABLE_PORT} via smtp. Accept mail for example.com";

    let server_config = NetGetConfig::new_no_scripts(prompt).with_mock(|mock| {
        mock.on_instruction_containing("via smtp")
            .respond_with_actions(serde_json::json!([
                {
                    "type": "open_server",
                    "port": 0,
                    "base_stack": "SMTP",
                    "instruction": "Accept mail for example.com"
                }
            ]))
            .expect_calls(1)
            .and()
            .on_event("smtp_command")
            .and_event_data_contains("command", "CONNECTION_ESTABLISHED")
            .respond_with_actions(serde_json::json!([
                {"type": "send_smtp_greeting", "hostname": "mail.example.com", "message": "ESMTP"}
            ]))
            .expect_calls(1)
            .and()
            .on_event("smtp_command")
            .and_event_data_contains("command", "MAIL FROM")
            .respond_with_actions(serde_json::json!([
                {"type": "send_smtp_ok", "message": "OK\r\n250 2.1.5 forged"}
            ]))
            .expect_calls(1)
            .and()
            .on_event("smtp_command")
            .and_event_data_contains("command", "RCPT TO")
            .respond_with_actions(serde_json::json!([
                {"type": "send_smtp_error", "code": 250, "message": "accepted after all"}
            ]))
            .expect_calls(1)
            .and()
            .on_event("smtp_command")
            .and_event_data_contains("command", "NOOP")
            .respond_with_actions(serde_json::json!([{"type": "send_smtp_ok"}]))
            .expect_calls(1)
            .and()
    });

    let server = start_netget_server(server_config).await?;
    let stream = TcpStream::connect(format!("127.0.0.1:{}", server.port)).await?;
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);
    assert!(read_line(&mut reader).await?.starts_with("220 "));

    write_half
        .write_all(b"MAIL FROM:<sender@client.example.com>\r\n")
        .await?;
    let reply = read_line(&mut reader).await?;
    assert!(reply.starts_with("451 "), "split reply written: {reply}");

    write_half
        .write_all(b"RCPT TO:<alice@example.com>\r\n")
        .await?;
    let reply = read_line(&mut reader).await?;
    assert!(reply.starts_with("451 "), "2xx error written: {reply}");

    // In step: the NOOP's own reply comes next, not a forged line left over from MAIL.
    write_half.write_all(b"NOOP\r\n").await?;
    assert_eq!(read_line(&mut reader).await?, "250 OK\r\n");

    server.wait_for_mocks(30).await;
    server.verify_mocks().await?;
    server.stop().await?;
    Ok(())
}

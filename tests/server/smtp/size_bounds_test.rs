//! SMTP's line and message limits and final DATA replies, through the listener with static answers.

use crate::helpers::E2EResult;
use netget::cli::management::ServerForm;
use netget::server::smtp::{
    smtp_message_event_data, MAX_EVENT_BODY_BYTES, MAX_EVENT_HEADERS, MAX_LINE_BYTES,
    MAX_MESSAGE_BYTES, MESSAGE_TOO_BIG_REPLY,
};
use netget::state::{app_state::AppState, AccessLogOwner, ServerId};
use serde_json::{json, Value};
use std::{fmt::Write as _, net::SocketAddr, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::TcpStream,
    sync::mpsc,
    time::timeout,
};

const COMPLETED_MESSAGE: &[u8] =
    b"Subject: SMTP fixture\r\n\r\nHello from the SMTP fixture.\r\n.\r\n";

fn answer(event_match: Value, action: Value) -> Value {
    json!({
        "event_pattern": "smtp_command",
        "match": event_match,
        "handler": {"type": "static", "actions": [action]},
    })
}

async fn start(message_actions: Option<Vec<Value>>) -> E2EResult<(AppState, ServerId, SocketAddr)> {
    let state = AppState::new_with_options(false, "http://127.0.0.1:1".into());
    let (status, _rx) = mpsc::unbounded_channel();
    let ok = json!({"type": "send_smtp_ok", "message": "2.0.0 Accepted"});
    let message_actions = message_actions.unwrap_or_else(|| vec![ok.clone()]);
    let server = ServerForm {
        protocol: "smtp".into(),
        host: Some("127.0.0.1".into()),
        port: Some(0),
        instruction: Some(String::new()),
        event_handlers: Some(vec![
            answer(
                json!({"command": "CONNECTION_ESTABLISHED"}),
                json!({"type": "send_smtp_greeting"}),
            ),
            answer(json!({"verb": "MAIL"}), ok.clone()),
            answer(json!({"verb": "RCPT"}), ok.clone()),
            answer(json!({"verb": "NOOP"}), ok),
            json!({
                "event_pattern": "smtp_command",
                "match": {"command": "."},
                "handler": {"type": "static", "actions": message_actions},
            }),
            answer(
                json!({"verb": "DATA"}),
                json!({"type": "send_smtp_start_data"}),
            ),
        ]),
        ..Default::default()
    }
    .create(&state, status)
    .await?;
    let address = state
        .get_server(server)
        .await
        .and_then(|instance| instance.local_addr)
        .expect("SMTP listener reported a bound address");
    Ok((state, server, address))
}

async fn read_reply(peer: &mut BufReader<TcpStream>) -> E2EResult<String> {
    let mut reply = String::new();
    timeout(Duration::from_secs(15), peer.read_line(&mut reply)).await??;
    Ok(reply)
}

async fn exchange(peer: &mut BufReader<TcpStream>, bytes: &[u8]) -> E2EResult<String> {
    timeout(Duration::from_secs(15), peer.get_mut().write_all(bytes)).await??;
    read_reply(peer).await
}

async fn enter_data(peer: &mut BufReader<TcpStream>) -> E2EResult<()> {
    let mail = format!("MAIL FROM:<sender@example.org> SIZE={MAX_MESSAGE_BYTES}\r\n");
    assert!(exchange(peer, mail.as_bytes()).await?.starts_with("250 "));
    assert!(exchange(peer, b"RCPT TO:<receiver@example.org>\r\n")
        .await?
        .starts_with("250 "));
    assert!(exchange(peer, b"DATA\r\n").await?.starts_with("354 "));
    Ok(())
}

#[tokio::test]
async fn smtp_command_line_boundary_includes_the_crlf() -> E2EResult<()> {
    let (state, server, address) = start(None).await?;
    let mut peer = BufReader::new(TcpStream::connect(address).await?);
    assert!(read_reply(&mut peer).await?.starts_with("220 "));
    let noop = |size| {
        let mut line = b"NOOP ".to_vec();
        line.resize(size - 2, b'x');
        line.extend_from_slice(b"\r\n");
        line
    };
    assert_eq!(
        exchange(&mut peer, &noop(MAX_LINE_BYTES)).await?,
        "250 2.0.0 Accepted\r\n"
    );
    assert_eq!(
        exchange(&mut peer, &noop(MAX_LINE_BYTES + 1)).await?,
        "500 5.5.2 Line too long\r\n"
    );
    assert!(
        read_reply(&mut peer).await?.is_empty(),
        "SMTP closed after 500"
    );
    state.remove_server(server).await;
    Ok(())
}

fn dot_stuffed_data(decoded_size: usize) -> Vec<u8> {
    let mut headers = String::new();
    for n in 0..=MAX_EVENT_HEADERS {
        write!(&mut headers, "X-Fixture-{n}: value-{n}\r\n").unwrap();
    }
    // One extra wire octet represents the leading body dot. The terminator is separate.
    let wire_size = decoded_size + 1;
    let mut message = headers.into_bytes();
    message.reserve(wire_size + 3 - message.len());
    message.extend_from_slice(b"\r\n..A line with a leading dot.\r\n");

    // Keep every body line within the ordinary 1000-octet line length for SMTP DATA.
    let mut line = [b'x'; 1000];
    line[998..].copy_from_slice(b"\r\n");
    while wire_size - message.len() > line.len() + 1 {
        message.extend_from_slice(&line);
    }
    message.resize(wire_size - 2, b'x');
    message.extend_from_slice(b"\r\n.\r\n");
    message
}

#[tokio::test]
async fn smtp_message_boundary_preserves_session_and_caps_the_event() -> E2EResult<()> {
    let (state, server, address) = start(None).await?;
    let mut peer = BufReader::new(TcpStream::connect(address).await?);
    assert!(read_reply(&mut peer).await?.starts_with("220 "));
    assert!(exchange(&mut peer, b"HELO fixture.example.org\r\n")
        .await?
        .starts_with("250 "));
    let over_size = format!(
        "MAIL FROM:<sender@example.org> SIZE={}\r\n",
        MAX_MESSAGE_BYTES + 1
    );
    assert_eq!(
        exchange(&mut peer, over_size.as_bytes()).await?,
        std::str::from_utf8(MESSAGE_TOO_BIG_REPLY)?
    );
    for (size, expected) in [
        (MAX_MESSAGE_BYTES, "250 2.0.0 Accepted\r\n"),
        (
            MAX_MESSAGE_BYTES + 1,
            std::str::from_utf8(MESSAGE_TOO_BIG_REPLY)?,
        ),
    ] {
        enter_data(&mut peer).await?;
        let encoded = dot_stuffed_data(size);
        assert_eq!(encoded.len() - b".\r\n".len(), size + 1);
        assert_eq!(exchange(&mut peer, &encoded).await?, expected);
    }
    assert_eq!(
        exchange(&mut peer, b"NOOP\r\n").await?,
        "250 2.0.0 Accepted\r\n"
    );

    let rows = state
        .list_access_logs_for(Some(AccessLogOwner::Server(server.as_u32())), None)
        .await;
    let mut messages = rows.iter().filter(|entry| entry.request["command"] == ".");
    let event = &messages
        .next()
        .expect("one accepted message is recorded")
        .request;
    assert!(
        messages.next().is_none(),
        "the oversized message reached the handler"
    );
    assert_eq!(event["message_bytes"], MAX_MESSAGE_BYTES);
    assert!(rows
        .iter()
        .all(|entry| entry.request["command"] != over_size.trim_end()));
    let headers = event["headers"].as_object().expect("message headers");
    assert_eq!(headers.len(), MAX_EVENT_HEADERS);
    let last = MAX_EVENT_HEADERS - 1;
    assert_eq!(
        headers[&format!("x-fixture-{last}")],
        format!("value-{last}")
    );
    let body = event["body"].as_str().expect("message body");
    assert_eq!(body.len(), MAX_EVENT_BODY_BYTES);
    assert!(body.starts_with(".A line with a leading dot.\n"));
    assert_eq!(event["body_truncated"], true);
    state.remove_server(server).await;
    Ok(())
}

#[test]
fn smtp_event_projection_preserves_the_exact_header_and_body_bounds() {
    const HEADER_VALUE_BYTES: usize = 1000;
    let first_line = "a".repeat(500);
    let line = format!("{}\n", "b".repeat(998));
    for extra in [0, 1] {
        let continuation = "c".repeat(HEADER_VALUE_BYTES - 501 + extra);
        let mut message = format!("X-Folded: {first_line}\n {continuation}\n");
        for index in 1..MAX_EVENT_HEADERS + extra {
            writeln!(message, "X-Fixture-{index}: value-{index}").unwrap();
        }
        let body_bytes = MAX_EVENT_BODY_BYTES + extra;
        let body = format!(
            "{}{}\n",
            line.repeat((body_bytes - 1) / line.len()),
            "b".repeat((body_bytes - 1) % line.len())
        );
        write!(message, "\n{body}").unwrap();
        let event = smtp_message_event_data(message.replace('\n', "\r\n").as_bytes());

        let headers = event["headers"].as_object().unwrap();
        assert_eq!(headers.len(), MAX_EVENT_HEADERS);
        assert!(headers.contains_key(&format!("x-fixture-{}", MAX_EVENT_HEADERS - 1)));
        assert!(!headers.contains_key(&format!("x-fixture-{MAX_EVENT_HEADERS}")));
        let header_value = format!("{first_line} {continuation}");
        assert_eq!(
            event["headers"]["x-folded"],
            header_value[..HEADER_VALUE_BYTES]
        );
        assert_eq!(event["body"], body[..MAX_EVENT_BODY_BYTES]);
        assert_eq!(
            event["body_truncated"].as_bool(),
            (extra > 0).then_some(true)
        );
    }
}

#[tokio::test]
async fn smtp_completed_data_requires_a_reply_and_returns_to_command_mode() -> E2EResult<()> {
    for (actions, expected) in [
        (None, "250 2.0.0 Accepted\r\n"),
        (
            Some(vec![]),
            "451 4.3.0 Temporary local error, try again later\r\n",
        ),
        (
            Some(vec![json!({"type": "wait_for_more"})]),
            "451 4.3.0 Temporary local error, try again later\r\n",
        ),
        (
            Some(vec![json!({"type": "send_smtp_start_data"})]),
            "451 4.3.0 Temporary local error, try again later\r\n",
        ),
    ] {
        let (state, server, address) = start(actions.clone()).await?;
        let mut peer = BufReader::new(TcpStream::connect(address).await?);
        assert!(read_reply(&mut peer).await?.starts_with("220 "));
        enter_data(&mut peer).await?;
        assert_eq!(
            exchange(&mut peer, COMPLETED_MESSAGE).await?,
            expected,
            "{actions:?}"
        );
        assert_eq!(
            exchange(&mut peer, b"NOOP\r\n").await?,
            "250 2.0.0 Accepted\r\n"
        );
        state.remove_server(server).await;
    }
    Ok(())
}

#[tokio::test]
async fn smtp_completed_data_replies_before_a_handler_requested_close() -> E2EResult<()> {
    let close = json!({"type": "close_connection"});
    for (actions, expected) in [
        (
            vec![close.clone()],
            "451 4.3.0 Temporary local error, try again later\r\n",
        ),
        (
            vec![
                close,
                json!({"type": "send_smtp_ok", "message": "2.0.0 Queued"}),
            ],
            "250 2.0.0 Queued\r\n",
        ),
    ] {
        let (state, server, address) = start(Some(actions)).await?;
        let mut peer = BufReader::new(TcpStream::connect(address).await?);
        assert!(read_reply(&mut peer).await?.starts_with("220 "));
        enter_data(&mut peer).await?;
        assert_eq!(exchange(&mut peer, COMPLETED_MESSAGE).await?, expected);
        assert_eq!(read_reply(&mut peer).await?, "", "expected EOF after reply");
        state.remove_server(server).await;
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn smtp_times_out_an_idle_data_transfer_and_accepts_one_before_the_deadline() -> E2EResult<()>
{
    // Prevent automatic clock advances while the loopback sockets are serving requests.
    let (release_clock, hold_clock) = std::sync::mpsc::channel::<()>();
    let clock_guard = tokio::task::spawn_blocking(move || {
        let _ = hold_clock.recv_timeout(Duration::from_secs(20));
    });

    let (state, server, address) = start(None).await?;
    let mut idle = BufReader::new(TcpStream::connect(address).await?);
    let mut active = BufReader::new(TcpStream::connect(address).await?);
    for peer in [&mut idle, &mut active] {
        assert!(read_reply(peer).await?.starts_with("220 "));
        assert!(exchange(peer, b"HELO fixture.example.org\r\n")
            .await?
            .starts_with("250 "));
        enter_data(peer).await?;
    }

    tokio::time::advance(Duration::from_secs(299)).await;
    assert_eq!(
        exchange(&mut active, COMPLETED_MESSAGE).await?,
        "250 2.0.0 Accepted\r\n"
    );

    tokio::time::advance(Duration::from_secs(2)).await;
    assert_eq!(
        read_reply(&mut idle).await?,
        "421 4.4.2 Timeout waiting for command\r\n"
    );
    assert_eq!(read_reply(&mut idle).await?, "", "expected EOF after 421");
    assert_eq!(
        exchange(&mut active, b"NOOP\r\n").await?,
        "250 2.0.0 Accepted\r\n"
    );

    state.remove_server(server).await;
    drop(release_clock);
    clock_guard.await?;
    Ok(())
}

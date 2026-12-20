//! SMTP's line and message limits, through the normal listener with static answers.

use crate::helpers::E2EResult;
use netget::cli::management::ServerForm;
use netget::server::smtp::{
    MAX_EVENT_BODY_BYTES, MAX_EVENT_HEADERS, MAX_LINE_BYTES, MAX_MESSAGE_BYTES,
    MESSAGE_TOO_BIG_REPLY,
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

fn answer(event_match: Value, action: Value) -> Value {
    json!({
        "event_pattern": "smtp_command",
        "match": event_match,
        "handler": {"type": "static", "actions": [action]},
    })
}

async fn start() -> E2EResult<(AppState, ServerId, SocketAddr)> {
    let state = AppState::new_with_options(false, "http://127.0.0.1:1".into());
    let (status, _rx) = mpsc::unbounded_channel();
    let ok = json!({"type": "send_smtp_ok", "message": "2.0.0 Accepted"});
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
            answer(json!({"verb": "NOOP"}), ok.clone()),
            answer(json!({"command": "."}), ok),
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

#[tokio::test]
async fn smtp_command_line_boundary_includes_the_crlf() -> E2EResult<()> {
    let (state, server, address) = start().await?;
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

fn message_of_size(size: usize) -> Vec<u8> {
    let mut headers = String::new();
    for n in 0..=MAX_EVENT_HEADERS {
        write!(&mut headers, "X-Fixture-{n}: value-{n}\r\n").unwrap();
    }
    let mut message = headers.into_bytes();
    message.reserve(size + 3 - message.len());
    message.extend_from_slice(b"\r\n");

    // Keep every body line within the ordinary 1000-octet line length for SMTP DATA.
    let mut line = [b'x'; 1000];
    line[998..].copy_from_slice(b"\r\n");
    while size - message.len() > line.len() + 1 {
        message.extend_from_slice(&line);
    }
    message.resize(size - 2, b'x');
    message.extend_from_slice(b"\r\n.\r\n");
    message
}

#[tokio::test]
async fn smtp_message_boundary_preserves_session_and_caps_the_event() -> E2EResult<()> {
    let (state, server, address) = start().await?;
    let mut peer = BufReader::new(TcpStream::connect(address).await?);
    assert!(read_reply(&mut peer).await?.starts_with("220 "));
    for (size, expected) in [
        (MAX_MESSAGE_BYTES, "250 2.0.0 Accepted\r\n"),
        (
            MAX_MESSAGE_BYTES + 1,
            std::str::from_utf8(MESSAGE_TOO_BIG_REPLY)?,
        ),
    ] {
        assert!(exchange(&mut peer, b"MAIL FROM:<sender@example.org>\r\n")
            .await?
            .starts_with("250 "));
        assert!(exchange(&mut peer, b"RCPT TO:<receiver@example.org>\r\n")
            .await?
            .starts_with("250 "));
        assert!(exchange(&mut peer, b"DATA\r\n").await?.starts_with("354 "));
        assert_eq!(exchange(&mut peer, &message_of_size(size)).await?, expected);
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
    let headers = event["headers"].as_object().expect("message headers");
    assert_eq!(headers.len(), MAX_EVENT_HEADERS);
    let last = MAX_EVENT_HEADERS - 1;
    assert_eq!(
        headers[&format!("x-fixture-{last}")],
        format!("value-{last}")
    );
    assert_eq!(
        event["body"].as_str().expect("message body").len(),
        MAX_EVENT_BODY_BYTES
    );
    assert_eq!(event["body_truncated"], true);
    state.remove_server(server).await;
    Ok(())
}

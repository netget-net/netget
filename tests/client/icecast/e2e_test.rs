//! The Icecast client driven by a mocked model against a hand-written server: the model opens
//! the client, reads the status page, sets a title built from what the page said, and
//! disconnects. The metadata update is asserted as the request line the server received.
//!
//! LLM call budget: 4 (`open_client`, `icecast_connected`, `icecast_status_read`,
//! `icecast_admin_answered`).
use crate::helpers::*;
use serde_json::json;
use std::time::Duration;
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
    sync::mpsc,
};

#[tokio::test]
async fn the_model_drives_an_icecast_session() -> E2EResult<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let remote = listener.local_addr()?.to_string();
    let (seen_tx, mut seen) = mpsc::unbounded_channel::<String>();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let seen_tx = seen_tx.clone();
            tokio::spawn(async move {
                let mut r = BufReader::new(stream);
                let mut first = String::new();
                if r.read_line(&mut first).await.unwrap_or(0) == 0 {
                    // The client's startup probe: it connects and closes.
                    return;
                }
                loop {
                    let mut line = String::new();
                    if r.read_line(&mut line).await.unwrap() == 0 || line == "\r\n" {
                        break;
                    }
                }
                let body = if first.starts_with("GET /status-json.xsl") {
                    r#"{"icestats":{"server_id":"Icecast 2.4.4","source":{"listenurl":"http://127.0.0.1/live.mp3","title":"Morning Show","listeners":3}}}"#
                } else {
                    "<?xml version=\"1.0\"?>\n<iceresponse><message>Metadata update successful</message><return>1</return></iceresponse>\n"
                };
                let _ = seen_tx.send(first.trim_end().to_string());
                let reply = format!(
                    "HTTP/1.0 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                r.get_mut().write_all(reply.as_bytes()).await.unwrap();
            });
        }
    });
    let config = NetGetConfig::new(format!(
        "Connect to the Icecast server at {remote} and append ' (live)' to the current title"
    ))
    .with_mock(move |mock| {
        mock.on_instruction_containing("Connect to the Icecast server")
            .respond_with_actions(json!([{
                "type": "open_client",
                "protocol": "icecast",
                "remote_addr": remote,
                "instruction": "Append ' (live)' to the current title",
                "startup_params": {"source_password": "hackme"}
            }]))
            .expect_calls(1)
            .and()
            .on_event("icecast_connected")
            .respond_with_actions(json!([{"type": "icecast_status"}]))
            .expect_calls(1)
            .and()
            .on_event("icecast_status_read")
            .respond_with_actions_from_event(|event| {
                let title = event["icestats"]["source"]["title"].as_str().unwrap();
                json!([{"type": "icecast_update_metadata", "mount": "/live.mp3", "song": format!("{title} (live)")}])
            })
            .expect_calls(1)
            .and()
            .on_event("icecast_admin_answered")
            .respond_with_actions(json!([{"type": "disconnect"}]))
            .expect_calls(1)
            .and()
    });
    let netget = start_netget_client(config).await?;
    let mut lines = Vec::new();
    while lines.len() < 2 {
        let line = tokio::time::timeout(Duration::from_secs(60), seen.recv())
            .await
            .map_err(|_| format!("the client sent only {lines:?}"))?
            .ok_or("the fixture stopped")?;
        lines.push(line);
    }
    assert_eq!(lines[0], "GET /status-json.xsl HTTP/1.0");
    assert_eq!(
        lines[1],
        "GET /admin/metadata?mode=updinfo&mount=%2Flive.mp3&song=Morning%20Show%20%28live%29 HTTP/1.0"
    );
    netget.wait_for_mocks(30).await;
    netget.verify_mocks().await?;
    netget.stop().await?;
    Ok(())
}

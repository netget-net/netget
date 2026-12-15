//! The MPD client driven by a mocked model against a hand-written server: the model opens the
//! client, asks for the status, sets the volume from what the status said, and disconnects.
//! Each of the model's commands is asserted as the line the server received.
//!
//! LLM call budget: 4 (`open_client`, `mpd_connected`, `mpd_response` status,
//! `mpd_response` setvol).
use crate::helpers::*;
use serde_json::json;
use std::time::Duration;
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
};

#[tokio::test]
async fn the_model_drives_an_mpd_session() -> E2EResult<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let remote = listener.local_addr()?.to_string();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut r = BufReader::new(stream);
        r.get_mut().write_all(b"OK MPD 0.24.0\n").await.unwrap();
        let mut seen = Vec::new();
        loop {
            let mut line = String::new();
            if r.read_line(&mut line).await.unwrap() == 0 {
                return seen;
            }
            let reply: &[u8] = match line.as_str() {
                "status\n" => b"volume: 20\nstate: stop\nOK\n",
                _ => b"OK\n",
            };
            seen.push(line);
            r.get_mut().write_all(reply).await.unwrap();
        }
    });
    let config = NetGetConfig::new(format!(
        "Connect to the MPD server at {remote} and raise its volume by 15"
    ))
    .with_mock(move |mock| {
        mock.on_instruction_containing("Connect to the MPD server")
            .respond_with_actions(json!([{
                "type": "open_client",
                "protocol": "mpd",
                "remote_addr": remote,
                "instruction": "Raise the volume by 15"
            }]))
            .expect_calls(1)
            .and()
            .on_event("mpd_connected")
            .respond_with_actions(json!([{"type": "mpd_command", "command": "status"}]))
            .expect_calls(1)
            .and()
            .on_event("mpd_response")
            .and_event_data_contains("command", "status")
            .respond_with_actions_from_event(|event| {
                let volume: u64 = event["fields"][0]["value"].as_str().unwrap().parse().unwrap();
                json!([{"type": "mpd_command", "command": "setvol", "argv": [(volume + 15).to_string()]}])
            })
            .expect_calls(1)
            .and()
            .on_event("mpd_response")
            .and_event_data_contains("command", "setvol")
            .respond_with_actions(json!([{"type": "disconnect"}]))
            .expect_calls(1)
            .and()
    });
    let netget = start_netget_client(config).await?;
    let seen = tokio::time::timeout(Duration::from_secs(60), server)
        .await
        .map_err(|_| "the client never disconnected")??;
    assert_eq!(seen, ["status\n", "setvol \"35\"\n", "close\n"]);
    netget.wait_for_mocks(30).await;
    netget.verify_mocks().await?;
    netget.stop().await?;
    Ok(())
}

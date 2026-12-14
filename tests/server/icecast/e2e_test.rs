//! The Icecast server driven by a mocked model: the model opens the server, then answers a
//! listener on a mount with no source by supplying a short stream with its own title, and a
//! second mount with a refusal.
//!
//! LLM call budget: 3 (`open_server`, two `icecast_listener`).
use super::wire_test::get;
use crate::server::helpers::{start_netget_server, E2EResult, NetGetConfig};
use netget::server::icecast::http::IcyReader;
use serde_json::json;
use std::net::SocketAddr;

#[tokio::test]
async fn the_model_answers_listeners() -> E2EResult<()> {
    let config = NetGetConfig::new(
        "listen on port {AVAILABLE_PORT} via icecast. Serve a short ident on /ident and refuse everything else.",
    )
    .with_mock(|mock| {
        mock.on_instruction_containing("via icecast")
            .respond_with_actions(json!([{
                "type": "open_server",
                "base_stack": "icecast",
                "port": 0,
                "instruction": "Serve a short ident on /ident and refuse everything else"
            }]))
            .expect_calls(1)
            .and()
            .on_event("icecast_listener")
            .and_event_data_contains("mount", "/ident")
            .respond_with_actions(json!([{
                "type": "icecast_stream", "data": "4944330400", "encoding": "hex",
                "content_type": "audio/mpeg", "name": "NetGet Radio", "title": "Station ident"
            }]))
            .expect_calls(1)
            .and()
            .on_event("icecast_listener")
            .and_event_data_contains("mount", "/other")
            .respond_with_actions(json!([{"type": "icecast_reject", "status": 404, "reason": "Not Found"}]))
            .expect_calls(1)
            .and()
    });
    let server = start_netget_server(config).await?;
    let addr = SocketAddr::from(([127, 0, 0, 1], server.port));
    let (head, body) = get(addr, "/ident", "Icy-MetaData: 1\r\n").await;
    assert_eq!(head[0], "HTTP/1.0 200 OK");
    assert!(
        head.contains(&"icy-name: NetGet Radio".to_string()),
        "{head:?}"
    );
    assert!(head.contains(&"icy-metaint: 16000".to_string()), "{head:?}");
    let (audio, titles) = IcyReader::new(Some(16000)).unwrap().feed(&body);
    assert_eq!((audio, titles.len()), (5, 0));
    assert_eq!(body, [0x49, 0x44, 0x33, 0x04, 0x00]);
    let (head, _) = get(addr, "/other", "").await;
    assert_eq!(head[0], "HTTP/1.0 404 Not Found");
    server.wait_for_mocks(30).await;
    server.verify_mocks().await?;
    server.stop().await?;
    Ok(())
}

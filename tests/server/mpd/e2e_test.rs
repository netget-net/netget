//! The MPD server driven by a mocked model: the model opens the server, then answers a
//! status request with fields and a play request with an ACK, while a hand-written client
//! checks each reply on the wire.
//!
//! LLM call budget: 3 (`open_server`, `mpd_command` status, `mpd_command` play).
use super::wire_test::Peer;
use crate::server::helpers::{start_netget_server, E2EResult, NetGetConfig};
use serde_json::json;
use std::net::SocketAddr;

#[tokio::test]
async fn the_model_answers_an_mpd_client() -> E2EResult<()> {
    let config = NetGetConfig::new(
        "listen on port {AVAILABLE_PORT} via mpd. Be a paused jazz player with an empty queue.",
    )
    .with_mock(|mock| {
        mock.on_instruction_containing("via mpd")
            .respond_with_actions(json!([{
                "type": "open_server",
                "base_stack": "mpd",
                "port": 0,
                "instruction": "Be a paused jazz player with an empty queue"
            }]))
            .expect_calls(1)
            .and()
            .on_event("mpd_command")
            .and_event_data_contains("command", "status")
            .respond_with_actions(json!([{
                "type": "mpd_response",
                "fields": [{"key": "volume", "value": 55}, {"key": "state", "value": "pause"}]
            }]))
            .expect_calls(1)
            .and()
            .on_event("mpd_command")
            .and_event_data_contains("command", "play")
            .respond_with_actions(json!([{
                "type": "mpd_error", "code": "no_exist", "message": "the queue is empty"
            }]))
            .expect_calls(1)
            .and()
    });
    let server = start_netget_server(config).await?;
    let mut peer = Peer::connect(SocketAddr::from(([127, 0, 0, 1], server.port))).await;
    // ping is the server's own: no model call.
    assert_eq!(peer.ask("ping\n").await, ["OK"]);
    assert_eq!(
        peer.ask("status\n").await,
        ["volume: 55", "state: pause", "OK"]
    );
    assert_eq!(
        peer.ask("play 0\n").await,
        ["ACK [50@0] {play} the queue is empty"]
    );
    server.wait_for_mocks(30).await;
    server.verify_mocks().await?;
    server.stop().await?;
    Ok(())
}

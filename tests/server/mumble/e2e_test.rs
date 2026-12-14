//! The Mumble server driven by a mocked model: the model opens the server with a channel, lets
//! one user in with its own welcome, refuses another with a reject type, and answers a channel
//! message in the channel.
//!
//! LLM call budget: 4 (`open_server`, two `mumble_authenticate`, `mumble_text_message`).
use super::wire_test::Client;
use crate::server::helpers::{start_netget_server, E2EResult, NetGetConfig};
use netget::server::mumble::proto::{self, reject};
use serde_json::json;
use std::net::SocketAddr;

#[tokio::test]
async fn the_model_admits_refuses_and_chats() -> E2EResult<()> {
    let config = NetGetConfig::new(
        "listen on port {AVAILABLE_PORT} via mumble. A team server with an Engineering channel; \
         let alice in, refuse everyone else, and answer questions about the stand-up.",
    )
    .with_mock(|mock| {
        mock.on_instruction_containing("via mumble")
            .respond_with_actions(json!([{
                "type": "open_server",
                "base_stack": "mumble",
                "port": 0,
                "instruction": "Let alice in, refuse everyone else, answer stand-up questions",
                "startup_params": {"channels": ["Engineering"]}
            }]))
            .expect_calls(1)
            .and()
            .on_event("mumble_authenticate")
            .and_event_data_contains("username", "alice")
            .respond_with_actions(
                json!([{"type": "mumble_accept", "welcome_text": "Welcome, alice"}]),
            )
            .expect_calls(1)
            .and()
            .on_event("mumble_authenticate")
            .respond_with_actions(json!([{
                "type": "mumble_reject",
                "reason": "This server is for the team only",
                "kind": "wrong_password"
            }]))
            .expect_calls(1)
            .and()
            .on_event("mumble_text_message")
            .and_event_data_contains("text", "stand-up")
            .respond_with_actions(json!([{
                "type": "mumble_send_text",
                "text": "The stand-up is at 9:30",
                "to": "channel"
            }]))
            .expect_calls(1)
            .and()
    });
    let server = start_netget_server(config).await?;
    let addr = SocketAddr::from(([127, 0, 0, 1], server.port));

    let mut alice = Client::connect(addr).await;
    let sync = alice.login("alice", 2).await;
    assert_eq!(sync.welcome_text.as_deref(), Some("Welcome, alice"));
    alice.text_to_channel(0, "When is the stand-up?").await;
    let reply: proto::TextMessage = alice.expect(proto::TEXT_MESSAGE).await;
    assert_eq!(reply.message, "The stand-up is at 9:30");
    assert_eq!(reply.channel_id, vec![0]);

    let mut mallory = Client::connect(addr).await;
    mallory.authenticate("mallory", Some("guess")).await;
    let refused: proto::Reject = mallory.expect(proto::REJECT).await;
    assert_eq!(refused.kind, Some(reject::WRONG_USER_PW));
    assert_eq!(
        refused.reason.as_deref(),
        Some("This server is for the team only")
    );
    mallory.closed().await;

    server.wait_for_mocks(30).await;
    server.verify_mocks().await?;
    server.stop().await?;
    Ok(())
}

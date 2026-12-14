//! The Chromecast receiver driven by a mocked model: the model opens the receiver, answers a
//! GET_STATUS with its status, and refuses a LAUNCH of an app it does not have.
//!
//! LLM call budget: 3 (`open_server`, two `cast_message`).
use super::wire_test::Sender;
use crate::server::helpers::{start_netget_server, E2EResult, NetGetConfig};
use netget::server::chromecast::wire;
use serde_json::json;
use std::net::SocketAddr;

#[tokio::test]
async fn the_model_answers_a_sender() -> E2EResult<()> {
    let config = NetGetConfig::new(
        "listen on port {AVAILABLE_PORT} via chromecast. Be a TV at volume 0.7 that can launch nothing.",
    )
    .with_mock(|mock| {
        mock.on_instruction_containing("via chromecast")
            .respond_with_actions(json!([{
                "type": "open_server",
                "base_stack": "chromecast",
                "port": 0,
                "instruction": "Be a TV at volume 0.7 that can launch nothing"
            }]))
            .expect_calls(1)
            .and()
            .on_event("cast_message")
            .and_event_data_contains("type", "GET_STATUS")
            .respond_with_actions(json!([{
                "type": "cast_send",
                "payload": {"type": "RECEIVER_STATUS", "status": {"volume": {"level": 0.7, "muted": false}, "applications": []}}
            }]))
            .expect_calls(1)
            .and()
            .on_event("cast_message")
            .and_event_data_contains("type", "LAUNCH")
            .respond_with_actions(json!([{
                "type": "cast_send",
                "payload": {"type": "LAUNCH_ERROR", "reason": "NOT_FOUND"}
            }]))
            .expect_calls(1)
            .and()
    });
    let server = start_netget_server(config).await?;
    let addr = SocketAddr::from(([127, 0, 0, 1], server.port));
    let mut sender = Sender::open(addr).await;
    sender
        .send(
            wire::NS_CONNECTION,
            wire::PLATFORM,
            json!({"type":"CONNECT"}),
        )
        .await;
    sender
        .send(
            wire::NS_RECEIVER,
            wire::PLATFORM,
            json!({"type":"GET_STATUS","requestId":1}),
        )
        .await;
    let (_, status) = sender.recv_json().await;
    assert_eq!(status["type"], "RECEIVER_STATUS");
    assert_eq!(status["requestId"], 1);
    assert_eq!(status["status"]["volume"]["level"], 0.7);
    sender
        .send(
            wire::NS_RECEIVER,
            wire::PLATFORM,
            json!({"type":"LAUNCH","appId":"233637DE","requestId":2}),
        )
        .await;
    let (_, refused) = sender.recv_json().await;
    assert_eq!(
        refused,
        json!({"type":"LAUNCH_ERROR","reason":"NOT_FOUND","requestId":2})
    );
    server.wait_for_mocks(30).await;
    server.verify_mocks().await?;
    server.stop().await?;
    Ok(())
}

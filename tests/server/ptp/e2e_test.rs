//! The PTP grandmaster driven by a mocked model: the model opens the server and grants a
//! slave unicast Sync for a duration it chooses; the hand-written slave then receives Sync and
//! Follow_Up. The model is asked once per new grant.
//!
//! LLM call budget: 2 (`open_server`, `ptp_unicast_request`).
use super::wire_test::{request, Slave};
use crate::server::helpers::{start_netget_server, E2EResult, NetGetConfig};
use netget::server::ptp::codec::{message, Negotiation};
use serde_json::json;
use std::net::SocketAddr;

#[tokio::test]
async fn the_model_grants_unicast_sync() -> E2EResult<()> {
    let config =
        NetGetConfig::new("listen on port {AVAILABLE_PORT} via ptp. Grant slaves 45 seconds.")
            .with_mock(|mock| {
                mock.on_instruction_containing("via ptp")
                    .respond_with_actions(json!([{
                        "type": "open_server", "base_stack": "ptp", "port": 0,
                        "instruction": "Grant slaves 45 seconds"
                    }]))
                    .expect_calls(1)
                    .and()
                    .on_event("ptp_unicast_request")
                    .and_event_data_contains("message_type", "sync")
                    .respond_with_actions(json!([{"type": "ptp_grant_unicast", "duration": 45}]))
                    .expect_calls(1)
                    .and()
            });
    let server = start_netget_server(config).await?;
    let mut slave = Slave::new(SocketAddr::from(([127, 0, 0, 1], server.port))).await;
    slave.signal(&[request(message::SYNC, 0, 300)]).await;
    let answer = slave.answer().await;
    assert!(matches!(
        answer[0],
        Negotiation::Grant {
            duration: 45,
            kind: message::SYNC,
            ..
        }
    ));
    slave.event_of(message::SYNC).await;
    slave.general_of(message::FOLLOW_UP).await;
    server.wait_for_mocks(30).await;
    server.verify_mocks().await?;
    server.stop().await?;
    Ok(())
}

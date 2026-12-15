//! The gpsd server driven by a mocked model: the model opens the server, answers a JSON watch
//! with a fix (repeated without asking again) and a poll with "no fix yet".
//!
//! LLM call budget: 3 (`open_server`, `gpsd_watch`, `gpsd_poll`).
use super::wire_test::{assert_munich_tpv, Client, MUNICH};
use crate::server::helpers::{start_netget_server, E2EResult, NetGetConfig};
use serde_json::json;
use std::net::SocketAddr;

#[tokio::test]
async fn the_model_answers_a_watch_and_a_poll() -> E2EResult<()> {
    let config = NetGetConfig::new(
        "listen on port {AVAILABLE_PORT} via gpsd. Be a GPS receiver parked in Munich.",
    )
    .with_mock(|mock| {
        mock.on_instruction_containing("via gpsd")
            .respond_with_actions(json!([{
                "type": "open_server",
                "base_stack": "gpsd",
                "port": 0,
                "instruction": "Be a GPS receiver parked in Munich",
                "startup_params": {"device_path": "/dev/ttyACM0", "report_interval_secs": 1}
            }]))
            .expect_calls(1)
            .and()
            .on_event("gpsd_watch")
            .and_event_data_contains("device", "/dev/ttyACM0")
            .respond_with_actions(json!([{"type": "gpsd_fix", "sentences": MUNICH}]))
            .expect_calls(1)
            .and()
            .on_event("gpsd_poll")
            .respond_with_actions(json!([{"type": "gpsd_no_fix"}]))
            .expect_calls(1)
            .and()
    });
    let server = start_netget_server(config).await?;
    let addr = SocketAddr::from(([127, 0, 0, 1], server.port));
    let mut watcher = Client::greeted(addr).await;
    watcher
        .send("?WATCH={\"enable\":true,\"json\":true};")
        .await;
    watcher.object("DEVICES").await;
    watcher.object("WATCH").await;
    let first = watcher.object("TPV").await;
    assert_munich_tpv(&first, "/dev/ttyACM0");
    watcher.object("SKY").await;
    // The repeat is the same answer, not another model call.
    assert_eq!(watcher.object("TPV").await, first);
    let mut poller = Client::greeted(addr).await;
    let poll = poller.ask("?POLL;", "POLL").await;
    assert_eq!(poll["tpv"][0]["mode"], 1);
    server.wait_for_mocks(30).await;
    server.verify_mocks().await?;
    server.stop().await?;
    Ok(())
}

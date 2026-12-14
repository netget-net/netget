//! The BMC driven by a mocked model, with ipmitool as the console: the model opens the server,
//! accepts the session with the password it chooses and answers Get Device ID from named
//! fields. Channel capabilities, cipher suites, RAKP and the privilege level are mechanical.
//!
//! LLM call budget: 3 (`open_server`, `ipmi_session_request`, `ipmi_command`).
use super::support::ipmitool;
use crate::server::helpers::{start_netget_server, E2EResult, NetGetConfig};
use serde_json::json;

#[tokio::test]
async fn the_model_runs_a_bmc_for_ipmitool() -> E2EResult<()> {
    let config = NetGetConfig::new("listen on port {AVAILABLE_PORT} via ipmi. Be a BMC; admin's password is hunter22.")
        .with_mock(|mock| {
            mock.on_instruction_containing("via ipmi")
                .respond_with_actions(json!([{
                    "type": "open_server", "base_stack": "ipmi", "port": 0,
                    "instruction": "Be a BMC; admin's password is hunter22"
                }]))
                .expect_calls(1)
                .and()
                .on_event("ipmi_session_request")
                .and_event_data_contains("username", "admin")
                .respond_with_actions(json!([{"type": "ipmi_accept_session", "password": "hunter22"}]))
                .expect_calls(1)
                .and()
                .on_event("ipmi_command")
                .respond_with_actions_from_event(|event| {
                    assert_eq!(event["command_name"], "get_device_id");
                    json!([{"type": "ipmi_device_id", "firmware_major": 4, "firmware_minor": 2, "manufacturer_id": 10876}])
                })
                .expect_calls(1)
                .and()
        });
    let server = start_netget_server(config).await?;
    let (ok, out) = ipmitool(server.port, "admin", "hunter22", 17, &["mc", "info"]).await;
    assert!(ok, "{out}");
    assert!(
        out.contains("4.02"),
        "the model's firmware revision:\n{out}"
    );
    assert!(out.contains("10876"), "the model's manufacturer:\n{out}");
    server.wait_for_mocks(30).await;
    server.verify_mocks().await?;
    server.stop().await?;
    Ok(())
}

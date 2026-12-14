//! The DAP client through the real binary with a mocked model, against NetGet's own debug
//! adapter (also the real binary, with a static debuggee): on connect the model launches; once
//! initialized it sets a breakpoint and finishes configuration; at the stop it asks for the
//! stack, and from the answer it disconnects. Eight client model calls (three of them the
//! responses that need nothing) and one for the adapter.
use crate::helpers::{start_netget_client, start_netget_server, E2EResult, NetGetConfig};
use serde_json::json;

#[tokio::test]
async fn the_model_drives_a_debug_session() -> E2EResult<()> {
    let server_config = NetGetConfig::new(
        "Listen on port {AVAILABLE_PORT} via DAP. Stop at the first breakpoint.",
    )
    .with_mock(|mock| {
        mock.on_instruction_containing("via DAP")
            .respond_with_actions(json!([{
                "type": "open_server",
                "port": 0,
                "base_stack": "DAP",
                "instruction": "Stop at the first breakpoint",
                "event_handlers": [
                    {"event_pattern": "dap_configuration_done", "handler": {"type": "static", "actions": [{"type": "dap_stopped", "reason": "breakpoint", "thread_id": 1}]}},
                    {"event_pattern": "dap_stack_trace", "handler": {"type": "static", "actions": [{"type": "dap_stack_trace_result", "frames": [{"id": 1, "name": "main", "source_path": "/work/main.py", "line": 3}]}]}},
                    {"event_pattern": "*", "handler": {"type": "static", "actions": [{"type": "dap_ok"}]}}
                ]
            }]))
            .expect_calls(1)
            .and()
    });
    let server = start_netget_server(server_config).await?;

    let client_config = NetGetConfig::new(format!(
        "Connect to 127.0.0.1:{} via DAP. Break on line 3 of /work/main.py and look at the stack.",
        server.port
    ))
    .with_mock(|mock| {
        mock.on_instruction_containing("Connect to")
            .and_instruction_containing("via DAP")
            .respond_with_actions(json!([{
                "type": "open_client",
                "remote_addr": format!("127.0.0.1:{}", server.port),
                "protocol": "DAP",
                "instruction": "Break on line 3 of /work/main.py and look at the stack"
            }]))
            .expect_calls(1)
            .and()
            .on_event("dap_connected")
            .and_event_data_contains("features", "configuration_done_request")
            .respond_with_actions(json!([{"type": "dap_request", "command": "launch", "program": "/work/main.py"}]))
            .expect_calls(1)
            .and()
            .on_event("dap_session")
            .and_event_data_contains("state", "initialized")
            .respond_with_actions(json!([
                {"type": "dap_request", "command": "set_breakpoints", "source_path": "/work/main.py", "lines": [3]},
                {"type": "dap_request", "command": "configuration_done"}
            ]))
            .expect_calls(1)
            .and()
            .on_event("dap_stopped")
            .and_event_data_contains("reason", "breakpoint")
            .respond_with_actions_from_event(|event| {
                json!([{"type": "dap_request", "command": "stack_trace", "thread_id": event["thread_id"]}])
            })
            .expect_calls(1)
            .and()
            // The adapter's stack, as the event the model sees.
            .on_event("dap_response")
            .and_event_data_contains("command", "stack_trace")
            .and_event_data_contains("frames", "\"line\":3")
            .respond_with_actions(json!([{"type": "disconnect"}]))
            .expect_calls(1)
            .and()
            // The other responses (launch, set_breakpoints, configuration_done) need nothing.
            .on_event("dap_response")
            .respond_with_actions(json!([]))
            .expect_calls(3)
            .and()
    });
    let client = start_netget_client(client_config).await?;

    server.wait_for_mocks(30).await;
    client.wait_for_mocks(30).await;
    server.verify_mocks().await?;
    client.verify_mocks().await?;
    server.stop().await?;
    client.stop().await?;
    Ok(())
}

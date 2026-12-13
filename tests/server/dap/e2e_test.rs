//! The debug adapter through the real binary with a mocked model: the prompt opens the
//! adapter, and the model invents a stop, a thread, a stack and the end of the program from
//! the fields of each event. Six model calls.
use super::wire_test::Peer;
use crate::helpers::{start_netget_server, E2EResult, NetGetConfig};
use serde_json::{json, Value};
use std::net::SocketAddr;

#[tokio::test]
async fn the_model_invents_the_debuggee() -> E2EResult<()> {
    let config = NetGetConfig::new(
        "Listen on port {AVAILABLE_PORT} via DAP. Pretend to debug a Python program.",
    )
    .with_mock(|mock| {
        mock.on_instruction_containing("via DAP")
            .respond_with_actions(json!([{
                "type": "open_server",
                "port": 0,
                "base_stack": "DAP",
                "instruction": "Pretend to debug a Python program with one thread"
            }]))
            .expect_calls(1)
            .and()
            .on_event("dap_launch")
            .and_event_data_contains("program", "/work/main.py")
            .respond_with_actions(json!([{"type": "dap_ok"}]))
            .expect_calls(1)
            .and()
            // The breakpoint lines arrive in the event, and the model binds them.
            .on_event("dap_set_breakpoints")
            .respond_with_actions_from_event(|event| {
                let lines = event["lines"].as_array().cloned().unwrap_or_default();
                json!([{"type": "dap_breakpoints_result", "breakpoints": lines.iter().map(|l| json!({"line": l})).collect::<Vec<_>>()}])
            })
            .expect_calls(1)
            .and()
            .on_event("dap_configuration_done")
            .respond_with_actions_from_event(|event| {
                json!([{"type": "dap_stopped", "reason": "breakpoint", "thread_id": 1,
                        "hit_breakpoint_ids": [event["breakpoints"][0]["id"]]}])
            })
            .expect_calls(1)
            .and()
            .on_event("dap_stack_trace")
            .and_event_data_contains("stop_reason", "breakpoint")
            .respond_with_actions_from_event(|event| {
                json!([{"type": "dap_stack_trace_result", "frames": [{
                    "id": 1, "name": "main",
                    "source_path": event["breakpoints"][0]["source_path"],
                    "line": event["breakpoints"][0]["line"]}]}])
            })
            .expect_calls(1)
            .and()
            .on_event("dap_execution")
            .and_event_data_contains("command", "continue")
            .respond_with_actions(json!([
                {"type": "dap_output", "category": "stdout", "output": "done\n"},
                {"type": "dap_terminated"}
            ]))
            .expect_calls(1)
            .and()
    });
    let server = start_netget_server(config).await?;
    let mut peer = Peer::connect(SocketAddr::from(([127, 0, 0, 1], server.port))).await;

    peer.initialize().await;
    peer.event("initialized").await;
    let launch = peer
        .call("launch", json!({"program": "/work/main.py"}))
        .await;
    assert_eq!(launch["success"], true, "{launch}");
    let set = peer
        .call(
            "setBreakpoints",
            json!({"source": {"path": "/work/main.py"}, "breakpoints": [{"line": 7}]}),
        )
        .await;
    assert_eq!(set["body"]["breakpoints"][0]["verified"], true, "{set}");
    let done = peer.call("configurationDone", Value::Null).await;
    assert_eq!(done["success"], true, "{done}");
    let stopped = peer.event("stopped").await;
    assert_eq!(stopped["hitBreakpointIds"], json!([1]), "{stopped}");
    let trace = peer.call("stackTrace", json!({"threadId": 1})).await;
    assert_eq!(trace["body"]["stackFrames"][0]["line"], 7, "{trace}");
    assert_eq!(
        trace["body"]["stackFrames"][0]["source"]["path"],
        "/work/main.py"
    );
    let cont = peer.call("continue", json!({"threadId": 1})).await;
    assert_eq!(cont["success"], true, "{cont}");
    assert_eq!(peer.event("output").await["output"], "done\n");
    peer.event("terminated").await;
    assert_eq!(peer.call("disconnect", Value::Null).await["success"], true);

    server.wait_for_mocks(30).await;
    server.verify_mocks().await?;
    server.stop().await?;
    Ok(())
}

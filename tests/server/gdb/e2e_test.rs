//! The GDB remote stub driven by a mocked model: the model opens the server and then answers
//! one event per request - the stop state, the registers, a memory read and a resume - while a
//! hand-written debugger checks each reply on the wire.
//!
//! LLM call budget: 5 (`open_server`, `gdb_stop_query`, `gdb_read_registers`,
//! `gdb_read_memory`, `gdb_resume`).
use super::wire_test::Peer;
use crate::server::helpers::{start_netget_server, E2EResult, NetGetConfig};
use serde_json::json;
use std::net::SocketAddr;

#[tokio::test]
async fn the_model_answers_a_debugger_session() -> E2EResult<()> {
    let config = NetGetConfig::new(
        "listen on port {AVAILABLE_PORT} via gdb. Be a stopped aarch64 program.",
    )
    .with_mock(|mock| {
        mock.on_instruction_containing("via gdb")
            .respond_with_actions(json!([{
                "type": "open_server",
                "base_stack": "gdb",
                "port": 0,
                "instruction": "Be a stopped aarch64 program",
                "startup_params": {"architecture": "aarch64"}
            }]))
            .expect_calls(1)
            .and()
            .on_event("gdb_stop_query")
            .and_event_data_contains("architecture", "aarch64")
            .respond_with_actions(json!([{
                "type": "gdb_stop_reply", "reason": "signal", "signal": 19, "thread": 7, "threads": [7, 8]
            }]))
            .expect_calls(1)
            .and()
            // The register answer is used for g and for both p packets: one call.
            .on_event("gdb_read_registers")
            .respond_with_actions_from_event(|event| {
                assert_eq!(event["thread"], 7);
                assert_eq!(event["register_names"][32], "pc");
                json!([{"type": "gdb_registers", "registers": {"pc": "0x10000", "x1": 1, "lr": "0xfffffffffffffffe"}}])
            })
            .expect_calls(1)
            .and()
            // The reply depends on what was asked: as many bytes as the length says.
            .on_event("gdb_read_memory")
            .respond_with_actions_from_event(|event| {
                assert_eq!(event["address"], "0x10000");
                let length = event["length"].as_u64().unwrap() as usize;
                json!([{"type": "gdb_memory", "data": "1f2003d5".repeat(length / 4)}])
            })
            .expect_calls(1)
            .and()
            .on_event("gdb_resume")
            .and_event_data_contains("action", "continue")
            .respond_with_actions(json!([{"type": "gdb_stop_reply", "reason": "exited", "exit_code": 3}]))
            .expect_calls(1)
            .and()
    });
    let server = start_netget_server(config).await?;
    let mut peer = Peer::attached(SocketAddr::from(([127, 0, 0, 1], server.port))).await;
    assert_eq!(peer.ask("?").await, "T13thread:7;");
    assert_eq!(peer.ask("qfThreadInfo").await, "m7,8");
    assert_eq!(peer.ask("qC").await, "QC7");
    let all = peer.ask("g").await;
    assert_eq!(&all[32 * 16..33 * 16], "0000010000000000", "pc");
    assert_eq!(&all[16..32], "0100000000000000", "x1");
    assert_eq!(
        &all[30 * 16..31 * 16],
        "feffffffffffffff",
        "x30, from the alias lr"
    );
    assert_eq!(peer.ask("p20").await, "0000010000000000");
    assert_eq!(
        peer.ask("p0").await,
        "xxxxxxxxxxxxxxxx",
        "x0 was not given: unavailable"
    );
    assert_eq!(peer.ask("m10000,8").await, "1f2003d51f2003d5");
    assert_eq!(peer.ask("vCont;c").await, "W03");
    server.wait_for_mocks(30).await;
    server.verify_mocks().await?;
    server.stop().await?;
    Ok(())
}

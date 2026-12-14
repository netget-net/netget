//! The GDB remote client driven by a mocked model, against the scripted stub of
//! `session_test.rs`: the model opens the client, reads the program counter, reads the memory
//! at the address that came back, resumes the program and disconnects when it exits. Each of
//! the model's actions is asserted as the packet the stub received - the model's answers are
//! what put those bytes on the wire - and so is a client talking to NetGet's own stub.
//!
//! LLM call budget: 5 (`open_client`, `gdb_connected`, `gdb_registers`, `gdb_memory`,
//! `gdb_stopped`).
use super::session_test::{client, events, inject, pkt, stub, wait_events};
use crate::helpers::*;
use ::netget::cli::management::ServerForm;
use ::netget::state::app_state::AppState;
use serde_json::json;
use std::time::Duration;
use tokio::sync::mpsc;

#[tokio::test]
async fn the_model_drives_a_debug_session() -> E2EResult<()> {
    let stub = stub(|request| {
        let reply = match request {
            r if r.starts_with("qSupported") => "PacketSize=1000;QStartNoAckMode+",
            "QStartNoAckMode" => "OK",
            "?" => "T05thread:1;",
            // No target description here, so the model names the register by number.
            "p10" => "0010400000000000",
            "m401000,4" => "554889e5",
            "c" => "W2a",
            other => panic!("unexpected request {other}"),
        };
        vec![pkt(reply)]
    })
    .await;
    let remote = stub.addr.to_string();
    let config = NetGetConfig::new(format!(
        "Connect to the GDB stub at {remote}, look at the code at the program counter, then let it run"
    ))
    .with_mock(move |mock| {
        mock.on_instruction_containing("Connect to the GDB stub")
            .respond_with_actions(json!([{
                "type": "open_client",
                "protocol": "gdb",
                "remote_addr": remote,
                "instruction": "Read the code at the program counter, then continue"
            }]))
            .expect_calls(1)
            .and()
            .on_event("gdb_connected")
            .respond_with_actions(json!([{"type": "gdb_read_registers", "names": ["r16"]}]))
            .expect_calls(1)
            .and()
            // The address read is the one the stub reported, not one the test wrote down.
            .on_event("gdb_registers")
            .respond_with_actions_from_event(|event| {
                json!([{"type": "gdb_read_memory", "address": event["registers"]["r16"], "length": 4}])
            })
            .expect_calls(1)
            .and()
            .on_event("gdb_memory")
            .and_event_data_contains("data", "554889e5")
            .respond_with_actions(json!([{"type": "gdb_continue"}]))
            .expect_calls(1)
            .and()
            .on_event("gdb_stopped")
            .and_event_data_contains("reason", "exited")
            .respond_with_actions(json!([{"type": "disconnect"}]))
            .expect_calls(1)
            .and()
    });
    let netget = start_netget_client(config).await?;
    tokio::time::timeout(Duration::from_secs(60), stub.done)
        .await
        .map_err(|_| "the client never disconnected from the stub")??;
    assert_eq!(
        stub.seen.lock().unwrap().clone(),
        [
            "qSupported:swbreak+;hwbreak+;vContSupported+;xmlRegisters=i386",
            "QStartNoAckMode",
            "?",
            "p10",
            "m401000,4",
            "c"
        ],
        "the model's three actions, each one packet, after the handshake"
    );
    netget.wait_for_mocks(30).await;
    netget.verify_mocks().await?;
    netget.stop().await?;
    Ok(())
}

/// NetGet's client against NetGet's own stub: both ends agree on the framing they share, so
/// this shows the pair works together and nothing more.
#[tokio::test]
async fn netget_pair_reads_breaks_and_runs_to_exit() {
    let server = AppState::new_with_options(false, "http://127.0.0.1:1".into());
    let (tx, _) = mpsc::unbounded_channel();
    let handler = |event: &str, actions: serde_json::Value| json!({"event_pattern": event, "handler": {"type": "static", "actions": actions}});
    let sid = ServerForm {
        protocol: "gdb".into(),
        port: Some(0),
        host: Some("127.0.0.1".into()),
        instruction: Some("a stopped program".into()),
        startup_params: Some(json!({"architecture": "aarch64"})),
        event_handlers: Some(vec![
            handler(
                "gdb_stop_query",
                json!([{"type":"gdb_stop_reply","reason":"signal","signal":5,"thread":3}]),
            ),
            handler(
                "gdb_read_registers",
                json!([{"type":"gdb_registers","registers":{"pc":"0x401000","x0":7}}]),
            ),
            handler(
                "gdb_read_memory",
                json!([{"type":"gdb_memory","data":"1f2003d5"}]),
            ),
            handler("gdb_write_memory", json!([{"type":"gdb_ok"}])),
            handler("gdb_write_registers", json!([{"type":"gdb_ok"}])),
            handler("gdb_breakpoint", json!([{"type":"gdb_ok"}])),
            handler(
                "gdb_monitor_command",
                json!([{"type":"gdb_monitor_output","output":"halted\n"}]),
            ),
            handler(
                "gdb_resume",
                json!([{"type":"gdb_stop_reply","reason":"exited","exit_code":9}]),
            ),
        ]),
        ..Default::default()
    }
    .create(&server, tx)
    .await
    .unwrap();
    let port = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Some(a) = server.get_server(sid).await.and_then(|s| s.local_addr) {
                break a.port();
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    let handlers = vec![
        json!({"event_pattern":"gdb_connected","handler":{"type":"static","actions":[
            {"type":"gdb_read_registers","names":["pc","x0","x1"]},
            {"type":"gdb_read_memory","address":"0x401000","length":4},
            {"type":"gdb_write_memory","address":"0x401000","data":"00"},
            {"type":"gdb_write_register","name":"x0","value":"0x8"},
            {"type":"gdb_insert_breakpoint","address":"0x401010","size":4},
            {"type":"gdb_monitor","command":"halt"},
            {"type":"gdb_continue"}
        ]}}),
        json!({"event_pattern":"*","handler":{"type":"static","actions":[]}}),
    ];
    let (state, id) = client(format!("127.0.0.1:{port}"), handlers).await.unwrap();
    let stopped = wait_events(&state, id, "gdb_stopped", 1).await;
    assert_eq!(
        stopped[0],
        json!({"reason":"exited","exit_code":9,"output":""})
    );
    let connected = events(&state, id, "gdb_connected").await;
    assert_eq!(connected[0]["architecture"], "aarch64");
    assert_eq!(
        connected[0]["stop"],
        json!({"reason":"signal","signal":5,"thread":3})
    );
    assert_eq!(connected[0]["register_names"].as_array().unwrap().len(), 34);
    assert_eq!(
        events(&state, id, "gdb_registers").await[0],
        json!({"registers":{"pc":"0x401000","x0":"0x7"}}),
        "x1 is unavailable on the stub and left out"
    );
    assert_eq!(
        events(&state, id, "gdb_memory").await[0],
        json!({"address":"0x401000","length":4,"data":"1f2003d5"})
    );
    let results = events(&state, id, "gdb_result").await;
    assert_eq!(results.len(), 4, "{results:?}");
    assert!(results[..3].iter().all(|r| r["ok"] == true), "{results:?}");
    assert_eq!(
        results[3],
        json!({"request":"gdb_monitor","ok":true,"output":"halted\n"})
    );
    // The server saw each request as its own event, with the client's values.
    let server_events = server.list_access_logs(None).await;
    let of = |kind: &str| {
        server_events
            .iter()
            .find(|e| e.event_type == kind)
            .map(|e| e.request.clone())
    };
    assert_eq!(
        of("gdb_write_memory"),
        Some(json!({"address":"0x401000","length":1,"data":"00"}))
    );
    assert_eq!(
        of("gdb_write_registers"),
        Some(json!({"thread":3,"registers":{"x0":"0x8"}}))
    );
    assert_eq!(
        of("gdb_breakpoint"),
        Some(json!({"operation":"insert","kind":"software","address":"0x401010","size":4}))
    );
    assert_eq!(of("gdb_monitor_command"), Some(json!({"command":"halt"})));
    assert_eq!(of("gdb_resume"), Some(json!({"action":"continue"})));
    let _ = inject(&state, id, json!({"type":"disconnect"})).await;
    state.remove_client(id).await;
    server.remove_server(sid).await;
}

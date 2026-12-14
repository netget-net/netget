//! The ADB client driven by a mocked model, against the scripted device of `session_test.rs`:
//! the model opens the client, runs a shell command, pulls the file the command's output
//! names, and disconnects. Each of the model's actions is asserted as the message the device
//! received - the model's answers are what put those bytes on the wire.
//!
//! LLM call budget: 4 (`open_client`, `adb_connected`, `adb_shell_result`, `adb_file`).
use super::session_test::device;
use crate::helpers::*;
use ::netget::server::adb::wire;
use serde_json::json;
use std::time::Duration;

#[tokio::test]
async fn the_model_drives_an_adb_session() -> E2EResult<()> {
    let device = device(|(name, arg0, _, data)| {
        let text = String::from_utf8_lossy(data).to_string();
        match name.as_str() {
            "CNXN" => vec![(
                "CNXN",
                0x0100_0001,
                256 * 1024,
                b"device::ro.product.model=Pixel_8;features=shell_v2".to_vec(),
            )],
            "OPEN" if text.starts_with("shell,v2,raw:ls /sdcard/Download") => vec![
                ("OKAY", 50, *arg0, vec![]),
                (
                    "WRTE",
                    50,
                    *arg0,
                    [
                        wire::shell_packet(1, b"report-2026.txt\n"),
                        wire::shell_packet(3, &[0]),
                    ]
                    .concat(),
                ),
                ("CLSE", 50, *arg0, vec![]),
            ],
            "OPEN" if text == "sync:\0" => vec![("OKAY", 60, *arg0, vec![])],
            "WRTE"
                if data.starts_with(b"RECV")
                    && text.contains("/sdcard/Download/report-2026.txt") =>
            {
                vec![
                    ("OKAY", 60, *arg0, vec![]),
                    ("WRTE", 60, *arg0, wire::sync_file(b"quarterly numbers\n")),
                ]
            }
            "WRTE" if data.starts_with(b"QUIT") => {
                vec![("OKAY", 60, *arg0, vec![]), ("CLSE", 60, *arg0, vec![])]
            }
            "WRTE" => vec![("OKAY", 60, *arg0, vec![])],
            _ => vec![],
        }
    })
    .await;
    let remote = device.addr.to_string();
    let config = NetGetConfig::new(format!(
        "Connect to the Android device at {remote} over ADB and fetch the newest download"
    ))
    .with_mock(move |mock| {
        mock.on_instruction_containing("over ADB")
            .respond_with_actions(json!([{
                "type": "open_client",
                "protocol": "adb",
                "remote_addr": remote,
                "instruction": "List the downloads, then pull the file listed"
            }]))
            .expect_calls(1)
            .and()
            .on_event("adb_connected")
            .and_event_data_contains("model", "Pixel_8")
            .respond_with_actions(json!([{"type": "adb_shell", "command": "ls /sdcard/Download"}]))
            .expect_calls(1)
            .and()
            // The path pulled is the one the device printed, not one the test wrote down.
            .on_event("adb_shell_result")
            .respond_with_actions_from_event(|event| {
                let name = event["stdout"]
                    .as_str()
                    .unwrap_or_default()
                    .trim()
                    .to_string();
                json!([{"type": "adb_pull", "path": format!("/sdcard/Download/{name}")}])
            })
            .expect_calls(1)
            .and()
            .on_event("adb_file")
            .and_event_data_contains("data", "quarterly numbers")
            .respond_with_actions(json!([{"type": "disconnect"}]))
            .expect_calls(1)
            .and()
    });
    let netget = start_netget_client(config).await?;
    tokio::time::timeout(Duration::from_secs(60), device.done)
        .await
        .map_err(|_| "the client never disconnected from the device")??;
    let seen = device.seen.lock().unwrap().clone();
    let opens: Vec<String> = seen
        .iter()
        .filter(|(name, ..)| name == "OPEN")
        .map(|(.., data)| String::from_utf8_lossy(data).to_string())
        .collect();
    assert_eq!(opens, ["shell,v2,raw:ls /sdcard/Download\0", "sync:\0"]);
    assert!(
        seen.iter().any(|(name, .., data)| name == "WRTE"
            && data == &wire::sync_body(b"RECV", b"/sdcard/Download/report-2026.txt")),
        "the pull the model asked for: {seen:?}"
    );
    netget.wait_for_mocks(30).await;
    netget.verify_mocks().await?;
    netget.stop().await?;
    Ok(())
}

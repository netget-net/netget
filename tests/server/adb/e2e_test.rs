//! The ADB device driven by a mocked model: the model opens the server, admits the host and
//! names the device, answers a shell command and supplies a pulled file, while a hand-written
//! host checks each message.
//!
//! LLM call budget: 4 (`open_server`, `adb_connect`, `adb_shell_command`, `adb_pull`).
use super::wire_test::{Host, CLSE, CNXN};
use crate::server::helpers::{start_netget_server, E2EResult, NetGetConfig};
use serde_json::json;
use std::net::SocketAddr;

#[tokio::test]
async fn the_model_answers_an_adb_host() -> E2EResult<()> {
    let config = NetGetConfig::new(
        "listen on port {AVAILABLE_PORT} via adb. Be a Galaxy S24 that lets anyone in.",
    )
    .with_mock(|mock| {
        mock.on_instruction_containing("via adb")
            .respond_with_actions(json!([{
                "type": "open_server",
                "base_stack": "adb",
                "port": 0,
                "instruction": "Be a Galaxy S24 that lets anyone in",
                "startup_params": {"auth": "none"}
            }]))
            .expect_calls(1)
            .and()
            .on_event("adb_connect")
            .and_event_data_contains("auth", "none")
            .respond_with_actions(json!([{
                "type": "adb_accept", "product": "e1qxxx", "model": "SM-S921B", "device": "e1q"
            }]))
            .expect_calls(1)
            .and()
            // The answer depends on the command the host sent.
            .on_event("adb_shell_command")
            .respond_with_actions_from_event(|event| {
                let command = event["command"].as_str().unwrap_or_default();
                assert_eq!(event["service"], "shell");
                json!([{
                    "type": "adb_shell_output",
                    "stdout": if command == "getprop ro.build.version.release" { "14\n" } else { "" },
                    "stderr": "",
                    "exit_code": 0
                }])
            })
            .expect_calls(1)
            .and()
            .on_event("adb_pull")
            .and_event_data_contains("path", "/proc/version")
            .respond_with_actions(json!([{
                "type": "adb_file_content", "data": "Linux version 6.1.57-android14\n"
            }]))
            .expect_calls(1)
            .and()
    });
    let server = start_netget_server(config).await?;
    let mut host = Host::connect(SocketAddr::from(([127, 0, 0, 1], server.port))).await;
    host.send(CNXN, 0x0100_0001, 1024 * 1024, b"host::features=shell_v2")
        .await;
    let (command, _, _, banner) = host.expect().await;
    assert_eq!(&command, CNXN);
    assert_eq!(
        String::from_utf8(banner)?,
        "device::ro.product.name=e1qxxx;ro.product.model=SM-S921B;ro.product.device=e1q;features=shell_v2"
    );
    let remote = host
        .open(1, "shell,v2,raw:getprop ro.build.version.release")
        .await;
    assert_eq!(
        host.read_stream(1, remote).await,
        [b"\x01\x03\x00\x00\x0014\n\x03\x01\x00\x00\x00\x00".to_vec()]
    );
    let remote = host.open(2, "sync:").await;
    let mut request = b"RECV".to_vec();
    request.extend_from_slice(&13u32.to_le_bytes());
    request.extend_from_slice(b"/proc/version");
    host.write(2, remote, &request).await;
    let reply = host.reply(2, remote).await;
    assert_eq!(&reply[..4], b"DATA");
    assert_eq!(&reply[8..39], b"Linux version 6.1.57-android14\n");
    assert_eq!(&reply[39..], b"DONE\0\0\0\0");
    host.send(CLSE, 2, remote, &[]).await;
    assert_eq!(host.expect().await, (*CLSE, remote, 2, vec![]));
    server.wait_for_mocks(30).await;
    server.verify_mocks().await?;
    server.stop().await?;
    Ok(())
}

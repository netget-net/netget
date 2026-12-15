//! Two independent IPMI consoles against NetGet's BMC, each failing rather than skipping when
//! absent: ipmitool (`-I lanplus`) and FreeIPMI (`ipmi-chassis`, `bmc-info`). They share no
//! code with each other or with the server. Each opens an RMCP+ session (RAKP with HMAC-SHA1
//! and HMAC-SHA256, with and without AES-CBC-128), reads the device id and chassis status,
//! powers the chassis on and reads the new state back. The controls: a wrong password and a
//! user the handler refuses complete no session.
//!
//! ipmitool: `brew install ipmitool` / `apt-get install ipmitool`. FreeIPMI: `brew install
//! freeipmi` / `apt-get install freeipmi-tools`.
use super::support::{bmc, ipmitool, run_tool, PASSWORD, USER};
use crate::helpers::in_process::start_server;
use serde_json::json;

#[tokio::test]
async fn ipmitool_runs_a_session_on_every_cipher_suite() {
    let server = start_server("ipmi", bmc(), json!({})).await;
    let port = server.addr.port();
    for suite in [3u8, 17] {
        let (ok, out) = ipmitool(port, USER, PASSWORD, suite, &["mc", "info"]).await;
        assert!(ok, "mc info over suite {suite}:\n{out}");
        assert!(out.contains("Firmware Revision         : 2.07"), "{out}");
        assert!(out.contains("343"), "manufacturer id:\n{out}");
    }
    let (ok, out) = ipmitool(port, USER, PASSWORD, 17, &["chassis", "power", "on"]).await;
    assert!(ok, "{out}");
    let (ok, out) = ipmitool(port, USER, PASSWORD, 17, &["chassis", "status"]).await;
    assert!(ok, "{out}");
    assert!(out.contains("System Power         : on"), "{out}");
    assert!(out.contains("previous"), "{out}");
    let (ok, out) = ipmitool(port, USER, PASSWORD, 2, &["chassis", "power", "status"]).await;
    assert!(ok, "suite 2 (no confidentiality):\n{out}");
    let operations: Vec<_> = server
        .events("ipmi_command")
        .await
        .into_iter()
        .filter_map(|e| e["operation"].as_str().map(String::from))
        .collect();
    assert_eq!(operations, ["power_up"]);
}

#[tokio::test]
async fn ipmitool_controls_complete_no_session() {
    let server = start_server("ipmi", bmc(), json!({})).await;
    let port = server.addr.port();
    let (ok, out) = ipmitool(port, USER, "wrong-password", 17, &["mc", "info"]).await;
    assert!(!ok, "a wrong password completed a session:\n{out}");
    let (ok, out) = ipmitool(port, "mallory", PASSWORD, 17, &["mc", "info"]).await;
    assert!(!ok, "a refused user completed a session:\n{out}");
    server.log_line("decision=model_reject").await;
    assert!(server.events("ipmi_command").await.is_empty());
}

#[tokio::test]
async fn freeipmi_reads_and_controls_the_chassis() {
    let server = start_server("ipmi", bmc(), json!({})).await;
    let host = format!("127.0.0.1:{}", server.addr.port());
    let common = |extra: &[&str]| -> Vec<String> {
        let mut a: Vec<String> = [
            "-h",
            host.as_str(),
            "-u",
            USER,
            "-p",
            PASSWORD,
            "-l",
            "ADMIN",
            "-I",
            "17",
            "-D",
            "LAN_2_0",
            "--session-timeout",
            "10000",
            "--retransmission-timeout",
            "2000",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        a.extend(extra.iter().map(|s| s.to_string()));
        a
    };
    let hint = "brew install freeipmi / apt-get install freeipmi-tools";
    let (ok, out) = run_tool("bmc-info", hint, &common(&["--get-device-id"])).await;
    assert!(ok, "{out}");
    assert!(out.contains("2.07"), "firmware revision:\n{out}");
    let (ok, out) = run_tool(
        "ipmi-chassis",
        hint,
        &common(&["--chassis-control=power-up"]),
    )
    .await;
    assert!(ok, "{out}");
    let (ok, out) = run_tool("ipmi-chassis", hint, &common(&["--get-chassis-status"])).await;
    assert!(ok, "{out}");
    assert!(
        out.to_lowercase()
            .contains("system power                        : on"),
        "{out}"
    );
    let (ok, out) = run_tool(
        "ipmi-chassis",
        hint,
        &common(&["--get-chassis-status"])
            .into_iter()
            .map(|a| if a == PASSWORD { "nope".into() } else { a })
            .collect::<Vec<_>>(),
    )
    .await;
    assert!(
        !ok || out.to_lowercase().contains("password"),
        "the control: {out}"
    );
}

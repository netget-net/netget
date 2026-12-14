//! Independent DevTools clients against NetGet's endpoint, each failing rather than skipping
//! when absent: puppeteer-core 25.18.1 (demanding: discovery, auto-attach, isolated worlds,
//! lifecycle and network events), chrome-remote-interface 0.34.0 (Node, lenient, builds its
//! API from /json/protocol) and pychrome 0.2.4 (Python). `install_peers.py` installs all three
//! and prints NETGET_CDP_NODE_PEERS and NETGET_CDP_PYTHON; Node must be on PATH.
//!
//! Each client goes through a recording relay, and the test prints every method it sent, so
//! what a client actually needs from a browser is on record.
use super::wire_test::{handlers, server_events as events, start};
use crate::helpers::recording_relay::{recorded, tcp_relay};
use serde_json::{json, Value};
use std::{collections::BTreeSet, path::PathBuf, time::Duration};

fn env_path(var: &str) -> PathBuf {
    std::env::var_os(var).map(PathBuf::from).unwrap_or_else(|| {
        panic!("{var} is required: run tests/server/chrome_devtools/install_peers.py <root> and export what it prints")
    })
}

fn peer_script(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/server/chrome_devtools/peer")
        .join(name)
}

async fn run(program: &str, args: Vec<String>) -> Value {
    let out = tokio::time::timeout(
        Duration::from_secs(120),
        tokio::process::Command::new(program)
            .args(&args)
            .kill_on_drop(true)
            .output(),
    )
    .await
    .unwrap_or_else(|_| panic!("{program} did not finish"))
    .unwrap_or_else(|e| panic!("{program} is required for this test: {e}"));
    let text =
        String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{program} failed:\n{text}");
    serde_json::from_str(
        String::from_utf8_lossy(&out.stdout)
            .trim()
            .lines()
            .last()
            .unwrap_or_default(),
    )
    .unwrap_or_else(|e| panic!("{e}: {text}"))
}

/// The DevTools methods a client sent, read from its masked WebSocket frames.
fn methods_sent(streams: &[Vec<(bool, Vec<u8>)>]) -> Vec<String> {
    let mut methods = Vec::new();
    for stream in streams {
        let bytes: Vec<u8> = stream
            .iter()
            .filter(|(up, _)| *up)
            .flat_map(|(_, b)| b.clone())
            .collect();
        let Some(head) = bytes.windows(4).position(|w| w == b"\r\n\r\n") else {
            continue;
        };
        if !String::from_utf8_lossy(&bytes[..head])
            .to_ascii_lowercase()
            .contains("upgrade: websocket")
        {
            continue;
        }
        let mut at = head + 4;
        let mut message = Vec::new();
        while at + 2 <= bytes.len() {
            let (first, second) = (bytes[at], bytes[at + 1]);
            let mut length = (second & 0x7f) as usize;
            let mut cursor = at + 2;
            if length == 126 {
                length = u16::from_be_bytes([bytes[cursor], bytes[cursor + 1]]) as usize;
                cursor += 2;
            } else if length == 127 {
                length = u64::from_be_bytes(bytes[cursor..cursor + 8].try_into().unwrap()) as usize;
                cursor += 8;
            }
            let mask = if second & 0x80 != 0 {
                let m = [
                    bytes[cursor],
                    bytes[cursor + 1],
                    bytes[cursor + 2],
                    bytes[cursor + 3],
                ];
                cursor += 4;
                Some(m)
            } else {
                None
            };
            if cursor + length > bytes.len() {
                break;
            }
            let payload: Vec<u8> = bytes[cursor..cursor + length]
                .iter()
                .enumerate()
                .map(|(i, b)| mask.map_or(*b, |m| b ^ m[i % 4]))
                .collect();
            at = cursor + length;
            if first & 0x0f == 8 {
                break;
            }
            message.extend(payload);
            if first & 0x80 != 0 {
                if let Ok(value) = serde_json::from_slice::<Value>(&message) {
                    if let Some(method) = value["method"].as_str() {
                        methods.push(method.to_string());
                    }
                }
                message.clear();
            }
        }
    }
    methods
}

fn report(client: &str, methods: &[String]) {
    let distinct: BTreeSet<&String> = methods.iter().collect();
    println!(
        "{client} sent {} messages, {} distinct methods: {distinct:?}",
        methods.len(),
        distinct.len()
    );
}

#[tokio::test]
async fn puppeteer_core_drives_pages() {
    let (state, id, addr) = start(handlers(), json!({"product": "Chrome/157.0.8103.79"})).await;
    let (relay, streams) = tcp_relay(addr).await;
    let root = env_path("NETGET_CDP_NODE_PEERS");
    let out = run(
        "node",
        vec![
            peer_script("puppeteer_peer.mjs").display().to_string(),
            root.display().to_string(),
            format!("http://{relay}"),
        ],
    )
    .await;
    assert_eq!(out["version"], "Chrome/157.0.8103.79");
    assert_eq!(out["pages"], json!(["about:blank"]));
    assert_eq!(
        (out["status"].as_u64(), out["url"].as_str()),
        (Some(200), Some("https://example.test/pptr"))
    );
    assert_eq!(
        out["title"], "Page pptr",
        "page.title() runs in puppeteer's isolated world"
    );
    assert_eq!(out["sum"], 2);
    assert_eq!(out["missing_status"], 404);
    assert!(
        out["failed"]
            .as_str()
            .is_some_and(|e| e.contains("net::ERR_NAME_NOT_RESOLVED")),
        "{out}"
    );
    assert!(
        out["thrown"].as_str().is_some_and(|e| e.contains("boom")),
        "{out}"
    );
    assert_eq!(out["second_title"], "Page second");
    assert_eq!(
        (out["page_count"].as_u64(), out["after_close"].as_u64()),
        (Some(2), Some(1))
    );
    let methods = methods_sent(&recorded(&streams));
    report("puppeteer-core", &methods);
    for wanted in [
        "Target.setDiscoverTargets",
        "Target.setAutoAttach",
        "Page.getFrameTree",
        "Page.createIsolatedWorld",
        "Page.navigate",
        "Runtime.callFunctionOn",
        "Target.createTarget",
        "Target.closeTarget",
    ] {
        assert!(
            methods.iter().any(|m| m == wanted),
            "puppeteer sent no {wanted}: {methods:?}"
        );
    }
    let navigations: Vec<String> = events(&state, id, "cdp_navigate")
        .await
        .iter()
        .map(|e| e["url"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(
        navigations,
        [
            "https://example.test/pptr",
            "https://example.test/missing",
            "https://fail.test/",
            "https://example.test/second"
        ]
    );
    state.remove_server(id).await;
}

#[tokio::test]
async fn chrome_remote_interface_with_its_defaults() {
    let (state, id, addr) = start(handlers(), json!({})).await;
    let (relay, streams) = tcp_relay(addr).await;
    let root = env_path("NETGET_CDP_NODE_PEERS");
    let out = run(
        "node",
        vec![
            peer_script("cri_peer.mjs").display().to_string(),
            root.display().to_string(),
            relay.port().to_string(),
        ],
    )
    .await;
    assert_eq!(out["version"], "HeadlessChrome/131.0.6778.85");
    assert_eq!(out["targets"], json!(["page"]));
    assert!(out["navigate"]["loaderId"].as_str().is_some(), "{out}");
    assert_eq!(out["title"], "Page cri");
    assert_eq!(out["body"], "Hello from https://example.test/cri");
    assert_eq!(out["screenshot"], "'Page.captureScreenshot' wasn't found");
    let methods = methods_sent(&recorded(&streams));
    report("chrome-remote-interface", &methods);
    assert_eq!(
        methods,
        [
            "Page.enable",
            "Runtime.enable",
            "Page.navigate",
            "Runtime.evaluate",
            "DOM.getDocument",
            "Page.captureScreenshot"
        ]
    );
    state.remove_server(id).await;
}

#[tokio::test]
async fn pychrome_on_a_page_endpoint() {
    let (state, id, addr) = start(handlers(), json!({})).await;
    let (relay, streams) = tcp_relay(addr).await;
    let python = env_path("NETGET_CDP_PYTHON");
    let out = run(
        &python.display().to_string(),
        vec![
            "-I".into(),
            peer_script("pychrome_peer.py").display().to_string(),
            relay.port().to_string(),
        ],
    )
    .await;
    assert_eq!(out["version"], "HeadlessChrome/131.0.6778.85");
    assert!(out["navigate"]["frameId"].as_str().is_some(), "{out}");
    assert_eq!(out["loaded"], true);
    assert_eq!(out["title"], "Page pychrome");
    assert_eq!(out["cookies"], json!([{"name": "sid", "value": "1"}]));
    let methods = methods_sent(&recorded(&streams));
    report("pychrome", &methods);
    assert_eq!(
        methods,
        [
            "Page.enable",
            "Page.navigate",
            "Runtime.evaluate",
            "Network.getCookies"
        ]
    );
    state.remove_server(id).await;
}

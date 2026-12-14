//! NetGet's PPPoE host dials rp-pppoe 4's `pppoe-server`, a real third-party access
//! concentrator that hands each session to pppd 2.5.
//!
//! The server runs in a Linux container (`tests/server/pppoe/peer/run-ac.sh`); `relay.py`
//! there copies Ethernet frames between the server's veth and a UDP port the test publishes
//! on 127.0.0.1, and NetGet's client dials that port with `transport: "udp"`. Every
//! assertion about what happened is read from pppd's and pppoe-server's own logs: the
//! server's side of the wire.
//!
//! The client bar's fourth condition — the client acts on the model's answer — is what the
//! mock is for: the access concentrator is chosen by the model from the offers, and the
//! session is terminated because the model says so. A client that ignored the answer would
//! send no PADR (no session in pppd's log) and no Terminate-Request (no "LCP terminated by
//! peer").
//!
//! Needs, and fails without: the image `netget-pppoe-peer:1`
//! (`tests/server/pppoe/peer/install.sh`) and a rootful container runtime
//! (`NETGET_PPPOE_PEER_RUNTIME`, default `docker`); see `tests/server/pppoe/AGENTS.md`.

use super::e2e_test::start_client;
use crate::helpers::common::E2EResult;
use crate::helpers::mock_builder::MockLlmBuilder;
use crate::helpers::mock_ollama::MockOllamaServer;
use serde_json::json;
use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const IMAGE: &str = "netget-pppoe-peer:1";

fn runtime() -> Command {
    match std::env::var("NETGET_PPPOE_PEER_RUNTIME") {
        Ok(words) if !words.trim().is_empty() => {
            let mut words = words.split_whitespace();
            let mut c = Command::new(words.next().unwrap());
            c.args(words);
            c
        }
        _ => Command::new("docker"),
    }
}

struct AccessConcentrator {
    name: String,
    port: u16,
    lines: Arc<Mutex<Vec<String>>>,
    child: std::process::Child,
}

impl AccessConcentrator {
    fn start(tag: &str, auth: &str) -> Self {
        match runtime().args(["image", "inspect", IMAGE]).output() {
            Ok(o) if o.status.success() => {}
            other => panic!(
                "the PPPoE peer image {IMAGE} is not available ({other:?}). Build it with \
                 tests/server/pppoe/peer/install.sh using the runtime the test uses \
                 (NETGET_PPPOE_PEER_RUNTIME, default docker)."
            ),
        }
        let port = std::net::UdpSocket::bind("127.0.0.1:0")
            .and_then(|s| s.local_addr())
            .expect("a free port")
            .port();
        let name = format!("netget-pppoe-ac-{}-{tag}", std::process::id());
        let mut cmd = runtime();
        cmd.args([
            "run",
            "--rm",
            "-i",
            "--name",
            name.as_str(),
            "--cap-add",
            "NET_ADMIN",
            "--cap-add",
            "NET_RAW",
            "--device",
            "/dev/ppp",
        ]);
        cmd.args([
            "-p",
            format!("127.0.0.1:{port}:9000/udp").as_str(),
            IMAGE,
            "timeout",
            "120",
        ]);
        cmd.args([
            "/peer/run-ac.sh",
            auth,
            "alice",
            "s3cret",
            "netget-test-ac",
            "internet",
        ]);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn().expect("starting the pppoe-server container");
        let lines = Arc::new(Mutex::new(Vec::new()));
        for stream in [
            Box::new(child.stdout.take().unwrap()) as Box<dyn std::io::Read + Send>,
            Box::new(child.stderr.take().unwrap()),
        ] {
            let lines = lines.clone();
            std::thread::spawn(move || {
                for line in BufReader::new(stream).lines().map_while(Result::ok) {
                    lines.lock().unwrap().push(line);
                }
            });
        }
        Self {
            name,
            port,
            lines,
            child,
        }
    }

    fn log(&self) -> String {
        self.lines.lock().unwrap().join("\n")
    }

    async fn wait_for(&self, needle: &str, secs: u64) -> String {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(secs);
        loop {
            if let Some(l) = self
                .lines
                .lock()
                .unwrap()
                .iter()
                .find(|l| l.contains(needle))
            {
                return l.clone();
            }
            if tokio::time::Instant::now() > deadline {
                panic!(
                    "pppoe-server/pppd never logged {needle:?}. Log:\n{}",
                    self.log()
                );
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
}

impl Drop for AccessConcentrator {
    fn drop(&mut self) {
        let _ = runtime().args(["rm", "-f", self.name.as_str()]).output();
        let _ = self.child.kill();
        if std::thread::panicking() {
            eprintln!("---- {} log ----\n{}", self.name, self.log());
        }
    }
}

/// The model picks rp-pppoe's AC from the offers; NetGet authenticates with PAP, takes the
/// address pppd assigns and the DNS servers, then terminates when the model says so.
#[tokio::test]
async fn netget_dials_pppoe_server_with_pap_and_hangs_up_on_the_models_word() -> E2EResult<()> {
    let ac = AccessConcentrator::start("pap", "pap");
    ac.wait_for("relay: pe1 <-> udp listen", 60).await;
    let mock = MockLlmBuilder::new()
        .on_event("pppoe_offers_received")
        .respond_with_actions_from_event(|e| {
            match e["offers"]
                .as_array()
                .and_then(|o| o.iter().find(|o| o["ac_name"] == "netget-test-ac"))
            {
                Some(o) => json!([{"type": "choose_access_concentrator", "index": o["index"]}]),
                None => json!([{"type": "disconnect"}]),
            }
        })
        .expect_calls(1)
        .and()
        .on_event("pppoe_session_up")
        .respond_with_actions_from_event(|e| {
            if e["local_ip"] == "10.67.15.2" {
                json!([{"type": "terminate_pppoe_session", "reason": "evidence collected"}])
            } else {
                json!([])
            }
        })
        .expect_calls(1)
        .and()
        .build();
    let mock = MockOllamaServer::start(mock).await?;
    let (_state, _id, mut client) = start_client(
        format!("127.0.0.1:{}", ac.port),
        "Dial netget-test-ac, then hang up once you have an address.",
        json!({"transport": "udp", "username": "alice", "password": "s3cret", "service_name": "internet"}),
        &mock.base_url(),
    )
    .await?;

    // The server's side: a session, PAP accepted, the address handed out, then our hang-up.
    ac.wait_for("Session 1 created for client", 60).await;
    ac.wait_for("PAP peer authentication succeeded for alice", 30)
        .await;
    ac.wait_for("remote IP address 10.67.15.2", 30).await;
    ac.wait_for("LCP terminated by peer", 30).await;
    assert!(client
        .wait_for(
            "session up, address 10.67.15.2 (DNS 192.0.2.53 192.0.2.54)",
            10
        )
        .await
        .is_some());
    assert!(client.wait_for("ended:", 15).await.is_some());

    mock.wait_for_expectations(30).await;
    mock.verify_calls().await?;
    Ok(())
}

/// The same server demanding CHAP; the model asks for an LCP Echo-Request once the session is
/// up; pppd's Echo-Reply reaches NetGet, and the model's terminate ends the session.
#[tokio::test]
async fn netget_dials_pppoe_server_with_chap_and_echoes() -> E2EResult<()> {
    let ac = AccessConcentrator::start("chap", "chap");
    ac.wait_for("relay: pe1 <-> udp listen", 60).await;
    let mock = MockLlmBuilder::new()
        .on_event("pppoe_offers_received")
        .respond_with_actions(json!([{"type": "choose_access_concentrator", "index": 0}]))
        .expect_calls(1)
        .and()
        .on_event("pppoe_session_up")
        .respond_with_actions(json!([{"type": "send_lcp_echo_request"}]))
        .expect_calls(1)
        .and()
        .on_event("pppoe_echo_reply")
        .respond_with_actions(json!([{"type": "terminate_pppoe_session"}]))
        .expect_calls(1)
        .and()
        .build();
    let mock = MockOllamaServer::start(mock).await?;
    let (_state, _id, mut client) = start_client(
        format!("127.0.0.1:{}", ac.port),
        "Dial, ping, hang up.",
        json!({"transport": "udp", "username": "alice", "password": "s3cret"}),
        &mock.base_url(),
    )
    .await?;
    // pppd logs a CHAP success it sends, not a notice; and it never logs LCP Echo packets, so
    // the Echo is evidenced by pppd's Echo-Reply arriving at NetGet with the identifier sent.
    ac.wait_for("rcvd [CHAP Response", 60).await;
    ac.wait_for("sent [CHAP Success", 30).await;
    ac.wait_for("remote IP address 10.67.15.2", 30).await;
    let request = client
        .wait_for("LCP Echo-Request id", 30)
        .await
        .expect("an Echo-Request");
    let id = request.rsplit(' ').next().unwrap().to_string();
    assert!(
        client
            .wait_for(&format!("LCP Echo-Reply id {id}"), 30)
            .await
            .is_some(),
        "pppd's Echo-Reply must carry the Echo-Request's identifier {id}"
    );
    ac.wait_for("LCP terminated by peer", 30).await;
    mock.wait_for_expectations(30).await;
    mock.verify_calls().await?;
    Ok(())
}

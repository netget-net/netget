//! Real third-party PPPoE hosts dial NetGet's access concentrator.
//!
//! The hosts run in a Linux container (`tests/server/pppoe/peer/`): pppd 2.5 with the
//! kernel's PPPoE driver (`plugin pppoe.so`), and pppd over a pty to rp-pppoe 4's user-space
//! `pppoe`. Neither shares a line of code with NetGet. The container joins them to NetGet's
//! `transport: "udp"` through `relay.py`, which copies each Ethernet frame between a veth and
//! one UDP socket without reading it, so every PPPoE and PPP octet on the wire is the peer's
//! or NetGet's. The evidence is pppd's own account of the session, read from its `debug` log.
//!
//! # What has to be there, and it fails rather than skips without it
//!
//! * The image `netget-pppoe-peer:1`, built by `tests/server/pppoe/peer/install.sh`.
//! * A **rootful** container runtime whose containers can reach the host's loopback: pppd
//!   opens `/dev/ppp`, which a rootless runtime cannot hand it. On macOS that is a podman
//!   machine's root connection (`NETGET_PPPOE_PEER_RUNTIME="podman --connection
//!   <machine>-root"`) or Docker Desktop; the default is `docker`.
//! * `NETGET_PPPOE_PEER_HOST`: the host's loopback as the container sees it (default
//!   `host.containers.internal`; Docker Desktop calls it `host.docker.internal`).
//!
//! No model is involved: static rules make every decision, so these tests are about the wire.

use super::e2e_test::{start, Running};
use crate::helpers::common::E2EResult;
use serde_json::{json, Value};
use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const IMAGE: &str = "netget-pppoe-peer:1";
const UNREACHABLE_LLM: &str = "http://127.0.0.1:1";

/// The container runtime command, `docker` unless `NETGET_PPPOE_PEER_RUNTIME` names another.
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

fn peer_host() -> String {
    std::env::var("NETGET_PPPOE_PEER_HOST").unwrap_or_else(|_| "host.containers.internal".into())
}

fn require_image() {
    let out = runtime().args(["image", "inspect", IMAGE]).output();
    match out {
        Ok(o) if o.status.success() => {}
        Ok(o) => panic!(
            "the PPPoE peer image {IMAGE} is missing ({}). Build it with \
             tests/server/pppoe/peer/install.sh, using the runtime the test uses \
             (NETGET_PPPOE_PEER_RUNTIME, default docker).",
            String::from_utf8_lossy(&o.stderr).trim()
        ),
        Err(e) => panic!(
            "cannot run the container runtime ({e}). These tests need docker or podman (set \
             NETGET_PPPOE_PEER_RUNTIME) — see tests/server/pppoe/AGENTS.md"
        ),
    }
}

/// A peer container, removed when dropped. Its stdout and stderr are collected line by line.
pub struct Peer {
    name: String,
    lines: Arc<Mutex<Vec<String>>>,
    child: std::process::Child,
}

impl Peer {
    fn start(name: String, extra: &[&str], script: &[&str]) -> Peer {
        require_image();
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
        cmd.args(extra);
        cmd.arg(IMAGE);
        // Bounded in the container too: a test binary killed outright runs no Drop.
        cmd.args(["timeout", "120"]);
        cmd.args(script);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn().expect("starting the peer container");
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
        Peer { name, lines, child }
    }

    pub fn log(&self) -> String {
        self.lines.lock().unwrap().join("\n")
    }

    /// Wait for a line containing `needle`.
    pub async fn wait_for(&self, needle: &str, secs: u64) -> String {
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
                panic!("the peer never logged {needle:?}. Its log:\n{}", self.log());
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    /// Wait for the container to exit (pppd ends with the session).
    pub async fn wait_exit(&mut self, secs: u64) -> bool {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(secs);
        while tokio::time::Instant::now() < deadline {
            if let Ok(Some(_)) = self.child.try_wait() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        false
    }
}

impl Drop for Peer {
    fn drop(&mut self) {
        let _ = runtime().args(["rm", "-f", self.name.as_str()]).output();
        let _ = self.child.kill();
        if std::thread::panicking() {
            eprintln!("---- peer {} log ----\n{}", self.name, self.log());
        }
    }
}

fn rules(secret: &str) -> Vec<Value> {
    let h = |p: &str, a: Value| json!({"event_pattern": p, "handler": {"type": "static", "actions": a}});
    vec![
        h(
            "pppoe_padi",
            json!([{"type": "offer_pppoe_service", "service_names": ["", "internet"]}]),
        ),
        h("pppoe_padr", json!([{"type": "accept_pppoe_session"}])),
        h(
            "pppoe_auth_request",
            json!([{"type": "authenticate_peer", "secret": secret}]),
        ),
        h(
            "pppoe_ipcp_request",
            json!([{"type": "assign_ip_address", "address": "10.64.0.2",
            "primary_dns": "192.0.2.53", "secondary_dns": "192.0.2.54"}]),
        ),
    ]
}

async fn concentrator(auth: &str) -> E2EResult<Running> {
    start(
        "",
        Some(rules("s3cret")),
        json!({"auth": auth, "ac_name": "netget-bras"}),
        UNREACHABLE_LLM,
        None,
    )
    .await
}

fn dial(tag: &str, mode: &str, server: &Running, password: &str) -> Peer {
    let port = server.addr.port().to_string();
    let host = peer_host();
    Peer::start(
        format!("netget-pppoe-{}-{tag}", std::process::id()),
        &[],
        &[
            "/peer/run-host.sh",
            mode,
            host.as_str(),
            port.as_str(),
            "alice",
            password,
        ],
    )
}

async fn terminate_from_netget(server: &mut Running) -> E2EResult<()> {
    let conns = server.connection_ids().await;
    assert_eq!(conns.len(), 1, "one session");
    server
        .state
        .send_to_peer(
            server.server_id,
            conns[0],
            json!({"type": "terminate_pppoe_session", "reason": "test over"}),
            Duration::from_secs(5),
        )
        .await?;
    Ok(())
}

/// pppd + the kernel's PPPoE driver, CHAP-MD5: discovery, LCP, CHAP verified by NetGet,
/// IPCP with both DNS servers, an Echo exchange in each direction, and NetGet's
/// Terminate-Request taken by pppd as the end of the link.
#[tokio::test]
async fn kernel_pppoe_host_completes_a_chap_session() -> E2EResult<()> {
    let mut server = concentrator("chap").await?;
    let mut peer = dial("kchap", "kernel", &server, "s3cret");

    peer.wait_for("PPP session is", 60).await;
    peer.wait_for("CHAP authentication succeeded", 30).await;
    peer.wait_for("local  IP address 10.64.0.2", 30).await;
    peer.wait_for("remote IP address 10.64.0.1", 5).await;
    peer.wait_for("primary   DNS address 192.0.2.53", 5).await;
    peer.wait_for("secondary DNS address 192.0.2.54", 5).await;
    // pppd's own record of what it agreed to.
    assert!(peer.log().contains("rcvd [LCP ConfReq"), "{}", peer.log());
    assert!(peer.log().contains("<auth chap MD5>"), "{}", peer.log());
    assert!(server
        .wait_for_status("decision=model_admit", 5)
        .await
        .is_some());

    // NetGet pushes an Echo-Request; pppd answers it and NetGet logs the reply.
    let conns = server.connection_ids().await;
    server
        .state
        .send_to_peer(
            server.server_id,
            conns[0],
            json!({"type": "send_lcp_echo_request"}),
            Duration::from_secs(5),
        )
        .await?;
    // pppd never logs LCP Echo packets; its Echo-Reply reaching NetGet is the evidence.
    assert!(server.wait_for_status("LCP Echo-Reply", 10).await.is_some());

    terminate_from_netget(&mut server).await?;
    peer.wait_for("LCP terminated by peer", 15).await;
    assert!(
        peer.wait_exit(30).await,
        "pppd should exit once the link is terminated"
    );
    assert!(server.wait_for_status("ended:", 10).await.is_some());
    Ok(())
}

/// pppd over rp-pppoe's user-space `pppoe`, PAP: a second, independent discovery and session
/// framing implementation.
#[tokio::test]
async fn rp_pppoe_host_completes_a_pap_session() -> E2EResult<()> {
    let mut server = concentrator("pap").await?;
    let mut peer = dial("rppap", "rp", &server, "s3cret");

    peer.wait_for("PAP authentication succeeded", 60).await;
    peer.wait_for("local  IP address 10.64.0.2", 30).await;
    peer.wait_for("primary   DNS address 192.0.2.53", 5).await;
    assert!(server
        .wait_for_status("IPCP open, peer 10.64.0.2", 10)
        .await
        .is_some());

    terminate_from_netget(&mut server).await?;
    peer.wait_for("LCP terminated by peer", 15).await;
    assert!(peer.wait_exit(30).await);
    Ok(())
}

/// The wrong secret: NetGet's CHAP check fails, pppd is told so and gives up. The control is
/// the first test, where the same rule and the right secret succeed.
#[tokio::test]
async fn kernel_pppoe_host_with_the_wrong_secret_is_refused() -> E2EResult<()> {
    let mut server = concentrator("chap").await?;
    let mut peer = dial("kbad", "kernel", &server, "not-the-secret");
    peer.wait_for("CHAP authentication failed", 60).await;
    assert!(peer.wait_exit(30).await);
    assert!(server
        .wait_for_status("decision=credentials_mismatch", 5)
        .await
        .is_some());
    assert!(!peer.log().contains("local  IP address"), "{}", peer.log());
    Ok(())
}

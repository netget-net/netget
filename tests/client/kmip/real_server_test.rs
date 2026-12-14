//! NetGet's KMIP client against PyKMIP's KmipServer (PyKMIP 0.10.0, Python, independent of
//! NetGet's codec), over TLS with client certificates the test CA issued. Fails, never skips,
//! without the peer (`tests/server/kmip/install_peers.py` prints `NETGET_PYKMIP_PYTHON`).
//!
//! - injected actions over KMIP 1.2 and 2.0: Discover Versions, Query, Create, Get, Locate by
//!   name, Destroy and a Get of the destroyed key, each read back from `kmip_response`; PyKMIP's
//!   own log shows every operation arrive, and PyKMIP's own client reads back the key NetGet's
//!   client created and finds the same bytes;
//! - a mocked model creates a key on connect, fetches what it created and disconnects: the
//!   server's log shows the Create then the Get, and PyKMIP's client reads back that key;
//! - a model that always asks again stops after `MAX_FOLLOWUPS` requests, counted in the
//!   server's log.
use crate::helpers::mock_builder::MockLlmBuilder;
use crate::helpers::mock_ollama::MockOllamaServer;
use crate::helpers::pki::*;
use crate::helpers::real_server::{InstallHint, RealServer};
use netget::client::kmip::MAX_FOLLOWUPS;
use netget::state::{client_handles::ClientSendOutcome, AccessLogOwner, ClientStatus};
use serde_json::{json, Value};
use std::time::Duration;

const HINT: InstallHint = InstallHint {
    brew: "python@3.11, then `python3 tests/server/kmip/install_peers.py ROOT`",
    apt: "python3.11-venv, then `python3 tests/server/kmip/install_peers.py ROOT`",
};

fn python() -> String {
    std::env::var("NETGET_PYKMIP_PYTHON").unwrap_or_else(|_| {
        panic!("NETGET_PYKMIP_PYTHON must be set from tests/server/kmip/install_peers.py (PyKMIP 0.10.0); this evidence never skips")
    })
}

struct Fixture {
    _dir: tempfile::TempDir,
    ca: Ca,
    server: RealServer,
}

impl Fixture {
    fn port(&self) -> String {
        self.server.addr().rsplit_once(':').unwrap().1.to_owned()
    }

    /// PyKMIP's server log: one line per operation it processed.
    fn processed(&self) -> Vec<String> {
        std::fs::read_to_string(self.server.dir().join("server.log"))
            .unwrap_or_default()
            .lines()
            .filter_map(|l| l.split("Processing operation: ").nth(1))
            .map(|o| o.trim().to_owned())
            .collect()
    }

    async fn wait_processed(&self, count: usize) -> Vec<String> {
        tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                let ops = self.processed();
                if ops.len() >= count {
                    break ops;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap_or_else(|_| {
            panic!(
                "PyKMIP processed fewer than {count} operations: {:?}\n{}",
                self.processed(),
                self.server.log()
            )
        })
    }

    /// PyKMIP's own client reading `uid` back.
    async fn read_back(&self, uid: &str) -> Value {
        let (ok, out) = run_command(
            tokio::process::Command::new(python()),
            &s(&[
                concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/tests/client/kmip/pykmip_get.py"
                ),
                &self.port(),
                &self.ca.dir.display().to_string(),
                uid,
            ]),
            None,
        )
        .await;
        assert!(ok, "PyKMIP's client failed:\n{out}");
        let line = out.lines().rev().find(|l| l.starts_with('{')).unwrap();
        serde_json::from_str(line).unwrap()
    }

    fn params(&self, version: &str) -> Value {
        json!({
            "kmip_version": version,
            "ca_file": self.ca.path("ca.pem"),
            "tls_cert_path": self.ca.path("client.pem"),
            "tls_key_path": self.ca.path("client.key"),
        })
    }
}

async fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let ca = Ca::new(dir.path(), "NetGet KMIP client test CA");
    ca.tls_pair("server", true);
    ca.tls_pair("client", false);
    let server = RealServer::builder(&python(), HINT)
        .args([
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/client/kmip/pykmip_server.py"
            )
            .to_owned(),
            "{port}".to_owned(),
            ca.dir.display().to_string(),
            "{dir}".to_owned(),
        ])
        .ready_when_log_matches("pykmip listening")
        .startup_timeout(Duration::from_secs(60))
        .start()
        .await
        .unwrap();
    Fixture {
        _dir: dir,
        ca,
        server,
    }
}

fn quiet() -> Vec<Value> {
    ["kmip_connected", "kmip_response"]
        .iter()
        .map(|e| json!({"event_pattern": e, "handler": {"type": "static", "actions": []}}))
        .collect()
}

fn sent(outcome: ClientSendOutcome) {
    assert!(
        matches!(outcome, ClientSendOutcome::Sent { .. }),
        "{outcome:?}"
    );
}

async fn injected_session(version: &str) {
    let f = fixture().await;
    let state = state();
    let cid = client_in(
        &state,
        "kmip",
        f.server.addr(),
        "",
        quiet(),
        f.params(version),
    )
    .await
    .unwrap();
    let owner = AccessLogOwner::Client(cid.as_u32());
    let send = |a: Value| state.send_to_client(cid, a, Duration::from_secs(30));
    sent(
        send(json!({"type": "kmip_discover_versions"}))
            .await
            .unwrap(),
    );
    sent(send(json!({"type": "kmip_query"})).await.unwrap());
    sent(
        send(
            json!({"type": "kmip_create", "algorithm": "AES", "length": 256, "name": "netget-key"}),
        )
        .await
        .unwrap(),
    );
    let r = logs(&state, owner, "kmip_response", 3).await;
    let versions = &r[0].request;
    assert_eq!(versions["status"], "success", "{versions}");
    let listed: Vec<&str> = versions["versions"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        listed.contains(&"1.2") && listed.contains(&"2.0"),
        "{versions}"
    );
    let query = &r[1].request;
    assert_eq!(query["status"], "success", "{query}");
    for o in [
        "create",
        "get",
        "locate",
        "destroy",
        "query",
        "discover_versions",
    ] {
        assert!(
            query["operations"].as_array().unwrap().contains(&json!(o)),
            "{o}: {query}"
        );
    }
    assert!(
        query["object_types"]
            .as_array()
            .unwrap()
            .contains(&json!("symmetric_key")),
        "{query}"
    );
    assert!(
        query["vendor"].as_str().unwrap().contains("PyKMIP"),
        "{query}"
    );
    let created = &r[2].request;
    assert_eq!(created["status"], "success", "{created}");
    let uid = created["unique_identifier"].as_str().unwrap().to_owned();

    sent(
        send(json!({"type": "kmip_get", "unique_identifier": uid}))
            .await
            .unwrap(),
    );
    sent(
        send(json!({"type": "kmip_locate", "name": "netget-key"}))
            .await
            .unwrap(),
    );
    let r = logs(&state, owner, "kmip_response", 5).await;
    let got = &r[3].request;
    assert_eq!(
        (
            got["status"].as_str(),
            got["algorithm"].as_str(),
            got["length"].as_u64(),
            got["key_material_encoding"].as_str(),
        ),
        (Some("success"), Some("AES"), Some(256), Some("hex")),
        "{got}"
    );
    let material = got["key_material"].as_str().unwrap();
    assert_eq!(material.len(), 64, "{got}");
    // The key PyKMIP stored is the one NetGet's client was given.
    let back = f.read_back(&uid).await;
    assert_eq!(
        (
            back["key"].as_str(),
            back["algorithm"].as_str(),
            back["length"].as_u64()
        ),
        (Some(material), Some("AES"), Some(256)),
        "{back}"
    );
    let located = &r[4].request;
    assert_eq!(located["unique_identifiers"], json!([uid]), "{located}");

    sent(
        send(json!({"type": "kmip_destroy", "unique_identifier": uid}))
            .await
            .unwrap(),
    );
    sent(
        send(json!({"type": "kmip_get", "unique_identifier": uid}))
            .await
            .unwrap(),
    );
    let r = logs(&state, owner, "kmip_response", 7).await;
    assert_eq!(r[5].request["status"], "success", "{}", r[5].request);
    assert_eq!(
        (
            r[6].request["status"].as_str(),
            r[6].request["reason"].as_str()
        ),
        (Some("operation_failed"), Some("item_not_found")),
        "{}",
        r[6].request
    );
    // Every operation reached PyKMIP, in order (the read-back's Get among them).
    let ops = f.wait_processed(8).await;
    assert_eq!(
        ops,
        [
            "DiscoverVersions",
            "Query",
            "Create",
            "Get",
            "Locate",
            "Get",
            "Destroy",
            "Get"
        ],
        "{}",
        f.server.log()
    );
    // A refused action never reaches the wire.
    let refused = send(json!({"type": "kmip_get", "unique_identifier": ""}))
        .await
        .unwrap();
    assert!(
        matches!(refused, ClientSendOutcome::Rejected { .. }),
        "{refused:?}"
    );
    assert!(matches!(
        send(json!({"type": "disconnect"})).await.unwrap(),
        ClientSendOutcome::Disconnected
    ));
    assert_eq!(f.processed().len(), 8);
}

#[tokio::test(flavor = "multi_thread")]
async fn injected_operations_against_pykmip_over_kmip_1_2() {
    injected_session("1.2").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn injected_operations_against_pykmip_over_kmip_2_0() {
    injected_session("2.0").await;
}

/// Three model calls: create on connect, get what was created, then disconnect.
#[tokio::test(flavor = "multi_thread")]
async fn a_mocked_model_creates_fetches_and_disconnects() {
    let f = fixture().await;
    let mock = MockOllamaServer::start(
        MockLlmBuilder::new()
            .on_event("kmip_connected")
            .respond_with_actions(json!([{"type": "kmip_create", "algorithm": "AES", "length": 128, "name": "model-key"}]))
            .expect_calls(1)
            .and()
            .on_event("kmip_response")
            .respond_with_actions_from_event(|e| {
                if e["operation"] == "create" && e["status"] == "success" {
                    json!([{"type": "kmip_get", "unique_identifier": e["unique_identifier"]}])
                } else {
                    json!([{"type": "disconnect"}])
                }
            })
            .expect_calls(2)
            .and()
            .build(),
    )
    .await
    .unwrap();
    let state = mocked_state(&mock).await;
    let cid = client_in(
        &state,
        "kmip",
        f.server.addr(),
        "Create an AES-128 key named model-key, fetch it, then disconnect.",
        vec![],
        f.params("1.4"),
    )
    .await
    .unwrap();
    let owner = AccessLogOwner::Client(cid.as_u32());
    let r = logs(&state, owner, "kmip_response", 2).await;
    let uid = r[0].request["unique_identifier"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(r[1].request["operation"], "get", "{}", r[1].request);
    tokio::time::timeout(Duration::from_secs(30), async {
        while !matches!(
            state.get_client(cid).await.map(|c| c.status),
            Some(ClientStatus::Disconnected)
        ) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the model's disconnect ends the client");
    // From the server's side: the model's Create, then its Get of what it created.
    assert_eq!(f.wait_processed(2).await, ["Create", "Get"]);
    let back = f.read_back(&uid).await;
    assert_eq!(
        (back["key"].as_str(), back["length"].as_u64()),
        (r[1].request["key_material"].as_str(), Some(128)),
        "{back}"
    );
    mock.wait_for_expectations(30).await;
    mock.verify_calls().await.unwrap();
}

/// A model that answers every response with another Locate (each different, so the client's
/// restart check has nothing to hold): `MAX_FOLLOWUPS` requests reach the server, then the
/// chain is cut (five model calls).
#[tokio::test(flavor = "multi_thread")]
async fn follow_ups_are_bounded() {
    let f = fixture().await;
    let asked = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counter = asked.clone();
    let mock = MockOllamaServer::start(
        MockLlmBuilder::new()
            .on_event("kmip_connected")
            .respond_with_actions(json!([{"type": "kmip_locate", "name": "probe-0"}]))
            .expect_calls(1)
            .and()
            .on_event("kmip_response")
            .respond_with_actions_from_event(move |_| {
                let n = counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
                json!([{"type": "kmip_locate", "name": format!("probe-{n}")}])
            })
            .expect_calls(MAX_FOLLOWUPS)
            .and()
            .build(),
    )
    .await
    .unwrap();
    let state = mocked_state(&mock).await;
    let (cid, mut status) = client_with_status(
        &state,
        "kmip",
        f.server.addr(),
        "Keep looking for keys.",
        vec![],
        f.params("2.0"),
    )
    .await
    .unwrap();
    // The answer to the last response is the one dropped; without the limit that line never
    // comes and the model is asked a sixth time.
    let dropped = status_line(&mut status, "follow-up limit").await;
    assert!(dropped.contains("kmip_locate"), "{dropped}");
    mock.wait_for_expectations(30).await;
    mock.verify_calls().await.unwrap();
    assert_eq!(
        f.wait_processed(MAX_FOLLOWUPS).await,
        vec!["Locate"; MAX_FOLLOWUPS]
    );
    assert_eq!(
        asked.load(std::sync::atomic::Ordering::SeqCst),
        MAX_FOLLOWUPS
    );
    state.remove_client(cid).await;
}

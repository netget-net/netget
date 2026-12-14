//! NetGet's SCEP client against micromdm/scep's `scepserver` 2.3.0 (Go, smallstep/pkcs7;
//! `tests/server/scep/install_peers.py`), its CA made by `scepserver ca -init` and its
//! certificates written to its file depot. Fails, never skips, without the peer.
//!
//! - injected actions: GetCACaps, GetCACert (trusted against the depot's CA), PKCSReq with the
//!   startup parameter's challenge password (the certificate the client reports is the one the
//!   depot holds, and `openssl verify` accepts the file the client wrote), a wrong challenge
//!   refused, and a RenewalReq signed with the issued certificate (a second depot entry);
//! - the challenge password startup parameter reaches the server and appears in no event and in
//!   nothing NetGet printed;
//! - a mocked model enrolls on connect and disconnects on the CA's answer: the depot shows the
//!   model's request;
//! - a model that always asks again stops after `MAX_FOLLOWUPS`.
use crate::helpers::mock_builder::MockLlmBuilder;
use crate::helpers::mock_ollama::MockOllamaServer;
use crate::helpers::pki::*;
use crate::helpers::real_server::{InstallHint, RealServer};
use netget::client::scep::MAX_FOLLOWUPS;
use netget::state::{client_handles::ClientSendOutcome, AccessLogOwner, ClientStatus};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const HINT: InstallHint = InstallHint {
    brew: "go, then python3 tests/server/scep/install_peers.py ROOT (micromdm/scep scepserver)",
    apt: "golang, then python3 tests/server/scep/install_peers.py ROOT (micromdm/scep scepserver)",
};
const CHALLENGE: &str = "pw-7Kq2-challenge";

async fn start() -> RealServer {
    let binary = std::env::var("NETGET_SCEPSERVER").unwrap_or_else(|_| {
        panic!("NETGET_SCEPSERVER must be set from tests/server/scep/install_peers.py (micromdm/scep scepserver 2.3.0); this evidence never skips")
    });
    RealServer::builder(&binary, HINT)
        .setup_command(
            &binary,
            HINT,
            ["ca", "-init", "-depot", "{dir}/depot", "-keySize", "2048"],
        )
        .args([
            "-depot",
            "{dir}/depot",
            "-http-addr",
            "127.0.0.1:{port}",
            "-challenge",
            CHALLENGE,
            "-allowrenew",
            "0",
            "-debug",
        ])
        .ready_when_log_matches("listening")
        .start()
        .await
        .unwrap()
}

/// The certificates scepserver issued: (common name, serial as the client reports it, hex).
fn depot(server: &RealServer) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = std::fs::read_dir(server.dir().join("depot"))
        .unwrap()
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            let stem = name.strip_suffix(".pem")?;
            let (cn, serial) = stem.rsplit_once('.')?;
            let serial = num_bigint::BigUint::parse_bytes(serial.as_bytes(), 10)?;
            Some((
                cn.to_owned(),
                netget::utils::pki::serial_hex(&serial.to_bytes_be()),
            ))
        })
        .collect();
    out.sort();
    out
}

fn quiet() -> Vec<Value> {
    ["scep_connected", "scep_response"]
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

#[tokio::test(flavor = "multi_thread")]
async fn enrollment_and_renewal_with_scepserver() {
    let server = start().await;
    let ca = server.dir().join("depot/ca.pem").display().to_string();
    let out = tempfile::tempdir().unwrap();
    let path = |n: &str| out.path().join(n).display().to_string();
    let state = state();
    let (cid, mut status) = client_with_status(
        &state,
        "scep",
        server.addr(),
        "",
        quiet(),
        json!({"path": "/scep", "ca_cert_path": ca, "challenge_password": CHALLENGE}),
    )
    .await
    .unwrap();
    let printed = Arc::new(Mutex::new(Vec::<String>::new()));
    let sink = printed.clone();
    tokio::spawn(async move {
        while let Some(line) = status.recv().await {
            sink.lock().unwrap().push(line);
        }
    });
    let owner = AccessLogOwner::Client(cid.as_u32());
    let send = |a: Value| state.send_to_client(cid, a, Duration::from_secs(60));

    sent(send(json!({"type": "scep_get_ca_caps"})).await.unwrap());
    sent(send(json!({"type": "scep_get_ca_cert"})).await.unwrap());
    sent(send(json!({"type": "scep_enroll", "subject": "CN=netget-1,O=Example", "dns_names": ["netget-1.example.test"], "cert_out_path": path("netget-1.pem"), "key_out_path": path("netget-1.key")}))
        .await
        .unwrap());
    sent(
        send(
            json!({"type": "scep_enroll", "subject": "CN=netget-2", "challenge_password": "guess"}),
        )
        .await
        .unwrap(),
    );
    let r = logs(&state, owner, "scep_response", 4).await;

    let caps = &r[0].request;
    assert_eq!(caps["status"], "success", "{caps}");
    for cap in ["Renewal", "SHA-256", "AES", "POSTPKIOperation"] {
        assert!(
            caps["capabilities"]
                .as_array()
                .unwrap()
                .iter()
                .any(|c| c == cap),
            "{caps}"
        );
    }
    let got = &r[1].request;
    assert_eq!(
        (got["status"].as_str(), got["ca_trusted"].as_bool()),
        (Some("success"), Some(true)),
        "{got}"
    );
    assert!(
        got["ca_certificates"][0]["subject"]
            .as_str()
            .unwrap()
            .contains("MICROMDM SCEP CA"),
        "{got}"
    );

    let issued = &r[2].request;
    assert_eq!(issued["operation"], "PKCSReq", "{issued}");
    assert_eq!(issued["status"], "success", "{issued}");
    assert_eq!(
        (
            issued["signature"].as_str(),
            issued["nonce"].as_str(),
            issued["transaction_matches"].as_bool()
        ),
        (Some("valid"), Some("matched"), Some(true)),
        "{issued}"
    );
    let cert = &issued["certificate"];
    assert_eq!(
        (
            cert["issued_by_ca"].as_bool(),
            cert["matches_key"].as_bool()
        ),
        (Some(true), Some(true)),
        "{issued}"
    );
    assert!(
        cert["subject"].as_str().unwrap().contains("CN=netget-1"),
        "{issued}"
    );
    assert_eq!(
        cert["dns_names"],
        json!(["netget-1.example.test"]),
        "{issued}"
    );
    // What scepserver's depot holds is the certificate the client reported.
    let serial = cert["serial"].as_str().unwrap().to_owned();
    assert_eq!(
        depot(&server),
        vec![("netget-1".to_owned(), serial.clone())]
    );
    let peer_openssl = peer("openssl", "`brew install openssl` / `apt install openssl`");
    let (ok, verified) = run(
        &peer_openssl,
        &s(&["verify", "-CAfile", &ca, &path("netget-1.pem")]),
        None,
    )
    .await;
    assert!(ok && verified.contains(": OK"), "{verified}");
    assert!(std::fs::read_to_string(path("netget-1.key"))
        .unwrap()
        .contains("BEGIN PRIVATE KEY"));

    let refused = &r[3].request;
    assert_eq!(
        (
            refused["status"].as_str(),
            refused["fail_info"].as_str(),
            refused["signature"].as_str()
        ),
        (Some("failure"), Some("badRequest"), Some("valid")),
        "{refused}"
    );

    // RenewalReq signed with the issued certificate: a second certificate in the depot.
    sent(send(json!({"type": "scep_enroll", "subject": "CN=netget-1,O=Example", "key_path": path("netget-1.key"), "renew_cert_path": path("netget-1.pem"), "cert_out_path": path("renewed.pem")}))
        .await
        .unwrap());
    let renewed = &logs(&state, owner, "scep_response", 5).await[4].request;
    assert_eq!(
        (renewed["operation"].as_str(), renewed["status"].as_str()),
        (Some("RenewalReq"), Some("success")),
        "{renewed}"
    );
    let held = depot(&server);
    assert_eq!(held.len(), 2, "{held:?}");
    assert!(held
        .iter()
        .any(|(cn, s)| cn == "netget-1" && *s == renewed["certificate"]["serial"]));
    assert_ne!(renewed["certificate"]["serial"], json!(serial));

    // A file the client would write is never overwritten: refused before anything is sent.
    match send(json!({"type": "scep_enroll", "subject": "CN=netget-3", "cert_out_path": path("netget-1.pem")}))
        .await
        .unwrap()
    {
        ClientSendOutcome::Rejected { error } => assert!(error.contains("never overwritten"), "{error}"),
        other => panic!("{other:?}"),
    }
    assert_eq!(depot(&server).len(), 2);

    // The challenge password reached scepserver (it issued) and nothing NetGet recorded or
    // printed carries it.
    state.remove_client(cid).await;
    for entry in state.list_access_logs_for(Some(owner), None).await {
        let text = serde_json::to_string(&entry).unwrap();
        assert!(
            !text.contains(CHALLENGE),
            "an event carries the secret: {text}"
        );
    }
    let lines = printed.lock().unwrap().clone();
    assert!(!lines.is_empty());
    for line in &lines {
        assert!(
            !line.contains(CHALLENGE),
            "NetGet printed the secret: {line}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_model_enrolls_and_disconnects() {
    let server = start().await;
    let mock = MockOllamaServer::start(
        MockLlmBuilder::new()
            .on_event("scep_connected")
            .respond_with_actions(json!([{"type": "scep_enroll", "subject": "CN=model-1"}]))
            .expect_calls(1)
            .and()
            .on_event("scep_response")
            .respond_with_actions_from_event(|e| {
                if e["status"] == "success" && e["signature"] == "valid" {
                    json!([{"type": "disconnect"}])
                } else {
                    json!([])
                }
            })
            .expect_calls(1)
            .and()
            .build(),
    )
    .await
    .unwrap();
    let state = mocked_state(&mock).await;
    let cid = client_in(
        &state,
        "scep",
        server.addr(),
        "Enroll CN=model-1, then disconnect.",
        vec![],
        json!({"path": "/scep", "challenge_password": CHALLENGE}),
    )
    .await
    .unwrap();
    mock.wait_for_expectations(60).await;
    mock.verify_calls().await.unwrap();
    tokio::time::timeout(Duration::from_secs(10), async {
        while state.get_client(cid).await.map(|c| c.status) != Some(ClientStatus::Disconnected) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the model's disconnect ended the client");
    let held = depot(&server);
    assert_eq!(held.len(), 1, "{held:?}");
    assert_eq!(
        held[0].0, "model-1",
        "scepserver issued the model's request"
    );
    state.remove_client(cid).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_model_that_always_asks_again_stops_at_the_followup_limit() {
    let server = start().await;
    let mock = MockOllamaServer::start(
        MockLlmBuilder::new()
            // The opening differs from the follow-ups: a repeat of the opening would be held
            // by the restart check, which is not what this test is about.
            .on_event("scep_connected")
            .respond_with_actions(json!([{"type": "scep_get_ca_cert"}]))
            .expect_calls(1)
            .and()
            .on_event("scep_response")
            .respond_with_actions(json!([{"type": "scep_get_ca_caps"}]))
            .expect_calls(MAX_FOLLOWUPS)
            .and()
            .build(),
    )
    .await
    .unwrap();
    let state = mocked_state(&mock).await;
    let (cid, mut status) = client_with_status(
        &state,
        "scep",
        server.addr(),
        "Keep asking for the capabilities.",
        vec![],
        json!({"path": "/scep"}),
    )
    .await
    .unwrap();
    let dropped = status_line(&mut status, "follow-up limit").await;
    assert!(dropped.contains("scep_get_ca_caps"), "{dropped}");
    mock.wait_for_expectations(30).await;
    mock.verify_calls().await.unwrap();
    let owner = AccessLogOwner::Client(cid.as_u32());
    let responses = logs(&state, owner, "scep_response", MAX_FOLLOWUPS).await;
    assert_eq!(responses.len(), MAX_FOLLOWUPS);
    assert!(responses.iter().all(|r| r.request["status"] == "success"));
    state.remove_client(cid).await;
}

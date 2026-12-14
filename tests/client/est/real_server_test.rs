//! NetGet's EST client against globalsign/est's `estserver` 1.0.6 (Go, independent;
//! `tests/server/est/install_peers.py`), its mock CA loaded from the test CA in
//! `tests/helpers/pki.rs` and its TLS certificate issued by the same CA, so `ca_file` is the
//! explicit trust anchor. Fails, never skips, without the peer.
//!
//! - injected actions: cacerts (read back equal to the CA, written as PEM), csrattrs under the
//!   mock CA's `csrattrs` label (RFC 7030 §4.5.2's example), enroll with Basic credentials (the
//!   certificate the client reports is the one `openssl verify` accepts from the file it wrote),
//!   the mock CA's triggered 403 and 202 under the `triggererrors` label, and reenroll presenting
//!   the issued certificate as the TLS client certificate;
//! - the password startup parameter appears in no event and in nothing NetGet printed;
//! - a mocked model enrolls on connect and disconnects on the CA's answer: estserver's own log
//!   shows the model's request;
//! - a model that always asks again stops after `MAX_FOLLOWUPS`.
use crate::helpers::mock_builder::MockLlmBuilder;
use crate::helpers::mock_ollama::MockOllamaServer;
use crate::helpers::pki::*;
use crate::helpers::real_server::{InstallHint, RealServer};
use netget::client::est::MAX_FOLLOWUPS;
use netget::state::{client_handles::ClientSendOutcome, AccessLogOwner, ClientStatus};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const HINT: InstallHint = InstallHint {
    brew: "go, then python3 tests/server/est/install_peers.py ROOT (globalsign/est estserver)",
    apt: "golang, then python3 tests/server/est/install_peers.py ROOT (globalsign/est estserver)",
};
const PASSWORD: &str = "pw-Est-9xQ4-secret";

/// estserver with its mock CA and TLS identity from a fresh test CA.
struct Peer {
    server: RealServer,
    ca: Ca,
    _dir: tempfile::TempDir,
}

async fn start() -> Peer {
    let binary = std::env::var("NETGET_EST_SERVER").unwrap_or_else(|_| {
        panic!("NETGET_EST_SERVER must be set from tests/server/est/install_peers.py (globalsign/est estserver 1.0.6); this evidence never skips")
    });
    let dir = tempfile::tempdir().unwrap();
    let ca = Ca::new(dir.path(), "NetGet EST client test CA");
    let ca_key = ca.write_key();
    let (tls_cert, tls_key) = ca.tls_pair("estserver", true);
    let config = json!({
        "mock_ca": {"certificates": ca.path("ca.pem"), "private_key": ca_key},
        "tls": {
            "listen_address": "127.0.0.1:{port}",
            "certificates": tls_cert,
            "private_key": tls_key,
            "client_cas": [ca.path("ca.pem")],
        },
        "allowed_hosts": ["127.0.0.1", "localhost"],
        "healthcheck_password": "unused-healthcheck",
        "rate_limit": 0,
        "timeout": 30,
    });
    let server = RealServer::builder(&binary, HINT)
        .config_file("estserver.json", &config.to_string())
        .args(["-config", "{dir}/estserver.json"])
        .ready_when_log_matches("Starting EST server")
        .start()
        .await
        .unwrap();
    Peer {
        server,
        ca,
        _dir: dir,
    }
}

/// How many requests to this operation estserver logged as answered 200.
fn answered(server: &RealServer, operation: &str) -> usize {
    server
        .log()
        .lines()
        .filter(|l| {
            l.contains(&format!("/.well-known/est/{operation}\""))
                && l.contains("\"Status\": \"200\"")
        })
        .count()
}

fn quiet() -> Vec<Value> {
    ["est_connected", "est_response"]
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
async fn enrollment_and_renewal_with_estserver() {
    let est = start().await;
    let ca = est.ca.path("ca.pem");
    let out = tempfile::tempdir().unwrap();
    let path = |n: &str| out.path().join(n).display().to_string();
    let state = state();
    let (cid, mut status) = client_with_status(
        &state,
        "est",
        est.server.addr(),
        "",
        quiet(),
        json!({"ca_file": ca, "username": "device", "password": PASSWORD}),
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

    sent(
        send(json!({"type": "est_get_cacerts", "cacerts_out_path": path("cacerts.pem")}))
            .await
            .unwrap(),
    );
    sent(
        send(json!({"type": "est_get_csrattrs", "label": "csrattrs"}))
            .await
            .unwrap(),
    );
    sent(send(json!({"type": "est_enroll", "subject": "CN=netget-1,O=Example", "dns_names": ["netget-1.example.test"], "ip_addresses": ["127.0.0.1"], "cert_out_path": path("netget-1.pem"), "key_out_path": path("netget-1.key")}))
        .await
        .unwrap());
    sent(
        send(json!({"type": "est_enroll", "subject": "CN=Trigger Error Forbidden", "label": "triggererrors"}))
            .await
            .unwrap(),
    );
    sent(
        send(json!({"type": "est_enroll", "subject": "CN=Trigger Error Deferred", "label": "triggererrors"}))
            .await
            .unwrap(),
    );
    let r = logs(&state, owner, "est_response", 5).await;

    let cacerts = &r[0].request;
    assert_eq!(
        (
            cacerts["operation"].as_str(),
            cacerts["status"].as_str(),
            cacerts["ca_trusted"].as_bool()
        ),
        (Some("cacerts"), Some("success"), Some(true)),
        "{cacerts}"
    );
    assert_eq!(
        x509_cert::Certificate::load_pem_chain(
            std::fs::read_to_string(path("cacerts.pem"))
                .unwrap()
                .as_bytes()
        )
        .unwrap(),
        x509_cert::Certificate::load_pem_chain(std::fs::read_to_string(&ca).unwrap().as_bytes())
            .unwrap(),
        "the CA, read back"
    );

    let attrs = &r[1].request;
    assert_eq!(attrs["status"], "success", "{attrs}");
    let list = attrs["csr_attributes"].as_array().unwrap();
    let has = |oid: &str, values: Value| {
        list.iter()
            .any(|a| a["oid"] == oid && a["values"] == values)
    };
    assert!(has("1.2.840.113549.1.9.7", json!([])), "{attrs}");
    assert!(has("1.2.840.10045.4.3.3", json!([])), "{attrs}");
    assert!(
        has("1.2.840.113549.1.9.14", json!(["1.3.6.1.1.1.1.22"])),
        "{attrs}"
    );
    assert!(has("1.2.840.10045.2.1", json!(["1.3.132.0.34"])), "{attrs}");

    let issued = &r[2].request;
    assert_eq!(
        (issued["operation"].as_str(), issued["status"].as_str()),
        (Some("simpleenroll"), Some("issued")),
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
    let sans = cert["sans"].as_array().unwrap();
    assert!(
        sans.contains(&json!({"type": "dns", "value": "netget-1.example.test"}))
            && sans.contains(&json!({"type": "ip", "value": "127.0.0.1"})),
        "{issued}"
    );
    let openssl = peer("openssl", "`brew install openssl` / `apt install openssl`");
    let (ok, verified) = run(
        &openssl,
        &s(&["verify", "-CAfile", &ca, &path("netget-1.pem")]),
        None,
    )
    .await;
    assert!(ok && verified.contains(": OK"), "{verified}");
    let (_, serial) = run(
        &openssl,
        &s(&["x509", "-in", &path("netget-1.pem"), "-noout", "-serial"]),
        None,
    )
    .await;
    let printed_serial = serial
        .trim()
        .trim_start_matches("serial=")
        .trim_start_matches('0')
        .to_ascii_lowercase();
    assert_eq!(
        printed_serial,
        cert["serial"].as_str().unwrap().trim_start_matches('0'),
        "the certificate the client reported is the one it wrote"
    );
    assert!(std::fs::read_to_string(path("netget-1.key"))
        .unwrap()
        .contains("BEGIN PRIVATE KEY"));

    let forbidden = &r[3].request;
    assert_eq!(
        (
            forbidden["status"].as_str(),
            forbidden["http_status"].as_u64()
        ),
        (Some("rejected"), Some(403)),
        "{forbidden}"
    );
    assert!(
        forbidden["text"]
            .as_str()
            .unwrap()
            .contains("triggered forbidden response"),
        "{forbidden}"
    );
    let deferred = &r[4].request;
    assert_eq!(
        (
            deferred["status"].as_str(),
            deferred["http_status"].as_u64(),
            deferred["retry_after_secs"].as_u64()
        ),
        (Some("pending"), Some(202), Some(600)),
        "{deferred}"
    );
    assert_eq!(answered(&est.server, "simpleenroll"), 1);

    // Re-enroll the certificate just issued, presenting it as the TLS client certificate:
    // estserver refuses a renewal without one, and one whose names differ from the request.
    sent(
        send(json!({"type": "est_reenroll", "cert_out_path": path("renewed.pem")}))
            .await
            .unwrap(),
    );
    let renewed = &logs(&state, owner, "est_response", 6).await[5].request;
    assert_eq!(
        (renewed["operation"].as_str(), renewed["status"].as_str()),
        (Some("simplereenroll"), Some("issued")),
        "{renewed}"
    );
    assert_eq!(renewed["certificate"]["subject"], cert["subject"]);
    assert_eq!(renewed["certificate"]["sans"], cert["sans"]);
    assert_ne!(renewed["certificate"]["serial"], cert["serial"]);
    assert_eq!(answered(&est.server, "simplereenroll"), 1);
    let (ok, verified) = run(
        &openssl,
        &s(&["verify", "-CAfile", &ca, &path("renewed.pem")]),
        None,
    )
    .await;
    assert!(ok && verified.contains(": OK"), "{verified}");

    // A file the client would write is never overwritten: refused before anything is sent.
    match send(json!({"type": "est_enroll", "subject": "CN=netget-3", "cert_out_path": path("netget-1.pem")}))
        .await
        .unwrap()
    {
        ClientSendOutcome::Rejected { error } => {
            assert!(error.contains("never overwritten"), "{error}")
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(answered(&est.server, "simpleenroll"), 1);

    // The Basic password reached estserver with every enrollment and nothing NetGet recorded or
    // printed carries it.
    state.remove_client(cid).await;
    for entry in state.list_access_logs_for(Some(owner), None).await {
        let text = serde_json::to_string(&entry).unwrap();
        assert!(
            !text.contains(PASSWORD),
            "an event carries the secret: {text}"
        );
    }
    let lines = printed.lock().unwrap().clone();
    assert!(!lines.is_empty());
    for line in &lines {
        assert!(
            !line.contains(PASSWORD),
            "NetGet printed the secret: {line}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_model_enrolls_and_disconnects() {
    let est = start().await;
    let ca = est.ca.path("ca.pem");
    let out = tempfile::tempdir().unwrap();
    let issued_path = out.path().join("model-1.pem").display().to_string();
    let mock = MockOllamaServer::start(
        MockLlmBuilder::new()
            .on_event("est_connected")
            .respond_with_actions(json!([{"type": "est_enroll", "subject": "CN=model-1", "cert_out_path": issued_path}]))
            .expect_calls(1)
            .and()
            .on_event("est_response")
            .respond_with_actions_from_event(|e| {
                if e["status"] == "issued" && e["certificate"]["issued_by_ca"] == true {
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
        "est",
        est.server.addr(),
        "Enroll CN=model-1, then disconnect.",
        vec![],
        json!({"ca_file": ca}),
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
    // estserver answered the model's request, and what it issued is for the model's subject.
    assert_eq!(answered(&est.server, "simpleenroll"), 1);
    let openssl = peer("openssl", "`brew install openssl` / `apt install openssl`");
    let (_, subject) = run(
        &openssl,
        &s(&["x509", "-in", &issued_path, "-noout", "-subject"]),
        None,
    )
    .await;
    assert!(
        subject.contains("CN=model-1") || subject.contains("CN = model-1"),
        "{subject}"
    );
    state.remove_client(cid).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_model_that_always_asks_again_stops_at_the_followup_limit() {
    let est = start().await;
    let mock = MockOllamaServer::start(
        MockLlmBuilder::new()
            // The opening differs from the follow-ups: a repeat of the opening would be held
            // by the restart check, which is not what this test is about.
            .on_event("est_connected")
            .respond_with_actions(json!([{"type": "est_get_csrattrs"}]))
            .expect_calls(1)
            .and()
            .on_event("est_response")
            .respond_with_actions(json!([{"type": "est_get_cacerts"}]))
            .expect_calls(MAX_FOLLOWUPS)
            .and()
            .build(),
    )
    .await
    .unwrap();
    let state = mocked_state(&mock).await;
    let (cid, mut status) = client_with_status(
        &state,
        "est",
        est.server.addr(),
        "Keep fetching the CA certificates.",
        vec![],
        json!({"ca_file": est.ca.path("ca.pem")}),
    )
    .await
    .unwrap();
    let dropped = status_line(&mut status, "follow-up limit").await;
    assert!(dropped.contains("est_get_cacerts"), "{dropped}");
    mock.wait_for_expectations(30).await;
    mock.verify_calls().await.unwrap();
    let owner = AccessLogOwner::Client(cid.as_u32());
    let responses = logs(&state, owner, "est_response", MAX_FOLLOWUPS).await;
    assert_eq!(responses.len(), MAX_FOLLOWUPS);
    assert!(responses.iter().all(|r| r.request["status"] == "success"));
    state.remove_client(cid).await;
}

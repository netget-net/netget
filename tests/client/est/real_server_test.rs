//! NetGet's EST client against globalsign/est's `estserver` 1.0.6 (Go, independent;
//! `tests/server/est/install_peers.py`), its mock CA loaded from the test CA in
//! `tests/helpers/pki.rs` and its TLS certificate issued by the same CA, so `ca_file` is the
//! explicit trust anchor. Fails, never skips, without the peer.
//!
//! - injected actions: cacerts (the PEM in the event read back equal to the CA), csrattrs under
//!   the mock CA's `csrattrs` label (RFC 7030 §4.5.2's example), enroll with Basic credentials
//!   (the event's certificate PEM is one `openssl verify` accepts, and the key returned to the
//!   caller is its key), the mock CA's triggered 403 and 202 under the `triggererrors` label,
//!   the deferred request sent again with its own key, and reenroll presenting the issued
//!   certificate as the TLS client certificate;
//! - the password startup parameter and the generated private keys appear in no event and in
//!   nothing NetGet printed;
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

/// The report an injected action returns to its caller.
fn sent(outcome: ClientSendOutcome) -> Value {
    match outcome {
        ClientSendOutcome::Probed { report, .. } => report,
        other => panic!("{other:?}"),
    }
}

/// Write `contents` to `path` and return the path.
fn file(path: String, contents: &str) -> String {
    std::fs::write(&path, contents).unwrap();
    path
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

    sent(send(json!({"type": "est_get_cacerts"})).await.unwrap());
    sent(
        send(json!({"type": "est_get_csrattrs", "label": "csrattrs"}))
            .await
            .unwrap(),
    );
    let enrolled = sent(send(json!({"type": "est_enroll", "subject": "CN=netget-1,O=Example", "dns_names": ["netget-1.example.test"], "ip_addresses": ["127.0.0.1"]}))
        .await
        .unwrap());
    sent(
        send(json!({"type": "est_enroll", "subject": "CN=Trigger Error Forbidden", "label": "triggererrors"}))
            .await
            .unwrap(),
    );
    let deferred_report = sent(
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
    let returned: String = cacerts["ca_certificates"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["pem"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(
        x509_cert::Certificate::load_pem_chain(returned.as_bytes()).unwrap(),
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
    assert_eq!(issued["key_source"], "generated", "{issued}");
    // What the caller got back is the event's data plus the key; the certificate is the one
    // `openssl verify` accepts and the key is its key.
    assert_eq!(enrolled["certificate"], issued["certificate"]);
    let key_pem = enrolled["private_key_pem"].as_str().unwrap().to_owned();
    assert!(key_pem.contains("BEGIN PRIVATE KEY"), "{enrolled}");
    let cert_file = file(path("netget-1.pem"), cert["pem"].as_str().unwrap());
    let key_file = file(path("netget-1.key"), &key_pem);
    let openssl = peer("openssl", "`brew install openssl` / `apt install openssl`");
    let (ok, verified) = run(&openssl, &s(&["verify", "-CAfile", &ca, &cert_file]), None).await;
    assert!(ok && verified.contains(": OK"), "{verified}");
    let (_, serial) = run(
        &openssl,
        &s(&["x509", "-in", &cert_file, "-noout", "-serial"]),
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
        "the PEM is the certificate the client reported"
    );
    let (_, cert_public) = run(
        &openssl,
        &s(&["x509", "-in", &cert_file, "-noout", "-pubkey"]),
        None,
    )
    .await;
    let (_, key_public) = run(&openssl, &s(&["pkey", "-in", &key_file, "-pubout"]), None).await;
    assert!(cert_public.contains("BEGIN PUBLIC KEY"), "{cert_public}");
    assert_eq!(
        cert_public, key_public,
        "the returned key is the certificate's"
    );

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
    let deferred_key = deferred_report["private_key_pem"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_ne!(deferred_key, key_pem);
    assert_eq!(answered(&est.server, "simpleenroll"), 1);

    // The deferred request goes again with the key it was made with, kept in the session.
    let again = sent(
        send(json!({"type": "est_enroll", "subject": "CN=Trigger Error Deferred", "label": "triggererrors"}))
            .await
            .unwrap(),
    );
    assert_eq!(
        (again["status"].as_str(), again["key_source"].as_str()),
        (Some("pending"), Some("deferred_request")),
        "{again}"
    );
    assert_eq!(
        again["private_key_pem"].as_str(),
        Some(deferred_key.as_str())
    );

    // Re-enroll the certificate just issued, presenting it as the TLS client certificate:
    // estserver refuses a renewal without one, and one whose names differ from the request.
    let renewal = sent(send(json!({"type": "est_reenroll"})).await.unwrap());
    assert!(
        renewal["private_key_pem"].is_null(),
        "a renewal keeps its key"
    );
    let renewed = &logs(&state, owner, "est_response", 7).await[6].request;
    assert_eq!(
        (renewed["operation"].as_str(), renewed["status"].as_str()),
        (Some("simplereenroll"), Some("issued")),
        "{renewed}"
    );
    assert_eq!(renewed["certificate"]["subject"], cert["subject"]);
    assert_eq!(renewed["certificate"]["sans"], cert["sans"]);
    assert_ne!(renewed["certificate"]["serial"], cert["serial"]);
    assert_eq!(renewed["key_source"], "certificate", "{renewed}");
    assert_eq!(answered(&est.server, "simplereenroll"), 1);
    let renewed_file = file(
        path("renewed.pem"),
        renewed["certificate"]["pem"].as_str().unwrap(),
    );
    let (ok, verified) = run(
        &openssl,
        &s(&["verify", "-CAfile", &ca, &renewed_file]),
        None,
    )
    .await;
    assert!(ok && verified.contains(": OK"), "{verified}");

    // The Basic password reached estserver with every enrollment, and the generated keys
    // reached the caller; nothing NetGet recorded or printed carries any of them. A key's
    // base64 body is what is searched for, so no other rendering of it slips through.
    state.remove_client(cid).await;
    let key_body =
        |pem: &str| -> String { pem.lines().filter(|l| !l.starts_with("-----")).collect() };
    let secrets = [
        ("the password", PASSWORD.to_owned()),
        ("the issued certificate's key", key_body(&key_pem)),
        ("the deferred request's key", key_body(&deferred_key)),
    ];
    let lines = printed.lock().unwrap().clone();
    assert!(!lines.is_empty());
    let entries = state.list_access_logs_for(Some(owner), None).await;
    assert!(entries.len() >= 8);
    for (what, secret) in &secrets {
        assert!(secret.len() > 12);
        for entry in &entries {
            let text = serde_json::to_string(&entry).unwrap().replace("\\n", "");
            assert!(
                !text.contains(secret.as_str()),
                "an event carries {what}: {text}"
            );
        }
        for line in &lines {
            assert!(
                !line.replace('\n', "").contains(secret.as_str()),
                "NetGet printed {what}: {line}"
            );
        }
    }
    // Control: the same search finds the key in what the caller got back.
    let report = serde_json::to_string(&enrolled).unwrap().replace("\\n", "");
    assert!(report.contains(secrets[1].1.as_str()));
}

#[tokio::test(flavor = "multi_thread")]
async fn the_model_enrolls_and_disconnects() {
    let est = start().await;
    let ca = est.ca.path("ca.pem");
    let out = tempfile::tempdir().unwrap();
    let mock = MockOllamaServer::start(
        MockLlmBuilder::new()
            .on_event("est_connected")
            .respond_with_actions(json!([{"type": "est_enroll", "subject": "CN=model-1"}]))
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
    // estserver answered the model's request, and what it issued (the PEM the event carried)
    // is for the model's subject.
    assert_eq!(answered(&est.server, "simpleenroll"), 1);
    let owner = AccessLogOwner::Client(cid.as_u32());
    let issued = &logs(&state, owner, "est_response", 1).await[0].request;
    let issued_path = out.path().join("model-1.pem").display().to_string();
    std::fs::write(&issued_path, issued["certificate"]["pem"].as_str().unwrap()).unwrap();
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

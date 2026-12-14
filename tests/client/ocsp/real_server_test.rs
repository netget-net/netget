//! NetGet's OCSP client against OpenSSL's own responder (`openssl ocsp -port … -index …`),
//! independent and unchanged, with an index of one good and one revoked certificate and a
//! responder certificate the test CA issued for OCSP signing. Fails, never skips.
//!
//! - injected queries: three statuses in one response, POST and GET, a certificate file, each
//!   with the signature traced to the CA and the nonce matched;
//! - a mocked model chooses the serials: OpenSSL's own request dump shows them, in order, and
//!   the model is shown what OpenSSL answered (condition 4 of the client bar);
//! - a responder signing with a certificate the CA never issued is reported `untrusted`, and
//!   one signing as the CA itself `issuer`;
//! - a model that answers every response with another query stops after `MAX_FOLLOWUPS`,
//!   counted in OpenSSL's log.
//!
//! `openssl ocsp -port` has no bind-address option, so the responder listens on every
//! interface of an ephemeral port; the client reaches it on 127.0.0.1 only.
use crate::helpers::mock_builder::MockLlmBuilder;
use crate::helpers::mock_ollama::MockOllamaServer;
use crate::helpers::pki::*;
use crate::helpers::real_server::{InstallHint, RealServer};
use netget::client::ocsp::MAX_FOLLOWUPS;
use netget::state::{client_handles::ClientSendOutcome, AccessLogOwner, ClientStatus};
use serde_json::{json, Value};
use std::time::Duration;

const HINT: InstallHint = InstallHint {
    brew: "openssl",
    apt: "openssl",
};

struct Fixture {
    _dir: tempfile::TempDir,
    ca: Ca,
    good: String,
}

fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let ca = Ca::new(dir.path(), "NetGet OCSP client test CA");
    Fixture {
        good: ca.leaf("good", &[0x10, 0x00]),
        ca,
        _dir: dir,
    }
}

/// OpenSSL's responder over an index where 1000 is valid, 1001 was revoked for key compromise
/// and nothing else is known, signing with `signer`, exiting after `requests` requests.
///
/// OpenSSL writes its `-text` dump of each request to a block-buffered stdout, so the dump
/// reaches the log only when the responder exits: `-nrequest` is what makes it readable.
async fn responder(f: &Fixture, signer: &(String, String), requests: usize) -> RealServer {
    let requests = requests.to_string();
    let expires = (chrono::Utc::now() + chrono::Duration::days(30)).format("%y%m%d%H%M%SZ");
    let index = format!(
        "V\t{expires}\t\t1000\tunknown\t/CN=good\nR\t{expires}\t260131120000Z,keyCompromise\t1001\tunknown\t/CN=revoked\n"
    );
    RealServer::builder("openssl", HINT)
        .config_file("index.txt", &index)
        .args([
            "ocsp",
            "-port",
            "{port}",
            "-index",
            "{dir}/index.txt",
            "-CA",
            &f.ca.path("ca.pem"),
            "-rsigner",
            &signer.0,
            "-rkey",
            &signer.1,
            "-text",
            "-nrequest",
            &requests,
        ])
        .ready_when_log_matches("waiting for OCSP client connections")
        // A connect that sends nothing makes this responder fail its next request.
        .without_tcp_readiness()
        .start()
        .await
        .unwrap()
}

/// The serials of each request OpenSSL dumped (`-text`), one list per request, in order.
fn requested(server: &RealServer) -> Vec<Vec<String>> {
    server
        .log()
        .split("OCSP Request Data:")
        .skip(1)
        .map(|block| {
            block
                .split("OCSP Response Data:")
                .next()
                .unwrap_or_default()
                .lines()
                .filter_map(|l| l.trim().strip_prefix("Serial Number: "))
                .map(|s| s.trim().to_lowercase())
                .collect()
        })
        .collect()
}

async fn wait_for_requests(server: &RealServer, count: usize) -> Vec<Vec<String>> {
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            // A request's dump is complete once its response's dump has begun.
            if server.log().matches("OCSP Response Data:").count() >= count {
                break requested(server);
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "OpenSSL logged fewer than {count} requests:\n{}",
            server.log()
        )
    })
}

fn quiet() -> Vec<Value> {
    ["ocsp_connected", "ocsp_response"]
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
async fn statuses_signature_and_nonce_from_openssls_responder() {
    let f = fixture();
    let delegated = f.ca.signer("responder", Purpose::OcspSigning);
    let server = responder(&f, &delegated, 2).await;
    let state = state();
    let cid = client_in(
        &state,
        "ocsp",
        server.addr(),
        "",
        quiet(),
        json!({"issuer_cert_path": f.ca.path("ca.pem")}),
    )
    .await
    .unwrap();
    let owner = AccessLogOwner::Client(cid.as_u32());
    let connected = logs(&state, owner, "ocsp_connected", 1).await;
    assert!(
        connected[0].request["issuer"]
            .as_str()
            .unwrap()
            .contains("NetGet OCSP client test CA"),
        "{}",
        connected[0].request
    );
    let send = |a: Value| state.send_to_client(cid, a, Duration::from_secs(30));

    sent(
        send(json!({"type": "ocsp_query", "serials": ["1000", "1001", "0x1002"]}))
            .await
            .unwrap(),
    );
    sent(send(json!({"type": "ocsp_query", "cert_path": f.good, "method": "GET", "hash_algorithm": "sha256", "nonce": false}))
        .await
        .unwrap());
    let r = logs(&state, owner, "ocsp_response", 2).await;
    let first = &r[0].request;
    assert_eq!(first["response_status"], "successful", "{first}");
    assert_eq!(
        (first["signature"].as_str(), first["signed_by"].as_str()),
        (Some("valid"), Some("delegated_responder")),
        "{first}"
    );
    assert_eq!(first["nonce"], "matched", "{first}");
    let statuses: Vec<(&str, &str)> = first["responses"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| (s["serial"].as_str().unwrap(), s["status"].as_str().unwrap()))
        .collect();
    assert_eq!(
        statuses,
        [("1000", "good"), ("1001", "revoked"), ("1002", "unknown")]
    );
    let revoked = &first["responses"][1];
    assert_eq!(revoked["revocation_time"], "2026-01-31T12:00:00Z");
    assert_eq!(revoked["revocation_reason"], "key_compromise");
    for single in first["responses"].as_array().unwrap() {
        assert_eq!(
            (single["asked"].as_bool(), single["current"].as_bool()),
            (Some(true), Some(true)),
            "{single}"
        );
    }
    let second = &r[1].request;
    assert_eq!(
        (
            second["responses"][0]["serial"].as_str(),
            second["responses"][0]["status"].as_str(),
            second["nonce"].as_str(),
            second["signature"].as_str()
        ),
        (Some("1000"), Some("good"), Some("not_sent"), Some("valid")),
        "{second}"
    );

    // OpenSSL's side of the same two exchanges.
    let seen = wait_for_requests(&server, 2).await;
    assert_eq!(seen[0], ["1000", "1001", "1002"]);
    assert_eq!(seen[1], ["1000"]);
    let log = server.log();
    assert!(log.contains("1st line: POST / HTTP/1.1"), "{log}");
    assert!(log.contains("1st line: GET /"), "{log}");
    assert!(log.contains("Hash Algorithm: sha256"), "{log}");

    // A query the client cannot build is refused before anything is sent.
    let refused = send(json!({"type": "ocsp_query", "serials": ["xyz"]}))
        .await
        .unwrap();
    assert!(
        matches!(refused, ClientSendOutcome::Rejected { .. }),
        "{refused:?}"
    );
    state.remove_client(cid).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_models_queries_are_the_ones_openssl_receives() {
    let f = fixture();
    let delegated = f.ca.signer("responder", Purpose::OcspSigning);
    let server = responder(&f, &delegated, 2).await;
    let mock = MockOllamaServer::start(
        MockLlmBuilder::new()
            .on_event("ocsp_connected")
            .respond_with_actions(json!([{"type": "ocsp_query", "serials": ["1000"]}]))
            .expect_calls(1)
            .and()
            // One rule for both answers, told apart by what OpenSSL said: good for 1000 leads
            // to the question about 1001, and its revocation ends the session.
            .on_event("ocsp_response")
            .respond_with_actions_from_event(|e| {
                let single = &e["responses"][0];
                match (single["serial"].as_str(), single["status"].as_str()) {
                    (Some("1000"), Some("good")) if e["signature"] == "valid" => {
                        json!([{"type": "ocsp_query", "serials": ["1001"]}])
                    }
                    (Some("1001"), Some("revoked")) => json!([{"type": "disconnect"}]),
                    _ => json!([]),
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
        "ocsp",
        server.addr(),
        "Check 1000; if it is good, check 1001; stop when you find a revoked certificate.",
        vec![],
        json!({"issuer_cert_path": f.ca.path("ca.pem")}),
    )
    .await
    .unwrap();
    mock.wait_for_expectations(30).await;
    mock.verify_calls().await.unwrap();
    assert_eq!(
        wait_for_requests(&server, 2).await,
        [["1000"], ["1001"]],
        "OpenSSL received exactly the model's two queries, in order"
    );
    tokio::time::timeout(Duration::from_secs(10), async {
        while state.get_client(cid).await.map(|c| c.status) != Some(ClientStatus::Disconnected) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the model's disconnect ended the client");
    state.remove_client(cid).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn who_signed_decides_whether_a_status_is_trusted() {
    let f = fixture();
    // Signed by the CA itself.
    let ca_key = f.ca.write_key();
    let as_ca = responder(&f, &(f.ca.path("ca.pem"), ca_key), 1).await;
    // Signed by a certificate from a different CA, with the right usage but the wrong issuer.
    let other_dir = tempfile::tempdir().unwrap();
    let other = Ca::new(other_dir.path(), "Some other CA");
    let stranger = responder(&f, &other.signer("stranger", Purpose::OcspSigning), 1).await;
    // Signed by a certificate the CA did issue, but not for OCSP signing.
    let unauthorised = responder(&f, &f.ca.signer("not-a-responder", Purpose::None), 1).await;

    let state = state();
    let mut seen = Vec::new();
    for server in [&as_ca, &stranger, &unauthorised] {
        let cid = client_in(
            &state,
            "ocsp",
            server.addr(),
            "",
            quiet(),
            json!({"issuer_cert_path": f.ca.path("ca.pem")}),
        )
        .await
        .unwrap();
        sent(
            state
                .send_to_client(
                    cid,
                    json!({"type": "ocsp_query", "serials": ["1001"]}),
                    Duration::from_secs(30),
                )
                .await
                .unwrap(),
        );
        let r = logs(
            &state,
            AccessLogOwner::Client(cid.as_u32()),
            "ocsp_response",
            1,
        )
        .await;
        let e = &r[0].request;
        assert_eq!(e["responses"][0]["status"], "revoked", "{e}");
        seen.push((
            e["signature"].as_str().unwrap().to_owned(),
            e["signed_by"].as_str().map(str::to_owned),
        ));
        state.remove_client(cid).await;
    }
    assert_eq!(
        seen,
        [
            ("valid".to_owned(), Some("issuer".to_owned())),
            ("untrusted".to_owned(), None),
            ("untrusted".to_owned(), None),
        ]
    );

    // Without an issuer certificate the client says it checked nothing, and needs the hashes.
    let blind = client_in(&state, "ocsp", as_ca.addr(), "", quiet(), json!({}))
        .await
        .unwrap();
    let no_hashes = state
        .send_to_client(
            blind,
            json!({"type": "ocsp_query", "serials": ["1001"]}),
            Duration::from_secs(30),
        )
        .await
        .unwrap();
    assert!(
        matches!(no_hashes, ClientSendOutcome::Rejected { .. }),
        "{no_hashes:?}"
    );
    state.remove_client(blind).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_model_that_always_asks_again_stops_at_the_followup_limit() {
    let f = fixture();
    let delegated = f.ca.signer("responder", Purpose::OcspSigning);
    let server = responder(&f, &delegated, MAX_FOLLOWUPS).await;
    let mock = MockOllamaServer::start(
        MockLlmBuilder::new()
            .on_event("ocsp_connected")
            .respond_with_actions(json!([{"type": "ocsp_query", "serials": ["1000"]}]))
            .expect_calls(1)
            .and()
            // Always the next serial: a query repeating the client's opening would be held
            // by the restart check, which is not what this test is about.
            .on_event("ocsp_response")
            .respond_with_actions_from_event(|e| {
                let last = e["responses"][0]["serial"].as_str().unwrap_or("1000");
                let next = u64::from_str_radix(last, 16).unwrap_or(0x1000) + 1;
                json!([{"type": "ocsp_query", "serials": [format!("{next:x}")]}])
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
        "ocsp",
        server.addr(),
        "Keep checking 1000.",
        vec![],
        json!({"issuer_cert_path": f.ca.path("ca.pem")}),
    )
    .await
    .unwrap();
    // The model's answer to the last response is the one that is dropped, and the client says
    // so; without the limit that line never comes and the model is asked a fifth time.
    let dropped = status_line(&mut status, "follow-up limit").await;
    assert!(dropped.contains("ocsp_query"), "{dropped}");
    mock.wait_for_expectations(30).await;
    mock.verify_calls().await.unwrap();
    let seen = wait_for_requests(&server, MAX_FOLLOWUPS).await;
    let r = logs(
        &state,
        AccessLogOwner::Client(cid.as_u32()),
        "ocsp_response",
        MAX_FOLLOWUPS,
    )
    .await;
    assert_eq!(r.len(), MAX_FOLLOWUPS);
    assert_eq!(
        seen.len(),
        MAX_FOLLOWUPS,
        "OpenSSL received {} queries:\n{}",
        seen.len(),
        server.log()
    );
    assert_eq!(
        server.log().matches("ocsp: received request").count(),
        MAX_FOLLOWUPS
    );
    state.remove_client(cid).await;
}

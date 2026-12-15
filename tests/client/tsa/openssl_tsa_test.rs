//! NetGet's TSA client against OpenSSL's time-stamping authority. Every decision and every
//! response byte is `openssl ts -reply`'s; `openssl_tsa.py` only carries the POST body to it
//! and back, because OpenSSL ships no HTTP listener for its TSA. That makes the peer's
//! Time-Stamp Protocol independent and its HTTP transport the test's own, which is why the
//! client is rated Experimental. Fails, never skips, without `openssl` and `python3`.
//!
//! - injected requests: a grant whose token (returned to the caller and in the event, never
//!   written by NetGet) `openssl ts -verify` accepts, the token's fields, rejections for an unsupported digest and policy, and how trust is judged with and
//!   without the certificate in the token;
//! - a mocked model reacts to OpenSSL's rejection by asking again with another digest: the
//!   authority's own reading of the two requests shows them in order;
//! - a model that always asks again stops after `MAX_FOLLOWUPS`.
use crate::helpers::mock_builder::MockLlmBuilder;
use crate::helpers::mock_ollama::MockOllamaServer;
use crate::helpers::pki::*;
use crate::helpers::real_server::{InstallHint, RealServer};
use netget::client::tsa::MAX_FOLLOWUPS;
use netget::state::{client_handles::ClientSendOutcome, AccessLogOwner, ClientStatus};
use serde_json::{json, Value};
use std::time::Duration;

const HINT: InstallHint = InstallHint {
    brew: "python (and openssl)",
    apt: "python3 (and openssl)",
};

/// OpenSSL's sample TSA configuration, trimmed: SHA-256 and stronger digests, one policy.
const TSA_CNF: &str = "[ tsa ]
default_tsa = tsa_config1
[ tsa_config1 ]
dir = .
serial = $dir/tsaserial
crypto_device = builtin
signer_digest = sha256
default_policy = 1.2.3.4.1
other_policies = 1.2.3.4.5.6
digests = sha256, sha384, sha512
accuracy = secs:1
ordering = no
tsa_name = no
ess_cert_id_chain = no
ess_cert_id_alg = sha256
";

struct Fixture {
    _dir: tempfile::TempDir,
    ca: Ca,
    tsa_cert: String,
    server: RealServer,
}

async fn fixture() -> Fixture {
    let _ = peer("openssl", "`brew install openssl` / `apt install openssl`");
    let dir = tempfile::tempdir().unwrap();
    let ca = Ca::new(dir.path(), "NetGet TSA client test CA");
    let (cert, key) = ca.signer("tsa", Purpose::TimeStamping);
    let read = |p: &str| std::fs::read_to_string(p).unwrap();
    let server = RealServer::builder("python3", HINT)
        .config_file("tsa.cnf", TSA_CNF)
        .config_file("tsaserial", "01\n")
        .config_file("tsa.pem", &read(&cert))
        .config_file("tsa.key", &read(&key))
        .config_file("chain.pem", &read(&ca.path("ca.pem")))
        .args([
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/client/tsa/openssl_tsa.py"
            ),
            "{port}",
            "{dir}",
        ])
        .ready_when_log_matches("openssl_tsa listening")
        .start()
        .await
        .unwrap();
    Fixture {
        tsa_cert: cert,
        ca,
        server,
        _dir: dir,
    }
}

/// What OpenSSL read in each request, in order: (hash algorithm, policy, certificate required).
fn requests(server: &RealServer) -> Vec<(String, String, String)> {
    let field = |block: &str, name: &str| {
        block
            .lines()
            .find_map(|l| l.strip_prefix(name))
            .unwrap_or_default()
            .trim()
            .to_owned()
    };
    server
        .log()
        .split("=== request")
        .skip(1)
        .map(|b| {
            (
                field(b, "Hash Algorithm:"),
                field(b, "Policy OID:"),
                field(b, "Certificate required:"),
            )
        })
        .collect()
}

async fn wait_for_replies(server: &RealServer, count: usize) {
    tokio::time::timeout(Duration::from_secs(30), async {
        while server.log().matches("=== reply").count() < count {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "the TSA logged fewer than {count} replies:\n{}",
            server.log()
        )
    });
}

fn quiet() -> Vec<Value> {
    ["tsa_connected", "tsa_response"]
        .iter()
        .map(|e| json!({"event_pattern": e, "handler": {"type": "static", "actions": []}}))
        .collect()
}

/// The report an injected request returns.
fn sent(outcome: ClientSendOutcome) -> Value {
    match outcome {
        ClientSendOutcome::Probed { report, .. } => report,
        other => panic!("{other:?}"),
    }
}

/// The DER inside a PEM block.
fn pem_der(pem: &str) -> Vec<u8> {
    use base64::Engine;
    let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
    base64::engine::general_purpose::STANDARD
        .decode(body)
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn tokens_and_rejections_from_openssls_authority() {
    let f = fixture().await;
    let state = state();
    let cid = client_in(
        &state,
        "tsa",
        f.server.addr(),
        "",
        quiet(),
        json!({"trust_cert_path": f.ca.path("ca.pem")}),
    )
    .await
    .unwrap();
    let owner = AccessLogOwner::Client(cid.as_u32());
    let send = |a: Value| state.send_to_client(cid, a, Duration::from_secs(30));
    let saved = f.ca.path("saved.tst");

    let returned = sent(
        send(json!({"type": "tsa_timestamp", "text": "what is being time-stamped"}))
            .await
            .unwrap(),
    );
    let sha1 =
        hex::encode(ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, b"old").as_ref());
    sent(
        send(json!({"type": "tsa_timestamp", "digest": sha1, "hash_algorithm": "sha1"}))
            .await
            .unwrap(),
    );
    sent(
        send(json!({"type": "tsa_timestamp", "text": "under another policy", "policy": "1.2.3.9"}))
            .await
            .unwrap(),
    );
    sent(send(json!({"type": "tsa_timestamp", "text": "bare", "hash_algorithm": "sha512", "cert_req": false, "nonce": false}))
        .await
        .unwrap());
    let r = logs(&state, owner, "tsa_response", 4).await;

    let granted = &r[0].request;
    assert_eq!(granted["status"], "granted", "{granted}");
    assert_eq!(granted["signature"], "valid", "{granted}");
    assert_eq!(
        (
            granted["imprint_matches"].as_bool(),
            granted["nonce"].as_str(),
            granted["policy"].as_str(),
            granted["hash_algorithm"].as_str(),
            granted["accuracy_secs"].as_u64(),
            granted["certificates"].as_u64(),
        ),
        (
            Some(true),
            Some("matched"),
            Some("1.2.3.4.1"),
            Some("sha256"),
            Some(1),
            Some(2)
        ),
        "{granted}"
    );
    assert!(
        granted["tsa"].as_str().unwrap().contains("CN=tsa"),
        "{granted}"
    );
    let stamped = chrono::DateTime::parse_from_rfc3339(granted["time"].as_str().unwrap()).unwrap();
    assert!(
        (chrono::Utc::now() - stamped.with_timezone(&chrono::Utc))
            .num_seconds()
            .abs()
            < 120,
        "{granted}"
    );
    // The token the caller got back is the event's, and OpenSSL verifies it against the same
    // text.
    let token = granted["token_pem"].as_str().unwrap();
    assert!(token.starts_with("-----BEGIN CMS-----"), "{granted}");
    assert_eq!(returned["token_pem"], granted["token_pem"]);
    assert_eq!(returned["status"], "granted");
    std::fs::write(&saved, pem_der(token)).unwrap();
    let data = f.ca.path("data.txt");
    std::fs::write(&data, "what is being time-stamped").unwrap();
    let openssl = peer("openssl", "`brew install openssl` / `apt install openssl`");
    let (ok, out) = run(
        &openssl,
        &s(&[
            "ts",
            "-verify",
            "-token_in",
            "-in",
            &saved,
            "-data",
            &data,
            "-CAfile",
            &f.ca.path("ca.pem"),
        ]),
        None,
    )
    .await;
    assert!(ok && out.contains("Verification: OK"), "{out}");

    let bad_alg = &r[1].request;
    assert_eq!(
        (bad_alg["status"].as_str(), &bad_alg["failures"]),
        (Some("rejection"), &json!(["bad_alg"])),
        "{bad_alg}"
    );
    assert_eq!(
        bad_alg["status_text"], "Message digest algorithm is not supported.",
        "OpenSSL's own words"
    );
    assert!(
        bad_alg["time"].is_null() && bad_alg["token_pem"].is_null(),
        "{bad_alg}"
    );
    assert_eq!(r[2].request["failures"], json!(["unaccepted_policy"]));

    // No certificate in the token and only the CA to go by: the signer cannot be identified.
    let bare = &r[3].request;
    assert_eq!(
        (
            bare["status"].as_str(),
            bare["signature"].as_str(),
            bare["nonce"].as_str(),
            bare["certificates"].as_u64(),
            bare["hash_algorithm"].as_str(),
        ),
        (
            Some("granted"),
            Some("untrusted"),
            Some("not_sent"),
            Some(0),
            Some("sha512")
        ),
        "{bare}"
    );

    // OpenSSL's reading of the four requests.
    wait_for_replies(&f.server, 4).await;
    let seen = requests(&f.server);
    assert_eq!(
        seen[0],
        ("sha256".into(), "unspecified".into(), "yes".into())
    );
    assert_eq!(seen[1].0, "sha1");
    assert_eq!(seen[2].1, "1.2.3.9");
    assert_eq!(
        seen[3],
        ("sha512".into(), "unspecified".into(), "no".into())
    );
    assert!(f
        .server
        .log()
        .contains("=== request (application/timestamp-query)"));

    state.remove_client(cid).await;

    // Trusting the TSA's own certificate identifies the signer of a token without certificates;
    // a CA that did not issue it identifies nothing.
    let other_dir = tempfile::tempdir().unwrap();
    let other = Ca::new(other_dir.path(), "Some other CA");
    for (trust, cert_req, expected) in [
        (f.tsa_cert.clone(), false, "valid"),
        (other.path("ca.pem"), true, "untrusted"),
    ] {
        let cid = client_in(
            &state,
            "tsa",
            f.server.addr(),
            "",
            quiet(),
            json!({"trust_cert_path": trust}),
        )
        .await
        .unwrap();
        sent(
            state
                .send_to_client(
                    cid,
                    json!({"type": "tsa_timestamp", "text": "whose", "cert_req": cert_req}),
                    Duration::from_secs(30),
                )
                .await
                .unwrap(),
        );
        let e = &logs(
            &state,
            AccessLogOwner::Client(cid.as_u32()),
            "tsa_response",
            1,
        )
        .await[0]
            .request;
        assert_eq!(e["signature"], expected, "{e}");
        state.remove_client(cid).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_model_answers_openssls_rejection_with_another_digest() {
    let f = fixture().await;
    let mock = MockOllamaServer::start(
        MockLlmBuilder::new()
            .on_event("tsa_connected")
            .respond_with_actions(json!([{"type": "tsa_timestamp", "text": "release 1.2.3", "hash_algorithm": "sha1"}]))
            .expect_calls(1)
            .and()
            // One rule for both answers, told apart by what OpenSSL said.
            .on_event("tsa_response")
            .respond_with_actions_from_event(|e| {
                if e["status"] == "rejection" && e["failures"] == json!(["bad_alg"]) {
                    json!([{"type": "tsa_timestamp", "text": "release 1.2.3", "hash_algorithm": "sha512"}])
                } else if e["status"] == "granted" && e["signature"] == "valid" {
                    json!([{"type": "disconnect"}])
                } else {
                    json!([])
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
        "tsa",
        f.server.addr(),
        "Time-stamp 'release 1.2.3'; if the authority refuses the digest algorithm, use a stronger one.",
        vec![],
        json!({"trust_cert_path": f.ca.path("ca.pem")}),
    )
    .await
    .unwrap();
    mock.wait_for_expectations(30).await;
    mock.verify_calls().await.unwrap();
    wait_for_replies(&f.server, 2).await;
    let seen: Vec<String> = requests(&f.server).into_iter().map(|r| r.0).collect();
    assert_eq!(
        seen,
        ["sha1", "sha512"],
        "OpenSSL received exactly the model's two requests, in order"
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
async fn a_model_that_always_asks_again_stops_at_the_followup_limit() {
    let f = fixture().await;
    // A different text each time: a request repeating the client's opening would be held by
    // the restart check, which is not what this test is about.
    let asked = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mock = MockOllamaServer::start(
        MockLlmBuilder::new()
            .on_event("tsa_connected")
            .respond_with_actions(json!([{"type": "tsa_timestamp", "text": "again 0"}]))
            .expect_calls(1)
            .and()
            .on_event("tsa_response")
            .respond_with_actions_from_event(move |_| {
                let n = asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
                json!([{"type": "tsa_timestamp", "text": format!("again {n}")}])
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
        "tsa",
        f.server.addr(),
        "Keep time-stamping.",
        vec![],
        json!({"trust_cert_path": f.ca.path("ca.pem")}),
    )
    .await
    .unwrap();
    // The model's answer to the last response is the one that is dropped, and the client says
    // so; without the limit that line never comes and the model is asked a fifth time.
    let dropped = status_line(&mut status, "follow-up limit").await;
    assert!(dropped.contains("tsa_timestamp"), "{dropped}");
    mock.wait_for_expectations(30).await;
    mock.verify_calls().await.unwrap();
    wait_for_replies(&f.server, MAX_FOLLOWUPS).await;
    assert_eq!(
        requests(&f.server).len(),
        MAX_FOLLOWUPS,
        "the authority received {} requests:\n{}",
        requests(&f.server).len(),
        f.server.log()
    );
    state.remove_client(cid).await;
}

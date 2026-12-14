//! Independent RFC 3161 clients, unchanged, against NetGet's TSA. Each verifies the token
//! itself (signature, signer chain, critical timeStamping usage, digest, nonce), so
//! "Verification: OK" is a token it accepted. Fails, never skips.
//!
//! | Client | Sends | Reads |
//! |---|---|---|
//! | OpenSSL `openssl ts` | `-query` with SHA-256 and SHA-512, with and without `-cert` and a nonce, a named policy, SHA-1 | `-verify` against the query and against the data; `-reply -text`: granted, the handler's time, serial and policy, the accuracy, a rejection's failure and text; a token for other data refused |
//! | sigstore rfc3161-client (`tsp_client.py`) | its own request builder: nonce, certReq, SHA-512, no certificates | its verifier: signature, chain to the CA, the TSA's usage, digest, nonce; a wrong root refused |
//!
//! The two parse the Time-Stamp Protocol independently (OpenSSL's C, rfc3161-client's Rust
//! `asn1`); rfc3161-client hands the CMS signature check to the OpenSSL its `cryptography`
//! wheel bundles, so that one step is OpenSSL's in both.
//!
//! The query bytes are OpenSSL's; the test only carries them over HTTP, as `curl` would.
use crate::helpers::pki::*;
use netget::state::AccessLogOwner;
use serde_json::{json, Value};
use std::path::Path;

const OPENSSL: &str = "`brew install openssl` / `apt install openssl`";

const POLICY: &str = r#"import json,sys
e=json.load(sys.stdin)['event']
if e['hash_algorithm']=='sha1':
    a={'type':'tsa_reject','failure':'bad_alg','text':'SHA-1 digests are not time-stamped'}
elif e.get('policy')=='1.3.6.1.4.1.99999.7':
    a={'type':'tsa_grant','time':'2026-03-04T05:06:07Z','serial':'0badc0de'}
else:
    a={'type':'tsa_grant'}
print(json.dumps({'actions':[a]}))
"#;

/// `openssl …`, failing with how to install it when OpenSSL is absent.
async fn openssl(args: &[String]) -> (bool, String) {
    peer("openssl", OPENSSL);
    run_command(tokio::process::Command::new("openssl"), args, None).await
}

fn policy() -> Vec<Value> {
    vec![
        json!({"event_pattern": "*", "handler": {"type": "script", "language": "python", "code": POLICY}}),
    ]
}

/// `openssl ts -query` over `data`, sent to the TSA; the response is written beside the query.
async fn stamp(
    addr: std::net::SocketAddr,
    dir: &Path,
    name: &str,
    data: &str,
    options: &[&str],
) -> (String, String) {
    let (query, response) = (
        dir.join(format!("{name}.tsq")).display().to_string(),
        dir.join(format!("{name}.tsr")).display().to_string(),
    );
    let mut args = s(&["ts", "-query", "-data", data, "-out", &query]);
    args.extend(s(options));
    let (ok, out) = openssl(&args).await;
    assert!(ok, "openssl ts -query failed:\n{out}");
    // The bytes as the server sent them, for OpenSSL to judge.
    let reply = reqwest::Client::builder()
        .no_proxy()
        .build()
        .unwrap()
        .post(format!("http://{addr}/"))
        .header("content-type", "application/timestamp-query")
        .body(std::fs::read(&query).unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(reply.status(), 200);
    assert_eq!(
        reply.headers()["content-type"],
        "application/timestamp-reply"
    );
    let raw = reply.bytes().await.unwrap();
    std::fs::write(&response, raw).unwrap();
    (query, response)
}

async fn text(response: &str) -> String {
    openssl(&s(&["ts", "-reply", "-in", response, "-text"]))
        .await
        .1
}

#[tokio::test(flavor = "multi_thread")]
async fn openssl_ts_verifies_tokens_and_reads_rejections() {
    let dir = tempfile::tempdir().unwrap();
    let ca = Ca::new(dir.path(), "NetGet TSA test CA");
    let (cert, key) = ca.signer("tsa", Purpose::TimeStamping);
    let state = state();
    let (sid, addr) = server_in(
        &state,
        "tsa",
        "",
        policy(),
        json!({"cert_path": cert, "key_path": key}),
    )
    .await;
    let ca_pem = ca.path("ca.pem");
    let data = ca.path("data.txt");
    std::fs::write(&data, "what is being time-stamped\n").unwrap();
    let other = ca.path("other.txt");
    std::fs::write(&other, "something else\n").unwrap();
    let verify = |more: &[&str]| {
        let mut a = s(&["ts", "-verify", "-CAfile", &ca_pem]);
        a.extend(s(more));
        a
    };

    // SHA-256, nonce, certificate requested: verified against the query and against the data.
    let (q, r) = stamp(addr, dir.path(), "one", &data, &["-sha256", "-cert"]).await;
    let (ok, out) = openssl(&verify(&["-in", &r, "-queryfile", &q])).await;
    assert!(ok && out.contains("Verification: OK"), "{out}");
    let (ok, out) = openssl(&verify(&["-in", &r, "-data", &data])).await;
    assert!(ok && out.contains("Verification: OK"), "{out}");
    let shown = text(&r).await;
    assert!(
        shown.contains("Status: Granted.")
            && shown.contains("Hash Algorithm: sha256")
            && shown.contains("Accuracy: 0x01 seconds")
            && shown.contains("Nonce: 0x"),
        "{shown}"
    );
    // The same token does not vouch for other data.
    let (ok, out) = openssl(&verify(&["-in", &r, "-data", &other])).await;
    assert!(!ok && !out.contains("Verification: OK"), "{out}");

    // SHA-512, no nonce, no certificate in the token: OpenSSL needs the TSA certificate itself.
    let (q, r) = stamp(addr, dir.path(), "two", &data, &["-sha512", "-no_nonce"]).await;
    let (ok, out) = openssl(&verify(&["-in", &r, "-queryfile", &q, "-untrusted", &cert])).await;
    assert!(ok && out.contains("Verification: OK"), "{out}");

    // A named policy, for which the handler chooses the time and the serial number.
    let (q, r) = stamp(
        addr,
        dir.path(),
        "three",
        &data,
        &["-sha256", "-cert", "-tspolicy", "1.3.6.1.4.1.99999.7"],
    )
    .await;
    let (ok, out) = openssl(&verify(&["-in", &r, "-queryfile", &q])).await;
    assert!(ok && out.contains("Verification: OK"), "{out}");
    let shown = text(&r).await;
    assert!(
        shown.contains("Policy OID: 1.3.6.1.4.1.99999.7")
            && shown.contains("Serial number: 0x0BADC0DE")
            && shown.contains("Time stamp: Mar  4 05:06:07 2026 GMT"),
        "{shown}"
    );

    // SHA-1: the handler rejects, and OpenSSL reads the failure and the text.
    let (q, r) = stamp(addr, dir.path(), "four", &data, &["-sha1"]).await;
    let shown = text(&r).await;
    assert!(
        shown.contains("Status: Rejected.")
            && shown.contains("SHA-1 digests are not time-stamped")
            && shown.contains("unrecognized or unsupported algorithm identifier"),
        "{shown}"
    );
    let (ok, out) = openssl(&verify(&["-in", &r, "-queryfile", &q])).await;
    assert!(!ok && !out.contains("Verification: OK"), "{out}");

    let events = logs(
        &state,
        AccessLogOwner::Server(sid.as_u32()),
        "tsa_request",
        4,
    )
    .await;
    let first = &events[0].request;
    assert_eq!(
        first["digest"],
        hex::encode(super::wire::sha256(b"what is being time-stamped\n"))
    );
    assert_eq!(
        (
            first["hash_algorithm"].as_str(),
            first["nonce_present"].as_bool(),
            first["cert_req"].as_bool()
        ),
        (Some("sha256"), Some(true), Some(true))
    );
    assert_eq!(events[1].request["hash_algorithm"], "sha512");
    assert_eq!(events[1].request["nonce_present"], false);
    assert_eq!(events[1].request["cert_req"], false);
    assert_eq!(events[2].request["policy"], "1.3.6.1.4.1.99999.7");
    assert_eq!(events[3].request["hash_algorithm"], "sha1");
    state.remove_server(sid).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn openssl_ts_accepts_the_generated_tsa_certificate() {
    let dir = tempfile::tempdir().unwrap();
    let state = state();
    let (sid, addr) = server_in(&state, "tsa", "", policy(), json!({})).await;
    let pem = reqwest::Client::builder()
        .no_proxy()
        .build()
        .unwrap()
        .get(format!("http://{addr}/tsa.pem"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let tsa = dir.path().join("tsa.pem").display().to_string();
    std::fs::write(&tsa, pem).unwrap();
    let data = dir.path().join("data.txt").display().to_string();
    std::fs::write(&data, "generated\n").unwrap();
    let (q, r) = stamp(addr, dir.path(), "gen", &data, &["-sha256", "-cert"]).await;
    let (ok, out) = openssl(&s(&[
        "ts",
        "-verify",
        "-in",
        &r,
        "-queryfile",
        &q,
        "-CAfile",
        &tsa,
    ]))
    .await;
    assert!(
        ok && out.contains("Verification: OK"),
        "the generated certificate must satisfy RFC 3161's key-usage rules: {out}"
    );
    state.remove_server(sid).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn rfc3161_client_verifies_tokens() {
    let python = std::env::var("NETGET_TSA_PYTHON").unwrap_or_else(|_| {
        panic!("NETGET_TSA_PYTHON must be set from tests/server/tsa/install_peers.py (rfc3161-client 1.0.9); this evidence never skips")
    });
    let dir = tempfile::tempdir().unwrap();
    let ca = Ca::new(dir.path(), "NetGet TSA test CA");
    let (cert, key) = ca.signer("tsa", Purpose::TimeStamping);
    let state = state();
    let (sid, addr) = server_in(
        &state,
        "tsa",
        "",
        policy(),
        json!({"cert_path": cert, "key_path": key, "accuracy_secs": 2}),
    )
    .await;
    let script = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/server/tsa/tsp_client.py"
    );
    let url = format!("http://{addr}/");
    let ca_pem = ca.path("ca.pem");
    let ask = |root: &str, text: &str, options: &[&str]| {
        let mut args = s(&[script, &url, root, text]);
        args.extend(s(options));
        args
    };
    let read = |ok: bool, out: String| -> Value {
        assert!(ok, "tsp_client.py failed:\n{out}");
        serde_json::from_str(out.lines().last().unwrap_or_default())
            .unwrap_or_else(|e| panic!("{e}: {out}"))
    };

    let (ok, out) = run(&python, &ask(&ca_pem, "first text", &[]), None).await;
    let first = read(ok, out);
    assert_eq!(first["content_type"], "application/timestamp-reply");
    assert_eq!(first["verified"], true, "{first}");
    assert_eq!(first["status"], 0);
    assert_eq!(first["nonce_echoed"], true);
    assert_eq!(first["policy"], "1.2.3.4.1");
    assert_eq!(first["accuracy_seconds"], 2);
    assert_eq!(first["certificates"], 2, "the TSA certificate and its CA");
    let stamped = chrono::DateTime::parse_from_rfc3339(first["time"].as_str().unwrap()).unwrap();
    assert!(
        (chrono::Utc::now() - stamped.with_timezone(&chrono::Utc))
            .num_seconds()
            .abs()
            < 120,
        "{first}"
    );

    let (ok, out) = run(
        &python,
        &ask(&ca_pem, "second text", &["sha512", "no-nonce"]),
        None,
    )
    .await;
    let second = read(ok, out);
    assert_eq!(second["verified"], true, "{second}");
    assert_ne!(second["serial"], first["serial"], "serial numbers differ");

    let (ok, out) = run(
        &python,
        &ask(&ca_pem, "third text", &["no-certs", &cert]),
        None,
    )
    .await;
    let third = read(ok, out);
    assert_eq!(third["verified"], true, "{third}");
    assert_eq!(third["certificates"], 0);

    // The same authority judged against a root that did not issue its certificate.
    let other_dir = tempfile::tempdir().unwrap();
    let other = Ca::new(other_dir.path(), "Some other CA");
    let (ok, out) = run(
        &python,
        &ask(&other.path("ca.pem"), "fourth text", &[]),
        None,
    )
    .await;
    let fourth = read(ok, out);
    assert_eq!(fourth["verified"], false, "{fourth}");

    let events = logs(
        &state,
        AccessLogOwner::Server(sid.as_u32()),
        "tsa_request",
        4,
    )
    .await;
    assert_eq!(events[1].request["hash_algorithm"], "sha512");
    assert_eq!(events[2].request["cert_req"], false);
    state.remove_server(sid).await;
}

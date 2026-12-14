//! Independent OCSP clients, unchanged, against NetGet's responder. Each verifies the
//! response's signature itself, so a status it prints is one it accepted as signed by a
//! responder the CA authorised. Fails, never skips.
//!
//! | Client | Sends | Reads |
//! |---|---|---|
//! | OpenSSL `openssl ocsp` | POST, SHA-1 CertID, nonce, one and three certificates; `-no_nonce`; `-VAfile` | good, revoked (time, reason), unknown; the nonce; a delegated and a self-signed responder |
//! | GnuTLS `ocsptool --ask` | POST, SHA-1 CertID, 23-octet nonce | revoked, the nonce, signature against the CA |
//! | pyca/cryptography (`ocsp_get.py`) | GET, SHA-256 CertID, 32-octet nonce | revoked (time, reason), nextUpdate, the nonce, signature and the responder's OCSPSigning usage |
//!
//! The statuses come from a script handler; the responder certificate is one the test CA issued
//! with the OCSPSigning usage, handed over as `cert_path` / `key_path`.
use crate::helpers::pki::*;
use netget::state::AccessLogOwner;
use serde_json::{json, Value};

const OPENSSL: &str = "`brew install openssl` / `apt install openssl`";
const GNUTLS: &str = "`brew install gnutls` / `apt install gnutls-bin`";
const PYTHON: &str = "python3 with `pip install cryptography`";

const POLICY: &str = r#"import json,sys
d=json.load(sys.stdin)
out=[]
for c in d['event']['certificates']:
    s=c['serial']
    if s=='1000': out.append({'serial':s,'status':'good'})
    elif s=='1001': out.append({'serial':s,'status':'revoked','revocation_time':'2026-01-31T12:00:00Z','revocation_reason':'key_compromise'})
    else: out.append({'serial':s,'status':'unknown'})
print(json.dumps({'actions':[{'type':'send_ocsp_response','responses':out}]}))
"#;

/// `openssl …`, failing with how to install it when OpenSSL is absent.
async fn openssl(args: &[String]) -> (bool, String) {
    peer("openssl", OPENSSL);
    run_command(tokio::process::Command::new("openssl"), args, None).await
}

/// `ocsptool …`, failing with how to install it when GnuTLS is absent.
async fn ocsptool(args: &[String]) -> (bool, String) {
    peer("ocsptool", GNUTLS);
    run_command(tokio::process::Command::new("ocsptool"), args, None).await
}

fn policy() -> Vec<Value> {
    vec![
        json!({"event_pattern": "*", "handler": {"type": "script", "language": "python", "code": POLICY}}),
    ]
}

struct Fixture {
    _dir: tempfile::TempDir,
    ca: Ca,
    good: String,
    revoked: String,
    unknown: String,
}

fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let ca = Ca::new(dir.path(), "NetGet OCSP test CA");
    Fixture {
        good: ca.leaf("good", &[0x10, 0x00]),
        revoked: ca.leaf("revoked", &[0x10, 0x01]),
        unknown: ca.leaf("unknown", &[0x10, 0x02]),
        ca,
        _dir: dir,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn openssl_verifies_every_status_and_the_nonce() {
    let f = fixture();
    let (cert, key) = f.ca.signer("responder", Purpose::OcspSigning);
    let state = state();
    let (sid, addr) = server_in(
        &state,
        "ocsp",
        "",
        policy(),
        json!({"cert_path": cert, "key_path": key}),
    )
    .await;
    let ca = f.ca.path("ca.pem");
    let url = format!("http://{addr}");
    let ask = |certs: &[&String], more: &[&str]| {
        let mut args = s(&["ocsp", "-issuer", &ca, "-url", &url, "-CAfile", &ca]);
        for c in certs {
            args.extend(s(&["-cert", c.as_str()]));
        }
        args.extend(s(more));
        args
    };

    let (ok, out) = openssl(&ask(&[&f.good], &["-nonce"])).await;
    assert!(
        ok && out.contains("Response verify OK") && out.contains("good.pem: good"),
        "{out}"
    );
    assert!(
        !out.contains("WARNING: no nonce in response") && !out.contains("Nonce Verify error"),
        "the nonce must come back: {out}"
    );

    let (ok, out) = openssl(&ask(&[&f.revoked], &[])).await;
    assert!(
        ok && out.contains("Response verify OK")
            && out.contains("revoked.pem: revoked")
            && out.contains("Reason: keyCompromise")
            && out.contains("Revocation Time: Jan 31 12:00:00 2026 GMT"),
        "{out}"
    );

    // Three certificates in one request, without a nonce.
    let (ok, out) = openssl(&ask(&[&f.good, &f.revoked, &f.unknown], &["-no_nonce"])).await;
    assert!(
        ok && out.contains("Response verify OK")
            && out.contains("good.pem: good")
            && out.contains("revoked.pem: revoked")
            && out.contains("unknown.pem: unknown"),
        "{out}"
    );

    let events = logs(
        &state,
        AccessLogOwner::Server(sid.as_u32()),
        "ocsp_request",
        3,
    )
    .await;
    assert_eq!(events[0].request["method"], "POST");
    assert_eq!(events[0].request["nonce_present"], true);
    assert_eq!(events[0].request["certificates"][0]["serial"], "1000");
    assert_eq!(
        events[0].request["certificates"][0]["hash_algorithm"],
        "sha1"
    );
    assert_eq!(events[2].request["nonce_present"], false);
    let serials: Vec<&str> = events[2].request["certificates"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["serial"].as_str().unwrap())
        .collect();
    assert_eq!(serials, ["1000", "1001", "1002"]);
    state.remove_server(sid).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn openssl_accepts_the_generated_responder_when_told_to_trust_it() {
    let f = fixture();
    let state = state();
    let (sid, addr) = server_in(&state, "ocsp", "", policy(), json!({})).await;
    let pem = reqwest::Client::builder()
        .no_proxy()
        .build()
        .unwrap()
        .get(format!("http://{addr}/responder.pem"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let responder = f.ca.path("generated-responder.pem");
    std::fs::write(&responder, pem).unwrap();
    let ca = f.ca.path("ca.pem");
    let args = |trust: &[&str]| {
        let mut a = s(&[
            "ocsp",
            "-issuer",
            &ca,
            "-cert",
            &f.revoked,
            "-url",
            &format!("http://{addr}"),
        ]);
        a.extend(s(trust));
        a
    };
    let (ok, out) = openssl(&args(&["-VAfile", &responder])).await;
    assert!(
        ok && out.contains("Response verify OK") && out.contains("revoked.pem: revoked"),
        "{out}"
    );
    // Without that trust the same response is refused: the generated certificate is not the CA's.
    let (_, out) = openssl(&args(&["-CAfile", &ca])).await;
    assert!(
        out.contains("Response Verify Failure") && !out.contains("Response verify OK"),
        "{out}"
    );
    state.remove_server(sid).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn gnutls_ocsptool_verifies_a_revocation_and_its_nonce() {
    let f = fixture();
    let (cert, key) = f.ca.signer("responder", Purpose::OcspSigning);
    let state = state();
    let (sid, addr) = server_in(
        &state,
        "ocsp",
        "",
        policy(),
        json!({"cert_path": cert, "key_path": key}),
    )
    .await;
    let ca = f.ca.path("ca.pem");
    let args = s(&[
        &format!("--ask=http://{addr}/"),
        "--load-cert",
        &f.revoked,
        "--load-issuer",
        &ca,
        "--load-trust",
        &ca,
        "--nonce",
    ]);
    let (ok, out) = ocsptool(&args).await;
    assert!(
        ok && out.contains("Verifying OCSP Response: Success.")
            && out.contains("Certificate Status: revoked")
            && out.contains("Serial Number: 1001")
            && out.contains("Nonce: "),
        "{out}"
    );
    let (ok, out) = ocsptool(&s(&[
        &format!("--ask=http://{addr}/"),
        "--load-cert",
        &f.good,
        "--load-issuer",
        &ca,
        "--load-trust",
        &ca,
    ]))
    .await;
    assert!(
        ok && out.contains("Verifying OCSP Response: Success.")
            && out.contains("Certificate Status: good"),
        "{out}"
    );
    let events = logs(
        &state,
        AccessLogOwner::Server(sid.as_u32()),
        "ocsp_request",
        2,
    )
    .await;
    assert_eq!(events[0].request["nonce_present"], true);
    state.remove_server(sid).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn python_cryptography_reads_a_get_response_with_a_sha256_certid() {
    let python = peer("python3", PYTHON);
    let f = fixture();
    let (cert, key) = f.ca.signer("responder", Purpose::OcspSigning);
    let state = state();
    let (sid, addr) = server_in(
        &state,
        "ocsp",
        "",
        policy(),
        json!({"cert_path": cert, "key_path": key, "next_update_secs": 900}),
    )
    .await;
    let script = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/server/ocsp/ocsp_get.py");
    let args = s(&[
        script,
        &format!("http://{addr}"),
        &f.ca.path("ca.pem"),
        &f.revoked,
    ]);
    let (ok, out) = run(&python, &args, None).await;
    assert!(
        ok,
        "ocsp_get.py failed (it needs {PYTHON}; a missing module is a failure here, not a skip):\n{out}"
    );
    let read: Value = serde_json::from_str(out.lines().last().unwrap_or_default())
        .unwrap_or_else(|e| panic!("{e}: {out}"));
    assert_eq!(read["content_type"], "application/ocsp-response");
    assert_eq!(read["response_status"], "SUCCESSFUL");
    assert_eq!(read["signature"], "verified");
    assert_eq!(read["status"], "REVOKED");
    assert_eq!(read["serial"], "1001");
    assert_eq!(read["hash_algorithm"], "sha256");
    assert_eq!(read["nonce_echoed"], true);
    assert_eq!(read["revocation_time"], "2026-01-31T12:00:00+00:00");
    assert_eq!(read["revocation_reason"], "key_compromise");
    let (this, next) = (
        chrono::DateTime::parse_from_rfc3339(read["this_update"].as_str().unwrap()).unwrap(),
        chrono::DateTime::parse_from_rfc3339(read["next_update"].as_str().unwrap()).unwrap(),
    );
    assert_eq!((next - this).num_seconds(), 900, "next_update_secs");
    let events = logs(
        &state,
        AccessLogOwner::Server(sid.as_u32()),
        "ocsp_request",
        1,
    )
    .await;
    assert_eq!(events[0].request["method"], "GET");
    assert_eq!(
        events[0].request["certificates"][0]["hash_algorithm"],
        "sha256"
    );
    assert_eq!(
        events[0].request["certificates"][0]["issuer_key_hash"]
            .as_str()
            .unwrap()
            .len(),
        64
    );
    state.remove_server(sid).await;
}

//! What the EST server decides before the handler is asked, and what it does with the
//! handler's answer, from a raw rustls client (`wire.rs`) under the policy in `policy.rs`.
//!
//! | Request | Answer |
//! |---|---|
//! | `GET cacerts`, with and without a label | 200 base64 certs-only PKCS#7 holding the CA |
//! | `GET csrattrs` | 204, or the configured identifiers |
//! | enroll with the device's credentials | 200 certificate: CSR's subject and names, the CA's issuer, `validity_days` |
//! | enroll without / with wrong credentials | 401 with `WWW-Authenticate: Basic`, no certificate |
//! | a name the policy defers / refuses | 202 `Retry-After: 7` / 403 |
//! | reenroll with the issued certificate | 200, the same names, the handler's 30 days |
//! | reenroll without a client certificate, or with other names | 403 / 400, handler not asked |
//! | a request whose signature does not verify, an unknown attribute, a depth bomb | 400, handler not asked |
//! | `MAX_BODY_BYTES` + 1, wrong content type, `fullcmc` | 413, 415, 404 |
use super::policy::*;
use super::wire::*;
use crate::helpers::pki::*;
use der::asn1::ObjectIdentifier;
use der::Decode;
use netget::server::est::MAX_BODY_BYTES;
use netget::state::AccessLogOwner;
use serde_json::json;

/// `depth` SEQUENCEs, each holding the next.
fn nested_sequences(depth: usize) -> Vec<u8> {
    let mut der = vec![0x30, 0x00];
    for _ in 1..depth {
        let mut outer = vec![0x30];
        match der.len() {
            n if n < 0x80 => outer.push(n as u8),
            n if n < 0x100 => outer.extend([0x81, n as u8]),
            n => outer.extend([0x82, (n >> 8) as u8, n as u8]),
        }
        outer.extend(der);
        der = outer;
    }
    der
}

/// A DER SET holding one already-encoded value: what rcgen's `Attribute::values` is.
fn der_set(value: &[u8]) -> Vec<u8> {
    let mut set = vec![0x31];
    match value.len() {
        n if n < 0x80 => set.push(n as u8),
        n if n < 0x100 => set.extend([0x81, n as u8]),
        n => set.extend([0x82, (n >> 8) as u8, n as u8]),
    }
    set.extend_from_slice(value);
    set
}

fn days(cert: &x509_cert::Certificate) -> u64 {
    let v = &cert.tbs_certificate.validity;
    (v.not_after.to_unix_duration() - v.not_before.to_unix_duration()).as_secs() / 86_400
}

#[tokio::test(flavor = "multi_thread")]
async fn enrollment_reenrollment_and_what_rust_refuses() {
    let state = state();
    let f = est_server(
        &state,
        "",
        policy(),
        json!({"validity_days": 90, "csr_attributes": ["1.2.840.113549.1.9.7", "2.5.29.17"]}),
    )
    .await;
    let owner = AccessLogOwner::Server(f.sid.as_u32());
    let est = Est::new(f.addr, &f.ca_pem, None);
    let ca_cert = x509_cert::Certificate::load_pem_chain(f.ca_pem.as_bytes()).unwrap()[0].clone();

    for path in ["/cacerts", "/factory/cacerts"] {
        let cacerts = est.get(path).await;
        assert!(
            cacerts.content_type.starts_with("application/pkcs7-mime"),
            "{}",
            cacerts.content_type
        );
        assert_eq!(cacerts.certificates(), [ca_cert.clone()]);
    }
    let attrs = est.get("/csrattrs").await;
    assert_eq!(
        (attrs.status, attrs.content_type.as_str()),
        (200, "application/csrattrs")
    );
    let der = base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        attrs.body.trim(),
    )
    .unwrap();
    let oids: Vec<String> = Vec::<ObjectIdentifier>::from_der(&der)
        .unwrap()
        .iter()
        .map(|o| o.to_string())
        .collect();
    assert_eq!(oids, ["1.2.840.113549.1.9.7", "2.5.29.17"]);

    // Enrollment, as the policy allows it.
    let (request, key) = csr("device-17", &["device-17.devices.test"]);
    let issued = est
        .enroll("/simpleenroll", &request, Some(("device", "s3cret")))
        .await;
    let cert = issued.certificates().remove(0);
    assert_eq!(cert.tbs_certificate.subject.to_string(), "CN=device-17");
    assert_eq!(cert.tbs_certificate.issuer, ca_cert.tbs_certificate.subject);
    assert!(
        netget::utils::pki::issued_by(&cert, &ca_cert),
        "signed by the CA"
    );
    assert_eq!(dns_names(&cert), ["device-17.devices.test"]);
    assert_eq!(days(&cert), 90, "validity_days");

    // The handler's refusals and deferral.
    let (other, _) = csr("device-18", &["device-18.devices.test"]);
    let anonymous = est.enroll("/simpleenroll", &other, None).await;
    assert_eq!(anonymous.status, 401);
    assert_eq!(
        anonymous.www_authenticate.as_deref(),
        Some("Basic realm=\"EST\"")
    );
    assert!(
        anonymous.body.contains("log in as the device"),
        "{}",
        anonymous.body
    );
    let wrong = est
        .enroll("/simpleenroll", &other, Some(("device", "guess")))
        .await;
    assert_eq!(wrong.status, 401);
    let (held, _) = csr("device-19", &["device-19.hold.test"]);
    let deferred = est
        .enroll("/simpleenroll", &held, Some(("device", "s3cret")))
        .await;
    assert_eq!(
        (deferred.status, deferred.retry_after.as_deref()),
        (202, Some("7"))
    );
    let (stranger, _) = csr("printer", &["printer.example.test"]);
    let refused = est
        .enroll("/simpleenroll", &stranger, Some(("device", "s3cret")))
        .await;
    assert_eq!(refused.status, 403);
    assert!(refused.body.contains("names under .devices.test only"));

    // Re-enrollment with the certificate just issued.
    let renewing = Est::new(f.addr, &f.ca_pem, Some(identity(&cert, &key)));
    let (again, _) = csr("device-17", &["device-17.devices.test"]);
    let renewed = renewing.enroll("/simplereenroll", &again, None).await;
    let new_cert = renewed.certificates().remove(0);
    assert_eq!(
        new_cert.tbs_certificate.subject,
        cert.tbs_certificate.subject
    );
    assert_ne!(
        new_cert.tbs_certificate.serial_number,
        cert.tbs_certificate.serial_number
    );
    assert_eq!(days(&new_cert), 30, "the handler's validity_days");

    let events = logs(&state, owner, "est_enroll", 6).await;
    let first = &events[0].request;
    assert_eq!(first["operation"], "simpleenroll");
    assert_eq!(first["subject"], "CN=device-17");
    assert_eq!(
        first["sans"],
        json!([{"type": "dns", "value": "device-17.devices.test"}])
    );
    assert_eq!(first["key_type"], "P-256");
    assert_eq!(
        (first["auth"].as_str(), first["username"].as_str()),
        (Some("basic"), Some("device"))
    );
    assert_eq!(events[1].request["auth"], "none");
    let reenroll = &events[5].request;
    assert_eq!(reenroll["operation"], "simplereenroll");
    assert_eq!(reenroll["auth"], "certificate");
    assert_eq!(reenroll["client_certificate"]["issued_by_this_ca"], true);
    assert_eq!(reenroll["client_certificate"]["subject"], "CN=device-17");

    // What Rust refuses without asking.
    let (renamed, _) = csr("device-17", &["somewhere-else.devices.test"]);
    let mismatch = renewing.enroll("/simplereenroll", &renamed, None).await;
    assert_eq!(mismatch.status, 400, "{}", mismatch.body);
    let no_certificate = est
        .enroll("/simplereenroll", &again, Some(("device", "s3cret")))
        .await;
    assert_eq!(no_certificate.status, 403, "{}", no_certificate.body);

    let mut forged = request.clone();
    let last = forged.len() - 1;
    forged[last] ^= 0x01;
    let bad_signature = est
        .enroll("/simpleenroll", &forged, Some(("device", "s3cret")))
        .await;
    assert_eq!(bad_signature.status, 400);
    assert!(
        bad_signature.body.contains("signature"),
        "{}",
        bad_signature.body
    );

    let odd = rcgen::Attribute {
        oid: &[1, 2, 3, 4, 5],
        values: der_set(&[0x05, 0x00]),
    };
    let (unknown, _) = csr_with("device-20", &[], vec![odd]);
    let refused_attr = est
        .enroll("/simpleenroll", &unknown, Some(("device", "s3cret")))
        .await;
    assert_eq!(refused_attr.status, 400);
    assert!(
        refused_attr.body.contains("1.2.3.4.5"),
        "{}",
        refused_attr.body
    );

    // A 3 000-level nesting bomb, as the whole request and inside an attribute value that
    // x509-cert carries opaquely: both refused, and the server answers afterwards.
    let bomb = nested_sequences(3_000);
    let whole = est.enroll("/simpleenroll", &bomb, None).await;
    assert_eq!(whole.status, 400);
    let inside = rcgen::Attribute {
        oid: &[1, 2, 840, 113549, 1, 9, 14],
        values: der_set(&bomb),
    };
    let (bombed, _) = csr_with("device-21", &[], vec![inside]);
    let inner = est
        .enroll("/simpleenroll", &bombed, Some(("device", "s3cret")))
        .await;
    assert_eq!(inner.status, 400, "{}", inner.body);
    assert!(
        inner.body.contains("extensionRequest"),
        "the request decoded around the opaque bomb and was refused at the attribute: {}",
        inner.body
    );

    // Transport-level refusals.
    let too_big = est
        .post("/simpleenroll", vec![b'A'; MAX_BODY_BYTES + 1], None)
        .await;
    assert_eq!(too_big.status, 413);
    let at_bound = est
        .post("/simpleenroll", vec![b'A'; MAX_BODY_BYTES], None)
        .await;
    assert_eq!(
        at_bound.status, 400,
        "a body of exactly the bound is read and judged"
    );
    let not_base64 = est.post("/simpleenroll", b"!!".to_vec(), None).await;
    assert_eq!(not_base64.status, 400);
    let wrong_type = reqwest_post_json(&f, &request).await;
    assert_eq!(wrong_type, 415);
    assert_eq!(est.get("/fullcmc").await.status, 404);
    assert_eq!(est.get("/simpleenroll").await.status, 405);

    assert_eq!(
        logs(&state, owner, "est_enroll", 6).await.len(),
        6,
        "refused requests raise no event"
    );
    let check = est.get("/cacerts").await;
    assert_eq!(check.status, 200);
    state.remove_server(f.sid).await;
}

async fn reqwest_post_json(f: &Fixture, der: &[u8]) -> u16 {
    reqwest::Client::builder()
        .no_proxy()
        .use_rustls_tls()
        .add_root_certificate(reqwest::Certificate::from_pem(f.ca_pem.as_bytes()).unwrap())
        .build()
        .unwrap()
        .post(format!(
            "https://127.0.0.1:{}/.well-known/est/simpleenroll",
            f.addr.port()
        ))
        .header("content-type", "application/json")
        .body(wrapped_base64(der))
        .send()
        .await
        .unwrap()
        .status()
        .as_u16()
}

#[tokio::test(flavor = "multi_thread")]
async fn no_answer_is_never_a_certificate() {
    let state = state();
    // An instruction and an unreachable model.
    let f = est_server(&state, "Issue to everyone.", vec![], json!({})).await;
    let est = Est::new(f.addr, &f.ca_pem, None);
    let (request, _) = csr("device-1", &["device-1.devices.test"]);
    let failed = est.enroll("/simpleenroll", &request, None).await;
    assert!(matches!(failed.status, 500 | 503), "{}", failed.status);
    assert!(failed.content_type.starts_with("text/plain"));
    assert!(!failed.body.contains("127.0.0.1"), "{}", failed.body);
    state.remove_server(f.sid).await;

    let silent = vec![json!({"event_pattern": "*", "handler": {"type": "static", "actions": []}})];
    let f = est_server(&state, "", silent, json!({})).await;
    let est = Est::new(f.addr, &f.ca_pem, None);
    let quiet = est.enroll("/simpleenroll", &request, None).await;
    assert_eq!(quiet.status, 500);
    assert!(!quiet.content_type.starts_with("application/pkcs7-mime"));
    state.remove_server(f.sid).await;
}

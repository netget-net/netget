//! Each bound the TSA declares, from both sides, and what Rust refuses without asking the
//! handler. A static handler grants everything, so a token means the request was admitted.
//!
//! | Bound | At it | Past it |
//! |---|---|---|
//! | `MAX_REQUEST_BYTES` (POST body) | read and decoded (`badDataFormat`: it is filler) | HTTP 413 |
//! | `MAX_NONCE_BYTES` | echoed | `badDataFormat` |
//! | digest length | the algorithm's output: granted | one octet short: `badDataFormat` |
//! | nesting | 3 000 levels inside an `ANY`: granted | 3 000 levels as the message: `badDataFormat` |
use super::wire::*;
use crate::helpers::pki::*;
use der::asn1::{Any, ObjectIdentifier, OctetString};
use der::{Decode, Encode};
use netget::server::tsa::{MAX_NONCE_BYTES, MAX_REQUEST_BYTES};
use netget::state::AccessLogOwner;
use serde_json::json;
use x509_cert::ext::Extension;

fn grants_everything() -> Vec<serde_json::Value> {
    vec![
        json!({"event_pattern": "*", "handler": {"type": "static", "actions": [{"type": "tsa_grant"}]}}),
    ]
}

/// `depth` SEQUENCEs, each holding the next: the shape that overflows a recursive decoder.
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

#[tokio::test(flavor = "multi_thread")]
async fn declared_bounds_hold_from_both_sides() {
    let state = state();
    let (sid, addr) = server_in(&state, "tsa", "", grants_everything(), json!({})).await;
    let digest = sha256(b"bounds");

    // Request size.
    let at = post(addr, vec![0x30; MAX_REQUEST_BYTES]).await;
    assert_eq!((at.http, at.status()), (200, "rejection"));
    assert_eq!(at.failures(), ["bad_data_format"]);
    let over = post(addr, vec![0x30; MAX_REQUEST_BYTES + 1]).await;
    assert_eq!(over.http, 413);
    assert!(over.response.is_none());

    // Nonce length.
    let mut request = plain(digest.clone());
    request.nonce = Some(nonce(MAX_NONCE_BYTES));
    let longest = ask(addr, &request).await;
    assert_eq!(longest.status(), "granted");
    assert_eq!(longest.tst().nonce, request.nonce);
    request.nonce = Some(nonce(MAX_NONCE_BYTES + 1));
    let too_long = ask(addr, &request).await;
    assert_eq!(
        (too_long.status(), too_long.failures()),
        ("rejection", vec!["bad_data_format"])
    );
    assert!(!too_long.has_token());

    // The digest must be as long as its algorithm's output.
    let short = ask(addr, &plain(digest[1..].to_vec())).await;
    assert_eq!(short.failures(), ["bad_data_format"]);

    // A hash algorithm Rust does not know (MD5), a version it does not speak, and an extension.
    let mut md5 = plain(vec![0; 16]);
    md5.message_imprint.hash_algorithm.oid = ObjectIdentifier::new_unwrap("1.2.840.113549.2.5");
    assert_eq!(ask(addr, &md5).await.failures(), ["bad_alg"]);
    let mut v2 = plain(digest.clone());
    v2.version = 2;
    assert_eq!(ask(addr, &v2).await.failures(), ["bad_data_format"]);
    let mut extended = plain(digest.clone());
    extended.extensions = Some(vec![Extension {
        extn_id: ObjectIdentifier::new_unwrap("1.2.3.4.5"),
        critical: false,
        extn_value: OctetString::new(vec![0x05, 0x00]).unwrap(),
    }]);
    let refused = ask(addr, &extended).await;
    assert_eq!(refused.failures(), ["unaccepted_extension"]);
    assert!(!refused.has_token());

    // Only the one admitted request reached the handler.
    let events = logs(
        &state,
        AccessLogOwner::Server(sid.as_u32()),
        "tsa_request",
        1,
    )
    .await;
    assert_eq!(events.len(), 1, "refused requests raise no event");
    let event = &events[0].request;
    assert_eq!(event["hash_algorithm"], "sha256");
    assert_eq!(event["digest"], hex::encode(&digest));
    assert_eq!(event["nonce_present"], true);
    assert_eq!(event["cert_req"], false);
    assert!(event["policy"].is_null(), "{event}");
    state.remove_server(sid).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn nesting_costs_no_stack() {
    let state = state();
    let (sid, addr) = server_in(&state, "tsa", "", grants_everything(), json!({})).await;
    let bomb = nested_sequences(3_000);
    assert!(bomb.len() < MAX_REQUEST_BYTES - 200, "{} bytes", bomb.len());

    let outer = post(addr, bomb.clone()).await;
    assert_eq!(outer.failures(), ["bad_data_format"]);

    // Inside the hash algorithm's parameters the grammar allows anything: it is carried as
    // opaque bytes, the request is granted and the token's imprint echoes it whole.
    let mut request = plain(sha256(b"bomb"));
    request.message_imprint.hash_algorithm.parameters = Some(Any::from_der(&bomb).unwrap());
    let inner = ask(addr, &request).await;
    assert_eq!(inner.status(), "granted");
    assert_eq!(inner.tst().message_imprint, request.message_imprint);
    assert!(inner.tst().to_der().unwrap().len() > bomb.len());

    let after = ask(addr, &plain(sha256(b"still here"))).await;
    assert_eq!(after.status(), "granted");
    state.remove_server(sid).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn only_post_is_a_request() {
    let state = state();
    let (sid, addr) = server_in(&state, "tsa", "", grants_everything(), json!({})).await;
    let http = reqwest::Client::builder().no_proxy().build().unwrap();
    let pem = http
        .get(format!("http://{addr}/tsa.pem"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(pem.starts_with("-----BEGIN CERTIFICATE-----"), "{pem}");
    let get = http.get(format!("http://{addr}/")).send().await.unwrap();
    assert_eq!(get.status(), 405);
    assert_eq!(get.headers()["allow"], "POST");
    state.remove_server(sid).await;
}

//! Each bound the OCSP responder declares, from both sides, and what Rust refuses without
//! asking the handler. A static handler answers `good` for everything, so a status in a
//! response means the request was admitted.
//!
//! | Bound | At it | Past it |
//! |---|---|---|
//! | `MAX_REQUEST_BYTES` (POST body) | read and decoded (`malformedRequest`: it is filler) | HTTP 413 |
//! | `MAX_CERTS_PER_REQUEST` | 32 statuses | `malformedRequest` |
//! | `MAX_NONCE_BYTES` | echoed | `malformedRequest` |
//! | nesting | 3 000 levels inside an `ANY`: answered | 3 000 levels as the message: `malformedRequest` |
use super::wire::*;
use crate::helpers::pki::*;
use der::asn1::{Any, OctetString};
use der::{Decode, Encode};
use netget::server::ocsp::{MAX_CERTS_PER_REQUEST, MAX_NONCE_BYTES, MAX_REQUEST_BYTES};
use netget::state::AccessLogOwner;
use serde_json::json;
use x509_ocsp::OcspResponseStatus;

fn everything_is_good() -> Vec<serde_json::Value> {
    vec![
        json!({"event_pattern": "*", "handler": {"type": "static", "actions": [
            {"type": "send_ocsp_response", "default_status": "good"}
        ]}}),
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
    let (sid, addr) = server_in(&state, "ocsp", "", everything_is_good(), json!({})).await;
    let owner = AccessLogOwner::Server(sid.as_u32());

    // Request size.
    let at = post(addr, vec![0x30; MAX_REQUEST_BYTES]).await;
    assert_eq!(
        (at.http, at.status()),
        (200, OcspResponseStatus::MalformedRequest),
        "a body of exactly the bound is read and judged"
    );
    let over = post(addr, vec![0x30; MAX_REQUEST_BYTES + 1]).await;
    assert_eq!(over.http, 413);
    assert!(over.status.is_none());

    // Certificates per request.
    let serials: Vec<[u8; 2]> = (0..=MAX_CERTS_PER_REQUEST as u8)
        .map(|i| [0x40, i])
        .collect();
    let refs: Vec<&[u8]> = serials.iter().map(|s| s.as_slice()).collect();
    let full = post(addr, request(&refs[..MAX_CERTS_PER_REQUEST], None)).await;
    assert_eq!(full.status(), OcspResponseStatus::Successful);
    assert_eq!(full.statuses().len(), MAX_CERTS_PER_REQUEST);
    assert!(full.statuses().iter().all(|(_, s)| *s == "good"));
    let too_many = post(addr, request(&refs, None)).await;
    assert_eq!(too_many.status(), OcspResponseStatus::MalformedRequest);
    let none = post(addr, request(&[], None)).await;
    assert_eq!(none.status(), OcspResponseStatus::MalformedRequest);

    // Nonce length.
    let longest = post(addr, request(&[&[0x10, 0x00]], Some(MAX_NONCE_BYTES))).await;
    assert_eq!(longest.status(), OcspResponseStatus::Successful);
    let echoed = &longest
        .basic()
        .tbs_response_data
        .response_extensions
        .as_ref()
        .expect("the nonce")[0];
    assert_eq!(
        OctetString::from_der(echoed.extn_value.as_bytes())
            .unwrap()
            .as_bytes(),
        [0x5a; MAX_NONCE_BYTES]
    );
    for bad in [MAX_NONCE_BYTES + 1, 0] {
        let refused = post(addr, request(&[&[0x10, 0x00]], Some(bad))).await;
        assert_eq!(
            refused.status(),
            OcspResponseStatus::MalformedRequest,
            "a nonce of {bad} octets"
        );
    }
    // A bare nonce (not wrapped in an OCTET STRING, as clients older than RFC 8954 send it) is
    // echoed as it came.
    let bare = post(
        addr,
        request_for(vec![cert_id(&[0x10, 0x00], None)], Some(vec![0xa5; 20])),
    )
    .await;
    assert_eq!(
        bare.basic()
            .tbs_response_data
            .response_extensions
            .as_ref()
            .unwrap()[0]
            .extn_value
            .as_bytes(),
        [0xa5; 20]
    );

    // Only what was admitted reached the handler: 32 certificates, the longest nonce, the bare one.
    let events = logs(&state, owner, "ocsp_request", 3).await;
    assert_eq!(events.len(), 3, "refused requests raise no event");
    assert_eq!(
        events[0].request["certificates"].as_array().unwrap().len(),
        MAX_CERTS_PER_REQUEST
    );
    assert_eq!(events[1].request["nonce_present"], true);
    state.remove_server(sid).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn nesting_costs_no_stack() {
    let state = state();
    let (sid, addr) = server_in(&state, "ocsp", "", everything_is_good(), json!({})).await;
    let bomb = nested_sequences(3_000);
    assert!(bomb.len() < MAX_REQUEST_BYTES - 200, "{} bytes", bomb.len());

    // As the message itself it is not an OCSPRequest.
    let outer = post(addr, bomb.clone()).await;
    assert_eq!(outer.status(), OcspResponseStatus::MalformedRequest);

    // Inside the one place the request grammar allows anything (the hash algorithm's
    // parameters) it is carried as opaque bytes: the request is answered and the CertID
    // echoed whole.
    let id = cert_id(&[0x10, 0x00], Some(Any::from_der(&bomb).unwrap()));
    let inner = post(addr, request_for(vec![id.clone()], None)).await;
    assert_eq!(inner.status(), OcspResponseStatus::Successful);
    assert_eq!(inner.basic().tbs_response_data.responses[0].cert_id, id);
    assert!(inner.basic().to_der().unwrap().len() > bomb.len());

    // And the server is still there.
    let after = post(addr, request(&[&[0x10, 0x00]], None)).await;
    assert_eq!(after.statuses(), [("1000".to_owned(), "good")]);
    state.remove_server(sid).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn get_requests_and_other_methods() {
    use base64::Engine;
    let state = state();
    let (sid, addr) = server_in(&state, "ocsp", "", everything_is_good(), json!({})).await;
    let der = request(&[&[0x10, 0x00]], Some(16));
    let encoded = base64::engine::general_purpose::STANDARD.encode(&der);
    let answer = get(addr, &urlencoding::encode(&encoded)).await;
    assert_eq!(answer.status(), OcspResponseStatus::Successful);
    assert_eq!(answer.statuses(), [("1000".to_owned(), "good")]);
    let events = logs(
        &state,
        AccessLogOwner::Server(sid.as_u32()),
        "ocsp_request",
        1,
    )
    .await;
    assert_eq!(events[0].request["method"], "GET");
    assert_eq!(
        events[0].request["certificates"][0],
        json!({"serial": "1000", "hash_algorithm": "sha1", "issuer_name_hash": "11".repeat(20), "issuer_key_hash": "22".repeat(20)})
    );

    let garbage = get(addr, "not%20base64!").await;
    assert_eq!(
        (garbage.http, garbage.status()),
        (200, OcspResponseStatus::MalformedRequest)
    );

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
    assert!(pem.starts_with("-----BEGIN CERTIFICATE-----"), "{pem}");

    let put = reqwest::Client::builder()
        .no_proxy()
        .build()
        .unwrap()
        .put(format!("http://{addr}/"))
        .body(der)
        .send()
        .await
        .unwrap();
    assert_eq!(put.status(), 405);
    assert_eq!(put.headers()["allow"], "GET, POST");
    state.remove_server(sid).await;
}

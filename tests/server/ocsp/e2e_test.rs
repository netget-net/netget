//! The OCSP responder with a mocked model (five model calls) and with no model at all: what
//! the model decides reaches the signed response, and nothing but the model's decision ever
//! reads as `good`.
//!
//! | Model says | On the wire |
//! |---|---|
//! | good | a signed `good`, nonce echoed, thisUpdate now, nextUpdate `next_update_secs` later |
//! | revoked with a time and reason | a signed `revoked` carrying both |
//! | one serial, `default_status` omitted | the other serial is `unknown` |
//! | `ocsp_refuse` unauthorized | unsigned `unauthorized` |
//! | a serial that was not asked about | unsigned `internalError` |
//! | nothing (backend unreachable) | unsigned `internalError` |
//! | nothing (a handler with no actions) | unsigned `internalError` |
use super::wire::*;
use crate::helpers::mock_builder::MockLlmBuilder;
use crate::helpers::mock_ollama::MockOllamaServer;
use crate::helpers::pki::*;
use serde_json::json;
use x509_cert::ext::pkix::CrlReason;
use x509_ocsp::{CertStatus, OcspResponseStatus};

fn first_serial(event: &serde_json::Value) -> String {
    event["certificates"][0]["serial"]
        .as_str()
        .unwrap_or_default()
        .to_owned()
}

#[tokio::test(flavor = "multi_thread")]
async fn the_models_statuses_are_what_the_signed_response_says() {
    let mock = MockOllamaServer::start(
        MockLlmBuilder::new()
            .on_event("ocsp_request")
            .respond_with_actions_from_event(|e| match first_serial(e).as_str() {
                "1000" => json!([{"type": "send_ocsp_response", "responses": [{"serial": "1000", "status": "good"}]}]),
                "1001" => json!([{"type": "send_ocsp_response", "responses": [{"serial": "1001", "status": "revoked", "revocation_time": "2026-01-31T12:00:00Z", "revocation_reason": "key_compromise"}]}]),
                // Two certificates asked about, one answered: the other must not read as good.
                "2000" => json!([{"type": "send_ocsp_response", "responses": [{"serial": "2000", "status": "good", "this_update": "2026-06-01T00:00:00Z", "next_update": "2026-06-02T00:00:00Z"}]}]),
                "dead" => json!([{"type": "ocsp_refuse", "status": "unauthorized"}]),
                _ => json!([{"type": "send_ocsp_response", "responses": [{"serial": "7777", "status": "good"}]}]),
            })
            .expect_calls(5)
            .and()
            .build(),
    )
    .await
    .unwrap();
    let state = mocked_state(&mock).await;
    let (sid, addr) = server_in(
        &state,
        "ocsp",
        "Serial 1000 is good and 1001 was revoked for key compromise.",
        vec![],
        json!({"next_update_secs": 600}),
    )
    .await;
    let before = netget::utils::pki::now_unix();

    let good = post(addr, request(&[&[0x10, 0x00]], Some(16))).await;
    assert_eq!(
        (good.http, good.content_type.as_str()),
        (200, "application/ocsp-response")
    );
    assert_eq!(good.status(), OcspResponseStatus::Successful);
    assert_eq!(good.statuses(), [("1000".to_owned(), "good")]);
    assert!(
        signed_by_its_own_certificate(&good),
        "the signature must verify"
    );
    let tbs = &good.basic().tbs_response_data;
    let echoed = tbs.response_extensions.as_ref().expect("the nonce")[0].clone();
    assert_eq!(echoed.extn_id, NONCE);
    assert_eq!(echoed.extn_value.as_bytes()[2..], [0x5a; 16], "{echoed:?}");
    let single = &tbs.responses[0];
    let this_update = single.this_update.0.to_unix_duration().as_secs();
    let after = netget::utils::pki::now_unix();
    assert!(
        (before..=after).contains(&this_update),
        "thisUpdate is now: {this_update}"
    );
    assert_eq!(
        single.next_update.unwrap().0.to_unix_duration().as_secs(),
        this_update + 600,
        "nextUpdate is next_update_secs after thisUpdate"
    );
    assert_eq!(
        single.cert_id,
        cert_id(&[0x10, 0x00], None),
        "CertID echoed"
    );

    let revoked = post(addr, request(&[&[0x10, 0x01]], None)).await;
    assert_eq!(revoked.statuses(), [("1001".to_owned(), "revoked")]);
    assert!(
        revoked
            .basic()
            .tbs_response_data
            .response_extensions
            .is_none(),
        "no nonce was sent, none is invented"
    );
    match revoked.basic().tbs_response_data.responses[0].cert_status {
        CertStatus::Revoked(info) => {
            assert_eq!(
                netget::utils::pki::rfc3339(info.revocation_time.0.to_unix_duration().as_secs()),
                "2026-01-31T12:00:00Z"
            );
            assert_eq!(info.revocation_reason, Some(CrlReason::KeyCompromise));
        }
        other => panic!("{other:?}"),
    }

    let partial = post(addr, request(&[&[0x20, 0x00], &[0x20, 0x01]], None)).await;
    assert_eq!(
        partial.statuses(),
        [("2000".to_owned(), "good"), ("2001".to_owned(), "unknown")],
        "a certificate the model did not answer for is unknown, never good"
    );
    let named = &partial.basic().tbs_response_data.responses[0];
    assert_eq!(
        netget::utils::pki::rfc3339(named.this_update.0.to_unix_duration().as_secs()),
        "2026-06-01T00:00:00Z",
        "the model's own thisUpdate"
    );
    assert_eq!(
        netget::utils::pki::rfc3339(named.next_update.unwrap().0.to_unix_duration().as_secs()),
        "2026-06-02T00:00:00Z"
    );

    let refused = post(addr, request(&[&[0xde, 0xad]], Some(16))).await;
    assert_eq!(refused.status(), OcspResponseStatus::Unauthorized);
    assert!(refused.basic.is_none(), "an error response is unsigned");

    let stray = post(addr, request(&[&[0x30, 0x00]], None)).await;
    assert_eq!(
        stray.status(),
        OcspResponseStatus::InternalError,
        "an answer about a certificate nobody asked about is not used"
    );
    assert!(stray.basic.is_none());

    mock.wait_for_expectations(30).await;
    mock.verify_calls().await.unwrap();
    state.remove_server(sid).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn no_answer_is_never_good() {
    // An instruction and an unreachable model: every request reaches the model path and fails.
    let state = state();
    let (sid, addr) = server_in(
        &state,
        "ocsp",
        "Every certificate is good.",
        vec![],
        json!({}),
    )
    .await;
    let unreachable = post(addr, request(&[&[0x10, 0x00]], Some(16))).await;
    assert_eq!(
        (unreachable.http, unreachable.status()),
        (200, OcspResponseStatus::InternalError)
    );
    assert!(unreachable.basic.is_none());
    state.remove_server(sid).await;

    // A handler that answers with no action at all.
    let silent = vec![json!({"event_pattern": "*", "handler": {"type": "static", "actions": []}})];
    let (sid, addr) = server_in(&state, "ocsp", "", silent, json!({})).await;
    let quiet = post(addr, request(&[&[0x10, 0x00]], None)).await;
    assert_eq!(quiet.status(), OcspResponseStatus::InternalError);
    assert!(quiet.basic.is_none());
    state.remove_server(sid).await;
}

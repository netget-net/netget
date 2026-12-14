//! The TSA with a mocked model (three model calls) and with no model at all: the model's
//! decision is what the response carries, and nothing but a grant ever produces a token.
//!
//! | Model says | On the wire |
//! |---|---|
//! | `tsa_grant` | a token over the request's digest: nonce echoed, the default policy, now, `accuracy_secs`, certificates when asked for |
//! | `tsa_grant` with time, serial and policy | a token asserting exactly those |
//! | `tsa_reject` unaccepted_policy with text | status rejection, that failure bit, the text, no token |
//! | nothing (backend unreachable) | rejection, `systemFailure`, no token |
//! | nothing (a handler with no actions) | rejection, `systemFailure`, no token |
use super::wire::*;
use crate::helpers::mock_builder::MockLlmBuilder;
use crate::helpers::mock_ollama::MockOllamaServer;
use crate::helpers::pki::*;
use der::asn1::ObjectIdentifier;
use serde_json::json;

fn oid(text: &str) -> ObjectIdentifier {
    ObjectIdentifier::new(text).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn the_models_decision_is_what_the_response_carries() {
    let mock = MockOllamaServer::start(
        MockLlmBuilder::new()
            .on_event("tsa_request")
            .respond_with_actions_from_event(|e| match e["policy"].as_str() {
                None => json!([{"type": "tsa_grant"}]),
                Some("1.2.3.7") => json!([{"type": "tsa_grant", "time": "2026-03-04T05:06:07Z", "serial": "0badc0de", "policy": "1.2.3.8"}]),
                Some(_) => json!([{"type": "tsa_reject", "failure": "unaccepted_policy", "text": "this authority does not issue under that policy"}]),
            })
            .expect_calls(3)
            .and()
            .build(),
    )
    .await
    .unwrap();
    let state = mocked_state(&mock).await;
    let (sid, addr) = server_in(
        &state,
        "tsa",
        "Grant time-stamps under the default policy and under 1.2.3.7; refuse other policies.",
        vec![],
        json!({"accuracy_secs": 5}),
    )
    .await;
    let digest = sha256(b"what is being time-stamped");
    let before = netget::utils::pki::now_unix();

    let mut request = plain(digest.clone());
    request.nonce = Some(nonce(8));
    request.cert_req = true;
    let granted = ask(addr, &request).await;
    assert_eq!(
        (
            granted.http,
            granted.content_type.as_str(),
            granted.status()
        ),
        (200, "application/timestamp-reply", "granted")
    );
    let tst = granted.tst();
    assert_eq!(tst.version, 1);
    assert_eq!(
        tst.message_imprint, request.message_imprint,
        "the digest asked about"
    );
    assert_eq!(tst.nonce, request.nonce, "the nonce echoed");
    assert_eq!(tst.policy, oid("1.2.3.4.1"), "the default policy");
    assert_eq!(tst.accuracy.unwrap().seconds, Some(5));
    let time = tst.gen_time.to_unix_duration().as_secs();
    assert!(
        (before..=netget::utils::pki::now_unix()).contains(&time),
        "genTime is now: {time}"
    );
    assert!(!tst.serial_number.as_bytes().is_empty());
    let signed = granted.signed();
    assert_eq!(
        signed.certificates.expect("certReq").0.len(),
        1,
        "the generated TSA certificate"
    );
    assert_eq!(signed.signer_infos.0.len(), 1);

    let mut chosen = plain(digest.clone());
    chosen.req_policy = Some(oid("1.2.3.7"));
    let answer = ask(addr, &chosen).await;
    let tst = answer.tst();
    assert_eq!(
        netget::utils::pki::rfc3339(tst.gen_time.to_unix_duration().as_secs()),
        "2026-03-04T05:06:07Z"
    );
    assert_eq!(tst.serial_number.as_bytes(), [0x0b, 0xad, 0xc0, 0xde]);
    assert_eq!(tst.policy, oid("1.2.3.8"), "the model's policy wins");
    assert!(tst.nonce.is_none(), "no nonce was sent, none is invented");
    assert!(
        answer.signed().certificates.is_none(),
        "no certReq, no certificates"
    );

    let mut refused = plain(digest);
    refused.req_policy = Some(oid("1.2.3.9"));
    let answer = ask(addr, &refused).await;
    assert_eq!(answer.status(), "rejection");
    assert_eq!(answer.failures(), ["unaccepted_policy"]);
    assert_eq!(
        answer.text(),
        Some("this authority does not issue under that policy")
    );
    assert!(!answer.has_token());

    mock.wait_for_expectations(30).await;
    mock.verify_calls().await.unwrap();
    state.remove_server(sid).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn no_answer_is_never_a_token() {
    let state = state();
    let (sid, addr) = server_in(&state, "tsa", "Grant everything.", vec![], json!({})).await;
    let unreachable = ask(addr, &plain(sha256(b"x"))).await;
    assert_eq!((unreachable.http, unreachable.status()), (200, "rejection"));
    assert_eq!(unreachable.failures(), ["system_failure"]);
    assert!(!unreachable.has_token());
    let text = unreachable.text().expect("a category for the client");
    assert!(
        !text.contains("127.0.0.1") && !text.contains("http"),
        "the client gets a category, not the error: {text}"
    );
    state.remove_server(sid).await;

    let silent = vec![json!({"event_pattern": "*", "handler": {"type": "static", "actions": []}})];
    let (sid, addr) = server_in(&state, "tsa", "", silent, json!({})).await;
    let quiet = ask(addr, &plain(sha256(b"x"))).await;
    assert_eq!(quiet.status(), "rejection");
    assert_eq!(quiet.failures(), ["system_failure"]);
    assert!(!quiet.has_token());
    state.remove_server(sid).await;
}

//! The SCEP server with a mocked model (three model calls): the model's decision is what the
//! requester gets, and the event carries what it decides on.
use super::wire::*;
use crate::helpers::mock_builder::MockLlmBuilder;
use crate::helpers::mock_ollama::MockOllamaServer;
use crate::helpers::pki::*;
use netget::server::scep::message::{Cipher, MessageType, PkiStatus};
use serde_json::json;

#[tokio::test(flavor = "multi_thread")]
async fn the_models_decision_is_what_the_requester_gets() {
    let mock = MockOllamaServer::start(
        MockLlmBuilder::new()
            .on_event("scep_enroll")
            .respond_with_actions_from_event(|e| match e["subject"].as_str() {
                Some("CN=kiosk-1")
                    if e["challenge_password"] == "pa55"
                        && e["message_type"] == "PKCSReq"
                        && e["signer"]["self_signed"] == true
                        && e["content_cipher"] == "aes256-cbc" =>
                {
                    json!([{"type": "scep_issue", "validity_days": 10}])
                }
                Some("CN=kiosk-2") => json!([{"type": "scep_pending"}]),
                _ => json!([{"type": "scep_reject", "fail_info": "badRequest", "text": "not a kiosk"}]),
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
        "scep",
        "Issue ten-day certificates to kiosks with password pa55; defer kiosk-2; refuse anything else.",
        vec![],
        json!({}),
    )
    .await;
    let scep = Scep::new(addr);
    let ca = scep.ca().await;
    let key = rsa();
    let one = Requester::self_signed("kiosk-1", key.clone());

    let rep = one
        .enroll(
            &scep,
            &ca,
            MessageType::PkcsReq,
            &csr(&key, "kiosk-1", &[], Some("pa55")),
            Cipher::Aes256,
        )
        .await;
    assert_eq!(rep.status, PkiStatus::Success, "{:?}", rep.fail_info_text);
    assert_eq!(days(&rep.certificates[0]), 10);

    let rep = one
        .enroll(
            &scep,
            &ca,
            MessageType::PkcsReq,
            &csr(&key, "kiosk-2", &[], Some("pa55")),
            Cipher::Aes256,
        )
        .await;
    assert_eq!(rep.status, PkiStatus::Pending);

    let rep = one
        .enroll(
            &scep,
            &ca,
            MessageType::PkcsReq,
            &csr(&key, "laptop", &[], None),
            Cipher::Aes256,
        )
        .await;
    assert_eq!(
        (rep.status, rep.fail_info_text.as_deref()),
        (PkiStatus::Failure, Some("not a kiosk"))
    );

    mock.wait_for_expectations(30).await;
    mock.verify_calls().await.unwrap();
    state.remove_server(sid).await;
}

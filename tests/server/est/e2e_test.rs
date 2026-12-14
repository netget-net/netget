//! The EST server with a mocked model (three model calls): the model's decision is what the
//! client gets, and the event carries what it decides on.
use super::policy::est_server;
use super::wire::*;
use crate::helpers::mock_builder::MockLlmBuilder;
use crate::helpers::mock_ollama::MockOllamaServer;
use crate::helpers::pki::*;
use serde_json::json;

#[tokio::test(flavor = "multi_thread")]
async fn the_models_decision_is_what_the_client_gets() {
    let mock = MockOllamaServer::start(
        MockLlmBuilder::new()
            .on_event("est_enroll")
            .respond_with_actions_from_event(|e| match e["subject"].as_str() {
                Some("CN=kiosk-1") if e["username"] == "kiosk" && e["password"] == "pa55" => {
                    json!([{"type": "est_issue", "validity_days": 10}])
                }
                Some("CN=kiosk-2") => json!([{"type": "est_retry", "retry_after_secs": 120}]),
                _ => json!([{"type": "est_reject", "reason": "forbidden", "text": "not a kiosk"}]),
            })
            .expect_calls(3)
            .and()
            .build(),
    )
    .await
    .unwrap();
    let state = mocked_state(&mock).await;
    let f = est_server(
        &state,
        "Issue ten-day certificates to the kiosk account; defer kiosk-2; refuse anything else.",
        vec![],
        json!({}),
    )
    .await;
    let est = Est::new(f.addr, &f.ca_pem, None);

    let (one, _) = csr("kiosk-1", &["kiosk-1.devices.test"]);
    let issued = est
        .enroll("/simpleenroll", &one, Some(("kiosk", "pa55")))
        .await;
    let cert = issued.certificates().remove(0);
    let v = &cert.tbs_certificate.validity;
    assert_eq!(
        (v.not_after.to_unix_duration() - v.not_before.to_unix_duration()).as_secs() / 86_400,
        10
    );

    let (two, _) = csr("kiosk-2", &[]);
    let deferred = est
        .enroll("/simpleenroll", &two, Some(("kiosk", "pa55")))
        .await;
    assert_eq!(
        (deferred.status, deferred.retry_after.as_deref()),
        (202, Some("120"))
    );

    let (three, _) = csr("laptop", &["laptop.example.test"]);
    let refused = est.enroll("/simpleenroll", &three, None).await;
    assert_eq!(refused.status, 403);
    assert!(refused.body.contains("not a kiosk"));

    mock.wait_for_expectations(30).await;
    mock.verify_calls().await.unwrap();
    state.remove_server(f.sid).await;
}

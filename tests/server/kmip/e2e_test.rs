//! The KMIP server with a mocked model (four model calls): each answer is what the client
//! gets, and each event carries what the model decides on, in both attribute forms.
use super::fixture::*;
use crate::helpers::mock_builder::MockLlmBuilder;
use crate::helpers::mock_ollama::MockOllamaServer;
use crate::helpers::pki::*;
use netget::server::kmip::ttlv::Item;
use netget::server::kmip::wire::{self, op, reason, status, tag};
use serde_json::json;

#[tokio::test(flavor = "multi_thread")]
async fn the_models_answers_are_what_the_client_gets() {
    let mock = MockOllamaServer::start(
        MockLlmBuilder::new()
            .on_event("kmip_create")
            .respond_with_actions_from_event(|e| {
                assert_eq!(e["names"], json!(["payroll"]), "{e}");
                assert_eq!(e["algorithm"], "AES", "{e}");
                assert_eq!(e["length"], 128, "{e}");
                json!([{"type": "kmip_created", "unique_identifier": "m-1"}])
            })
            .expect_calls(1)
            .and()
            .on_event("kmip_get")
            .respond_with_actions_from_event(|e| {
                assert_eq!(e["unique_identifier"], "m-1", "{e}");
                json!([{"type": "kmip_key", "encoding": "hex", "key_material": "00112233445566778899aabbccddeeff", "algorithm": "AES"}])
            })
            .expect_calls(1)
            .and()
            .on_event("kmip_locate")
            .respond_with_actions_from_event(|e| {
                assert_eq!(e["object_type"], "symmetric_key", "{e}");
                json!([{"type": "kmip_located", "unique_identifiers": ["m-1", "m-2"]}])
            })
            .expect_calls(1)
            .and()
            .on_event("kmip_destroy")
            .respond_with_actions(json!([{"type": "kmip_fail", "reason": "permission_denied", "message": "payroll keys are kept"}]))
            .expect_calls(1)
            .and()
            .build(),
    )
    .await
    .unwrap();
    let state = mocked_state(&mock).await;
    let f = kmip_server(
        &state,
        "Name keys m-1, m-2, …; never destroy payroll keys.",
        vec![],
        json!({}),
    )
    .await;
    let mut raw = Raw::connect(&f).await;

    // KMIP 2.0's Attributes form.
    let r = raw
        .call(&request(
            V2_0,
            vec![(
                op::CREATE,
                vec![
                    Item::enumeration(tag::OBJECT_TYPE, wire::OBJECT_TYPE_SYMMETRIC_KEY),
                    Item::structure(
                        tag::ATTRIBUTES,
                        vec![
                            Item::enumeration(tag::CRYPTOGRAPHIC_ALGORITHM, 3),
                            Item::integer(tag::CRYPTOGRAPHIC_LENGTH, 128),
                            wire::name_item("payroll"),
                        ],
                    ),
                ],
            )],
        ))
        .await;
    let (st, _, _, payload) = result(&r, 0);
    assert_eq!(st, status::SUCCESS);
    assert_eq!(
        payload
            .child(tag::UNIQUE_IDENTIFIER)
            .and_then(Item::as_text),
        Some("m-1")
    );

    let r = raw
        .call(&request(
            V1_4,
            vec![(op::GET, vec![Item::text(tag::UNIQUE_IDENTIFIER, "m-1")])],
        ))
        .await;
    let (st, _, _, payload) = result(&r, 0);
    assert_eq!(st, status::SUCCESS);
    let block = payload
        .child(tag::SYMMETRIC_KEY)
        .and_then(|k| k.child(tag::KEY_BLOCK))
        .unwrap();
    assert_eq!(
        block
            .child(tag::KEY_VALUE)
            .and_then(|v| v.child(tag::KEY_MATERIAL))
            .and_then(Item::as_bytes),
        Some(&hex::decode("00112233445566778899aabbccddeeff").unwrap()[..])
    );
    assert_eq!(
        block
            .child(tag::CRYPTOGRAPHIC_LENGTH)
            .and_then(Item::as_int),
        Some(128)
    );

    // KMIP 1.x's Attribute form, and Located Items (1.3 and later).
    let r = raw
        .call(&request(
            V1_4,
            vec![(
                op::LOCATE,
                wire::attribute_items(
                    V1_4,
                    vec![Item::enumeration(
                        tag::OBJECT_TYPE,
                        wire::OBJECT_TYPE_SYMMETRIC_KEY,
                    )],
                ),
            )],
        ))
        .await;
    let (st, _, _, payload) = result(&r, 0);
    assert_eq!(st, status::SUCCESS);
    let found: Vec<_> = payload
        .children(tag::UNIQUE_IDENTIFIER)
        .filter_map(Item::as_text)
        .collect();
    assert_eq!(found, vec!["m-1", "m-2"]);
    assert_eq!(
        payload.child(tag::LOCATED_ITEMS).and_then(Item::as_int),
        Some(2)
    );

    let r = raw
        .call(&request(
            V2_0,
            vec![(op::DESTROY, vec![Item::text(tag::UNIQUE_IDENTIFIER, "m-1")])],
        ))
        .await;
    let (st, why, text, _) = result(&r, 0);
    assert_eq!(
        (st, why, text.as_str()),
        (
            status::OPERATION_FAILED,
            Some(reason::PERMISSION_DENIED),
            "payroll keys are kept"
        )
    );

    mock.wait_for_expectations(30).await;
    mock.verify_calls().await.unwrap();
    state.remove_server(f.sid).await;
}

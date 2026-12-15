//! The ISO 8583 host driven by a mocked model: the model opens the host and decides two
//! purchases from what the event shows it (the amount, the masked card number), while a
//! hand-built acquirer checks each response on the wire.
//!
//! LLM call budget: 3 (`open_server`, `iso8583_request` twice).
use super::wire_test::{framing, message, Acquirer, PAN};
use crate::server::helpers::{start_netget_server, E2EResult, NetGetConfig};
use netget::server::iso8583::codec::{BitmapEncoding, LengthHeader};
use serde_json::json;
use std::net::SocketAddr;

#[tokio::test]
async fn the_model_decides_purchases() -> E2EResult<()> {
    let config = NetGetConfig::new(
        "listen on port {AVAILABLE_PORT} via iso8583. Approve purchases up to 10.00, decline larger ones.",
    )
    .with_mock(|mock| {
        mock.on_instruction_containing("via iso8583")
            .respond_with_actions(json!([{
                "type": "open_server",
                "base_stack": "iso8583",
                "port": 0,
                "instruction": "Approve purchases up to 10.00, decline larger ones with 51",
                "startup_params": {"length_header": "4-byte-ascii"}
            }]))
            .expect_calls(1)
            .and()
            // The answer depends on the amount the event carries.
            .on_event("iso8583_request")
            .respond_with_actions_from_event(|event| {
                assert_eq!(event["mti"], "0200");
                assert_eq!(event["fields"]["2"], "411111******1111");
                let amount: u64 = event["fields"]["4"].as_str().unwrap().parse().unwrap();
                if amount <= 1000 {
                    json!([{"type": "iso8583_respond", "fields": {"39": "00", "38": "OK1234"}}])
                } else {
                    json!([{"type": "iso8583_respond", "fields": {"39": "51"}}])
                }
            })
            .expect_calls(2)
            .and()
    });
    let server = start_netget_server(config).await?;
    let mut acquirer = Acquirer::connect(
        SocketAddr::from(([127, 0, 0, 1], server.port)),
        framing(LengthHeader::FourByteAscii, BitmapEncoding::Hex),
    )
    .await;
    let small = acquirer
        .ask(&message(
            "0200",
            &[(2, PAN), (3, "000000"), (4, "000000000999"), (11, "000101")],
        ))
        .await;
    assert_eq!(small.mti, "0210");
    assert_eq!(small.fields[&39], "00");
    assert_eq!(small.fields[&38], "OK1234");
    assert_eq!(small.fields[&11], "000101");
    let large = acquirer
        .ask(&message(
            "0200",
            &[(2, PAN), (3, "000000"), (4, "000000020000"), (11, "000102")],
        ))
        .await;
    assert_eq!(large.fields[&39], "51");
    assert_eq!(large.fields[&11], "000102");
    server.wait_for_mocks(30).await;
    server.verify_mocks().await?;
    server.stop().await?;
    Ok(())
}

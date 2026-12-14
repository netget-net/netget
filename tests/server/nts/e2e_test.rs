//! The NTS server driven by a mocked model: the model opens the server, accepts a key
//! establishment with two cookies and answers an authenticated time request, while the
//! hand-written client checks each answer on the wire.
//!
//! LLM call budget: 3 (`open_server`, `nts_ke_request`, `nts_ntp_request`).
use super::support::{self, ke_at, ke_request, request};
use crate::server::helpers::{start_netget_server, E2EResult, NetGetConfig};
use netget::server::nts::codec::field;
use serde_json::json;
use std::{net::SocketAddr, time::Duration};

#[tokio::test]
async fn the_model_accepts_key_establishment_and_tells_the_time() -> E2EResult<()> {
    let cert = support::cert();
    let open = json!([{
        "type": "open_server",
        "base_stack": "nts",
        "port": 0,
        "instruction": "Accept NTS clients and tell them the time as stratum 2",
        "startup_params": {"cert_path": cert.cert, "key_path": cert.key}
    }]);
    let config =
        NetGetConfig::new("listen on port {AVAILABLE_PORT} via nts. Serve secure time.").with_mock(
            move |mock| {
                mock.on_instruction_containing("via nts")
                .respond_with_actions(open.clone())
                .expect_calls(1)
                .and()
                .on_event("nts_ke_request")
                .respond_with_actions_from_event(|event| {
                    assert!(event["aead_algorithms"].as_array().unwrap().contains(&json!(15)));
                    json!([{"type": "nts_ke_accept", "cookies": 2}])
                })
                .expect_calls(1)
                .and()
                .on_event("nts_ntp_request")
                .respond_with_actions_from_event(|event| {
                    assert_eq!(event["client_version"], 4);
                    json!([{"type": "send_ntp_time_response", "stratum": 2, "reference_id": "PPS"}])
                })
                .expect_calls(1)
                .and()
            },
        );
    let server = start_netget_server(config).await?;
    let addr = SocketAddr::from(([127, 0, 0, 1], server.port));
    let (records, keys) = ke_at(addr, support::tls_trusting(&cert.cert), &ke_request()).await;
    let records = records.expect("a KE answer");
    let cookies = support::cookies(&records);
    assert_eq!(cookies.len(), 2, "the model's cookie count");
    let ntp = SocketAddr::from(([127, 0, 0, 1], support::ntp_port(&records)));
    let req = request(&keys, &cookies[0], 1, 0, 0);
    let reply = support::exchange(ntp, &req.packet, Duration::from_secs(30))
        .await
        .expect("a time reply");
    let (header, inner) = support::open_reply(&keys, &req, &reply);
    assert_eq!(header[1], 2);
    assert_eq!(&header[12..16], b"PPS\0");
    assert_eq!(
        inner
            .unwrap()
            .iter()
            .filter(|f| f.kind == field::COOKIE)
            .count(),
        2
    );
    server.wait_for_mocks(30).await;
    server.verify_mocks().await?;
    server.stop().await?;
    Ok(())
}

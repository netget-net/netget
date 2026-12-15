//! The NAT-PMP / PCP gateway driven by a mocked model: the model opens the gateway, grants a
//! NAT-PMP mapping on a port of its choosing and refuses a PCP one, while a hand-written client
//! checks both answers on the wire. The renewal that follows asks nobody.
//!
//! LLM call budget: 3 (`open_server` and two `nat_pmp_mapping_request`s).
use super::wire_test::ask;
use crate::server::helpers::{start_netget_server, E2EResult, NetGetConfig};
use netget::server::nat_pmp::codec::{
    self, natpmp_result, pcp_result, NatPmpRequest, PcpMap, Transport,
};
use serde_json::json;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

#[tokio::test]
async fn the_model_grants_and_refuses_mappings() -> E2EResult<()> {
    let config =
        NetGetConfig::new("listen on port {AVAILABLE_PORT} via nat-pmp. Map only web ports.")
            .with_mock(|mock| {
                mock.on_instruction_containing("via nat-pmp")
                .respond_with_actions(json!([{
                    "type": "open_server", "base_stack": "nat-pmp", "port": 0,
                    "instruction": "Map only web ports"
                }]))
                .expect_calls(1)
                .and()
                .on_event("nat_pmp_mapping_request")
                .respond_with_actions_from_event(|event| {
                    if event["protocol_version"] == "nat-pmp" {
                        assert_eq!(event["internal_port"], 443);
                        json!([{"type": "grant_mapping", "external_port": 8443, "lifetime": 900}])
                    } else {
                        assert_eq!(event["internal_port"], 25);
                        json!([{"type": "refuse_mapping", "reason": "not_authorized"}])
                    }
                })
                .expect_calls(2)
                .and()
            });
    let server = start_netget_server(config).await?;
    let addr = SocketAddr::from(([127, 0, 0, 1], server.port));
    let s = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
    let request = codec::encode_natpmp_request(&NatPmpRequest::Map {
        transport: Transport::Tcp,
        internal_port: 443,
        suggested_external_port: 0,
        lifetime: 3600,
    });
    let granted = codec::decode_natpmp_response(&ask(addr, &s, &request).await)?;
    assert_eq!(granted.result, natpmp_result::SUCCESS);
    assert_eq!((granted.external_port, granted.lifetime), (8443, 900));
    let renewed = codec::decode_natpmp_response(&ask(addr, &s, &request).await)?;
    assert_eq!(renewed.external_port, 8443, "renewed without asking");

    let map = PcpMap {
        nonce: [5; 12],
        protocol: Transport::Tcp.ip_protocol(),
        internal_port: 25,
        external_port: 25,
        external_address: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        peer: None,
    };
    let pcp = codec::encode_pcp_request(
        codec::PCP_MAP,
        600,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        Some(&map),
    );
    let refused = codec::decode_pcp_response(&ask(addr, &s, &pcp).await)?;
    assert_eq!(refused.result, pcp_result::NOT_AUTHORIZED);
    server.wait_for_mocks(30).await;
    server.verify_mocks().await?;
    server.stop().await?;
    Ok(())
}

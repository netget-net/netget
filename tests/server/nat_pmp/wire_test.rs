//! The NAT-PMP / PCP gateway on the wire: the external address, mappings granted, renewed,
//! deleted and refused, the model-failure answer, PCP's nonce, address and option rules, and
//! the bounds on both sides (datagram size, PCP options, per-client quota).
use crate::helpers::in_process::{start_server, try_start_server, InProcessServer};
use netget::server::nat_pmp::codec::{
    self, natpmp_result, pcp_result, NatPmpRequest, PcpMap, Transport,
};
use serde_json::{json, Value};
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::Duration,
};
use tokio::net::UdpSocket;

const WAIT: Duration = Duration::from_secs(30);

pub fn granting() -> Vec<Value> {
    vec![
        json!({"event_pattern":"nat_pmp_mapping_request","handler":{"type":"static","actions":[{"type":"grant_mapping"}]}}),
    ]
}

pub async fn ask(to: SocketAddr, socket: &UdpSocket, request: &[u8]) -> Vec<u8> {
    socket.send_to(request, to).await.unwrap();
    let mut buf = vec![0u8; 2048];
    let (n, _) = tokio::time::timeout(WAIT, socket.recv_from(&mut buf))
        .await
        .expect("an answer")
        .unwrap();
    buf[..n].to_vec()
}

async fn socket() -> UdpSocket {
    UdpSocket::bind("127.0.0.1:0").await.unwrap()
}

fn map(transport: Transport, internal: u16, suggested: u16, lifetime: u32) -> Vec<u8> {
    codec::encode_natpmp_request(&NatPmpRequest::Map {
        transport,
        internal_port: internal,
        suggested_external_port: suggested,
        lifetime,
    })
}

fn pcp_map(nonce: [u8; 12], internal: u16, lifetime: u32, client: IpAddr) -> Vec<u8> {
    let map = PcpMap {
        nonce,
        protocol: Transport::Tcp.ip_protocol(),
        internal_port: internal,
        external_port: 0,
        external_address: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        peer: None,
    };
    codec::encode_pcp_request(codec::PCP_MAP, lifetime, client, Some(&map))
}

const LOCAL: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

async fn gateway(handlers: Vec<Value>, params: Value) -> InProcessServer {
    start_server("nat-pmp", handlers, params).await
}

#[tokio::test]
async fn address_map_renew_and_delete() {
    let server = gateway(granting(), json!({"external_address": "198.51.100.7"})).await;
    let s = socket().await;
    let answer = codec::decode_natpmp_response(
        &ask(
            server.addr,
            &s,
            &codec::encode_natpmp_request(&NatPmpRequest::Address),
        )
        .await,
    )
    .unwrap();
    assert_eq!(answer.result, natpmp_result::SUCCESS);
    assert_eq!(answer.address, Some(Ipv4Addr::new(198, 51, 100, 7)));

    let granted = codec::decode_natpmp_response(
        &ask(server.addr, &s, &map(Transport::Tcp, 8080, 9090, 600)).await,
    )
    .unwrap();
    assert_eq!(granted.result, natpmp_result::SUCCESS);
    assert_eq!(granted.opcode, codec::OP_MAP_TCP);
    assert_eq!(
        (
            granted.internal_port,
            granted.external_port,
            granted.lifetime
        ),
        (8080, 9090, 600)
    );

    // A renewal asks nobody and keeps the port.
    let renewed = codec::decode_natpmp_response(
        &ask(server.addr, &s, &map(Transport::Tcp, 8080, 0, 300)).await,
    )
    .unwrap();
    assert_eq!((renewed.external_port, renewed.lifetime), (9090, 300));
    assert_eq!(server.events("nat_pmp_mapping_request").await.len(), 1);

    // Lifetimes are capped at max_lifetime_secs (default 7200).
    let udp = codec::decode_natpmp_response(
        &ask(server.addr, &s, &map(Transport::Udp, 5000, 0, 100_000)).await,
    )
    .unwrap();
    assert_eq!(udp.lifetime, 7200);

    let deleted = codec::decode_natpmp_response(
        &ask(server.addr, &s, &map(Transport::Tcp, 8080, 0, 0)).await,
    )
    .unwrap();
    assert_eq!(
        (deleted.result, deleted.external_port, deleted.lifetime),
        (0, 0, 0)
    );
    // After the deletion the same mapping is a new decision again.
    ask(server.addr, &s, &map(Transport::Tcp, 8080, 0, 60)).await;
    assert_eq!(server.events("nat_pmp_mapping_request").await.len(), 3);
    server.log_line("decision=rule_answer").await;
}

#[tokio::test]
async fn refusals_and_model_failure_are_result_codes() {
    let server = gateway(
        vec![json!({"event_pattern":"nat_pmp_mapping_request","handler":{"type":"static","actions":[{"type":"refuse_mapping","reason":"not_authorized"}]}})],
        json!({}),
    )
    .await;
    let s = socket().await;
    let refused = codec::decode_natpmp_response(
        &ask(server.addr, &s, &map(Transport::Udp, 7000, 0, 60)).await,
    )
    .unwrap();
    assert_eq!(refused.result, natpmp_result::NOT_AUTHORIZED);
    server.log_line("decision=model_reject").await;

    // No handler: the unreachable model. The answer is a network failure, never a mapping.
    let server = gateway(vec![], json!({})).await;
    let failed = codec::decode_natpmp_response(
        &ask(server.addr, &s, &map(Transport::Udp, 7000, 0, 60)).await,
    )
    .unwrap();
    assert_eq!(failed.result, natpmp_result::NETWORK_FAILURE);
    assert_eq!(failed.external_port, 0);
    server.log_line("decision=fail_closed_llm").await;

    // An undefined opcode is answered as unsupported.
    let odd = codec::decode_natpmp_response(&ask(server.addr, &s, &[0, 9]).await).unwrap();
    assert_eq!(odd.result, natpmp_result::UNSUPPORTED_OPCODE);
}

#[tokio::test]
async fn pcp_map_with_its_nonce_address_and_option_rules() {
    let server = gateway(granting(), json!({})).await;
    let s = socket().await;
    let nonce = [7u8; 12];
    let r =
        codec::decode_pcp_response(&ask(server.addr, &s, &pcp_map(nonce, 22, 600, LOCAL)).await)
            .unwrap();
    assert_eq!(r.result, pcp_result::SUCCESS);
    let m = r.map.unwrap();
    assert_eq!((m.nonce, m.internal_port, m.external_port), (nonce, 22, 22));
    assert_eq!(m.external_address, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)));

    // Another nonce may not touch that mapping.
    let r =
        codec::decode_pcp_response(&ask(server.addr, &s, &pcp_map([9; 12], 22, 600, LOCAL)).await)
            .unwrap();
    assert_eq!(r.result, pcp_result::NOT_AUTHORIZED);
    // The client address field must be the sender's.
    let r = codec::decode_pcp_response(
        &ask(
            server.addr,
            &s,
            &pcp_map(nonce, 23, 600, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9))),
        )
        .await,
    )
    .unwrap();
    assert_eq!(r.result, pcp_result::ADDRESS_MISMATCH);
    // A mandatory option this gateway does not know.
    let mut with_option = pcp_map(nonce, 24, 600, LOCAL);
    with_option.extend_from_slice(&[99, 0, 0, 4, 1, 2, 3, 4]);
    let r = codec::decode_pcp_response(&ask(server.addr, &s, &with_option).await).unwrap();
    assert_eq!(r.result, pcp_result::UNSUPP_OPTION);
    // ANNOUNCE is answered without a mapping.
    let announce = codec::encode_pcp_request(codec::PCP_ANNOUNCE, 0, LOCAL, None);
    let r = codec::decode_pcp_response(&ask(server.addr, &s, &announce).await).unwrap();
    assert_eq!(
        (r.opcode, r.result),
        (codec::PCP_ANNOUNCE, pcp_result::SUCCESS)
    );
    assert_eq!(server.events("nat_pmp_mapping_request").await.len(), 1);
}

#[tokio::test]
async fn the_datagram_and_option_bounds() {
    let server = gateway(granting(), json!({})).await;
    let s = socket().await;
    // A MAP request padded with optional options (code >= 128) to exactly the bound.
    let padded = |options: usize, body: usize| {
        let mut b = pcp_map([1; 12], 30 + options as u16, 60, LOCAL);
        for _ in 0..options {
            b.extend_from_slice(&[200, 0, 0, body as u8]);
            b.extend(std::iter::repeat_n(0u8, body));
        }
        b
    };
    let exact = padded(13, 76);
    assert_eq!(exact.len(), codec::MAX_MESSAGE);
    let r = codec::decode_pcp_response(&ask(server.addr, &s, &exact).await).unwrap();
    assert_eq!(r.result, pcp_result::SUCCESS, "exactly the bound is served");
    let mut over = exact.clone();
    over.extend_from_slice(&[0; 4]);
    s.send_to(&over, server.addr).await.unwrap();
    server.log_line("decision=fail_closed_oversized").await;

    let at_bound = padded(codec::MAX_OPTIONS, 0);
    let r = codec::decode_pcp_response(&ask(server.addr, &s, &at_bound).await).unwrap();
    assert_eq!(
        r.result,
        pcp_result::SUCCESS,
        "{} options are read",
        codec::MAX_OPTIONS
    );
    let r =
        codec::decode_pcp_response(&ask(server.addr, &s, &padded(codec::MAX_OPTIONS + 1, 0)).await)
            .unwrap();
    assert_eq!(r.result, pcp_result::MALFORMED_OPTION);
}

#[tokio::test]
async fn the_per_client_quota() {
    let server = gateway(granting(), json!({"max_mappings_per_client": 2})).await;
    let s = socket().await;
    for port in [1001, 1002] {
        let r = codec::decode_natpmp_response(
            &ask(server.addr, &s, &map(Transport::Udp, port, 0, 60)).await,
        )
        .unwrap();
        assert_eq!(
            r.result,
            natpmp_result::SUCCESS,
            "mapping {port} is within the quota"
        );
    }
    let r = codec::decode_natpmp_response(
        &ask(server.addr, &s, &map(Transport::Udp, 1003, 0, 60)).await,
    )
    .unwrap();
    assert_eq!(r.result, natpmp_result::OUT_OF_RESOURCES);
    server.log_line("decision=fail_closed_quota").await;
    let r =
        codec::decode_pcp_response(&ask(server.addr, &s, &pcp_map([3; 12], 1004, 60, LOCAL)).await)
            .unwrap();
    assert_eq!(r.result, pcp_result::USER_EX_QUOTA);
    for bad in [
        json!({"max_mappings_per_client": 0}),
        json!({"max_lifetime_secs": 0}),
        json!({"external_address": "not-an-ip"}),
    ] {
        assert!(
            try_start_server("nat-pmp", vec![], bad.clone())
                .await
                .is_err(),
            "{bad} must be refused"
        );
    }
}

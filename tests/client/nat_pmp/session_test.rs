//! The NAT-PMP / PCP client against NetGet's gateway and against a silent one: the address,
//! a mapping and its deletion in both protocol versions, the gateway's view of each request,
//! a refusal reported by name, retransmission ending in `no_answer`, and the bound on a chain
//! of handler answers.
//!
//! No third-party gateway runs here (miniupnpd needs a Linux firewall), so this is not
//! evidence for a Beta rating.
use crate::helpers::in_process::{start_server, try_start_client};
use serde_json::{json, Value};

fn granting() -> Vec<Value> {
    vec![
        json!({"event_pattern":"nat_pmp_mapping_request","handler":{"type":"static","actions":[{"type":"grant_mapping","external_port":40000}]}}),
    ]
}

fn chain() -> Vec<Value> {
    vec![
        json!({"event_pattern":"nat_pmp_connected","handler":{"type":"static","actions":[
            {"type":"nat_pmp_get_external_address"},
            {"type":"nat_pmp_map","transport":"tcp","internal_port":8080,"lifetime":600},
            {"type":"nat_pmp_delete","transport":"tcp","internal_port":8080}]}}),
        json!({"event_pattern":"*","handler":{"type":"static","actions":[]}}),
    ]
}

#[tokio::test]
async fn nat_pmp_address_map_and_delete() {
    let gateway = start_server(
        "nat-pmp",
        granting(),
        json!({"external_address":"198.51.100.4"}),
    )
    .await;
    let client = try_start_client("nat-pmp", &gateway.addr.to_string(), chain(), json!({}))
        .await
        .expect("connect");
    let address = client.wait_events("nat_pmp_external_address", 1).await;
    assert_eq!(address[0]["address"], "198.51.100.4");
    let mappings = client.wait_events("nat_pmp_mapping", 2).await;
    assert_eq!(mappings[0]["ok"], true);
    assert_eq!(mappings[0]["external_port"], 40000);
    assert_eq!(mappings[0]["lifetime"], 600);
    assert_eq!(mappings[1]["request"], "nat_pmp_delete");
    assert_eq!(mappings[1]["ok"], true);
    // The gateway's side: one decision, for what the client asked.
    let asked = gateway.events("nat_pmp_mapping_request").await;
    assert_eq!(asked.len(), 1);
    assert_eq!(
        (
            asked[0]["transport"].as_str(),
            asked[0]["internal_port"].as_u64()
        ),
        (Some("tcp"), Some(8080))
    );
}

#[tokio::test]
async fn pcp_map_with_a_refusal_by_name() {
    let gateway = start_server(
        "nat-pmp",
        vec![json!({"event_pattern":"nat_pmp_mapping_request","handler":{"type":"static","actions":[{"type":"refuse_mapping","reason":"no_resources"}]}})],
        json!({}),
    )
    .await;
    let client = try_start_client(
        "nat-pmp",
        &gateway.addr.to_string(),
        vec![
            json!({"event_pattern":"nat_pmp_connected","handler":{"type":"static","actions":[
                {"type":"nat_pmp_map","transport":"udp","internal_port":5000}]}}),
            json!({"event_pattern":"*","handler":{"type":"static","actions":[]}}),
        ],
        json!({"protocol_version":"pcp"}),
    )
    .await
    .expect("connect");
    let mapping = client.wait_events("nat_pmp_mapping", 1).await;
    assert_eq!(mapping[0]["ok"], false);
    assert_eq!(mapping[0]["result"], "no_resources");
    assert_eq!(
        gateway.events("nat_pmp_mapping_request").await[0]["protocol_version"],
        "pcp"
    );
}

#[tokio::test]
async fn a_silent_gateway_is_no_answer() {
    let silent = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let client = try_start_client(
        "nat-pmp",
        &silent.local_addr().unwrap().to_string(),
        vec![
            json!({"event_pattern":"nat_pmp_connected","handler":{"type":"static","actions":[{"type":"nat_pmp_get_external_address"}]}}),
            json!({"event_pattern":"*","handler":{"type":"static","actions":[]}}),
        ],
        json!({}),
    )
    .await
    .expect("connect");
    let address = client.wait_events("nat_pmp_external_address", 1).await;
    assert_eq!(address[0]["result"], "no_answer");
    // Four attempts reached the gateway.
    silent.set_nonblocking(true).unwrap();
    let mut buf = [0u8; 64];
    let mut attempts = 0;
    while silent.recv_from(&mut buf).is_ok() {
        attempts += 1;
    }
    assert_eq!(attempts, 4);
}

/// A handler that answers every address with another query is cut off after
/// `MAX_FOLLOWUP_DEPTH` answers: the connect event and seven addresses are offered to it, the
/// eighth address is not.
#[tokio::test]
async fn a_handler_that_always_asks_again_is_cut_off() {
    assert_eq!(netget::client::exchange_loop::MAX_FOLLOWUP_DEPTH, 8);
    let gateway = start_server("nat-pmp", vec![], json!({})).await;
    let again = json!({"type":"static","actions":[{"type":"nat_pmp_get_external_address"}]});
    let client = try_start_client(
        "nat-pmp",
        &gateway.addr.to_string(),
        vec![
            json!({"event_pattern":"nat_pmp_connected","handler":again}),
            json!({"event_pattern":"nat_pmp_external_address","handler":again}),
        ],
        json!({}),
    )
    .await
    .expect("connect");
    client.log_line("the chain reached 8 answers").await;
    assert_eq!(client.events("nat_pmp_external_address").await.len(), 7);
}

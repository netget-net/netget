use crate::llm::actions::{
    protocol_trait::{ActionResult, Protocol, Server},
    ActionDefinition, Parameter, ParameterDefinition,
};
use crate::protocol::log_template::LogTemplate;
use crate::protocol::{EventType, SpawnContext};
use crate::state::app_state::AppState;
use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use std::net::IpAddr;
use std::sync::LazyLock;

#[derive(Default)]
pub struct NatPmpProtocol;
impl NatPmpProtocol {
    pub fn new() -> Self {
        Self
    }
}

pub fn parameter(name: &str, kind: &str, description: &str, required: bool) -> Parameter {
    Parameter {
        name: name.into(),
        type_hint: kind.into(),
        description: description.into(),
        required,
    }
}

pub fn grant_action() -> ActionDefinition {
    ActionDefinition {
        name: "grant_mapping".into(),
        description: "Create the port mapping the client asked for".into(),
        parameters: vec![
            parameter("external_port", "number", "External port to map, 1-65535. Default: the port the client suggested, else its internal port. A port another client holds is moved to the next free one", false),
            parameter("lifetime", "number", "Seconds the mapping lasts. Default: what the client asked for; capped at max_lifetime_secs", false),
            parameter("external_address", "string", "External IP address of the mapping (PCP only). Default: the gateway's external_address", false),
        ],
        example: json!({"type":"grant_mapping","external_port":8080,"lifetime":3600}),
        log_template: Some(LogTemplate::new().with_info("-> NAT-PMP mapping granted on {external_port}")),
    }
}

pub fn refuse_action() -> ActionDefinition {
    ActionDefinition {
        name: "refuse_mapping".into(),
        description: "Refuse the mapping".into(),
        parameters: vec![parameter(
            "reason",
            "string",
            "not_authorized (the default), no_resources, network_failure, cannot_provide_external or unsupported_protocol",
            false,
        )],
        example: json!({"type":"refuse_mapping","reason":"not_authorized"}),
        log_template: Some(LogTemplate::new().with_info("-> NAT-PMP mapping refused: {reason}")),
    }
}

pub static MAPPING_REQUEST_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "nat_pmp_mapping_request",
        "A host behind the gateway asks for a new port mapping (NAT-PMP, or a PCP MAP or PEER request). Renewals and deletions of mappings already granted are handled without asking.",
        json!({"type":"grant_mapping","lifetime":3600}),
    )
    .with_parameters(vec![
        parameter("protocol_version", "string", "Protocol the request used: nat-pmp (RFC 6886) or pcp (RFC 6887)", true),
        parameter("opcode", "string", "map, or peer for a PCP PEER request", true),
        parameter("transport", "string", "Transport protocol of the mapping: udp or tcp", true),
        parameter("client_address", "string", "IP address of the host asking", true),
        parameter("internal_port", "number", "The host's own port", true),
        parameter("suggested_external_port", "number", "External port the host would like; 0 for any", true),
        parameter("requested_lifetime", "number", "Seconds the host asks the mapping to last", true),
        parameter("suggested_external_address", "string", "PCP: external address the host would like (:: or 0.0.0.0 for any)", false),
        parameter("remote_peer_address", "string", "PCP PEER: the remote peer's address", false),
        parameter("remote_peer_port", "number", "PCP PEER: the remote peer's port", false),
    ])
    .with_actions(vec![grant_action(), refuse_action()])
});

/// What a refusal reason stands for in each protocol: (NAT-PMP result, PCP result).
pub fn refusal_codes(v: &Value) -> Result<(u16, u8)> {
    use super::codec::{natpmp_result as n, pcp_result as p};
    Ok(match v["reason"].as_str().unwrap_or("not_authorized") {
        "not_authorized" => (n::NOT_AUTHORIZED, p::NOT_AUTHORIZED),
        "no_resources" => (n::OUT_OF_RESOURCES, p::NO_RESOURCES),
        "network_failure" => (n::NETWORK_FAILURE, p::NETWORK_FAILURE),
        "cannot_provide_external" => (n::OUT_OF_RESOURCES, p::CANNOT_PROVIDE_EXTERNAL),
        "unsupported_protocol" => (n::NOT_AUTHORIZED, p::UNSUPP_PROTOCOL),
        other => bail!(
            "reason must be not_authorized, no_resources, network_failure, cannot_provide_external or unsupported_protocol, not {other}"
        ),
    })
}

/// A grant's chosen port, lifetime and address (each `None` when left to the default).
pub fn grant(v: &Value) -> Result<(Option<u16>, Option<u32>, Option<IpAddr>)> {
    let port = match &v["external_port"] {
        Value::Null => None,
        p => Some(
            p.as_u64()
                .filter(|p| (1..=65535).contains(p))
                .context("external_port must be 1-65535")? as u16,
        ),
    };
    let lifetime = match &v["lifetime"] {
        Value::Null => None,
        l => Some(
            l.as_u64()
                .filter(|l| (1..=u32::MAX as u64).contains(l))
                .context("lifetime must be a positive number of seconds")? as u32,
        ),
    };
    let address = match &v["external_address"] {
        Value::Null => None,
        a => Some(
            a.as_str()
                .and_then(|a| a.parse::<IpAddr>().ok())
                .context("external_address must be an IP address")?,
        ),
    };
    Ok((port, lifetime, address))
}

impl Protocol for NatPmpProtocol {
    fn protocol_name(&self) -> &'static str {
        "NAT-PMP"
    }
    fn stack_name(&self) -> &'static str {
        "ETH>IP>UDP>NAT-PMP"
    }
    fn description(&self) -> &'static str {
        "NAT-PMP and PCP gateway (RFC 6886 / RFC 6887): hands out port mappings and the external address to hosts that ask"
    }
    fn keywords(&self) -> Vec<&'static str> {
        vec![
            "nat-pmp",
            "natpmp",
            "nat pmp",
            "port mapping protocol",
            "pcp",
            "port control protocol",
        ]
    }
    fn get_async_actions(&self, _: &AppState) -> Vec<ActionDefinition> {
        vec![]
    }
    fn get_sync_actions(&self) -> Vec<ActionDefinition> {
        vec![grant_action(), refuse_action()]
    }
    fn get_event_types(&self) -> Vec<EventType> {
        vec![MAPPING_REQUEST_EVENT.clone()]
    }
    fn get_startup_parameters(&self) -> Vec<ParameterDefinition> {
        vec![
            ParameterDefinition {
                name: "external_address".into(),
                type_hint: "string".into(),
                description: "The gateway's external IPv4 address, reported to address requests and used for mappings".into(),
                required: false,
                example: json!("198.51.100.7"),
                default: Some(json!(super::DEFAULT_EXTERNAL_ADDRESS)),
            },
            ParameterDefinition {
                name: "max_lifetime_secs".into(),
                type_hint: "number".into(),
                description: "Longest lifetime a mapping is granted (1..=604800); a longer request is cut to it".into(),
                required: false,
                example: json!(3600),
                default: Some(json!(super::MAX_LIFETIME_SECS)),
            },
            ParameterDefinition {
                name: "max_mappings_per_client".into(),
                type_hint: "number".into(),
                description: "Mappings one host may hold at once (1..=4096); one more is refused with out of resources (PCP: USER_EX_QUOTA)".into(),
                required: false,
                example: json!(16),
                default: Some(json!(super::MAX_MAPPINGS_PER_CLIENT)),
            },
        ]
    }
    fn metadata(&self) -> crate::protocol::metadata::ProtocolMetadataV2 {
        use crate::protocol::metadata::*;
        ProtocolMetadataV2::builder()
            .state(DevelopmentState::Beta)
            .privilege_requirement(PrivilegeRequirement::None)
            .well_known_udp_port(5351)
            .no_connect_hint("natpmpc, the standard NAT-PMP client, has no port option and always sends to UDP port 5351 of the gateway it is given; with the server on that port, run natpmpc -g 127.0.0.1")
            .connectionless()
            // A failed decision is a NAT-PMP or PCP result code: out of resources / NO_RESOURCES
            // when the handler is saturated, network failure otherwise.
            .answers_on_failure()
            .max_inbound_bytes(super::codec::MAX_MESSAGE)
            .implementation("NAT-PMP version 0 and PCP version 2 on one Tokio UDP socket, hand-written: external address, UDP/TCP mappings with renewal and deletion, PCP MAP, PEER and ANNOUNCE with nonce and client-address checks, option parsing, per-host and total quotas")
            .llm_control("Whether each new mapping is granted, on which external port, for how long and at which external address (PCP)")
            .e2e_testing("tests/server/nat_pmp: hand-built NAT-PMP and PCP datagrams for every opcode, bounds and the fail-closed paths with a mocked model; libnatpmp's natpmpc as the independent real NAT-PMP client. PCP has no third-party client in the suite, so the Beta rating covers NAT-PMP only")
            .notes("A mock gateway: no packets are forwarded and no firewall is touched. Renewals and deletions of existing mappings are mechanical; only new mappings reach the handler. Mandatory PCP options are refused UNSUPP_OPTION (none is implemented); THIRD_PARTY, PREFER_FAILURE and FILTER are not supported. No unsolicited ANNOUNCE on restart. The Beta rating covers NAT-PMP, which libnatpmp's natpmpc exercises; PCP is exercised only by NetGet's own tests.")
            .request_only("A NAT-PMP or PCP server answers each request; it only speaks first on a restart, which this one does not announce")
            .history(HistoryMode::Off)
            .batching(BatchingMode::Unsupported)
            .build()
    }
    fn example_prompt(&self) -> &'static str {
        "NAT-PMP gateway on port 5351 with external address 198.51.100.7 that grants mappings above port 1024 only"
    }
    fn get_startup_examples(&self) -> crate::llm::actions::StartupExamples {
        let llm = json!({"type":"open_server","base_stack":"nat-pmp","port":5351,"instruction":"Grant mappings for ports above 1024 for one hour; refuse the rest","startup_params":{"external_address":"198.51.100.7"}});
        let mut static_example = llm.clone();
        static_example["event_handlers"] = json!([{"event_pattern":"nat_pmp_mapping_request","handler":{"type":"static","actions":[{"type":"grant_mapping"}]}}]);
        let mut scripted = llm.clone();
        scripted["event_handlers"] = json!([{"event_pattern":"nat_pmp_mapping_request","handler":{"type":"script","language":"python","code":"import json,sys\ne=json.load(sys.stdin)['event']\nif e['internal_port']>1024: a={'type':'grant_mapping','lifetime':3600}\nelse: a={'type':'refuse_mapping','reason':'not_authorized'}\nprint(json.dumps({'actions':[a]}))"}}]);
        crate::llm::actions::StartupExamples::new(llm, scripted, static_example)
    }
    fn group_name(&self) -> &'static str {
        "Network Services"
    }
}

impl Server for NatPmpProtocol {
    fn spawn(
        &self,
        ctx: SpawnContext,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<std::net::SocketAddr>> + Send>>
    {
        Box::pin(super::spawn(ctx))
    }
    fn execute_action(&self, v: Value) -> Result<ActionResult> {
        let name = v["type"].as_str().unwrap_or_default().to_string();
        match name.as_str() {
            "grant_mapping" => {
                grant(&v)?;
            }
            "refuse_mapping" => {
                refusal_codes(&v)?;
            }
            _ => bail!("Unknown NAT-PMP action"),
        }
        Ok(ActionResult::Custom { name, data: v })
    }
}

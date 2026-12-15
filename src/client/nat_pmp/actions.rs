use crate::llm::actions::{
    client_trait::{Client, ClientActionResult},
    protocol_trait::Protocol,
    ActionDefinition, ParameterDefinition,
};
use crate::protocol::log_template::LogTemplate;
use crate::protocol::{ConnectContext, EventType};
use crate::server::nat_pmp::actions::parameter;
use crate::server::nat_pmp::codec::Transport;
use crate::state::app_state::AppState;
use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use std::sync::LazyLock;

#[derive(Default)]
pub struct NatPmpClientProtocol;
impl NatPmpClientProtocol {
    pub fn new() -> Self {
        Self
    }
}

fn action(
    name: &str,
    description: &str,
    parameters: Vec<crate::llm::actions::Parameter>,
    example: Value,
) -> ActionDefinition {
    ActionDefinition {
        name: name.into(),
        description: description.into(),
        parameters,
        example,
        log_template: Some(LogTemplate::new().with_info(format!("NAT-PMP client {name}"))),
    }
}

fn transport_parameter() -> crate::llm::actions::Parameter {
    parameter(
        "transport",
        "string",
        "Transport protocol of the mapping: udp or tcp",
        true,
    )
}

fn internal_port_parameter() -> crate::llm::actions::Parameter {
    parameter("internal_port", "number", "This host's port, 1-65535", true)
}

fn actions() -> Vec<ActionDefinition> {
    vec![
        action(
            "nat_pmp_get_external_address",
            "Ask the gateway for its external IPv4 address (NAT-PMP only; with PCP the address comes with each mapping); the answer arrives as nat_pmp_external_address.",
            vec![],
            json!({"type":"nat_pmp_get_external_address"}),
        ),
        action(
            "nat_pmp_map",
            "Ask the gateway to map an external port to a port of this host, or renew that mapping; the answer arrives as nat_pmp_mapping.",
            vec![
                transport_parameter(),
                internal_port_parameter(),
                parameter("suggested_external_port", "number", "External port to ask for; 0 (the default) lets the gateway choose", false),
                parameter("lifetime", "number", "Seconds the mapping should last, 1 or more. Default 7200", false),
            ],
            json!({"type":"nat_pmp_map","transport":"tcp","internal_port":8080,"suggested_external_port":8080,"lifetime":3600}),
        ),
        action(
            "nat_pmp_delete",
            "Delete a mapping of this host (a request with lifetime 0); the answer arrives as nat_pmp_mapping.",
            vec![transport_parameter(), internal_port_parameter()],
            json!({"type":"nat_pmp_delete","transport":"tcp","internal_port":8080}),
        ),
        action(
            "disconnect",
            "Stop the client",
            vec![],
            json!({"type":"disconnect"}),
        ),
    ]
}

pub static CONNECTED_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "nat_pmp_connected",
        "Ready to talk to the gateway. Ask for its address or for a mapping.",
        json!({"type":"nat_pmp_get_external_address"}),
    )
    .with_parameters(vec![
        parameter("remote_addr", "string", "Address of the gateway", true),
        parameter(
            "protocol_version",
            "string",
            "Protocol this client speaks: nat-pmp (RFC 6886) or pcp (RFC 6887)",
            true,
        ),
    ])
    .with_actions(actions())
});

pub static ADDRESS_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "nat_pmp_external_address",
        "The gateway reported its external address (or did not answer).",
        json!({"type":"disconnect"}),
    )
    .with_parameters(vec![
        parameter("ok", "boolean", "True when the result is success", true),
        parameter("result", "string", "The gateway's result: success, not_authorized, network_failure, out_of_resources, ... or no_answer", true),
        parameter("address", "string", "The external IPv4 address, when ok", false),
        parameter("epoch", "number", "Seconds since the gateway started (a drop means it restarted and lost its mappings)", false),
    ])
    .with_actions(actions())
});

pub static MAPPING_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "nat_pmp_mapping",
        "The gateway answered a mapping or deletion request (or did not answer).",
        json!({"type":"disconnect"}),
    )
    .with_parameters(vec![
        parameter("request", "string", "nat_pmp_map or nat_pmp_delete", true),
        parameter("ok", "boolean", "True when the result is success", true),
        parameter(
            "result",
            "string",
            "The gateway's result code by name (NAT-PMP or PCP), or no_answer",
            true,
        ),
        parameter(
            "transport",
            "string",
            "Transport protocol of the mapping: udp or tcp",
            true,
        ),
        parameter("internal_port", "number", "This host's port", true),
        parameter(
            "external_port",
            "number",
            "The external port mapped (0 after a deletion)",
            false,
        ),
        parameter(
            "external_address",
            "string",
            "PCP: the external address of the mapping",
            false,
        ),
        parameter(
            "lifetime",
            "number",
            "Seconds the mapping lasts; renew it before half of that has passed",
            false,
        ),
        parameter(
            "epoch",
            "number",
            "Seconds since the gateway started",
            false,
        ),
    ])
    .with_actions(actions())
});

/// A mapping action's transport, internal port, suggested external port and lifetime.
pub fn mapping(name: &str, v: &Value) -> Result<(Transport, u16, u16, u32)> {
    let transport = v["transport"]
        .as_str()
        .and_then(Transport::parse)
        .context("transport must be udp or tcp")?;
    let internal = v["internal_port"]
        .as_u64()
        .filter(|p| (1..=65535).contains(p))
        .context("internal_port must be 1-65535")? as u16;
    if name == "nat_pmp_delete" {
        return Ok((transport, internal, 0, 0));
    }
    let suggested = match &v["suggested_external_port"] {
        Value::Null => 0,
        p => p
            .as_u64()
            .filter(|p| *p <= 65535)
            .context("suggested_external_port must be 0-65535")? as u16,
    };
    let lifetime = match &v["lifetime"] {
        Value::Null => super::DEFAULT_LIFETIME,
        l => l
            .as_u64()
            .filter(|l| (1..=u32::MAX as u64).contains(l))
            .context("lifetime must be a positive number of seconds")? as u32,
    };
    Ok((transport, internal, suggested, lifetime))
}

impl Protocol for NatPmpClientProtocol {
    fn protocol_name(&self) -> &'static str {
        "NAT-PMP"
    }
    fn stack_name(&self) -> &'static str {
        "ETH>IP>UDP>NAT-PMP"
    }
    fn keywords(&self) -> Vec<&'static str> {
        vec![
            "nat-pmp",
            "natpmp",
            "nat pmp",
            "pcp",
            "port control protocol",
        ]
    }
    fn description(&self) -> &'static str {
        "NAT-PMP / PCP client: asks a gateway for its external address and for port mappings"
    }
    fn get_async_actions(&self, _: &AppState) -> Vec<ActionDefinition> {
        actions()
    }
    fn get_sync_actions(&self) -> Vec<ActionDefinition> {
        vec![]
    }
    fn get_event_types(&self) -> Vec<EventType> {
        vec![
            CONNECTED_EVENT.clone(),
            ADDRESS_EVENT.clone(),
            MAPPING_EVENT.clone(),
        ]
    }
    fn get_startup_parameters(&self) -> Vec<ParameterDefinition> {
        vec![ParameterDefinition {
            name: "protocol_version".into(),
            type_hint: "string".into(),
            description: "nat-pmp (RFC 6886) or pcp (RFC 6887, MAP requests)".into(),
            required: false,
            example: json!("pcp"),
            default: Some(json!(super::DEFAULT_VERSION)),
        }]
    }
    fn metadata(&self) -> crate::protocol::metadata::ProtocolMetadataV2 {
        use crate::protocol::metadata::*;
        ProtocolMetadataV2::builder()
            .state(DevelopmentState::Experimental)
            .privilege_requirement(PrivilegeRequirement::None)
            .implementation("NAT-PMP version 0 and PCP version 2 MAP over Tokio UDP on the server's codec, with the RFC's retransmission schedule cut to four attempts (250 ms doubling)")
            .llm_control("Which external address and mappings to ask for, for how long, when to renew or delete them")
            .e2e_testing("tests/client/nat_pmp: a hand-driven gateway checking every request byte for byte, and NetGet's own gateway. No third-party gateway runs in the suite (miniupnpd needs a Linux firewall), so this stays Experimental")
            .notes("PCP PEER, ANNOUNCE handling and options are not sent. A mapping's PCP nonce is kept for the client's life so renewals and deletions match it. Nothing renews a mapping by itself: the handler asks again before the lifetime runs out.")
            .max_inbound_bytes(crate::server::nat_pmp::codec::MAX_MESSAGE)
            .history(HistoryMode::Last(SESSION_HISTORY_ENTRIES))
            .batching(BatchingMode::On)
            .build()
    }
    fn example_prompt(&self) -> &'static str {
        "Ask the NAT-PMP gateway at 192.168.1.1:5351 for its external address and map TCP port 8080"
    }
    fn get_startup_examples(&self) -> crate::llm::actions::StartupExamples {
        let llm = json!({"type":"open_client","protocol":"nat-pmp","remote_addr":"127.0.0.1:5351","instruction":"Learn the external address, then map TCP 8080 for an hour"});
        let mut static_example = llm.clone();
        static_example["event_handlers"] = json!([
            {"event_pattern":"nat_pmp_connected","handler":{"type":"static","actions":[{"type":"nat_pmp_get_external_address"}]}},
            {"event_pattern":"nat_pmp_external_address","handler":{"type":"static","actions":[{"type":"nat_pmp_map","transport":"tcp","internal_port":8080,"lifetime":3600}]}},
            {"event_pattern":"nat_pmp_mapping","handler":{"type":"static","actions":[]}}
        ]);
        let mut scripted = static_example.clone();
        scripted["event_handlers"][2]["handler"] = json!({"type":"script","language":"python","code":"import json,sys\ne=json.load(sys.stdin)['event']\nprint(json.dumps({'actions':[] if e['ok'] else [{'type':'disconnect'}]}))"});
        crate::llm::actions::StartupExamples::new(llm, scripted, static_example)
    }
    fn group_name(&self) -> &'static str {
        "Network Services"
    }
}

impl Client for NatPmpClientProtocol {
    fn connect(
        &self,
        ctx: ConnectContext,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<std::net::SocketAddr>> + Send>>
    {
        Box::pin(super::connect(ctx))
    }
    fn execute_action(&self, v: Value) -> Result<ClientActionResult> {
        let name = v["type"].as_str().unwrap_or_default().to_string();
        match name.as_str() {
            "disconnect" => return Ok(ClientActionResult::Disconnect),
            "nat_pmp_get_external_address" => {}
            "nat_pmp_map" | "nat_pmp_delete" => {
                mapping(&name, &v)?;
            }
            _ => bail!("Unknown NAT-PMP client action"),
        }
        Ok(ClientActionResult::Custom { name, data: v })
    }
}

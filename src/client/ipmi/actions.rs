use crate::llm::actions::{
    client_trait::{Client, ClientActionResult},
    protocol_trait::Protocol,
    ActionDefinition, ParameterDefinition,
};
use crate::protocol::log_template::LogTemplate;
use crate::protocol::{ConnectContext, EventType};
use crate::server::ipmi::actions::parameter;
use crate::server::ipmi::codec;
use crate::state::app_state::AppState;
use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use std::sync::LazyLock;

#[derive(Default)]
pub struct IpmiClientProtocol;
impl IpmiClientProtocol {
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
        log_template: Some(LogTemplate::new().with_info(format!("IPMI client {name}"))),
    }
}

fn actions() -> Vec<ActionDefinition> {
    vec![
        action(
            "ipmi_get_device_id",
            "Ask the BMC for its device id, firmware revision and manufacturer (Get Device ID); the answer arrives as ipmi_response.",
            vec![],
            json!({"type":"ipmi_get_device_id"}),
        ),
        action(
            "ipmi_get_chassis_status",
            "Ask whether the host is powered on and about chassis faults (Get Chassis Status); the answer arrives as ipmi_response.",
            vec![],
            json!({"type":"ipmi_get_chassis_status"}),
        ),
        action(
            "ipmi_chassis_control",
            "Power the host down, up, cycle or reset it (Chassis Control); the completion arrives as ipmi_response.",
            vec![parameter(
                "operation",
                "string",
                "power_down, power_up, power_cycle, hard_reset, pulse_diagnostic_interrupt or soft_shutdown",
                true,
            )],
            json!({"type":"ipmi_chassis_control","operation":"power_cycle"}),
        ),
        action(
            "ipmi_raw",
            "Send any IPMI command by network function and command number; the answer arrives as ipmi_response.",
            vec![
                parameter("netfn", "number", "Network function (even, 0-62): 0 chassis, 4 sensor/event, 6 app, 10 storage, 12 transport", true),
                parameter("command", "number", "Command number 0-255", true),
                parameter("data", "string", "Request data in the given encoding; empty for none (at most 240 bytes)", false),
                parameter("encoding", "string", "hex (two digits per byte, the default) or utf8", false),
            ],
            json!({"type":"ipmi_raw","netfn":10,"command":64,"data":"","encoding":"hex"}),
        ),
        action(
            "disconnect",
            "Close the session (Close Session) and end the client",
            vec![],
            json!({"type":"disconnect"}),
        ),
    ]
}

pub static CONNECTED_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "ipmi_connected",
        "An authenticated RMCP+ session with the BMC is open. Ask it something or change its power state.",
        json!({"type":"ipmi_get_chassis_status"}),
    )
    .with_parameters(vec![
        parameter("remote_addr", "string", "Address of the BMC", true),
        parameter("username", "string", "User the session is logged in as", true),
        parameter("privilege", "string", "The session's privilege level", true),
        parameter("cipher_suite", "number", "Negotiated cipher suite (3 or 17 encrypt; 2 or 16 only authenticate)", true),
    ])
    .with_actions(actions())
});

pub static RESPONSE_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "ipmi_response",
        "The BMC answered a command (or did not answer it in time).",
        json!({"type":"disconnect"}),
    )
    .with_parameters(vec![
        parameter("request", "string", "The action this answers", true),
        parameter("command_name", "string", "The IPMI command's name", true),
        parameter("ok", "boolean", "True when the completion code is 0", true),
        parameter(
            "completion_code",
            "number",
            "The BMC's completion code; absent when it did not answer",
            false,
        ),
        parameter(
            "data",
            "string",
            "Response data after the completion code, two hex digits each",
            false,
        ),
        parameter(
            "encoding",
            "string",
            "Always hex: the encoding of data",
            false,
        ),
        parameter(
            "error",
            "string",
            "Why there is no answer (a timeout)",
            false,
        ),
        parameter(
            "power_on",
            "boolean",
            "Get Chassis Status: whether the host is powered on",
            false,
        ),
        parameter(
            "power_restore_policy",
            "string",
            "Get Chassis Status: always_off, previous or always_on",
            false,
        ),
        parameter(
            "power_fault",
            "boolean",
            "Get Chassis Status: main power fault",
            false,
        ),
        parameter("device_id", "number", "Get Device ID: the device id", false),
        parameter(
            "firmware",
            "string",
            "Get Device ID: firmware revision major.minor",
            false,
        ),
        parameter(
            "manufacturer_id",
            "number",
            "Get Device ID: IANA enterprise number of the manufacturer",
            false,
        ),
        parameter("product_id", "number", "Get Device ID: product id", false),
    ])
    .with_actions(actions())
});

/// The request an action sends: (netfn, command, data).
pub fn request(name: &str, v: &Value) -> Result<(u8, u8, Vec<u8>)> {
    Ok(match name {
        "ipmi_get_device_id" => (codec::netfn::APP, codec::cmd::GET_DEVICE_ID, vec![]),
        "ipmi_get_chassis_status" => (
            codec::netfn::CHASSIS,
            codec::cmd::GET_CHASSIS_STATUS,
            vec![],
        ),
        "ipmi_chassis_control" => {
            let operation = v["operation"]
                .as_str()
                .context("operation must be a string")?;
            let index = codec::CHASSIS_OPERATIONS
                .iter()
                .position(|o| *o == operation)
                .with_context(|| {
                    format!(
                        "operation must be one of {}",
                        codec::CHASSIS_OPERATIONS.join(", ")
                    )
                })?;
            (
                codec::netfn::CHASSIS,
                codec::cmd::CHASSIS_CONTROL,
                vec![index as u8],
            )
        }
        "ipmi_raw" => {
            let netfn = v["netfn"]
                .as_u64()
                .filter(|n| *n <= 62 && n % 2 == 0)
                .context("netfn must be an even number from 0 to 62")?;
            let command = v["command"]
                .as_u64()
                .filter(|n| *n <= 255)
                .context("command must be a number from 0 to 255")?;
            let data = codec::action_bytes(v["data"].as_str(), v["encoding"].as_str())?;
            (netfn as u8, command as u8, data)
        }
        other => bail!("{other} is not an IPMI request"),
    })
}

impl Protocol for IpmiClientProtocol {
    fn protocol_name(&self) -> &'static str {
        "IPMI"
    }
    fn stack_name(&self) -> &'static str {
        "ETH>IP>UDP>RMCP>IPMI"
    }
    fn keywords(&self) -> Vec<&'static str> {
        vec!["ipmi", "rmcp", "rmcp+", "ipmitool", "lanplus"]
    }
    fn description(&self) -> &'static str {
        "IPMI over LAN console (RMCP+): logs in to a BMC and queries or controls chassis power"
    }
    fn get_async_actions(&self, _: &AppState) -> Vec<ActionDefinition> {
        actions()
    }
    fn get_sync_actions(&self) -> Vec<ActionDefinition> {
        vec![]
    }
    fn get_event_types(&self) -> Vec<EventType> {
        vec![CONNECTED_EVENT.clone(), RESPONSE_EVENT.clone()]
    }
    fn get_startup_parameters(&self) -> Vec<ParameterDefinition> {
        vec![
            ParameterDefinition {
                name: "username".into(),
                type_hint: "string".into(),
                description: "User to log in as (at most 16 bytes); empty for the anonymous user".into(),
                required: false,
                example: json!("admin"),
                default: Some(json!(super::DEFAULT_USERNAME)),
            },
            ParameterDefinition {
                name: "password".into(),
                type_hint: "string".into(),
                description: "The user's IPMI password (at most 20 bytes)".into(),
                required: true,
                example: json!("changeme"),
                default: None,
            },
            ParameterDefinition {
                name: "privilege".into(),
                type_hint: "string".into(),
                description: "Privilege level to ask for: user, operator or administrator".into(),
                required: false,
                example: json!("operator"),
                default: Some(json!(super::DEFAULT_PRIVILEGE)),
            },
            ParameterDefinition {
                name: "cipher_suite".into(),
                type_hint: "number".into(),
                description: "RMCP+ cipher suite: 17 (HMAC-SHA256, AES), 3 (HMAC-SHA1, AES), 16 or 2 (the same without encryption)".into(),
                required: false,
                example: json!(3),
                default: Some(json!(super::DEFAULT_CIPHER_SUITE)),
            },
        ]
    }
    fn metadata(&self) -> crate::protocol::metadata::ProtocolMetadataV2 {
        use crate::protocol::metadata::*;
        ProtocolMetadataV2::builder()
            .state(DevelopmentState::Beta)
            .privilege_requirement(PrivilegeRequirement::None)
            .implementation("IPMI v2.0 RMCP+ console over Tokio UDP, hand-written on the server's codec: Get Channel Authentication Capabilities, Open Session, RAKP 1-4 (checking the BMC's RAKP 2 code and RAKP 4 integrity value), Set Session Privilege Level, authenticated and encrypted commands with retransmission, Close Session")
            .llm_control("Which commands to send (device id, chassis status, power control, any raw command) and what to do with each answer")
            .e2e_testing("tests/client/ipmi: the pure-Python pyghmi BMC (the server virtualbmc runs) as the independent real peer, the power-on asserted from the BMC's side; NetGet's own BMC for every cipher suite, raw commands and the refusals")
            .notes("No IPMI v1.5 sessions, no Serial-over-LAN, no BMC key (K_G). One command is on the wire at a time, retransmitted up to three times a second apart. The session is not kept alive between the handler's commands: a BMC drops it after its own idle timeout.")
            .max_inbound_bytes(codec::MAX_DATAGRAM)
            .history(HistoryMode::Last(SESSION_HISTORY_ENTRIES))
            .batching(BatchingMode::On)
            .build()
    }
    fn example_prompt(&self) -> &'static str {
        "Log in to the BMC at 127.0.0.1:623 as admin/changeme and tell me whether the host is powered on"
    }
    fn get_startup_examples(&self) -> crate::llm::actions::StartupExamples {
        let llm = json!({"type":"open_client","protocol":"ipmi","remote_addr":"127.0.0.1:623","instruction":"Read the chassis status; if the host is off, power it up","startup_params":{"username":"admin","password":"changeme"}});
        let mut static_example = llm.clone();
        static_example["event_handlers"] = json!([
            {"event_pattern":"ipmi_connected","handler":{"type":"static","actions":[{"type":"ipmi_get_chassis_status"}]}},
            {"event_pattern":"ipmi_response","handler":{"type":"static","actions":[{"type":"disconnect"}]}}
        ]);
        let mut scripted = static_example.clone();
        scripted["event_handlers"][1]["handler"] = json!({"type":"script","language":"python","code":"import json,sys\ne=json.load(sys.stdin)['event']\nif e.get('request')=='ipmi_get_chassis_status' and not e.get('power_on'): a=[{'type':'ipmi_chassis_control','operation':'power_up'}]\nelse: a=[{'type':'disconnect'}]\nprint(json.dumps({'actions':a}))"});
        crate::llm::actions::StartupExamples::new(llm, scripted, static_example)
    }
    fn group_name(&self) -> &'static str {
        "Network Management"
    }
}

impl Client for IpmiClientProtocol {
    fn connect(
        &self,
        ctx: ConnectContext,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<std::net::SocketAddr>> + Send>>
    {
        Box::pin(super::connect(ctx))
    }
    fn execute_action(&self, v: Value) -> Result<ClientActionResult> {
        let name = v["type"].as_str().unwrap_or_default().to_string();
        if name == "disconnect" {
            return Ok(ClientActionResult::Disconnect);
        }
        request(&name, &v).map_err(|e| {
            if e.to_string().contains("is not an IPMI request") {
                anyhow::anyhow!("Unknown IPMI client action")
            } else {
                e
            }
        })?;
        Ok(ClientActionResult::Custom { name, data: v })
    }
}

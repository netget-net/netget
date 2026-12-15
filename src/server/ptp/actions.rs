use crate::llm::actions::{
    protocol_trait::{ActionResult, Protocol, Server},
    ActionDefinition, Parameter, ParameterDefinition,
};
use crate::protocol::log_template::LogTemplate;
use crate::protocol::{EventType, SpawnContext};
use crate::state::app_state::AppState;
use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use std::sync::LazyLock;

#[derive(Default)]
pub struct PtpProtocol;
impl PtpProtocol {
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
        name: "ptp_grant_unicast".into(),
        description: "Grant the unicast service the port asked for: Announce, Sync (with Follow_Up) or Delay_Resp at the period it asked".into(),
        parameters: vec![parameter(
            "duration",
            "number",
            "Seconds the grant lasts. Default: what the port asked for; never more than that, nor than max_grant_secs",
            false,
        )],
        example: json!({"type":"ptp_grant_unicast","duration":300}),
        log_template: Some(LogTemplate::new().with_info("-> PTP unicast granted")),
    }
}

pub fn deny_action() -> ActionDefinition {
    ActionDefinition {
        name: "ptp_deny_unicast".into(),
        description: "Deny the unicast service (a grant with duration 0)".into(),
        parameters: vec![],
        example: json!({"type":"ptp_deny_unicast"}),
        log_template: Some(LogTemplate::new().with_info("-> PTP unicast denied")),
    }
}

pub static UNICAST_REQUEST_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "ptp_unicast_request",
        "A PTP port asks this grandmaster for unicast service (IEEE 1588 §16.1 REQUEST_UNICAST_TRANSMISSION). Renewals of a grant already given are handled without asking.",
        json!({"type":"ptp_grant_unicast","duration":300}),
    )
    .with_parameters(vec![
        parameter("clock_identity", "string", "The requesting clock, as 001122.fffe.334455", true),
        parameter("port_number", "number", "The requesting port number", true),
        parameter("address", "string", "IP address the request came from", true),
        parameter("message_type", "string", "announce, sync or delay_resp", true),
        parameter("interval_seconds", "number", "Seconds between messages asked for (2^log_inter_message_period)", true),
        parameter("log_inter_message_period", "number", "The period as the request carries it", true),
        parameter("requested_duration", "number", "Seconds of service asked for", true),
        parameter("domain", "number", "PTP domain of the request", true),
    ])
    .with_actions(vec![grant_action(), deny_action()])
});

/// The duration a grant asks for: `Ok(None)` for the requested one.
pub fn grant_duration(v: &Value) -> Result<Option<u32>> {
    match &v["duration"] {
        Value::Null => Ok(None),
        d => Ok(Some(
            d.as_u64()
                .filter(|d| (1..=u32::MAX as u64).contains(d))
                .context("duration must be a positive number of seconds")? as u32,
        )),
    }
}

fn u8_param(name: &str, description: &str, default: u64, example: u64) -> ParameterDefinition {
    ParameterDefinition {
        name: name.into(),
        type_hint: "number".into(),
        description: description.into(),
        required: false,
        example: json!(example),
        default: Some(json!(default)),
    }
}

impl Protocol for PtpProtocol {
    fn protocol_name(&self) -> &'static str {
        "PTP"
    }
    fn stack_name(&self) -> &'static str {
        "ETH>IP>UDP>PTP"
    }
    fn description(&self) -> &'static str {
        "IEEE 1588 Precision Time Protocol unicast grandmaster over UDP (event and general ports)"
    }
    fn keywords(&self) -> Vec<&'static str> {
        vec![
            "ptp",
            "ieee 1588",
            "1588",
            "precision time protocol",
            "ptpv2",
            "grandmaster",
        ]
    }
    fn get_async_actions(&self, _: &AppState) -> Vec<ActionDefinition> {
        vec![]
    }
    fn get_sync_actions(&self) -> Vec<ActionDefinition> {
        vec![grant_action(), deny_action()]
    }
    fn get_event_types(&self) -> Vec<EventType> {
        vec![UNICAST_REQUEST_EVENT.clone()]
    }
    fn get_startup_parameters(&self) -> Vec<ParameterDefinition> {
        vec![
            ParameterDefinition {
                name: "general_port".into(),
                type_hint: "number".into(),
                description: "UDP port for general messages (Announce, Follow_Up, Delay_Resp, Signaling). Default: the event port + 1 (320 beside 319). The server sends a port's event messages to its general source port - 1, as 319/320 pair up".into(),
                required: false,
                example: json!(320),
                default: None,
            },
            u8_param("domain", "PTP domain number (0-255)", super::DEFAULT_DOMAIN as u64, 0),
            u8_param("priority1", "Grandmaster priority1 (0-255, lower wins)", super::DEFAULT_PRIORITY as u64, 128),
            u8_param("priority2", "Grandmaster priority2 (0-255, lower wins)", super::DEFAULT_PRIORITY as u64, 128),
            u8_param("clock_class", "Grandmaster clockClass (6 locked to a primary reference, 248 default)", super::DEFAULT_CLOCK_CLASS as u64, 6),
            u8_param("clock_accuracy", "Grandmaster clockAccuracy (0x20 is 25 ns, 0xFE unknown)", super::DEFAULT_CLOCK_ACCURACY as u64, 0x21),
            u8_param("utc_offset", "currentUtcOffset in seconds (TAI - UTC)", super::DEFAULT_UTC_OFFSET as u64, 37),
            u8_param("max_grant_secs", "Longest grant given, in seconds (1..=3600)", super::MAX_GRANT_SECS as u64, 300),
            u8_param("max_grants", "Grants held at once across all ports (1..=1024); a request beyond it is denied", super::MAX_GRANTS as u64, 64),
        ]
    }
    fn metadata(&self) -> crate::protocol::metadata::ProtocolMetadataV2 {
        use crate::protocol::metadata::*;
        ProtocolMetadataV2::builder()
            .state(DevelopmentState::Experimental)
            .privilege_requirement(PrivilegeRequirement::PrivilegedPort(319))
            .well_known_udp_port(319)
            .no_connect_hint("ptp4l (linuxptp), the standard PTP slave, runs only on Linux, binds UDP ports 319 and 320 itself and takes a unicast master only from the unicast_master_table of its configuration file, so no single command points it at this address")
            .connectionless()
            // A failed decision is a denial: a GRANT_UNICAST_TRANSMISSION with duration 0.
            .answers_on_failure()
            .max_inbound_bytes(super::codec::MAX_MESSAGE)
            .implementation("Hand-written PTPv2 (IEEE 1588-2019) over two Tokio UDP sockets: unicast negotiation (§16.1), two-step Sync/Follow_Up, Announce and Delay_Resp from the system clock, software timestamps")
            .llm_control("Which ports get unicast Announce, Sync and Delay_Resp service and for how long")
            .e2e_testing("tests/server/ptp: a hand-written unicast slave checking negotiation, Announce, Sync/Follow_Up, Delay_Resp, denial, cancel and the bounds, with a mocked model. No third-party PTP peer runs in the suite (linuxptp needs Linux and ports 319/320), so this stays Experimental")
            .notes("Unicast only: no multicast, no best master clock algorithm (always grandmaster), no peer delay, no management messages, no hardware timestamps, so precision is that of the host's software clock. The event address of a port is its general address with the port number minus one.")
            .history(HistoryMode::Off)
            .batching(BatchingMode::Unsupported)
            .build()
    }
    fn example_prompt(&self) -> &'static str {
        "PTP grandmaster on ports 319/320 that grants unicast service to any port for five minutes"
    }
    fn get_startup_examples(&self) -> crate::llm::actions::StartupExamples {
        let llm = json!({"type":"open_server","base_stack":"ptp","port":319,"instruction":"Grant unicast service for 300 seconds to every port"});
        let mut static_example = llm.clone();
        static_example["event_handlers"] = json!([
            {"event_pattern":"ptp_unicast_request","handler":{"type":"static","actions":[{"type":"ptp_grant_unicast","duration":300}]}}
        ]);
        let mut scripted = static_example.clone();
        scripted["event_handlers"][0]["handler"] = json!({"type":"script","language":"python","code":"import json,sys\ne=json.load(sys.stdin)['event']\nok=e['interval_seconds']>=0.125\nprint(json.dumps({'actions':[{'type':'ptp_grant_unicast'} if ok else {'type':'ptp_deny_unicast'}]}))"});
        crate::llm::actions::StartupExamples::new(llm, scripted, static_example)
    }
    fn group_name(&self) -> &'static str {
        "Core"
    }
}

impl Server for PtpProtocol {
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
            "ptp_grant_unicast" => {
                grant_duration(&v)?;
            }
            "ptp_deny_unicast" => {}
            _ => bail!("Unknown PTP action"),
        }
        Ok(ActionResult::Custom { name, data: v })
    }
}

use crate::llm::actions::{
    client_trait::{Client, ClientActionResult},
    protocol_trait::Protocol,
    ActionDefinition, ParameterDefinition,
};
use crate::protocol::log_template::LogTemplate;
use crate::protocol::{ConnectContext, EventType};
use crate::server::nts::actions::parameter;
use crate::state::app_state::AppState;
use anyhow::{bail, Result};
use serde_json::{json, Value};
use std::sync::LazyLock;

#[derive(Default)]
pub struct NtsClientProtocol;
impl NtsClientProtocol {
    pub fn new() -> Self {
        Self
    }
}

fn action(name: &str, description: &str, example: Value) -> ActionDefinition {
    ActionDefinition {
        name: name.into(),
        description: description.into(),
        parameters: vec![],
        example,
        log_template: Some(LogTemplate::new().with_info(format!("NTS client {name}"))),
    }
}

fn actions() -> Vec<ActionDefinition> {
    vec![
        action(
            "nts_query",
            "Send one NTS-authenticated NTP request (it spends a cookie and asks for a fresh one); the answer arrives as nts_time.",
            json!({"type":"nts_query"}),
        ),
        action(
            "nts_rekey",
            "Run NTS key establishment again for new keys and cookies (needed after an NTS NAK or when the cookies run out); the result arrives as nts_established.",
            json!({"type":"nts_rekey"}),
        ),
        action("disconnect", "Stop the client", json!({"type":"disconnect"})),
    ]
}

pub static ESTABLISHED_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "nts_established",
        "NTS key establishment finished: keys exported from TLS and cookies received. Query the time with nts_query.",
        json!({"type":"nts_query"}),
    )
    .with_parameters(vec![
        parameter("ntp_server", "string", "Where the NTP requests go", true),
        parameter("ntp_port", "number", "UDP port the NTP requests go to", true),
        parameter("cookies", "number", "NTS cookies the client now holds (each query spends one)", true),
    ])
    .with_actions(actions())
});

pub static TIME_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "nts_time",
        "The server answered an NTS-authenticated time request (or did not, or refused it).",
        json!({"type":"disconnect"}),
    )
    .with_parameters(vec![
        parameter(
            "ok",
            "boolean",
            "True for an authenticated time reply that is not a Kiss-o'-Death",
            true,
        ),
        parameter(
            "result",
            "string",
            "time, kiss_o_death, nts_nak (run nts_rekey), no_answer or no_cookies (run nts_rekey)",
            true,
        ),
        parameter(
            "stratum",
            "number",
            "The server's NTP stratum (1-15; 0 in a kiss-o'-death)",
            false,
        ),
        parameter(
            "reference_id",
            "string",
            "Reference id (the kiss code for a Kiss-o'-Death)",
            false,
        ),
        parameter(
            "server_time",
            "number",
            "Server transmit time as Unix seconds",
            false,
        ),
        parameter(
            "offset_seconds",
            "number",
            "How far the server's clock is ahead of this host's",
            false,
        ),
        parameter("delay_seconds", "number", "Round-trip delay", false),
        parameter(
            "cookies",
            "number",
            "Cookies held after this exchange",
            true,
        ),
    ])
    .with_actions(actions())
});

impl Protocol for NtsClientProtocol {
    fn protocol_name(&self) -> &'static str {
        "NTS"
    }
    fn stack_name(&self) -> &'static str {
        "ETH>IP>TCP>TLS>NTS-KE"
    }
    fn keywords(&self) -> Vec<&'static str> {
        vec![
            "nts",
            "nts-ke",
            "network time security",
            "secure ntp",
            "authenticated ntp",
        ]
    }
    fn description(&self) -> &'static str {
        "Network Time Security client (RFC 8915): NTS-KE over TLS 1.3, then NTS-authenticated NTPv4 time queries"
    }
    fn get_async_actions(&self, _: &AppState) -> Vec<ActionDefinition> {
        actions()
    }
    fn get_sync_actions(&self) -> Vec<ActionDefinition> {
        vec![]
    }
    fn get_event_types(&self) -> Vec<EventType> {
        vec![ESTABLISHED_EVENT.clone(), TIME_EVENT.clone()]
    }
    fn get_startup_parameters(&self) -> Vec<ParameterDefinition> {
        vec![
            ParameterDefinition {
                name: "ca_cert_path".into(),
                type_hint: "string".into(),
                description: "PEM certificate(s) to trust for the NTS-KE server. Default: the public web roots".into(),
                required: false,
                example: json!("/etc/nts/ca.pem"),
                default: None,
            },
            ParameterDefinition {
                name: "server_name".into(),
                type_hint: "string".into(),
                description: "TLS name to verify the NTS-KE server as. Default: the host of remote_addr".into(),
                required: false,
                example: json!("time.example.com"),
                default: None,
            },
        ]
    }
    fn metadata(&self) -> crate::protocol::metadata::ProtocolMetadataV2 {
        use crate::protocol::metadata::*;
        ProtocolMetadataV2::builder()
            .state(DevelopmentState::Beta)
            .privilege_requirement(PrivilegeRequirement::None)
            .implementation("NTS-KE over tokio-rustls (TLS 1.3 only, ALPN ntske/1, keys from the TLS exporter), NTPv4 with the NTS extension fields over Tokio UDP, AEAD_AES_SIV_CMAC_256 on the server module's codec; follows the server and port negotiation records")
            .llm_control("When to query the time, when to run key establishment again, when to stop")
            .e2e_testing("tests/client/nts: chronyd (GnuTLS, its own NTS code) as the real NTS server, plus NetGet's server for the NAK and refusal paths")
            .notes("Only NTPv4 with AEAD_AES_SIV_CMAC_256. Up to 8 cookies are held; each query spends one and asks for a replacement. No clock is adjusted: the offset is reported to the handler. A KE refused or failing fails the connect (or the rekey).")
            .max_inbound_bytes(crate::server::nts::codec::MAX_NTP_DATAGRAM)
            .history(HistoryMode::Last(SESSION_HISTORY_ENTRIES))
            .batching(BatchingMode::On)
            .build()
    }
    fn example_prompt(&self) -> &'static str {
        "Ask the NTS server time.example.com:4460 for the authenticated time"
    }
    fn get_startup_examples(&self) -> crate::llm::actions::StartupExamples {
        let llm = json!({"type":"open_client","protocol":"nts","remote_addr":"127.0.0.1:4460","instruction":"Query the time once and report the offset"});
        let mut static_example = llm.clone();
        static_example["event_handlers"] = json!([
            {"event_pattern":"nts_established","handler":{"type":"static","actions":[{"type":"nts_query"}]}},
            {"event_pattern":"nts_time","handler":{"type":"static","actions":[]}}
        ]);
        let mut scripted = static_example.clone();
        scripted["event_handlers"][1]["handler"] = json!({"type":"script","language":"python","code":"import json,sys\ne=json.load(sys.stdin)['event']\nprint(json.dumps({'actions':[{'type':'nts_rekey'}] if e['result']=='nts_nak' else []}))"});
        crate::llm::actions::StartupExamples::new(llm, scripted, static_example)
    }
    fn group_name(&self) -> &'static str {
        "Core"
    }
}

impl Client for NtsClientProtocol {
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
            "disconnect" => Ok(ClientActionResult::Disconnect),
            "nts_query" | "nts_rekey" => Ok(ClientActionResult::Custom { name, data: v }),
            _ => bail!("Unknown NTS client action"),
        }
    }
}

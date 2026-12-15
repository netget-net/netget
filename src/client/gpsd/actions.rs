use crate::llm::actions::{
    client_trait::{Client, ClientActionResult},
    protocol_trait::Protocol,
    ActionDefinition, ParameterDefinition,
};
use crate::protocol::{ConnectContext, EventType};
use crate::server::gpsd::actions::{action, parameter};
use crate::state::app_state::AppState;
use anyhow::{bail, ensure, Result};
use serde_json::{json, Value};
use std::sync::LazyLock;

#[derive(Default)]
pub struct GpsdClientProtocol;
impl GpsdClientProtocol {
    pub fn new() -> Self {
        Self
    }
}

fn watch_action() -> ActionDefinition {
    action(
        "gpsd_watch",
        "Start or stop watching the receiver. With json on, gpsd streams TPV (time, position, velocity) and SKY (satellites) reports; with nmea on, the receiver's raw NMEA sentences. gpsd first answers with DEVICES and WATCH.",
        vec![
            parameter("enable", "boolean", "Start (true, the default) or stop (false) watching", false),
            parameter("json", "boolean", "Stream TPV and SKY reports. Default true", false),
            parameter("nmea", "boolean", "Stream the raw NMEA sentences. Default false", false),
        ],
        json!({"type":"gpsd_watch","enable":true,"json":true}),
    )
}

fn poll_action() -> ActionDefinition {
    action(
        "gpsd_poll",
        "Ask for the current fix once: gpsd answers with a POLL object holding the latest TPV and SKY. Only answered while watching.",
        vec![],
        json!({"type":"gpsd_poll"}),
    )
}

fn devices_action() -> ActionDefinition {
    action(
        "gpsd_devices",
        "Ask which receivers gpsd is reading: it answers with DEVICES",
        vec![],
        json!({"type":"gpsd_devices"}),
    )
}

fn version_action() -> ActionDefinition {
    action(
        "gpsd_version",
        "Ask gpsd's release and protocol version: it answers with VERSION",
        vec![],
        json!({"type":"gpsd_version"}),
    )
}

fn disconnect_action() -> ActionDefinition {
    action(
        "disconnect",
        "Close the connection to gpsd",
        vec![],
        json!({"type":"disconnect"}),
    )
}

fn actions() -> Vec<ActionDefinition> {
    vec![
        watch_action(),
        poll_action(),
        devices_action(),
        version_action(),
        disconnect_action(),
    ]
}

pub static CONNECTED_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "gpsd_connected",
        "Connected to gpsd, which introduced itself with its VERSION. Start watching, poll or ask what it reads.",
        watch_action().example.clone(),
    )
    .with_parameters(vec![
        parameter("remote_addr", "string", "The gpsd daemon's address as host:port, the one this client connected to", true),
        parameter("version", "object", "gpsd's VERSION object: release, rev, proto_major, proto_minor", true),
    ])
    .with_actions(actions())
});

pub static RESPONSE_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "gpsd_response",
        "gpsd answered a command: VERSION, DEVICES, DEVICE, WATCH, POLL (the current fix), or ERROR.",
        poll_action().example.clone(),
    )
    .with_parameters(vec![
        parameter("class", "string", "The object's class: VERSION, DEVICES, DEVICE, WATCH, POLL or ERROR", true),
        parameter("object", "object", "The object as gpsd sent it, text fields cleaned of control characters", true),
    ])
    .with_actions(actions())
});

pub static REPORT_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "gpsd_report",
        "A report from a watched receiver: TPV, SKY, or an NMEA sentence. Only the first reports after each watch are raised (report_events); later ones are counted, not raised.",
        disconnect_action().example.clone(),
    )
    .with_parameters(vec![
        parameter("class", "string", "TPV, SKY, another report class gpsd sent, or NMEA for a raw sentence", true),
        parameter("object", "object", "The report as gpsd sent it; for NMEA, {sentence}", true),
        parameter("suppressed", "number", "Reports counted and not raised since the previous raised one: they arrived after the report budget of the watch before this one ran out", true),
    ])
    .with_actions(actions())
});

/// The command line an action puts on the wire, `None` for disconnect.
pub fn command_line(v: &Value) -> Result<Option<String>> {
    let flag = |key: &str, default: bool| -> Result<bool> {
        match &v[key] {
            Value::Null => Ok(default),
            Value::Bool(b) => Ok(*b),
            _ => bail!("{key} must be a boolean"),
        }
    };
    Ok(match v["type"].as_str() {
        Some("gpsd_watch") => {
            let enable = flag("enable", true)?;
            let json_on = flag("json", true)?;
            let nmea = flag("nmea", false)?;
            ensure!(
                !enable || json_on || nmea,
                "watching with neither json nor nmea reports nothing"
            );
            Some(format!(
                "?WATCH={};",
                json!({"enable": enable, "json": json_on, "nmea": nmea})
            ))
        }
        Some("gpsd_poll") => Some("?POLL;".into()),
        Some("gpsd_devices") => Some("?DEVICES;".into()),
        Some("gpsd_version") => Some("?VERSION;".into()),
        Some("disconnect") => None,
        _ => bail!("Unknown gpsd client action"),
    })
}

impl Protocol for GpsdClientProtocol {
    fn protocol_name(&self) -> &'static str {
        "GPSD"
    }
    fn stack_name(&self) -> &'static str {
        "ETH>IP>TCP>GPSD"
    }
    fn keywords(&self) -> Vec<&'static str> {
        vec!["gpsd", "gps", "gnss", "nmea", "gps client", "gpspipe"]
    }
    fn description(&self) -> &'static str {
        "gpsd client (JSON protocol): watches or polls a gpsd daemon and raises its TPV, SKY, DEVICES and POLL objects"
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
            RESPONSE_EVENT.clone(),
            REPORT_EVENT.clone(),
        ]
    }
    fn get_startup_parameters(&self) -> Vec<ParameterDefinition> {
        vec![ParameterDefinition {
            name: "report_events".into(),
            type_hint: "number".into(),
            description: format!(
                "Reports (TPV, SKY, NMEA) raised as events after each watch; later ones are counted only, so a 1 Hz stream does not become a model call a second (0..={})",
                super::MAX_REPORT_EVENTS
            ),
            required: false,
            example: json!(4),
            default: Some(json!(super::DEFAULT_REPORT_EVENTS)),
        }]
    }
    fn metadata(&self) -> crate::protocol::metadata::ProtocolMetadataV2 {
        use crate::protocol::metadata::*;
        ProtocolMetadataV2::builder()
            .state(DevelopmentState::Experimental)
            .privilege_requirement(PrivilegeRequirement::None)
            .well_known_port(2947)
            .implementation("Tokio TCP gpsd JSON client: reads the VERSION banner, sends ?WATCH, ?POLL, ?DEVICES and ?VERSION, and reads newline-delimited objects and NMEA sentences")
            .llm_control("Which commands to send (watch with JSON or NMEA, poll, devices, version) and when to disconnect, in answer to each object gpsd sends")
            .e2e_testing("tests/client/gpsd: a hand-written gpsd fixture (banner, every command, the report budget, the line bound, injected actions) and a mocked-model session. No real gpsd daemon is exercised")
            .notes("Reports are budgeted: after each watch the first report_events TPV/SKY/NMEA lines are raised and the rest counted. Objects are raised as gpsd sent them with text fields cleaned; a line is at most 16 KiB and the session ends on a longer one. No ?DEVICE= configuration and no raw, scaled or pps watch modes.")
            .max_inbound_bytes(super::MAX_LINE_BYTES)
            .history(HistoryMode::Last(SESSION_HISTORY_ENTRIES))
            .batching(BatchingMode::Unsupported)
            .build()
    }
    fn example_prompt(&self) -> &'static str {
        "Connect to gpsd at localhost:2947, watch the receiver and tell me where it is"
    }
    fn get_startup_examples(&self) -> crate::llm::actions::StartupExamples {
        let llm = json!({"type":"open_client","protocol":"gpsd","remote_addr":"127.0.0.1:2947","instruction":"Watch the receiver and report its position, then disconnect"});
        let mut static_example = llm.clone();
        static_example["event_handlers"] = json!([
            {"event_pattern":"gpsd_connected","handler":{"type":"static","actions":[{"type":"gpsd_watch","enable":true,"json":true}]}},
            {"event_pattern":"gpsd_response","handler":{"type":"static","actions":[]}},
            {"event_pattern":"gpsd_report","handler":{"type":"static","actions":[{"type":"disconnect"}]}}
        ]);
        let mut scripted = static_example.clone();
        scripted["event_handlers"][2]["handler"] = json!({"type":"script","language":"python","code":"import json,sys\ne=json.load(sys.stdin)['event']\nrespond([{'type':'disconnect'}] if e['class']=='TPV' and e['object'].get('mode',0)>=2 else [])"});
        crate::llm::actions::StartupExamples::new(llm, scripted, static_example)
    }
    fn group_name(&self) -> &'static str {
        "IoT"
    }
}

impl Client for GpsdClientProtocol {
    fn connect(
        &self,
        ctx: ConnectContext,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<std::net::SocketAddr>> + Send>>
    {
        Box::pin(super::connect(ctx))
    }
    fn execute_action(&self, v: Value) -> Result<ClientActionResult> {
        match command_line(&v)? {
            None => Ok(ClientActionResult::Disconnect),
            Some(line) => Ok(ClientActionResult::Custom {
                name: v["type"].as_str().unwrap_or_default().to_string(),
                data: json!({"line": line}),
            }),
        }
    }
}

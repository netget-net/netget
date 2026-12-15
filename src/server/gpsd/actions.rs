use super::nmea::Fix;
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
pub struct GpsdProtocol;
impl GpsdProtocol {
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

pub fn action(
    name: &str,
    description: &str,
    parameters: Vec<Parameter>,
    example: Value,
) -> ActionDefinition {
    let log_template = match name {
        "gpsd_fix" => LogTemplate::new().with_info("-> gpsd fix"),
        "gpsd_no_fix" => LogTemplate::new().with_info("-> gpsd no fix"),
        _ => LogTemplate::new().with_debug(format!("-> gpsd {name}")),
    };
    ActionDefinition {
        name: name.into(),
        description: description.into(),
        parameters,
        example,
        log_template: Some(log_template),
    }
}

/// A fix in Munich at 545 m, 22.4 knots on 084.4, eight satellites in use.
pub const EXAMPLE_SENTENCES: [&str; 4] = [
    "$GPRMC,123519.00,A,4807.038,N,01131.000,E,022.4,084.4,141226,003.1,W*49",
    "$GPGGA,123519.00,4807.038,N,01131.000,E,1,08,0.9,545.4,M,46.9,M,,*69",
    "$GPGSA,A,3,04,05,,09,12,,,24,,,,,2.5,1.3,2.1*39",
    "$GPGSV,2,1,08,01,40,083,46,02,17,308,41,12,07,344,39,14,22,228,45*75",
];

fn fix_action() -> ActionDefinition {
    action(
        "gpsd_fix",
        "Give the receiver's current output as NMEA 0183 sentences. gpsd turns RMC (time, date, position, speed, course), GGA (position, quality, altitude), GSA (fix mode, satellites used, DOP), GSV (satellites in view) and VTG (course, speed) into its TPV and SKY reports; other sentences are only relayed to clients watching raw NMEA.",
        vec![parameter(
            "sentences",
            "array",
            "1 to 16 NMEA sentences, each a string such as $GPRMC,...; at most 82 characters each. The *hh checksum may be left off and is then computed; one that is given must be correct",
            true,
        )],
        json!({"type": "gpsd_fix", "sentences": EXAMPLE_SENTENCES}),
    )
}

fn no_fix_action() -> ActionDefinition {
    action(
        "gpsd_no_fix",
        "Say the receiver has no fix: clients see mode 1 and no position",
        vec![],
        json!({"type": "gpsd_no_fix"}),
    )
}

pub static WATCH_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "gpsd_watch",
        "A client started watching the receiver with reports on (JSON reports, raw NMEA, or both). Answer with what the receiver currently outputs; a watcher is sent that answer again every report interval, without asking again, until it polls or changes its watch.",
        fix_action().example.clone(),
    )
    .with_parameters(vec![
        parameter("device", "string", "Path of the receiver the client watches", true),
        parameter("json", "boolean", "Whether the client asked for TPV and SKY reports", true),
        parameter("nmea", "boolean", "Whether the client asked for the raw NMEA sentences", true),
    ])
    .with_actions(vec![fix_action(), no_fix_action()])
});

pub static POLL_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "gpsd_poll",
        "A client polled for the receiver's current fix. Answer with what the receiver outputs now; a watching client's reports continue from this answer.",
        fix_action().example.clone(),
    )
    .with_parameters(vec![parameter(
        "device",
        "string",
        "Path of the receiver polled",
        true,
    )])
    .with_actions(vec![fix_action(), no_fix_action()])
});

/// The sentences of a `gpsd_fix` action, read into a fix.
pub fn fix_from_action(v: &Value) -> Result<Fix> {
    let list = v["sentences"]
        .as_array()
        .context("sentences must be an array of strings")?;
    let sentences = list
        .iter()
        .map(|s| s.as_str().map(str::to_string))
        .collect::<Option<Vec<_>>>()
        .context("sentences must be an array of strings")?;
    Fix::parse(&sentences)
}

impl Protocol for GpsdProtocol {
    fn protocol_name(&self) -> &'static str {
        "GPSD"
    }
    fn stack_name(&self) -> &'static str {
        "ETH>IP>TCP>GPSD"
    }
    fn description(&self) -> &'static str {
        "gpsd daemon (JSON protocol): GPS clients watch or poll a receiver whose NMEA 0183 output the handler supplies"
    }
    fn keywords(&self) -> Vec<&'static str> {
        vec!["gpsd", "gps", "gnss", "nmea", "nmea 0183", "gps daemon"]
    }
    fn get_async_actions(&self, _: &AppState) -> Vec<ActionDefinition> {
        vec![]
    }
    fn get_sync_actions(&self) -> Vec<ActionDefinition> {
        vec![fix_action(), no_fix_action()]
    }
    fn get_event_types(&self) -> Vec<EventType> {
        vec![WATCH_EVENT.clone(), POLL_EVENT.clone()]
    }
    fn get_startup_parameters(&self) -> Vec<ParameterDefinition> {
        vec![
            ParameterDefinition {
                name: "device_path".into(),
                type_hint: "string".into(),
                description: "Path of the one receiver DEVICES and every report name".into(),
                required: false,
                example: json!("/dev/ttyACM0"),
                default: Some(json!(super::DEFAULT_DEVICE)),
            },
            ParameterDefinition {
                name: "report_interval_secs".into(),
                type_hint: "number".into(),
                description: "Seconds between repeats of the last fix to a watching client (0..=3600; 0 sends it once per watch)".into(),
                required: false,
                example: json!(5),
                default: Some(json!(super::REPORT_INTERVAL.as_secs())),
            },
            ParameterDefinition {
                name: "idle_timeout_secs".into(),
                type_hint: "number".into(),
                description: "Seconds a client may stay silent before its connection is closed, unless it is being sent repeating reports (1..=86400)".into(),
                required: false,
                example: json!(600),
                default: Some(json!(super::IDLE_TIMEOUT.as_secs())),
            },
        ]
    }
    fn metadata(&self) -> crate::protocol::metadata::ProtocolMetadataV2 {
        use crate::protocol::metadata::*;
        ProtocolMetadataV2::builder()
            .state(DevelopmentState::Beta)
            .privilege_requirement(PrivilegeRequirement::None)
            .well_known_port(2947)
            // The watch gpspipe -w sends: VERSION, DEVICES, WATCH and the first TPV and SKY come
            // back, then the half-close at the end of nc's input ends the session.
            .connect_hint(r#"printf '?WATCH={"enable":true,"json":true};\n' | nc {host} {port}"#)
            .implementation("gpsd JSON protocol over Tokio TCP, hand-written: the VERSION banner, ?VERSION, ?DEVICES, ?DEVICE, ?WATCH (enable, json, nmea) and ?POLL, with or without the ; terminator; NMEA 0183 RMC, GGA, GSA, GSV and VTG read into TPV and SKY reports as gpsd derives them")
            .llm_control("The receiver's output as NMEA 0183 sentences, or no fix, when a client starts watching with reports on and on every poll")
            .e2e_testing("tests/server/gpsd: a hand-written client over the wire (every command, reports, NMEA relay, the command bound, fail-closed paths); gpsd-py3 and gpsdclient as real clients")
            .notes("Beta for the surface two independent client libraries exercise in real sessions, in tests that fail when absent: gpsd-py3 (the VERSION banner, WATCH without JSON, DEVICES, POLL with TPV and SKY, twice) and gpsdclient (the VERSION banner, WATCH with JSON, the repeating TPV and SKY stream). The rating does not cover the raw NMEA relay (WATCH nmea), ?DEVICE or ?VERSION, which only the hand-written wire test exercises. One read-only device: ?DEVICE= configuration and the raw, scaled, timing, split24 and pps watch modes are refused or ignored; PPS, TOFF, ATT, GST and RTCM reports are not produced. A watcher is sent the handler's last answer again every report_interval_secs without a new model call; a POLL or a new WATCH asks again. A failed or unusable answer is an ERROR object with a category. Commands are capped at 1024 bytes and an answer at 16 sentences of 82 characters.")
            .max_inbound_bytes(super::MAX_COMMAND_BYTES)
            .history(HistoryMode::Last(SESSION_HISTORY_ENTRIES))
            // Each watch or poll owes its own answer before the next command is read.
            .batching(BatchingMode::Unsupported)
            // The peer gets {"class":"ERROR","message":<WireFailure category>}.
            .answers_on_failure()
            .build()
    }
    fn example_prompt(&self) -> &'static str {
        "gpsd on port 2947 reporting a receiver parked in Munich with a 3D fix"
    }
    fn get_startup_examples(&self) -> crate::llm::actions::StartupExamples {
        let llm = json!({"type":"open_server","base_stack":"gpsd","port":2947,"instruction":"Be a GPS receiver parked in Munich with a 3D fix and eight satellites","startup_params":{"device_path":"/dev/ttyUSB0","report_interval_secs":1}});
        let mut scripted = llm.clone();
        scripted["event_handlers"] = json!([{"event_pattern":"*","handler":{"type":"script","language":"python","code":"import json\nprint(json.dumps({'actions':[{'type':'gpsd_fix','sentences':['$GPRMC,123519.00,A,4807.038,N,01131.000,E,0.0,0.0,141226,,','$GPGGA,123519.00,4807.038,N,01131.000,E,1,08,0.9,545.4,M,46.9,M,,']}]}))"}}]);
        let mut static_example = llm.clone();
        static_example["event_handlers"] = json!([
            {"event_pattern":"gpsd_watch","handler":{"type":"static","actions":[{"type":"gpsd_fix","sentences":EXAMPLE_SENTENCES}]}},
            {"event_pattern":"gpsd_poll","handler":{"type":"static","actions":[{"type":"gpsd_no_fix"}]}}
        ]);
        crate::llm::actions::StartupExamples::new(llm, scripted, static_example)
    }
    fn group_name(&self) -> &'static str {
        "IoT"
    }
}

impl Server for GpsdProtocol {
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
            "gpsd_fix" => {
                fix_from_action(&v)?;
            }
            "gpsd_no_fix" => {}
            _ => bail!("Unknown gpsd server action"),
        }
        Ok(ActionResult::Custom { name, data: v })
    }
}

use super::wire;
use crate::llm::actions::{
    protocol_trait::{ActionResult, Protocol, Server},
    ActionDefinition, Parameter, ParameterDefinition,
};
use crate::protocol::log_template::LogTemplate;
use crate::protocol::{EventType, SpawnContext};
use crate::state::app_state::AppState;
use anyhow::{bail, ensure, Context, Result};
use serde_json::{json, Value};
use std::sync::LazyLock;

#[derive(Default)]
pub struct ChromecastProtocol;
impl ChromecastProtocol {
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
    ActionDefinition {
        name: name.into(),
        description: description.into(),
        parameters,
        example,
        log_template: Some(LogTemplate::new().with_debug(format!("-> Cast {name}"))),
    }
}

/// Seconds a sender may stay silent before its connection is closed, unless
/// `idle_timeout_secs` says otherwise. Senders ping every five to ten seconds.
pub const IDLE_TIMEOUT_SECS: u64 = 60;
pub const MAX_IDLE_TIMEOUT_SECS: u64 = 86400;

fn send_action(asynchronous: bool) -> ActionDefinition {
    let (description, example) = if asynchronous {
        (
            "Send a JSON message to one connection unprompted (with send_to_peer), such as a MEDIA_STATUS broadcast when playback changes. namespace and payload are required; source_id defaults to receiver-0 and destination_id to * (every sender on the connection).",
            json!({"type":"cast_send","namespace":wire::NS_MEDIA,"source_id":"web-1","destination_id":"*","payload":{"type":"MEDIA_STATUS","requestId":0,"status":[{"mediaSessionId":1,"playerState":"PAUSED","currentTime":12.5}]}}),
        )
    } else {
        (
            "Send a JSON message back. By default it answers the sender on the namespace it used, from the id it wrote to; give namespace, source_id or destination_id to send elsewhere. Several cast_send actions are sent in order. The requestId of the request is added to the payload when it has none.",
            json!({"type":"cast_send","payload":{"type":"RECEIVER_STATUS","status":{"volume":{"level":0.5,"muted":false},"applications":[]}}}),
        )
    };
    action(
        "cast_send",
        description,
        vec![
            parameter("payload", "object", "The JSON message, with its type field (RECEIVER_STATUS, MEDIA_STATUS, LAUNCH_ERROR, INVALID_REQUEST, …)", true),
            parameter("namespace", "string", "urn:x-cast:… namespace", asynchronous),
            parameter("source_id", "string", "Sender id of the message (receiver-0, or an application's transportId)", false),
            parameter("destination_id", "string", "Recipient id (the sender's id, or * for every sender)", false),
        ],
        example,
    )
}

fn close_action() -> ActionDefinition {
    action(
        "close_connection",
        "Close this sender's connection",
        vec![],
        json!({"type":"close_connection"}),
    )
}

pub static MESSAGE_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "cast_message",
        "A sender sent a Cast message on the receiver namespace (GET_STATUS, LAUNCH, STOP, SET_VOLUME, GET_APP_AVAILABILITY), the media namespace (LOAD, PLAY, PAUSE, SEEK, STOP, GET_STATUS) or an application's own namespace. Answer with cast_send: a request with a requestId expects one reply carrying it (RECEIVER_STATUS, MEDIA_STATUS, or an error type). Connection, heartbeat and device-auth messages are handled by the server.",
        send_action(false).example.clone(),
    )
    .with_parameters(vec![
        parameter("source_id", "string", "The sender's id (sender-0, a client id)", true),
        parameter("destination_id", "string", "Who it is addressed to (receiver-0 or an application's transportId)", true),
        parameter("namespace", "string", "urn:x-cast:… namespace", true),
        parameter("type", "string", "The payload's type field, when it has one", false),
        parameter("request_id", "number", "The payload's requestId, when it has one", false),
        parameter("payload", "object", "The JSON payload, when it is a JSON object", false),
        parameter("payload_text", "string", "The payload, when it is text but not a JSON object", false),
    ])
    .with_actions(vec![send_action(false), close_action()])
});

/// A checked `cast_send`: namespace, ids and the payload text.
pub struct Outgoing {
    pub namespace: Option<String>,
    pub source_id: Option<String>,
    pub destination_id: Option<String>,
    pub payload: serde_json::Map<String, Value>,
}

fn id_field(v: &Value, name: &str) -> Result<Option<String>> {
    match &v[name] {
        Value::Null => Ok(None),
        Value::String(s) => {
            ensure!(
                !s.is_empty()
                    && s.len() <= wire::MAX_ID
                    && !crate::utils::sanitize::has_controls(s),
                "{name} must be 1..={} bytes without control characters",
                wire::MAX_ID
            );
            Ok(Some(s.clone()))
        }
        _ => bail!("{name} must be a string"),
    }
}

pub fn outgoing(v: &Value) -> Result<Outgoing> {
    let payload = v["payload"]
        .as_object()
        .context("payload must be a JSON object")?
        .clone();
    let namespace = id_field(v, "namespace")?;
    if let Some(ns) = &namespace {
        ensure!(
            ns.starts_with("urn:x-cast:"),
            "namespace must start with urn:x-cast:"
        );
        ensure!(
            ![
                wire::NS_CONNECTION,
                wire::NS_HEARTBEAT,
                wire::NS_DEVICE_AUTH
            ]
            .contains(&ns.as_str()),
            "the connection, heartbeat and deviceauth namespaces are the server's own"
        );
    }
    let out = Outgoing {
        namespace,
        source_id: id_field(v, "source_id")?,
        destination_id: id_field(v, "destination_id")?,
        payload,
    };
    // Whether it fits a message is checked once its ids are known (`wire::frame`).
    Ok(out)
}

impl Protocol for ChromecastProtocol {
    fn protocol_name(&self) -> &'static str {
        "Chromecast"
    }
    fn stack_name(&self) -> &'static str {
        "ETH>IP>TCP>TLS>CASTV2"
    }
    fn description(&self) -> &'static str {
        "Google Cast (CASTV2) receiver: Cast senders such as pychromecast connect over TLS and the handler answers receiver, media and application messages"
    }
    fn keywords(&self) -> Vec<&'static str> {
        vec!["chromecast", "google cast", "castv2", "cast receiver"]
    }
    fn get_async_actions(&self, _: &AppState) -> Vec<ActionDefinition> {
        vec![send_action(true), close_action()]
    }
    fn get_sync_actions(&self) -> Vec<ActionDefinition> {
        vec![send_action(false)]
    }
    fn get_event_types(&self) -> Vec<EventType> {
        vec![MESSAGE_EVENT.clone()]
    }
    fn get_startup_parameters(&self) -> Vec<ParameterDefinition> {
        vec![ParameterDefinition {
            name: "idle_timeout_secs".into(),
            type_hint: "number".into(),
            description: format!(
                "Seconds a sender may send nothing (not even a PING) before its connection is closed (1..={MAX_IDLE_TIMEOUT_SECS})"
            ),
            required: false,
            example: json!(120),
            default: Some(json!(IDLE_TIMEOUT_SECS)),
        }]
    }
    fn metadata(&self) -> crate::protocol::metadata::ProtocolMetadataV2 {
        use crate::protocol::metadata::*;
        ProtocolMetadataV2::builder()
            .state(DevelopmentState::Beta)
            .privilege_requirement(PrivilegeRequirement::None)
            .well_known_port(8009)
            .no_connect_hint("CASTV2 senders are applications and libraries, not commands, and they find receivers by mDNS, which this server does not advertise (Chrome and Android also insist on the device authentication it refuses); drive it from pychromecast with get_chromecast_from_cast_info at this address, as tests/server/chromecast/pychromecast_sender.py does")
            .implementation("Hand-written CASTV2 over tokio-rustls with a self-signed certificate: length-prefixed protobuf CastMessage framing decoded without codegen, virtual connections (CONNECT/CLOSE), heartbeat PING/PONG, device authentication answered with AuthError")
            .llm_control("Every receiver, media and application message: RECEIVER_STATUS and application launches, MEDIA_STATUS for LOAD/PLAY/PAUSE/SEEK, volume, errors")
            .e2e_testing("tests/server/chromecast: raw-TLS wire and bound tests; pychromecast as a real sender; mocked e2e")
            .notes("Receiver only: no mDNS advertisement (senders are given the address), no DIAL/eureka_info HTTP endpoint on 8008, no media playback. Device authentication is refused with AuthError, so senders that insist on it (Chrome, Android) stop there; pychromecast and other open senders do not ask. A message body is at most 64 KiB. The server keeps no receiver state: status comes from the handler.")
            .max_inbound_bytes(wire::MAX_MESSAGE + 4)
            .answers_on_failure()
            .history(HistoryMode::Last(SESSION_HISTORY_ENTRIES))
            // Each request owes its own reply before the sender's next.
            .batching(BatchingMode::Unsupported)
            .build()
    }
    fn example_prompt(&self) -> &'static str {
        "Chromecast receiver on port 8009 called Living Room TV, idle at volume 40%"
    }
    fn get_startup_examples(&self) -> crate::llm::actions::StartupExamples {
        let llm = json!({"type":"open_server","base_stack":"chromecast","port":8009,"instruction":"Be a Chromecast called Living Room TV, idle, volume 0.4. Launch the default media receiver (CC1AD845) when asked and accept LOAD requests"});
        let mut scripted = llm.clone();
        scripted["event_handlers"] = json!([{"event_pattern":"cast_message","handler":{"type":"script","language":"python","code":"import json,sys\ni=json.load(sys.stdin)['event']\nt=i.get('type')\nif t=='GET_STATUS' and i['namespace'].endswith('receiver'): a=[{'type':'cast_send','payload':{'type':'RECEIVER_STATUS','status':{'volume':{'level':0.4,'muted':False},'applications':[]}}}]\nelse: a=[{'type':'cast_send','payload':{'type':'INVALID_REQUEST','reason':'INVALID_COMMAND'}}]\nprint(json.dumps({'actions':a}))"}}]);
        let mut static_example = llm.clone();
        static_example["event_handlers"] = json!([{"event_pattern":"cast_message","handler":{"type":"static","actions":[{"type":"cast_send","payload":{"type":"RECEIVER_STATUS","status":{"volume":{"level":0.4,"muted":false},"applications":[]}}}]}}]);
        crate::llm::actions::StartupExamples::new(llm, scripted, static_example)
    }
    fn group_name(&self) -> &'static str {
        "Application"
    }
}

impl Server for ChromecastProtocol {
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
            "cast_send" => {
                outgoing(&v)?;
            }
            "close_connection" => return Ok(ActionResult::CloseConnection),
            _ => bail!("Unknown Chromecast server action"),
        }
        Ok(ActionResult::Custom { name, data: v })
    }
}

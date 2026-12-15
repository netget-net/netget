use super::http;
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
pub struct IcecastProtocol;
impl IcecastProtocol {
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
        "icecast_reject" | "icecast_reject_source" => {
            LogTemplate::new().with_info(format!("-> Icecast {name} {{status}}"))
        }
        _ => LogTemplate::new().with_info(format!("-> Icecast {name}")),
    };
    ActionDefinition {
        name: name.into(),
        description: description.into(),
        parameters,
        example,
        log_template: Some(log_template),
    }
}

/// The largest stream a handler may supply in one `icecast_stream`.
pub const MAX_STREAM_DATA: usize = 1024 * 1024;
/// The statuses a refusal may carry.
pub const REJECT_STATUSES: [u16; 5] = [401, 403, 404, 409, 503];

fn accept_source_action() -> ActionDefinition {
    action(
        "icecast_accept_source",
        "Let the source stream to this mount. Listeners can then be relayed its audio.",
        vec![parameter(
            "title",
            "string",
            "The stream title listeners first see in ICY metadata, until the source updates it",
            false,
        )],
        json!({"type":"icecast_accept_source","title":"Live from the studio"}),
    )
}

fn reject_action(name: &str, what: &str) -> ActionDefinition {
    action(
        name,
        &format!("Refuse the {what} with an HTTP status"),
        vec![
            parameter(
                "status",
                "number",
                "401, 403, 404, 409 or 503. Default 403",
                false,
            ),
            parameter(
                "reason",
                "string",
                "Short reason phrase sent with the status",
                false,
            ),
        ],
        json!({"type": name, "status": 403, "reason": "Forbidden"}),
    )
}

fn relay_action() -> ActionDefinition {
    action(
        "icecast_relay",
        "Give the listener the mount's live source, as it streams. Only for a mount that is live.",
        vec![],
        json!({"type":"icecast_relay"}),
    )
}

fn stream_action() -> ActionDefinition {
    action(
        "icecast_stream",
        "Serve the listener a stream you supply: these bytes, then the end of the stream. Text in utf8 or any bytes in hex (an MP3 or Ogg page you have).",
        vec![
            parameter("data", "string", "The stream's bytes, in encoding; at most 1 MiB", true),
            parameter("encoding", "string", "utf8 (the default) or hex", false),
            parameter("content_type", "string", "Content-Type, default audio/mpeg", false),
            parameter("name", "string", "icy-name: the station name", false),
            parameter("title", "string", "StreamTitle sent in ICY metadata when the listener asked for it", false),
        ],
        json!({"type":"icecast_stream","data":"ID3 test tone","encoding":"utf8","content_type":"audio/mpeg","name":"NetGet radio","title":"Station ident"}),
    )
}

pub static SOURCE_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "icecast_source",
        "A source client (ffmpeg, ezstream, butt, a libshout program) wants to stream to a mount. Its password has already been checked against source_password when one is set. Accept or refuse.",
        accept_source_action().example.clone(),
    )
    .with_parameters(vec![
        parameter("mount", "string", "The mount point, such as /live.mp3", true),
        parameter("method", "string", "SOURCE (ICE/1.0) or PUT (HTTP/1.1)", true),
        parameter("username", "string", "Basic-auth user name, usually source", false),
        parameter("content_type", "string", "Content-Type of the stream", false),
        parameter("ice", "object", "The ice-* headers: name, description, genre, url, public, bitrate, audio-info", true),
        parameter("user_agent", "string", "The source's User-Agent", false),
    ])
    .with_actions(vec![
        accept_source_action(),
        reject_action("icecast_reject_source", "source"),
    ])
    .decision_only()
});

pub static LISTENER_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "icecast_listener",
        "A listener asked for a mount. Relay the live source when the mount is live, supply a stream of your own, or refuse.",
        relay_action().example.clone(),
    )
    .with_parameters(vec![
        parameter("mount", "string", "The mount asked for", true),
        parameter("live", "boolean", "Whether a source is streaming to this mount now", true),
        parameter("content_type", "string", "The live source's Content-Type, when live", false),
        parameter("title", "string", "The live stream's current title, when live", false),
        parameter("icy_metadata", "boolean", "Whether the listener asked for ICY metadata (Icy-MetaData: 1)", true),
        parameter("user_agent", "string", "The listener's User-Agent", false),
        parameter("listeners", "number", "Listeners already on this mount", true),
    ])
    .with_actions(vec![
        relay_action(),
        stream_action(),
        reject_action("icecast_reject", "listener"),
    ])
});

/// A checked refusal: its status and reason phrase.
pub fn rejection(v: &Value) -> Result<(u16, String)> {
    let status = match &v["status"] {
        Value::Null => 403,
        s => s.as_u64().context("status must be a number")? as u16,
    };
    ensure!(
        REJECT_STATUSES.contains(&status),
        "status must be one of 401, 403, 404, 409, 503"
    );
    let reason = v["reason"].as_str().unwrap_or("Forbidden");
    ensure!(
        reason.len() <= 64 && !crate::utils::sanitize::has_controls(reason),
        "reason must be one short line"
    );
    Ok((status, reason.to_string()))
}

/// One line of text a handler supplies for a header or a title.
pub fn line_text(v: &Value, name: &str, limit: usize) -> Result<Option<String>> {
    match &v[name] {
        Value::Null => Ok(None),
        Value::String(s) => {
            ensure!(
                s.len() <= limit && !crate::utils::sanitize::has_controls(s),
                "{name} must be one line of at most {limit} bytes"
            );
            Ok(Some(s.clone()))
        }
        _ => bail!("{name} must be a string"),
    }
}

/// The bytes of an `icecast_stream`.
pub fn stream_bytes(v: &Value) -> Result<Vec<u8>> {
    let data = v["data"].as_str().context("data must be a string")?;
    http::data_bytes(data, v["encoding"].as_str(), MAX_STREAM_DATA)
}

impl Protocol for IcecastProtocol {
    fn protocol_name(&self) -> &'static str {
        "Icecast"
    }
    fn stack_name(&self) -> &'static str {
        "ETH>IP>TCP>HTTP>Icecast"
    }
    fn description(&self) -> &'static str {
        "Icecast streaming server: sources push audio with SOURCE or PUT, listeners get it relayed with ICY metadata, or get a stream the handler supplies"
    }
    fn keywords(&self) -> Vec<&'static str> {
        vec!["icecast", "shoutcast", "icy", "internet radio"]
    }
    fn get_async_actions(&self, _: &AppState) -> Vec<ActionDefinition> {
        vec![]
    }
    fn get_sync_actions(&self) -> Vec<ActionDefinition> {
        vec![
            accept_source_action(),
            reject_action("icecast_reject_source", "source"),
            relay_action(),
            stream_action(),
            reject_action("icecast_reject", "listener"),
        ]
    }
    fn get_event_types(&self) -> Vec<EventType> {
        vec![SOURCE_EVENT.clone(), LISTENER_EVENT.clone()]
    }
    fn get_startup_parameters(&self) -> Vec<ParameterDefinition> {
        vec![
            ParameterDefinition {
                name: "source_password".into(),
                type_hint: "string".into(),
                description: "Password sources and metadata updates must present (Basic auth, any user name). Unset: every source reaches the handler's decision and metadata updates are refused".into(),
                required: false,
                example: json!("hackme"),
                default: None,
            },
            ParameterDefinition {
                name: "max_listeners".into(),
                type_hint: "number".into(),
                description: "Listeners one mount may have at once (1..=10000); one more is refused with 403".into(),
                required: false,
                example: json!(50),
                default: Some(json!(super::MAX_LISTENERS)),
            },
            ParameterDefinition {
                name: "source_timeout_secs".into(),
                type_hint: "number".into(),
                description: "Seconds a source may send nothing before it is dropped (1..=3600)".into(),
                required: false,
                example: json!(10),
                default: Some(json!(super::SOURCE_TIMEOUT.as_secs())),
            },
        ]
    }
    fn metadata(&self) -> crate::protocol::metadata::ProtocolMetadataV2 {
        use crate::protocol::metadata::*;
        ProtocolMetadataV2::builder()
            .state(DevelopmentState::Beta)
            .privilege_requirement(PrivilegeRequirement::None)
            .well_known_port(8000)
            // Rust builds the status from the live mounts, without asking the handler.
            .connect_hint("curl http://{addr}/status-json.xsl")
            .implementation("Hand-written HTTP/ICE heads over Tokio TCP: SOURCE (ICE/1.0) and PUT (with Expect: 100-continue) ingest with Basic auth, a bounded in-memory relay to listeners with icy-metaint metadata interleaving, /admin/metadata?mode=updinfo title updates and /status-json.xsl")
            .llm_control("Whether a source may stream to a mount and its first title; for each listener: relay the live source, serve a stream the handler supplies (utf8 or hex, up to 1 MiB, with its own title), or refuse with a status")
            .e2e_testing("tests/server/icecast: raw-socket heads, relay, ICY framing and bounds; ffmpeg as source (icecast:// PUT) and as ICY listener, ezstream (libshout) as a second source with metadata updates; mocked e2e")
            .notes("Nothing is stored: a source's bytes go only to the listeners connected at that moment, through a bounded broadcast; a listener that falls behind is cut off. No burst-on-connect, no fallback mounts, no relays from other servers, no admin pages other than metadata, no TLS. Heads are capped at 16 KiB and 64 header lines. A handler failure answers 503 (backend busy) or 500.")
            .max_inbound_bytes(http::MAX_HEAD)
            .history(HistoryMode::Last(SESSION_HISTORY_ENTRIES))
            // Each request is answered before its stream starts.
            .batching(BatchingMode::Unsupported)
            .request_only("Icecast only answers what a source or listener asks for; a server cannot send a peer anything unprompted")
            .build()
    }
    fn example_prompt(&self) -> &'static str {
        "Icecast server on port 8000 that accepts sources with password hackme and relays them to listeners"
    }
    fn get_startup_examples(&self) -> crate::llm::actions::StartupExamples {
        let llm = json!({"type":"open_server","base_stack":"icecast","port":8000,"instruction":"Accept any source on /live; relay it to listeners; refuse other mounts with 404","startup_params":{"source_password":"hackme"}});
        let mut scripted = llm.clone();
        scripted["event_handlers"] = json!([{"event_pattern":"*","handler":{"type":"script","language":"python","code":"import json,sys\ni=json.load(sys.stdin)\nt=i['event_type_id']\ne=i['event']\nif t=='icecast_source': a={'type':'icecast_accept_source','title':'Live'}\nelif e['live']: a={'type':'icecast_relay'}\nelse: a={'type':'icecast_reject','status':404,'reason':'Not Found'}\nprint(json.dumps({'actions':[a]}))"}}]);
        let mut static_example = llm.clone();
        static_example["event_handlers"] = json!([
            {"event_pattern":"icecast_source","handler":{"type":"static","actions":[{"type":"icecast_accept_source"}]}},
            {"event_pattern":"icecast_listener","handler":{"type":"static","actions":[{"type":"icecast_relay"}]}}
        ]);
        crate::llm::actions::StartupExamples::new(llm, scripted, static_example)
    }
    fn group_name(&self) -> &'static str {
        "Application"
    }
}

impl Server for IcecastProtocol {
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
            "icecast_accept_source" => {
                line_text(&v, "title", 256)?;
            }
            "icecast_reject_source" | "icecast_reject" => {
                rejection(&v)?;
            }
            "icecast_relay" => {}
            "icecast_stream" => {
                stream_bytes(&v)?;
                line_text(&v, "content_type", 128)?;
                line_text(&v, "name", 256)?;
                line_text(&v, "title", 256)?;
            }
            _ => bail!("Unknown Icecast server action"),
        }
        Ok(ActionResult::Custom { name, data: v })
    }
}

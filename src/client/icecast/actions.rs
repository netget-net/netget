use crate::llm::actions::{
    client_trait::{Client, ClientActionResult},
    protocol_trait::Protocol,
    ActionDefinition, ParameterDefinition,
};
use crate::protocol::{ConnectContext, EventType};
use crate::server::icecast::{
    actions::{action, line_text, parameter, MAX_STREAM_DATA},
    http,
};
use crate::state::app_state::AppState;
use anyhow::{bail, ensure, Context, Result};
use serde_json::{json, Value};
use std::sync::LazyLock;

#[derive(Default)]
pub struct IcecastClientProtocol;
impl IcecastClientProtocol {
    pub fn new() -> Self {
        Self
    }
}

/// The most a listen may read.
pub const MAX_LISTEN_BYTES: u64 = 16 * 1024 * 1024;
/// The longest a source may keep streaming.
pub const MAX_LOOP_SECS: u64 = 600;

fn source_action() -> ActionDefinition {
    action(
        "icecast_source",
        "Stream to a mount as a source (PUT with the source_password startup parameter). The data is sent once, or repeated at the pace it was given until loop_secs pass. Runs in the background: icecast_source_started reports whether the server accepted it, icecast_source_ended when it stops.",
        vec![
            parameter("mount", "string", "Mount point, such as /live.mp3", true),
            parameter(
                "data",
                "string",
                "The stream's bytes in encoding (an MP3 or Ogg you have); at most 1 MiB",
                true,
            ),
            parameter(
                "encoding",
                "string",
                "hex (for audio) or utf8. Default utf8",
                false,
            ),
            parameter(
                "content_type",
                "string",
                "Content-Type, default audio/mpeg",
                false,
            ),
            parameter("name", "string", "ice-name: the stream's name", false),
            parameter("genre", "string", "ice-genre: the stream's genre", false),
            parameter(
                "description",
                "string",
                "ice-description: a line about the stream",
                false,
            ),
            parameter(
                "loop_secs",
                "number",
                "Keep streaming the data in a loop for this many seconds (0..=600). Default 0: send once",
                false,
            ),
            parameter(
                "bytes_per_sec",
                "number",
                "Pace of the stream (1000..=1000000). Default 16000 (128 kbit/s)",
                false,
            ),
        ],
        json!({"type":"icecast_source","mount":"/live.mp3","data":"fffb9064","encoding":"hex","name":"NetGet Radio","loop_secs":30}),
    )
}

fn listen_action() -> ActionDefinition {
    action(
        "icecast_listen",
        "Listen to a mount: GET it (asking for ICY metadata), read up to max_bytes or max_secs, and report the headers, the titles seen and how much audio arrived as icecast_listened.",
        vec![
            parameter("mount", "string", "Mount point, such as /live.mp3", true),
            parameter(
                "icy_metadata",
                "boolean",
                "Ask for ICY metadata (Icy-MetaData: 1). Default true",
                false,
            ),
            parameter(
                "max_bytes",
                "number",
                "Stop after this many audio bytes (1..=16777216). Default 65536",
                false,
            ),
            parameter(
                "max_secs",
                "number",
                "Stop after this many seconds (1..=600). Default 10",
                false,
            ),
        ],
        json!({"type":"icecast_listen","mount":"/live.mp3","max_bytes":40000}),
    )
}

fn metadata_action() -> ActionDefinition {
    action(
        "icecast_update_metadata",
        "Set a live mount's title (GET /admin/metadata?mode=updinfo) with the source_password startup parameter. The answer arrives as icecast_admin_answered.",
        vec![
            parameter("mount", "string", "Mount point, such as /live.mp3", true),
            parameter(
                "song",
                "string",
                "The new StreamTitle, such as Artist - Title",
                true,
            ),
        ],
        json!({"type":"icecast_update_metadata","mount":"/live.mp3","song":"Artist - Title"}),
    )
}

fn status_action() -> ActionDefinition {
    action(
        "icecast_status",
        "Read the server's /status-json.xsl: its mounts, titles and listener counts, as icecast_status_read.",
        vec![],
        json!({"type":"icecast_status"}),
    )
}

fn disconnect_action() -> ActionDefinition {
    action(
        "disconnect",
        "Stop every running source and end the client",
        vec![],
        json!({"type":"disconnect"}),
    )
}

fn actions() -> Vec<ActionDefinition> {
    vec![
        source_action(),
        listen_action(),
        metadata_action(),
        status_action(),
        disconnect_action(),
    ]
}

fn event(
    id: &str,
    description: &str,
    parameters: Vec<crate::llm::actions::Parameter>,
) -> EventType {
    EventType::new(id, description, status_action().example.clone())
        .with_parameters(parameters)
        .with_actions(actions())
}

pub static CONNECTED_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    event(
        "icecast_connected",
        "The Icecast server accepts connections. Stream, listen, set a title or read its status.",
        vec![parameter(
            "remote_addr",
            "string",
            "The Icecast server's address (host:port)",
            true,
        )],
    )
});

pub static SOURCE_STARTED_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    event(
        "icecast_source_started",
        "The server answered a source: accepted (200) and streaming, or refused with its status.",
        vec![
            parameter("mount", "string", "Mount point, such as /live.mp3", true),
            parameter("status", "number", "HTTP status of the answer", true),
            parameter("reason", "string", "Its reason phrase", true),
        ],
    )
});

pub static SOURCE_ENDED_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    event(
        "icecast_source_ended",
        "A source that was streaming stopped: its time ran out, its data was sent, or the server closed it.",
        vec![
            parameter("mount", "string", "Mount point, such as /live.mp3", true),
            parameter("bytes_sent", "number", "Stream bytes sent", true),
            parameter(
                "ended",
                "string",
                "done or the reason it stopped early",
                true,
            ),
        ],
    )
});

pub static LISTENED_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    event(
        "icecast_listened",
        "A listen finished: the response, the icy-* headers, the titles seen in ICY metadata and how much audio arrived.",
        vec![
            parameter("mount", "string", "Mount point, such as /live.mp3", true),
            parameter("status", "number", "HTTP status code of the answer", true),
            parameter("reason", "string", "Its reason phrase", true),
            parameter(
                "content_type",
                "string",
                "Content-Type of the stream, such as audio/mpeg",
                false,
            ),
            parameter("icy", "object", "The icy-* headers by name", true),
            parameter(
                "titles",
                "array",
                "StreamTitle values in the order they arrived",
                true,
            ),
            parameter(
                "audio_bytes",
                "number",
                "Audio bytes read (metadata excluded)",
                true,
            ),
            parameter(
                "first_bytes_hex",
                "string",
                "The first 16 audio bytes, hex",
                true,
            ),
        ],
    )
});

pub static ADMIN_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    event(
        "icecast_admin_answered",
        "The server answered a metadata update.",
        vec![
            parameter("mount", "string", "Mount point, such as /live.mp3", true),
            parameter("status", "number", "HTTP status code of the answer", true),
            parameter("reason", "string", "Its reason phrase", true),
            parameter(
                "message",
                "string",
                "The <message> of the server's XML answer, if any",
                false,
            ),
        ],
    )
});

pub static STATUS_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    event(
        "icecast_status_read",
        "The server's status page.",
        vec![
            parameter("status", "number", "HTTP status code of the answer", true),
            parameter(
                "icestats",
                "object",
                "The icestats object, when the page was JSON",
                false,
            ),
        ],
    )
});

/// A checked source request.
pub struct SourceRequest {
    pub mount: String,
    pub data: Vec<u8>,
    pub content_type: String,
    pub ice: Vec<(&'static str, String)>,
    pub loop_secs: u64,
    pub bytes_per_sec: u64,
}

fn mount(v: &Value) -> Result<String> {
    let mount = v["mount"].as_str().context("mount must be a string")?;
    http::check_mount(mount)?;
    Ok(mount.to_string())
}

fn number(
    v: &Value,
    name: &str,
    default: u64,
    range: std::ops::RangeInclusive<u64>,
) -> Result<u64> {
    let n = match &v[name] {
        Value::Null => default,
        n => n
            .as_u64()
            .with_context(|| format!("{name} must be a number"))?,
    };
    ensure!(
        range.contains(&n),
        "{name} must be between {} and {}",
        range.start(),
        range.end()
    );
    Ok(n)
}

pub fn source_request(v: &Value) -> Result<SourceRequest> {
    let data = v["data"].as_str().context("data must be a string")?;
    let data = http::data_bytes(data, v["encoding"].as_str(), MAX_STREAM_DATA)?;
    ensure!(!data.is_empty(), "data is empty");
    let mut ice = Vec::new();
    for (key, header) in [
        ("name", "ice-name"),
        ("genre", "ice-genre"),
        ("description", "ice-description"),
    ] {
        if let Some(value) = line_text(v, key, 256)? {
            ice.push((header, value));
        }
    }
    Ok(SourceRequest {
        mount: mount(v)?,
        data,
        content_type: line_text(v, "content_type", 128)?.unwrap_or_else(|| "audio/mpeg".into()),
        ice,
        loop_secs: number(v, "loop_secs", 0, 0..=MAX_LOOP_SECS)?,
        bytes_per_sec: number(v, "bytes_per_sec", 16000, 1000..=1_000_000)?,
    })
}

/// A checked listen: mount, ICY wanted, byte and time limits.
pub fn listen_request(v: &Value) -> Result<(String, bool, u64, u64)> {
    let icy = match &v["icy_metadata"] {
        Value::Null => true,
        b => b.as_bool().context("icy_metadata must be a boolean")?,
    };
    Ok((
        mount(v)?,
        icy,
        number(v, "max_bytes", 65536, 1..=MAX_LISTEN_BYTES)?,
        number(v, "max_secs", 10, 1..=600)?,
    ))
}

pub fn metadata_request(v: &Value) -> Result<(String, String)> {
    let song = line_text(v, "song", 256)?.context("song is required")?;
    Ok((mount(v)?, song))
}

impl Protocol for IcecastClientProtocol {
    fn protocol_name(&self) -> &'static str {
        "Icecast"
    }
    fn stack_name(&self) -> &'static str {
        "ETH>IP>TCP>HTTP>Icecast"
    }
    fn keywords(&self) -> Vec<&'static str> {
        vec!["icecast", "shoutcast", "icy", "internet radio"]
    }
    fn description(&self) -> &'static str {
        "Icecast client: streams to a mount as a source, listens with ICY metadata, sets titles and reads server status"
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
            SOURCE_STARTED_EVENT.clone(),
            SOURCE_ENDED_EVENT.clone(),
            LISTENED_EVENT.clone(),
            ADMIN_EVENT.clone(),
            STATUS_EVENT.clone(),
        ]
    }
    fn get_startup_parameters(&self) -> Vec<ParameterDefinition> {
        vec![ParameterDefinition {
            name: "source_password".into(),
            type_hint: "string".into(),
            description: "Password for sources and metadata updates, sent as Basic auth with the user name source. Never shown in an event or a log".into(),
            required: false,
            example: json!("hackme"),
            default: None,
        }]
    }
    fn metadata(&self) -> crate::protocol::metadata::ProtocolMetadataV2 {
        use crate::protocol::metadata::*;
        ProtocolMetadataV2::builder()
            .state(DevelopmentState::Beta)
            .privilege_requirement(PrivilegeRequirement::None)
            .well_known_port(8000)
            .implementation("Tokio TCP, one connection per action, with the HTTP/ICY code shared with the server: PUT sources with Expect: 100-continue run as background tasks, ICY-aware listening, /admin/metadata updates and /status-json.xsl")
            .llm_control("What to stream where (data in hex or utf8, looped for a time), what to listen to and for how long, titles, and status reads; each result is an event answered by the next action")
            .e2e_testing("tests/client/icecast: a hand-written server for heads, ICY parsing and bounds; the real Icecast 2.4 as the server, its state read back from its status page and the stream decoded by ffprobe; mocked e2e")
            .notes("At most four sources at once. A source sends the data the handler supplies (at most 1 MiB), paced at bytes_per_sec, once or looped for loop_secs. A listen reads at most 16 MiB or 600 s and reports titles and byte counts, never the audio itself beyond its first 16 bytes. Response heads are capped at 16 KiB.")
            .max_inbound_bytes(http::MAX_HEAD)
            .history(HistoryMode::Last(SESSION_HISTORY_ENTRIES))
            .batching(BatchingMode::Unsupported)
            .build()
    }
    fn example_prompt(&self) -> &'static str {
        "Connect to Icecast at localhost:8000 with password hackme and report what /live.mp3 is playing"
    }
    fn get_startup_examples(&self) -> crate::llm::actions::StartupExamples {
        let llm = json!({"type":"open_client","protocol":"icecast","remote_addr":"127.0.0.1:8000","instruction":"Read the status, then listen to the first mount for a few seconds","startup_params":{"source_password":"hackme"}});
        let mut static_example = llm.clone();
        static_example["event_handlers"] = json!([{"event_pattern":"icecast_connected","handler":{"type":"static","actions":[{"type":"icecast_status"}]}},{"event_pattern":"*","handler":{"type":"static","actions":[]}}]);
        let mut scripted = static_example.clone();
        scripted["event_handlers"][0]["handler"] = json!({"type":"script","language":"python","code":"respond([{'type':'icecast_listen','mount':'/live.mp3','max_secs':5}])"});
        crate::llm::actions::StartupExamples::new(llm, scripted, static_example)
    }
    fn group_name(&self) -> &'static str {
        "Application"
    }
}

impl Client for IcecastClientProtocol {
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
            "icecast_source" => {
                source_request(&v)?;
            }
            "icecast_listen" => {
                listen_request(&v)?;
            }
            "icecast_update_metadata" => {
                metadata_request(&v)?;
            }
            "icecast_status" => {}
            "disconnect" => return Ok(ClientActionResult::Disconnect),
            _ => bail!("Unknown Icecast client action"),
        }
        Ok(ClientActionResult::Custom { name, data: v })
    }
}

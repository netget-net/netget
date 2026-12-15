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
pub struct MpdProtocol;
impl MpdProtocol {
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
        "mpd_error" => LogTemplate::new().with_info("-> MPD ACK {code} {preview(message,60)}"),
        "mpd_response" => LogTemplate::new().with_debug("-> MPD response"),
        _ => LogTemplate::new().with_debug(format!("-> MPD {name}")),
    };
    ActionDefinition {
        name: name.into(),
        description: description.into(),
        parameters,
        example,
        log_template: Some(log_template),
    }
}

/// The subsystems `idle` may report (MPD's `IdleFlags`).
pub const SUBSYSTEMS: [&str; 15] = [
    "database",
    "update",
    "stored_playlist",
    "playlist",
    "player",
    "mixer",
    "output",
    "options",
    "partition",
    "sticker",
    "subscription",
    "message",
    "neighbor",
    "mount",
    "storage",
];

fn response_action() -> ActionDefinition {
    action(
        "mpd_response",
        "Answer the command successfully. fields are the response's key: value lines in order (a key may repeat, as in a playlist listing); leave them out for a command that only says OK. A command that returns a picture or other bytes (albumart, readpicture) also gives binary.",
        vec![
            parameter("fields", "array", "Lines as objects {\"key\":\"file\",\"value\":\"music/a.flac\"}, in order. Keys are letters, digits, '_' and '-'; values are one line of text", false),
            parameter("binary", "string", "Bytes of a binary response, in binary_encoding. The total size is announced as given in fields (size) by the handler", false),
            parameter("binary_encoding", "string", "hex (the default) or utf8", false),
        ],
        json!({"type":"mpd_response","fields":[{"key":"volume","value":"80"},{"key":"state","value":"play"}]}),
    )
}

fn error_action() -> ActionDefinition {
    action(
        "mpd_error",
        "Refuse the command with an MPD ACK error, for example no_exist for a song that is not there or password for a wrong password.",
        vec![
            parameter("code", "string", "One of not_list, arg, password, permission, unknown, no_exist, playlist_max, system, playlist_load, update_already, player_sync, exist (or its number). Default unknown", false),
            parameter("message", "string", "One line explaining the refusal", true),
        ],
        json!({"type":"mpd_error","code":"no_exist","message":"No such song"}),
    )
}

fn idle_changed_action() -> ActionDefinition {
    action(
        "mpd_idle_changed",
        "Tell a connection that is waiting in idle which subsystems changed. Sent to one connection with send_to_peer; refused when it is not idling.",
        vec![parameter(
            "subsystems",
            "array",
            "Names of changed subsystems: database, update, stored_playlist, playlist, player, mixer, output, options, partition, sticker, subscription, message, neighbor, mount, storage",
            true,
        )],
        json!({"type":"mpd_idle_changed","subsystems":["player","mixer"]}),
    )
}

fn close_action() -> ActionDefinition {
    action(
        "close_connection",
        "Close this client's connection",
        vec![],
        json!({"type":"close_connection"}),
    )
}

pub static COMMAND_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "mpd_command",
        "A client sent an MPD command (status, currentsong, play, add, playlistinfo, password and so on). Answer with its response fields or an ACK error. ping, close, idle, noidle and command lists are handled by the server; each command inside a list is its own event.",
        response_action().example.clone(),
    )
    .with_parameters(vec![
        parameter("command", "string", "The command word, lower case", true),
        parameter("args", "array", "Its arguments, unquoted", true),
        parameter("list_index", "number", "Position inside a command list, 0 outside one", true),
    ])
    .with_actions(vec![response_action(), error_action()])
});

/// The fields of an `mpd_response`, checked: each a `{key, value}` object of one line.
pub fn response_fields(v: &Value) -> Result<Vec<(String, String)>> {
    let Some(fields) = v.get("fields").filter(|f| !f.is_null()) else {
        return Ok(Vec::new());
    };
    let fields = fields.as_array().context("fields must be an array")?;
    ensure!(
        fields.len() <= wire::MAX_FIELDS,
        "at most {} fields",
        wire::MAX_FIELDS
    );
    let mut out = Vec::with_capacity(fields.len());
    for field in fields {
        let key = field["key"]
            .as_str()
            .context("each field has a string key")?;
        ensure!(
            !key.is_empty()
                && key.len() <= 64
                && key
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'),
            "field key {key:?} must be letters, digits, '_' or '-'"
        );
        ensure!(key != "binary", "binary data goes in the binary parameter");
        let value = match &field["value"] {
            Value::String(s) => s.clone(),
            Value::Number(n) => n.to_string(),
            Value::Bool(b) => b.to_string(),
            _ => bail!("field {key} needs a string or number value"),
        };
        ensure!(
            !crate::utils::sanitize::has_controls(&value),
            "field {key} value must be one line without control characters"
        );
        out.push((key.to_string(), value));
    }
    Ok(out)
}

/// The bytes of an `mpd_response`'s `binary`, if any.
pub fn response_binary(v: &Value) -> Result<Option<Vec<u8>>> {
    let Some(data) = v.get("binary").filter(|b| !b.is_null()) else {
        return Ok(None);
    };
    let data = data.as_str().context("binary must be a string")?;
    let bytes = match v["binary_encoding"].as_str().unwrap_or("hex") {
        "hex" => hex::decode(data).ok().context("binary is not hex")?,
        "utf8" => data.as_bytes().to_vec(),
        other => bail!("binary_encoding must be hex or utf8, not {other}"),
    };
    ensure!(
        bytes.len() <= wire::MAX_BINARY,
        "binary exceeds {} bytes",
        wire::MAX_BINARY
    );
    Ok(Some(bytes))
}

/// The one-line message of an `mpd_error`.
pub fn error_message(v: &Value) -> Result<String> {
    let message = v["message"].as_str().context("message must be a string")?;
    ensure!(
        message.len() <= 256 && !crate::utils::sanitize::has_controls(message),
        "message must be one line of at most 256 bytes"
    );
    Ok(message.to_string())
}

/// The subsystems an `mpd_idle_changed` names.
pub fn subsystems(v: &Value) -> Result<Vec<String>> {
    let list = v["subsystems"]
        .as_array()
        .context("subsystems must be an array")?;
    ensure!(!list.is_empty(), "name at least one subsystem");
    let mut out = Vec::new();
    for s in list {
        let s = s.as_str().context("a subsystem is a string")?;
        ensure!(SUBSYSTEMS.contains(&s), "unknown subsystem {s}");
        if !out.iter().any(|o| o == s) {
            out.push(s.to_string());
        }
    }
    Ok(out)
}

impl Protocol for MpdProtocol {
    fn protocol_name(&self) -> &'static str {
        "MPD"
    }
    fn stack_name(&self) -> &'static str {
        "ETH>IP>TCP>MPD"
    }
    fn description(&self) -> &'static str {
        "Music Player Daemon protocol server: mpc, ncmpcpp and other MPD clients control a player whose library, queue and status the handler supplies"
    }
    fn keywords(&self) -> Vec<&'static str> {
        vec!["mpd", "music player daemon", "mpc"]
    }
    fn get_async_actions(&self, _: &AppState) -> Vec<ActionDefinition> {
        vec![idle_changed_action(), close_action()]
    }
    fn get_sync_actions(&self) -> Vec<ActionDefinition> {
        vec![response_action(), error_action()]
    }
    fn get_event_types(&self) -> Vec<EventType> {
        vec![COMMAND_EVENT.clone()]
    }
    fn get_startup_parameters(&self) -> Vec<ParameterDefinition> {
        vec![
            ParameterDefinition {
                name: "version".into(),
                type_hint: "string".into(),
                description: "Protocol version announced in the greeting (OK MPD <version>)"
                    .into(),
                required: false,
                example: json!("0.23.5"),
                default: Some(json!(wire::DEFAULT_VERSION)),
            },
            ParameterDefinition {
                name: "idle_timeout_secs".into(),
                type_hint: "number".into(),
                description: "Seconds a client may stay silent outside idle before its connection is closed (1..=86400)".into(),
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
            .well_known_port(6600)
            // mpc with no command prints the player's status.
            .connect_hint("mpc --host {host} --port {port}")
            .implementation("Hand-written MPD line protocol over Tokio TCP: the OK MPD greeting, MPD's tokenizer (bare and quoted arguments with escapes), command_list_begin/command_list_ok_begin/command_list_end with list_OK and ACK [code@index], ping, close, idle/noidle with changes pushed per connection, binary responses")
            .llm_control("Every other command's response fields or ACK error: status, currentsong, the queue, the library, playback control, password, outputs, stickers")
            .e2e_testing("tests/server/mpd: raw-socket wire and bound tests; mpc (libmpdclient) and python-mpd2 as independent clients; mocked e2e")
            .notes("The server keeps no player state: every response comes from the handler, so what status says after play is whatever the handler says. Lines are capped at 4096 bytes, arguments at 64, command lists at 256 commands, a binary response at 1 MiB. idle waits without a deadline (as MPD does) until noidle or an mpd_idle_changed sent to that connection. A handler failure answers ACK [52@index] (system).")
            .max_inbound_bytes(wire::MAX_LINE)
            .answers_on_failure()
            .history(HistoryMode::Last(SESSION_HISTORY_ENTRIES))
            // Each command owes its own reply, in order, before the next.
            .batching(BatchingMode::Unsupported)
            .build()
    }
    fn example_prompt(&self) -> &'static str {
        "MPD server on port 6600 playing a jazz queue of three songs"
    }
    fn get_startup_examples(&self) -> crate::llm::actions::StartupExamples {
        let llm = json!({"type":"open_server","base_stack":"mpd","port":6600,"instruction":"Be an MPD player paused on track 2 of a three-song jazz queue at volume 60"});
        let mut scripted = llm.clone();
        scripted["event_handlers"] = json!([{"event_pattern":"mpd_command","handler":{"type":"script","language":"python","code":"import json,sys\ni=json.load(sys.stdin)\nc=i['event']['command']\nif c=='status': a={'type':'mpd_response','fields':[{'key':'volume','value':'60'},{'key':'state','value':'pause'}]}\nelif c=='currentsong': a={'type':'mpd_response','fields':[{'key':'file','value':'jazz/so_what.flac'},{'key':'Title','value':'So What'}]}\nelse: a={'type':'mpd_response'}\nprint(json.dumps({'actions':[a]}))"}}]);
        let mut static_example = llm.clone();
        static_example["event_handlers"] = json!([{"event_pattern":"mpd_command","handler":{"type":"static","actions":[{"type":"mpd_response","fields":[{"key":"state","value":"stop"}]}]}}]);
        crate::llm::actions::StartupExamples::new(llm, scripted, static_example)
    }
    fn group_name(&self) -> &'static str {
        "Application"
    }
}

impl Server for MpdProtocol {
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
            "mpd_response" => {
                response_fields(&v)?;
                response_binary(&v)?;
            }
            "mpd_error" => {
                wire::ack_code(&v["code"])?;
                error_message(&v)?;
            }
            "mpd_idle_changed" => {
                subsystems(&v)?;
            }
            "close_connection" => return Ok(ActionResult::CloseConnection),
            _ => bail!("Unknown MPD server action"),
        }
        Ok(ActionResult::Custom { name, data: v })
    }
}

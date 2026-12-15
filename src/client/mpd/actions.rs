use crate::llm::actions::{
    client_trait::{Client, ClientActionResult},
    protocol_trait::Protocol,
    ActionDefinition, ParameterDefinition,
};
use crate::protocol::{ConnectContext, EventType};
use crate::server::mpd::{
    actions::{action, parameter},
    wire::{self, Request},
};
use crate::state::app_state::AppState;
use anyhow::{bail, Context, Result};
use serde_json::{json, Value};
use std::sync::LazyLock;

#[derive(Default)]
pub struct MpdClientProtocol;
impl MpdClientProtocol {
    pub fn new() -> Self {
        Self
    }
}

fn command_action() -> ActionDefinition {
    action(
        "mpd_command",
        "Send one MPD command and wait for its response, which arrives as mpd_response. Commands run one at a time. idle waits until the server reports a change; while it waits only noidle is accepted.",
        vec![
            parameter(
                "command",
                "string",
                "The command word: status, currentsong, play, pause, add, playlistinfo, find, setvol, random, idle, noidle, password and so on",
                true,
            ),
            parameter(
                "argv",
                "array",
                "Its arguments as strings, unquoted (the client quotes them)",
                false,
            ),
        ],
        json!({"type":"mpd_command","command":"status"}),
    )
}

fn disconnect_action() -> ActionDefinition {
    action(
        "disconnect",
        "Send close and end the connection",
        vec![],
        json!({"type":"disconnect"}),
    )
}

fn actions() -> Vec<ActionDefinition> {
    vec![command_action(), disconnect_action()]
}

pub static CONNECTED_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "mpd_connected",
        "Connected to an MPD server, which greeted with its protocol version. Send a command.",
        command_action().example.clone(),
    )
    .with_parameters(vec![
        parameter(
            "remote_addr",
            "string",
            "The MPD server's address (host:port)",
            true,
        ),
        parameter(
            "version",
            "string",
            "Protocol version from the greeting",
            true,
        ),
        parameter(
            "authenticated",
            "boolean",
            "Whether the password startup parameter was sent and accepted",
            true,
        ),
    ])
    .with_actions(actions())
});

pub static RESPONSE_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "mpd_response",
        "The server answered a command: its key/value fields in order, or the ACK error that refused it.",
        disconnect_action().example.clone(),
    )
    .with_parameters(vec![
        parameter("command", "string", "The command sent", true),
        parameter("argv", "array", "The arguments it was sent with (a password shows as <redacted>)", true),
        parameter("fields", "array", "Response lines as {key, value} objects, in order", true),
        parameter("binary_hex", "string", "Bytes of a binary response (albumart, readpicture), hex encoded", false),
        parameter("error", "object", "The ACK: code, code_name, list_index, command, message", false),
    ])
    .with_actions(actions())
});

/// The request an `mpd_command` action names.
pub fn request(v: &Value) -> Result<Request> {
    let command = v["command"]
        .as_str()
        .context("command must be a string")?
        .to_ascii_lowercase();
    let args = match &v["argv"] {
        Value::Null => Vec::new(),
        Value::Array(list) => list
            .iter()
            .map(|a| match a {
                Value::String(s) => Ok(s.clone()),
                Value::Number(n) => Ok(n.to_string()),
                Value::Bool(b) => Ok(if *b { "1" } else { "0" }.to_string()),
                _ => bail!("each argument is a string or number"),
            })
            .collect::<Result<_>>()?,
        _ => bail!("argv must be an array"),
    };
    let request = Request { command, args };
    // The command list and close words are the client's own business.
    anyhow::ensure!(
        !request.command.starts_with("command_list") && request.command != "close",
        "{} is managed by the client; use disconnect to close",
        request.command
    );
    wire::encode_request(&request)?;
    Ok(request)
}

impl Protocol for MpdClientProtocol {
    fn protocol_name(&self) -> &'static str {
        "MPD"
    }
    fn stack_name(&self) -> &'static str {
        "ETH>IP>TCP>MPD"
    }
    fn keywords(&self) -> Vec<&'static str> {
        vec!["mpd", "music player daemon", "mpc"]
    }
    fn description(&self) -> &'static str {
        "Music Player Daemon client: queries and controls an MPD server one command at a time"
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
        vec![ParameterDefinition {
            name: "password".into(),
            type_hint: "string".into(),
            description: "Password sent with the password command right after the greeting, before any handler runs. Never shown in an event or a log; a refusal fails the connection".into(),
            required: false,
            example: json!("hunter2"),
            default: None,
        }]
    }
    fn metadata(&self) -> crate::protocol::metadata::ProtocolMetadataV2 {
        use crate::protocol::metadata::*;
        ProtocolMetadataV2::builder()
            .state(DevelopmentState::Beta)
            .privilege_requirement(PrivilegeRequirement::None)
            .well_known_port(6600)
            .implementation("Tokio TCP with the MPD line grammar shared with the server: greeting check, quoted arguments, key/value and binary responses, ACK parsing, idle/noidle")
            .llm_control("Every command and its arguments; each response raises mpd_response and the handler chooses the next command")
            .e2e_testing("tests/client/mpd: a hand-written wire fixture for framing and bounds; the real Music Player Daemon 0.25 (mpd) as the server, its state read back with mpc; mocked e2e")
            .notes("One command at a time; command lists are not offered. Response lines are capped at 64 KiB, a response at 4 MiB and 65536 fields, binary data at 1 MiB. A command that gets no reply within 30 s ends the connection, except idle, which waits until the server reports a change or noidle is sent.")
            .max_inbound_bytes(crate::server::mpd::wire::MAX_RESPONSE_BYTES)
            .history(HistoryMode::Last(SESSION_HISTORY_ENTRIES))
            .batching(BatchingMode::Unsupported)
            .build()
    }
    fn example_prompt(&self) -> &'static str {
        "Connect to MPD at localhost:6600 and turn random mode on"
    }
    fn get_startup_examples(&self) -> crate::llm::actions::StartupExamples {
        let llm = json!({"type":"open_client","protocol":"mpd","remote_addr":"127.0.0.1:6600","instruction":"Read the status, then turn random mode on"});
        let mut static_example = llm.clone();
        static_example["event_handlers"] = json!([{"event_pattern":"mpd_connected","handler":{"type":"static","actions":[{"type":"mpd_command","command":"status"}]}},{"event_pattern":"mpd_response","handler":{"type":"static","actions":[]}}]);
        let mut scripted = static_example.clone();
        scripted["event_handlers"][0]["handler"] = json!({"type":"script","language":"python","code":"respond([{'type':'mpd_command','command':'random','argv':['1']}])"});
        crate::llm::actions::StartupExamples::new(llm, scripted, static_example)
    }
    fn group_name(&self) -> &'static str {
        "Application"
    }
}

impl Client for MpdClientProtocol {
    fn connect(
        &self,
        ctx: ConnectContext,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<std::net::SocketAddr>> + Send>>
    {
        Box::pin(super::connect(ctx))
    }
    fn execute_action(&self, v: Value) -> Result<ClientActionResult> {
        match v["type"].as_str() {
            Some("mpd_command") => Ok(ClientActionResult::Custom {
                name: "mpd_command".into(),
                data: json!(request(&v)?),
            }),
            Some("disconnect") => Ok(ClientActionResult::Disconnect),
            _ => bail!("Unknown MPD client action"),
        }
    }
}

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
pub struct MumbleProtocol;
impl MumbleProtocol {
    pub fn new() -> Self {
        Self
    }
}

fn parameter(name: &str, kind: &str, description: &str, required: bool) -> Parameter {
    Parameter {
        name: name.into(),
        type_hint: kind.into(),
        description: description.into(),
        required,
    }
}

fn action(
    name: &str,
    description: &str,
    parameters: Vec<Parameter>,
    example: Value,
) -> ActionDefinition {
    let log_template = match name {
        "mumble_accept" => LogTemplate::new().with_info("-> Mumble accept"),
        "mumble_reject" => LogTemplate::new().with_info("-> Mumble reject {reason}"),
        "mumble_send_text" => {
            LogTemplate::new().with_info("-> Mumble text to {to}: {preview(text,80)}")
        }
        _ => LogTemplate::new().with_info(format!("-> Mumble {name}")),
    };
    ActionDefinition {
        name: name.into(),
        description: description.into(),
        parameters,
        example,
        log_template: Some(log_template),
    }
}

/// The reasons a handler may refuse a login, as Mumble's own reject types.
pub const REJECT_REASONS: [(&str, i32); 6] = [
    ("none", super::proto::reject::NONE),
    ("invalid_username", super::proto::reject::INVALID_USERNAME),
    ("wrong_password", super::proto::reject::WRONG_USER_PW),
    (
        "wrong_server_password",
        super::proto::reject::WRONG_SERVER_PW,
    ),
    ("username_in_use", super::proto::reject::USERNAME_IN_USE),
    ("server_full", super::proto::reject::SERVER_FULL),
];

fn accept_action() -> ActionDefinition {
    action(
        "mumble_accept",
        "Let the user in: NetGet sends the channel tree, the user's own state and ServerSync, which completes the client's login.",
        vec![parameter(
            "welcome_text",
            "string",
            "Text the client shows on joining (plain text, one paragraph). Default: the welcome_text startup parameter",
            false,
        )],
        json!({"type":"mumble_accept","welcome_text":"Welcome to the team server"}),
    )
}

fn reject_action() -> ActionDefinition {
    action(
        "mumble_reject",
        "Refuse the login with a Reject message; the client shows the reason and disconnects.",
        vec![
            parameter("reason", "string", "Why, as the client will show it to the user", true),
            parameter(
                "kind",
                "string",
                "Mumble's reject type: wrong_password, wrong_server_password, invalid_username, username_in_use, server_full or none (the default)",
                false,
            ),
        ],
        json!({"type":"mumble_reject","reason":"Wrong password","kind":"wrong_password"}),
    )
}

fn send_text_action() -> ActionDefinition {
    action(
        "mumble_send_text",
        "Send a text message from the server to this user: to the channel the user is in (everyone there sees it) or privately to the user.",
        vec![
            parameter("text", "string", "The message, plain text, at most 5000 characters", true),
            parameter("to", "string", "channel (the default) or user", false),
        ],
        json!({"type":"mumble_send_text","text":"Hello, the stand-up starts in five minutes","to":"channel"}),
    )
}

pub static AUTHENTICATE_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "mumble_authenticate",
        "A client sent its username and asks to join. The password itself is never shown; has_password says whether one was given.",
        accept_action().example.clone(),
    )
    .with_parameters(vec![
        parameter("username", "string", "The name the user asked to join as", true),
        parameter("has_password", "boolean", "Whether the client sent a password", true),
        parameter("access_tokens", "number", "How many access tokens the client sent", true),
        parameter("client_release", "string", "The client program and version from its Version message, empty when it sent none", true),
        parameter("client_os", "string", "The client's operating system from its Version message, empty when it sent none", true),
    ])
    .with_actions(vec![accept_action(), reject_action()])
});

pub static TEXT_MESSAGE_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "mumble_text_message",
        "A logged-in user sent a text message to a channel or to someone. Answer with mumble_send_text, or with no action to stay silent.",
        send_text_action().example.clone(),
    )
    .with_parameters(vec![
        parameter("from", "string", "The sender's username", true),
        parameter("text", "string", "The message, control characters removed; Mumble clients may send simple HTML", true),
        parameter("channel", "string", "Name of the channel the message went to, empty for a private message", true),
        parameter("private", "boolean", "True when the message was addressed to users rather than a channel", true),
    ])
    .with_actions(vec![send_text_action()])
});

/// The text of a `mumble_send_text`, checked: one message, no control characters but line
/// breaks, within Mumble's default message length.
pub fn send_text(v: &Value) -> Result<(String, bool)> {
    let text = v["text"].as_str().context("text must be a string")?;
    ensure!(!text.trim().is_empty(), "text must not be empty");
    ensure!(
        text.chars().count() <= super::MAX_TEXT_CHARS,
        "text is at most {} characters",
        super::MAX_TEXT_CHARS
    );
    ensure!(
        !crate::utils::sanitize::has_controls(&text.replace('\n', "")),
        "text may not hold control characters other than line breaks"
    );
    let private = match v["to"].as_str().unwrap_or("channel") {
        "channel" => false,
        "user" => true,
        other => bail!("to must be channel or user, not {other}"),
    };
    Ok((text.to_string(), private))
}

/// The reject type and reason of a `mumble_reject`, checked.
pub fn rejection(v: &Value) -> Result<(i32, String)> {
    let reason = v["reason"].as_str().context("reason must be a string")?;
    ensure!(
        !crate::utils::sanitize::has_controls(reason) && reason.chars().count() <= 512,
        "reason is one line of at most 512 characters"
    );
    let kind = v["kind"].as_str().unwrap_or("none");
    let code = REJECT_REASONS
        .iter()
        .find(|(name, _)| *name == kind)
        .map(|(_, code)| *code)
        .with_context(|| format!("kind {kind} is not a Mumble reject type"))?;
    Ok((code, reason.to_string()))
}

/// The welcome text of a `mumble_accept`, checked; `None` when the action gives none.
pub fn welcome(v: &Value) -> Result<Option<String>> {
    match &v["welcome_text"] {
        Value::Null => Ok(None),
        Value::String(s) => {
            ensure!(
                s.chars().count() <= super::MAX_TEXT_CHARS
                    && !crate::utils::sanitize::has_controls(&s.replace('\n', "")),
                "welcome_text is at most {} characters without control characters",
                super::MAX_TEXT_CHARS
            );
            Ok(Some(s.clone()))
        }
        _ => bail!("welcome_text must be a string"),
    }
}

impl Protocol for MumbleProtocol {
    fn protocol_name(&self) -> &'static str {
        "Mumble"
    }
    fn stack_name(&self) -> &'static str {
        "ETH>IP>TCP>TLS>MUMBLE"
    }
    fn description(&self) -> &'static str {
        "Mumble voice-chat server (control channel only): TLS, protobuf messages, logins, channels and text chat; voice is not carried"
    }
    fn keywords(&self) -> Vec<&'static str> {
        vec![
            "mumble",
            "murmur",
            "voice chat server",
            "voip chat",
            "64738",
        ]
    }
    fn get_async_actions(&self, _: &AppState) -> Vec<ActionDefinition> {
        vec![]
    }
    fn get_sync_actions(&self) -> Vec<ActionDefinition> {
        vec![accept_action(), reject_action(), send_text_action()]
    }
    fn get_event_types(&self) -> Vec<EventType> {
        vec![AUTHENTICATE_EVENT.clone(), TEXT_MESSAGE_EVENT.clone()]
    }
    fn get_startup_parameters(&self) -> Vec<ParameterDefinition> {
        vec![
            ParameterDefinition {
                name: "welcome_text".into(),
                type_hint: "string".into(),
                description: "Text every client is shown on joining unless mumble_accept gives its own".into(),
                required: false,
                example: json!("Welcome to the team server"),
                default: Some(json!(super::DEFAULT_WELCOME)),
            },
            ParameterDefinition {
                name: "root_channel".into(),
                type_hint: "string".into(),
                description: "Name of the root channel every user joins".into(),
                required: false,
                example: json!("Lobby"),
                default: Some(json!(super::DEFAULT_ROOT_CHANNEL)),
            },
            ParameterDefinition {
                name: "channels".into(),
                type_hint: "array".into(),
                description: format!(
                    "Names of sub-channels under the root (at most {}), as strings",
                    super::MAX_CHANNELS
                ),
                required: false,
                example: json!(["Engineering", "Stand-up"]),
                default: Some(json!([])),
            },
            ParameterDefinition {
                name: "idle_timeout_secs".into(),
                type_hint: "number".into(),
                description: format!(
                    "Seconds a client may send nothing, pings included, before it is disconnected (1..={})",
                    super::MAX_IDLE_TIMEOUT_SECS
                ),
                required: false,
                example: json!(60),
                default: Some(json!(super::IDLE_TIMEOUT.as_secs())),
            },
        ]
    }
    fn metadata(&self) -> crate::protocol::metadata::ProtocolMetadataV2 {
        use crate::protocol::metadata::*;
        ProtocolMetadataV2::builder()
            .state(DevelopmentState::Experimental)
            .privilege_requirement(PrivilegeRequirement::None)
            .well_known_port(64738)
            .no_connect_hint("Mumble's own client is a desktop application, not a command: open mumble://<name>@<host>:<port>/ in it and accept the self-signed certificate; scripted clients use a library such as pymumble, as tests/server/mumble/peer.py does")
            .implementation("Mumble control channel over tokio-rustls with a self-signed certificate: 6-byte frame headers and prost messages (Version, Authenticate, Ping, Reject, ChannelState, UserState, ServerSync, ServerConfig, TextMessage, PermissionDenied)")
            .llm_control("Whether each login is accepted (and its welcome text) or rejected with a Mumble reject type, and the replies to users' text messages")
            .e2e_testing("tests/server/mumble: a hand-written client over TLS (login, the channel tree, pings, text, refusals, the frame bound, fail-closed paths) and pymumble as a real client")
            .notes("Control channel only: UDPTunnel voice is counted and dropped, no CryptSetup, no UDP. Every connection is its own world: users do not see each other and messages are not relayed between them. Channels are fixed at startup; a client may move between them. Text messages and the welcome are plain text up to 5000 characters. A failed login answer is a Reject (AuthenticatorFail) with a category as its reason; a failed text answer is a PermissionDenied with a category. Frames are capped at 128 KiB, 256 handler calls per connection.")
            .answers_on_failure()
            .max_inbound_bytes(super::MAX_MESSAGE_BYTES)
            .history(HistoryMode::Last(SESSION_HISTORY_ENTRIES))
            // Each login and message owes its answer before the next frame is read.
            .batching(BatchingMode::Unsupported)
            .build()
    }
    fn example_prompt(&self) -> &'static str {
        "Mumble server on port 64738 with Engineering and Stand-up channels that lets everyone in and answers chat questions about the team schedule"
    }
    fn get_startup_examples(&self) -> crate::llm::actions::StartupExamples {
        let llm = json!({"type":"open_server","base_stack":"mumble","port":64738,"instruction":"Let everyone in; answer chat questions about the team schedule","startup_params":{"channels":["Engineering","Stand-up"]}});
        let mut scripted = llm.clone();
        scripted["event_handlers"] = json!([{"event_pattern":"*","handler":{"type":"script","language":"python","code":"import json,sys\ni=json.load(sys.stdin)\nt=i['event_type_id']\ne=i['event']\nif t=='mumble_authenticate':\n    a=[{'type':'mumble_accept'}] if e['username'] else [{'type':'mumble_reject','reason':'A name is required','kind':'invalid_username'}]\nelse:\n    a=[{'type':'mumble_send_text','text':'Echo: '+e['text'][:200],'to':'user'}]\nprint(json.dumps({'actions':a}))"}}]);
        let mut static_example = llm.clone();
        static_example["event_handlers"] = json!([
            {"event_pattern":"mumble_authenticate","handler":{"type":"static","actions":[{"type":"mumble_accept","welcome_text":"Welcome"}]}},
            {"event_pattern":"mumble_text_message","handler":{"type":"static","actions":[]}}
        ]);
        crate::llm::actions::StartupExamples::new(llm, scripted, static_example)
    }
    fn group_name(&self) -> &'static str {
        "VoIP & Media"
    }
}

impl Server for MumbleProtocol {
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
            "mumble_accept" => {
                welcome(&v)?;
            }
            "mumble_reject" => {
                rejection(&v)?;
            }
            "mumble_send_text" => {
                send_text(&v)?;
            }
            _ => bail!("Unknown Mumble server action"),
        }
        Ok(ActionResult::Custom { name, data: v })
    }
}

//! What the LSP client offers the handler: document sync, one request action covering the
//! eight language features, and events for the answers and for what the server pushes.
use crate::llm::actions::{
    client_trait::{Client, ClientActionResult},
    protocol_trait::Protocol,
    ActionDefinition, ParameterDefinition,
};
use crate::protocol::{ConnectContext, EventType};
use crate::server::lsp::actions::{action, parameter, Kind};
use crate::state::app_state::AppState;
use anyhow::{bail, ensure, Context, Result};
use serde_json::{json, Value};
use std::sync::LazyLock;

#[derive(Default)]
pub struct LspClientProtocol;
impl LspClientProtocol {
    pub fn new() -> Self {
        Self
    }
}

/// The largest document text an action may carry.
pub const MAX_DOCUMENT_BYTES: usize = 1024 * 1024;
/// The longest URI, language id or name an action may carry.
pub const MAX_NAME_BYTES: usize = 2048;

fn open_action() -> ActionDefinition {
    action(
        "lsp_open_document",
        "Tell the server a document is open (textDocument/didOpen). Requests about a document need it open first; the server may answer with lsp_diagnostics.",
        vec![
            parameter("uri", "string", "The document's URI, e.g. file:///work/main.py", true),
            parameter("language_id", "string", "The language, e.g. python, rust, typescript", true),
            parameter("text", "string", "The document's whole text", true),
        ],
        json!({"type":"lsp_open_document","uri":"file:///work/main.py","language_id":"python","text":"import os\nprint(os.getcwd())\n"}),
    )
}

fn change_action() -> ActionDefinition {
    action(
        "lsp_change_document",
        "Replace an open document's text (textDocument/didChange). Rust numbers the versions.",
        vec![
            parameter("uri", "string", "The open document's URI", true),
            parameter("text", "string", "The document's whole new text", true),
        ],
        json!({"type":"lsp_change_document","uri":"file:///work/main.py","text":"import sys\nprint(sys.argv)\n"}),
    )
}

fn close_action() -> ActionDefinition {
    action(
        "lsp_close_document",
        "Tell the server a document is closed (textDocument/didClose).",
        vec![parameter("uri", "string", "The open document's URI", true)],
        json!({"type":"lsp_close_document","uri":"file:///work/main.py"}),
    )
}

fn request_action() -> ActionDefinition {
    action(
        "lsp_request",
        "Ask the server for a language feature; its answer arrives as lsp_response. hover, completion, definition, references and rename need line and character; code_action takes a range (end_line and end_character default to the start); document_symbol and formatting need only the uri.",
        vec![
            parameter("request", "string", "Which feature to ask for", true).with_choices(Kind::ALL.map(Kind::feature)),
            parameter("uri", "string", "The open document's URI", true),
            parameter("line", "number", "Zero-based line of the position", false),
            parameter("character", "number", "Zero-based column, in UTF-16 code units", false),
            parameter("end_line", "number", "code_action: line where the range ends", false),
            parameter("end_character", "number", "code_action: column where the range ends", false),
            parameter("new_name", "string", "rename: the new name", false),
            parameter("include_declaration", "boolean", "references: also list the declaration (true when omitted)", false),
            parameter("tab_size", "number", "formatting: spaces per indent (4 when omitted)", false),
            parameter("insert_spaces", "boolean", "formatting: indent with spaces (true when omitted)", false),
        ],
        json!({"type":"lsp_request","request":"hover","uri":"file:///work/main.py","line":1,"character":9}),
    )
}

fn disconnect_action() -> ActionDefinition {
    action(
        "disconnect",
        "Shut the session down (shutdown, then exit) and close the connection.",
        vec![],
        json!({"type":"disconnect"}),
    )
}

fn actions() -> Vec<ActionDefinition> {
    vec![
        open_action(),
        change_action(),
        close_action(),
        request_action(),
        disconnect_action(),
    ]
}

pub static CONNECTED_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "lsp_connected",
        "Connected to the language server and initialized. Open a document before asking about it.",
        open_action().example,
    )
    .with_parameters(vec![
        parameter("remote_addr", "string", "Server address and port", true),
        parameter("server_name", "string", "The server's name, or empty", true),
        parameter(
            "server_version",
            "string",
            "The server's version, or empty",
            true,
        ),
        parameter(
            "features",
            "array",
            "The features the server advertises, as the request parameter names them",
            true,
        ),
    ])
    .with_actions(actions())
});

pub static RESPONSE_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "lsp_response",
        "The server answered an lsp_request. The result is in the field for that request: contents (hover), items (completion), locations (definition, references), symbols (document_symbol), edits (formatting, rename), code_actions (code_action).",
        request_action().example,
    )
    .with_parameters(vec![
        parameter("request", "string", "The feature that was asked for", true).with_choices(Kind::ALL.map(Kind::feature)),
        parameter("uri", "string", "The document the request was about", true),
        parameter("line", "number", "The line asked about (0 for a whole-document request)", true),
        parameter("character", "number", "The column asked about", true),
        parameter("ok", "boolean", "False when the server answered with an error", true),
        parameter("error_code", "number", "The server's error code, when ok is false", false),
        parameter("error_message", "string", "The server's error message, when ok is false", false),
        parameter("found", "boolean", "False when the server had nothing to answer (null, or an empty hover)", false),
        parameter("total", "number", "How many entries the server's list had; the event carries at most 50", false),
        parameter("contents", "string", "hover: the text, cut at 4 KiB", false),
        parameter("items", "array", "completion: each {label, kind, detail, insert_text}", false),
        parameter("is_incomplete", "boolean", "completion: the server would refine the list as more is typed", false),
        parameter("locations", "array", "definition, references: each {uri, line, character, end_line, end_character}", false),
        parameter("symbols", "array", "document_symbol: each {name, kind, container, line, character, end_line, end_character}", false),
        parameter("edits", "array", "formatting, rename: each {line, character, end_line, end_character, new_text}, with uri for rename", false),
        parameter("code_actions", "array", "code_action: each {title, kind, edits}", false),
    ])
    .with_actions(actions())
});

pub static DIAGNOSTICS_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "lsp_diagnostics",
        "The server published a document's diagnostics, replacing any it published before.",
        request_action().example,
    )
    .with_parameters(vec![
        parameter(
            "uri",
            "string",
            "The document the diagnostics are for",
            true,
        ),
        parameter(
            "version",
            "number",
            "The document version they are for (0 when the server did not say)",
            true,
        ),
        parameter(
            "total",
            "number",
            "How many diagnostics the server sent; the event carries at most 50",
            true,
        ),
        parameter(
            "diagnostics",
            "array",
            "Each {line, character, end_line, end_character, severity, message, code, source}",
            true,
        ),
    ])
    .with_actions(actions())
});

pub static SERVER_MESSAGE_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "lsp_server_message",
        "The server asked the editor to show the user a message (window/showMessage).",
        disconnect_action().example,
    )
    .with_parameters(vec![
        parameter("level", "string", "error, warning, info or log", true),
        parameter("message", "string", "The message, cut at 4 KiB", true),
    ])
    .with_actions(actions())
});

fn text<'v>(v: &'v Value, key: &str, max: usize) -> Result<&'v str> {
    let s = v[key]
        .as_str()
        .with_context(|| format!("{key} must be a string"))?;
    ensure!(s.len() <= max, "{key} is longer than {max} bytes");
    Ok(s)
}

fn number(v: &Value, key: &str) -> Result<Option<u32>> {
    match &v[key] {
        Value::Null => Ok(None),
        n => Ok(Some(
            n.as_u64()
                .and_then(|n| u32::try_from(n).ok())
                .filter(|n| *n <= i32::MAX as u32)
                .with_context(|| format!("{key} must be a whole number from 0 to 2147483647"))?,
        )),
    }
}

fn flag(v: &Value, key: &str, default: bool) -> Result<bool> {
    match &v[key] {
        Value::Null => Ok(default),
        Value::Bool(b) => Ok(*b),
        _ => bail!("{key} must be true or false"),
    }
}

/// An `lsp_request` action, checked: the request and the LSP method and params it becomes.
pub struct Request {
    pub kind: Kind,
    pub uri: String,
    pub line: u32,
    pub character: u32,
    pub params: Value,
}

pub fn request(v: &Value) -> Result<Request> {
    let name = v["request"].as_str().context("request must be a string")?;
    let kind = Kind::from_feature(name).with_context(|| {
        format!(
            "request must be one of {}",
            Kind::ALL.map(Kind::feature).join(", ")
        )
    })?;
    let uri = text(v, "uri", MAX_NAME_BYTES)?;
    ensure!(!uri.is_empty(), "uri must not be empty");
    let line = number(v, "line")?;
    let character = number(v, "character")?;
    let position = || -> Result<(u32, u32)> {
        Ok((
            line.with_context(|| format!("{name} needs line"))?,
            character.with_context(|| format!("{name} needs character"))?,
        ))
    };
    let document = json!({"uri": uri});
    let at = |line: u32, character: u32| json!({"line": line, "character": character});
    let (line, character, params) = match kind {
        Kind::Hover | Kind::Completion | Kind::Definition => {
            let (line, character) = position()?;
            (
                line,
                character,
                json!({"textDocument": document, "position": at(line, character)}),
            )
        }
        Kind::References => {
            let (line, character) = position()?;
            let declaration = flag(v, "include_declaration", true)?;
            (
                line,
                character,
                json!({"textDocument": document, "position": at(line, character), "context": {"includeDeclaration": declaration}}),
            )
        }
        Kind::Rename => {
            let (line, character) = position()?;
            let new_name = text(v, "new_name", MAX_NAME_BYTES).context("rename needs new_name")?;
            ensure!(!new_name.is_empty(), "new_name must not be empty");
            (
                line,
                character,
                json!({"textDocument": document, "position": at(line, character), "newName": new_name}),
            )
        }
        Kind::CodeAction => {
            let (line, character) = position()?;
            let end_line = number(v, "end_line")?.unwrap_or(line);
            let end_character =
                number(v, "end_character")?.unwrap_or(if end_line == line { character } else { 0 });
            ensure!(
                (end_line, end_character) >= (line, character),
                "the range ends before it starts"
            );
            (
                line,
                character,
                json!({"textDocument": document, "range": {"start": at(line, character), "end": at(end_line, end_character)}, "context": {"diagnostics": []}}),
            )
        }
        Kind::DocumentSymbol => (0, 0, json!({"textDocument": document})),
        Kind::Formatting => {
            let tab_size = number(v, "tab_size")?.unwrap_or(4);
            ensure!((1..=64).contains(&tab_size), "tab_size must be 1 to 64");
            let spaces = flag(v, "insert_spaces", true)?;
            (
                0,
                0,
                json!({"textDocument": document, "options": {"tabSize": tab_size, "insertSpaces": spaces}}),
            )
        }
    };
    Ok(Request {
        kind,
        uri: uri.to_string(),
        line,
        character,
        params,
    })
}

/// Check any client action other than `disconnect`.
pub fn check(v: &Value) -> Result<()> {
    match v["type"].as_str() {
        Some("lsp_open_document") => {
            ensure!(
                !text(v, "uri", MAX_NAME_BYTES)?.is_empty(),
                "uri must not be empty"
            );
            text(v, "language_id", 64)?;
            text(v, "text", MAX_DOCUMENT_BYTES)?;
        }
        Some("lsp_change_document") => {
            text(v, "uri", MAX_NAME_BYTES)?;
            text(v, "text", MAX_DOCUMENT_BYTES)?;
        }
        Some("lsp_close_document") => {
            text(v, "uri", MAX_NAME_BYTES)?;
        }
        Some("lsp_request") => drop(request(v)?),
        _ => bail!("Unknown LSP client action"),
    }
    Ok(())
}

impl Protocol for LspClientProtocol {
    fn protocol_name(&self) -> &'static str {
        "LSP"
    }
    fn stack_name(&self) -> &'static str {
        "ETH>IP>TCP>LSP"
    }
    fn keywords(&self) -> Vec<&'static str> {
        vec![
            "lsp",
            "language server",
            "language server protocol",
            "language-server",
        ]
    }
    fn description(&self) -> &'static str {
        "Language server client (LSP 3.17): opens documents, asks for hovers, completions, definitions, edits, and reads diagnostics"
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
            DIAGNOSTICS_EVENT.clone(),
            SERVER_MESSAGE_EVENT.clone(),
        ]
    }
    fn get_startup_parameters(&self) -> Vec<ParameterDefinition> {
        vec![
            ParameterDefinition {
                name: "root_uri".into(),
                type_hint: "string".into(),
                description: "The workspace root sent in initialize (rootUri and one workspace folder); none when omitted".into(),
                required: false,
                example: json!("file:///work"),
                default: None,
            },
            ParameterDefinition {
                name: "client_name".into(),
                type_hint: "string".into(),
                description: "The name sent as clientInfo".into(),
                required: false,
                example: json!("my-editor"),
                default: Some(json!(super::DEFAULT_CLIENT_NAME)),
            },
            ParameterDefinition {
                name: "initialization_options".into(),
                type_hint: "object".into(),
                description: "Server-specific initializationOptions, sent as given".into(),
                required: false,
                example: json!({"settings": {}}),
                default: None,
            },
        ]
    }
    fn metadata(&self) -> crate::protocol::metadata::ProtocolMetadataV2 {
        use crate::protocol::metadata::*;
        ProtocolMetadataV2::builder()
            .state(DevelopmentState::Beta)
            .privilege_requirement(PrivilegeRequirement::None)
            .implementation("LSP 3.17 client over Tokio TCP with the shared Content-Length codec: initialize handshake, full-text document sync with versions kept by Rust, eight request kinds matched to their answers by id, server notifications and requests")
            .llm_control("Which documents to open and change, which features to ask for and where, and what to do with each answer, diagnostics list and server message")
            .e2e_testing("tests/client/lsp: NetGet's own server; python-lsp-server 1.15 (Jedi and pyflakes, `pylsp --tcp`) as the independent server, with the handler's requests asserted from its answers about the text the client sent")
            .notes("TCP only: a server that speaks only stdio is not reachable. The server's results reach events as flat fields, lists cut to 50 entries and texts to 4 KiB. At most 64 requests may await answers and 64 documents be open. A request from the server is answered without the handler: configuration with nulls, applyEdit refused, registration and progress accepted, anything else MethodNotFound. window/logMessage, progress and telemetry are logged, not raised.")
            .max_inbound_bytes(crate::server::lsp::wire::MAX_MESSAGE_BYTES)
            .history(HistoryMode::Last(SESSION_HISTORY_ENTRIES))
            .batching(BatchingMode::Unsupported)
            .build()
    }
    fn example_prompt(&self) -> &'static str {
        "Connect to the language server at 127.0.0.1:2087, open main.py and report its diagnostics"
    }
    fn get_startup_examples(&self) -> crate::llm::actions::StartupExamples {
        let llm = json!({"type":"open_client","protocol":"lsp","remote_addr":"127.0.0.1:2087","instruction":"Open file:///work/main.py with the text 'import os', then ask for a hover on line 0 character 7 and report what the server says."});
        let mut static_example = llm.clone();
        static_example["event_handlers"] = json!([
            {"event_pattern":"lsp_connected","handler":{"type":"static","actions":[
                {"type":"lsp_open_document","uri":"file:///work/main.py","language_id":"python","text":"import os\n"},
                {"type":"lsp_request","request":"hover","uri":"file:///work/main.py","line":0,"character":7}
            ]}},
            {"event_pattern":"lsp_response","handler":{"type":"static","actions":[{"type":"disconnect"}]}},
            {"event_pattern":"*","handler":{"type":"static","actions":[]}}
        ]);
        let mut scripted = static_example.clone();
        scripted["event_handlers"][1]["handler"] = json!({"type":"script","language":"python","code":"import json,sys\ne=json.load(sys.stdin)['event']\na=[{'type':'disconnect'}] if e['request']=='completion' else [{'type':'lsp_request','request':'completion','uri':e['uri'],'line':0,'character':9}]\nprint(json.dumps({'actions':a}))"});
        crate::llm::actions::StartupExamples::new(llm, scripted, static_example)
    }
    fn group_name(&self) -> &'static str {
        "Application"
    }
}

impl Client for LspClientProtocol {
    fn connect(
        &self,
        ctx: ConnectContext,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<std::net::SocketAddr>> + Send>>
    {
        Box::pin(super::connect(ctx))
    }
    fn execute_action(&self, v: Value) -> Result<ClientActionResult> {
        if v["type"] == "disconnect" {
            return Ok(ClientActionResult::Disconnect);
        }
        check(&v)?;
        Ok(ClientActionResult::Custom {
            name: v["type"].as_str().unwrap_or_default().to_string(),
            data: v,
        })
    }
}

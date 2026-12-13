//! What the LSP server offers the handler: one event per language feature, one answer action
//! per result shape, and the two notifications a server may push.
use super::convert::{self, Target};
use crate::llm::actions::{
    protocol_trait::{ActionResult, Protocol, Server},
    ActionDefinition, Parameter, ParameterDefinition,
};
use crate::protocol::log_template::LogTemplate;
use crate::protocol::{EventType, SpawnContext};
use crate::state::app_state::AppState;
use anyhow::{bail, Result};
use serde_json::{json, Value};
use std::sync::LazyLock;

#[derive(Default)]
pub struct LspProtocol;
impl LspProtocol {
    pub fn new() -> Self {
        Self
    }
}

/// The language features a server can advertise, as `features` names them.
pub const FEATURES: [&str; 9] = [
    "hover",
    "completion",
    "definition",
    "references",
    "document_symbol",
    "formatting",
    "code_action",
    "rename",
    "diagnostics",
];

/// One request the handler answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Hover,
    Completion,
    Definition,
    References,
    DocumentSymbol,
    Formatting,
    CodeAction,
    Rename,
}

impl Kind {
    pub const ALL: [Kind; 8] = [
        Kind::Hover,
        Kind::Completion,
        Kind::Definition,
        Kind::References,
        Kind::DocumentSymbol,
        Kind::Formatting,
        Kind::CodeAction,
        Kind::Rename,
    ];

    pub fn method(self) -> &'static str {
        match self {
            Kind::Hover => "textDocument/hover",
            Kind::Completion => "textDocument/completion",
            Kind::Definition => "textDocument/definition",
            Kind::References => "textDocument/references",
            Kind::DocumentSymbol => "textDocument/documentSymbol",
            Kind::Formatting => "textDocument/formatting",
            Kind::CodeAction => "textDocument/codeAction",
            Kind::Rename => "textDocument/rename",
        }
    }

    pub fn from_method(method: &str) -> Option<Kind> {
        Kind::ALL.into_iter().find(|k| k.method() == method)
    }

    /// The name this request goes by in `features` and in the client's `request` field.
    pub fn feature(self) -> &'static str {
        match self {
            Kind::Hover => "hover",
            Kind::Completion => "completion",
            Kind::Definition => "definition",
            Kind::References => "references",
            Kind::DocumentSymbol => "document_symbol",
            Kind::Formatting => "formatting",
            Kind::CodeAction => "code_action",
            Kind::Rename => "rename",
        }
    }

    pub fn from_feature(feature: &str) -> Option<Kind> {
        Kind::ALL.into_iter().find(|k| k.feature() == feature)
    }

    /// The action that answers this request with a result.
    pub fn answer(self) -> &'static str {
        match self {
            Kind::Hover => "lsp_hover_result",
            Kind::Completion => "lsp_completion_result",
            Kind::Definition | Kind::References => "lsp_locations_result",
            Kind::DocumentSymbol => "lsp_symbols_result",
            Kind::Formatting => "lsp_formatting_result",
            Kind::CodeAction => "lsp_code_actions_result",
            Kind::Rename => "lsp_rename_result",
        }
    }

    pub fn event(self) -> &'static EventType {
        match self {
            Kind::Hover => &HOVER_EVENT,
            Kind::Completion => &COMPLETION_EVENT,
            Kind::Definition => &DEFINITION_EVENT,
            Kind::References => &REFERENCES_EVENT,
            Kind::DocumentSymbol => &DOCUMENT_SYMBOL_EVENT,
            Kind::Formatting => &FORMATTING_EVENT,
            Kind::CodeAction => &CODE_ACTION_EVENT,
            Kind::Rename => &RENAME_EVENT,
        }
    }

    /// Build this request's LSP result from the handler's answer action.
    pub fn result(self, action: &Value, target: &Target) -> Result<Value> {
        match self {
            Kind::Hover => convert::hover(action),
            Kind::Completion => convert::completion(action),
            Kind::Definition | Kind::References => convert::locations(action, target),
            Kind::DocumentSymbol => convert::symbols(action, target),
            Kind::Formatting => convert::formatting(action, target),
            Kind::CodeAction => convert::code_actions(action, target),
            Kind::Rename => convert::rename(action, target),
        }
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
        "lsp_error" => LogTemplate::new().with_info("-> LSP error {code} {preview(message,80)}"),
        "lsp_show_message" => {
            LogTemplate::new().with_info("-> LSP showMessage {level} {preview(message,80)}")
        }
        "lsp_publish_diagnostics" => {
            LogTemplate::new().with_info("-> LSP publishDiagnostics {uri}")
        }
        _ => LogTemplate::new().with_info(format!("-> LSP {name}")),
    };
    ActionDefinition {
        name: name.into(),
        description: description.into(),
        parameters,
        example,
        log_template: Some(log_template),
    }
}

const RANGE_NOTE: &str = "line and character are zero-based (character counts UTF-16 code units, as in the event); end_line and end_character default to the start";

fn hover_result() -> ActionDefinition {
    action(
        "lsp_hover_result",
        "Answer a hover with the text the editor shows.",
        vec![
            parameter(
                "contents",
                "string",
                "The hover text (Markdown unless format says otherwise)",
                true,
            ),
            parameter(
                "format",
                "string",
                "How the editor renders contents; markdown when omitted",
                false,
            )
            .with_choices(["markdown", "plaintext"]),
        ],
        json!({"type":"lsp_hover_result","contents":"**add**(a, b) -> int\n\nReturns the sum of a and b."}),
    )
}

fn completion_result() -> ActionDefinition {
    action(
        "lsp_completion_result",
        "Answer a completion request with the items to offer.",
        vec![
            parameter("items", "array", "Completion items: each {label, kind?, detail?, documentation?, insert_text?}, or just a label string. kind is a name such as function, method, variable, field, class, module, property, keyword, snippet or constant", true),
            parameter("is_incomplete", "boolean", "True when typing further should ask again; false when omitted", false),
        ],
        json!({"type":"lsp_completion_result","items":[{"label":"print","kind":"function","detail":"print(*values)"},{"label":"property","kind":"class"}]}),
    )
}

fn locations_result() -> ActionDefinition {
    action(
        "lsp_locations_result",
        "Answer a definition or references request with locations (an empty list: none found).",
        vec![parameter(
            "locations",
            "array",
            &format!("Each {{uri?, line, character, end_line?, end_character?}}; uri defaults to the request's document; {RANGE_NOTE}"),
            true,
        )],
        json!({"type":"lsp_locations_result","locations":[{"line":0,"character":4,"end_character":7}]}),
    )
}

fn symbols_result() -> ActionDefinition {
    action(
        "lsp_symbols_result",
        "Answer a document symbol request with the document's outline.",
        vec![parameter(
            "symbols",
            "array",
            "Each {name, kind?, line, character?, end_line?, end_character?, detail?, children?}; kind is a name such as function, method, class, variable, constant, module, field, property, struct, enum or interface (variable when omitted); a symbol with no end covers its line; children nest the same shape",
            true,
        )],
        json!({"type":"lsp_symbols_result","symbols":[{"name":"main","kind":"function","line":0,"end_line":3,"children":[{"name":"total","kind":"variable","line":1}]}]}),
    )
}

fn formatting_result() -> ActionDefinition {
    action(
        "lsp_formatting_result",
        "Answer a formatting request: either the whole formatted text, or a list of edits.",
        vec![
            parameter("new_text", "string", "The whole document, formatted; Rust turns it into one edit replacing the document", false),
            parameter("edits", "array", &format!("Instead of new_text: each {{line, character, end_line?, end_character?, new_text}}; {RANGE_NOTE}; an empty list changes nothing"), false),
        ],
        json!({"type":"lsp_formatting_result","new_text":"def add(a, b):\n    return a + b\n"}),
    )
}

fn code_actions_result() -> ActionDefinition {
    action(
        "lsp_code_actions_result",
        "Answer a code action request with the actions to offer (an empty list: none).",
        vec![parameter(
            "actions",
            "array",
            "Each {title, kind?, is_preferred?, edits?}; kind is quickfix, refactor, refactor.extract, refactor.inline, refactor.rewrite, source or source.organizeImports; edits is a list of {uri?, line, character, end_line?, end_character?, new_text} applied when the action is chosen",
            true,
        )],
        json!({"type":"lsp_code_actions_result","actions":[{"title":"Add missing import","kind":"quickfix","edits":[{"line":0,"character":0,"new_text":"import os\n"}]}]}),
    )
}

fn rename_result() -> ActionDefinition {
    action(
        "lsp_rename_result",
        "Answer a rename with every edit it takes.",
        vec![parameter(
            "edits",
            "array",
            &format!("Each {{uri?, line, character, end_line?, end_character?, new_text}}; uri defaults to the request's document; {RANGE_NOTE}"),
            true,
        )],
        json!({"type":"lsp_rename_result","edits":[{"line":0,"character":4,"end_character":7,"new_text":"total"}]}),
    )
}

fn no_result() -> ActionDefinition {
    action(
        "lsp_no_result",
        "Answer the request with nothing: no hover here, nothing to complete, no such definition.",
        vec![],
        json!({"type":"lsp_no_result"}),
    )
}

fn error_action() -> ActionDefinition {
    action(
        "lsp_error",
        "Refuse the request with an error the editor may show.",
        vec![
            parameter("message", "string", "Why the request is refused", true),
            parameter("code", "string", "request_failed when omitted", false).with_choices([
                "request_failed",
                "invalid_params",
                "content_modified",
                "server_cancelled",
                "internal_error",
            ]),
        ],
        json!({"type":"lsp_error","message":"cannot rename a keyword"}),
    )
}

pub fn publish_diagnostics() -> ActionDefinition {
    action(
        "lsp_publish_diagnostics",
        "Publish a document's diagnostics, replacing any published before (an empty list clears them).",
        vec![
            parameter("diagnostics", "array", "Each {line, character?, end_line?, end_character?, severity?, message, code?, source?}; severity is error, warning, information or hint (error when omitted); a diagnostic with no end runs to the end of its line", true),
            parameter("uri", "string", "The document; when answering an event it defaults to the event's document", false),
        ],
        json!({"type":"lsp_publish_diagnostics","uri":"file:///work/main.py","diagnostics":[{"line":2,"character":4,"end_character":9,"severity":"warning","message":"unused variable 'total'"}]}),
    )
}

pub fn show_message() -> ActionDefinition {
    action(
        "lsp_show_message",
        "Show the user a message in the editor (window/showMessage).",
        vec![
            parameter("message", "string", "The message to show the user", true),
            parameter("level", "string", "info when omitted", false)
                .with_choices(["error", "warning", "info", "log"]),
        ],
        json!({"type":"lsp_show_message","level":"info","message":"Indexing finished"}),
    )
}

fn initialize_result() -> ActionDefinition {
    action(
        "lsp_initialize_result",
        "Answer initialize: which features this server advertises to this client.",
        vec![
            parameter("features", "array", "Any of hover, completion, definition, references, document_symbol, formatting, code_action, rename, diagnostics; the server's configured features when omitted", false),
            parameter("server_name", "string", "The name reported in serverInfo", false),
            parameter("server_version", "string", "The version reported in serverInfo", false),
            parameter("completion_trigger_characters", "array", "Characters that make the editor ask for completion, e.g. [\".\"]", false),
        ],
        json!({"type":"lsp_initialize_result","features":["hover","completion","diagnostics"],"server_name":"netget-lsp"}),
    )
}

fn close_connection() -> ActionDefinition {
    action(
        "close_connection",
        "Close this client's connection.",
        vec![],
        json!({"type":"close_connection"}),
    )
}

/// The notifications a server may send at any time, offered beside every answer.
fn pushes() -> Vec<ActionDefinition> {
    vec![publish_diagnostics(), show_message()]
}

fn document_parameters() -> Vec<Parameter> {
    vec![
        parameter("uri", "string", "The document's URI", true),
        parameter("language_id", "string", "The language the editor opened it as (empty when the document is not held)", true),
        parameter("document_known", "boolean", "False when the server holds no text for the document (never opened, or past the size bounds); the text fields are then empty", true),
    ]
}

fn position_parameters() -> Vec<Parameter> {
    let mut parameters = document_parameters();
    parameters.extend([
        parameter("line", "number", "Zero-based line of the cursor", true),
        parameter(
            "character",
            "number",
            "Zero-based column of the cursor, in UTF-16 code units",
            true,
        ),
        parameter("line_text", "string", "The text of that line", true),
        parameter(
            "word",
            "string",
            "The identifier under the cursor, or empty",
            true,
        ),
        parameter(
            "context",
            "array",
            "The lines around the cursor: each {line, text}",
            true,
        ),
    ]);
    parameters
}

fn text_parameters() -> Vec<Parameter> {
    let mut parameters = document_parameters();
    parameters.extend([
        parameter("version", "number", "The document's version", true),
        parameter(
            "line_count",
            "number",
            "How many lines the document has",
            true,
        ),
        parameter("text", "string", "The document's text, cut at 16 KiB", true),
        parameter(
            "truncated",
            "boolean",
            "True when text is only the beginning of the document",
            true,
        ),
    ]);
    parameters
}

fn request_event(
    id: &str,
    description: &str,
    answer: ActionDefinition,
    parameters: Vec<Parameter>,
) -> EventType {
    let mut actions = vec![answer.clone(), no_result(), error_action()];
    actions.extend(pushes());
    EventType::new(id, description, answer.example)
        .with_parameters(parameters)
        .with_actions(actions)
}

pub static INITIALIZE_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "lsp_initialize",
        "An editor connected and sent initialize (raised only with ask_on_initialize). Answer with the features to advertise to it.",
        initialize_result().example,
    )
    .with_parameters(vec![
        parameter("client_name", "string", "The editor's name, or empty", true),
        parameter("client_version", "string", "The editor's version, or empty", true),
        parameter("root_uri", "string", "The workspace root, or empty", true),
        parameter("locale", "string", "The editor's locale, or empty", true),
    ])
    .with_actions(vec![initialize_result(), error_action()])
});

pub static HOVER_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    request_event(
        "lsp_hover",
        "The editor asks what to show for the symbol under the cursor.",
        hover_result(),
        position_parameters(),
    )
});

pub static COMPLETION_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    let mut parameters = position_parameters();
    parameters.extend([
        parameter(
            "prefix",
            "string",
            "The text of the line before the cursor",
            true,
        ),
        parameter(
            "trigger_kind",
            "string",
            "invoked (typed or asked for), trigger_character, or incomplete (a re-ask)",
            true,
        ),
        parameter(
            "trigger_character",
            "string",
            "The character that triggered it, or empty",
            true,
        ),
    ]);
    request_event(
        "lsp_completion",
        "The editor asks for completions at the cursor.",
        completion_result(),
        parameters,
    )
});

pub static DEFINITION_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    request_event(
        "lsp_definition",
        "The editor asks where the symbol under the cursor is defined.",
        locations_result(),
        position_parameters(),
    )
});

pub static REFERENCES_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    let mut parameters = position_parameters();
    parameters.push(parameter(
        "include_declaration",
        "boolean",
        "Whether the declaration itself should be listed",
        true,
    ));
    request_event(
        "lsp_references",
        "The editor asks for every reference to the symbol under the cursor.",
        locations_result(),
        parameters,
    )
});

pub static DOCUMENT_SYMBOL_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    request_event(
        "lsp_document_symbol",
        "The editor asks for a document's outline.",
        symbols_result(),
        text_parameters(),
    )
});

pub static FORMATTING_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    let mut parameters = text_parameters();
    parameters.extend([
        parameter("tab_size", "number", "The editor's tab size", true),
        parameter(
            "insert_spaces",
            "boolean",
            "True when the editor indents with spaces",
            true,
        ),
    ]);
    request_event(
        "lsp_formatting",
        "The editor asks for a document to be formatted.",
        formatting_result(),
        parameters,
    )
});

pub static CODE_ACTION_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    let mut parameters = position_parameters();
    parameters.extend([
        parameter("end_line", "number", "Zero-based line where the selection ends", true),
        parameter("end_character", "number", "Column where the selection ends", true),
        parameter("diagnostics", "array", "The diagnostics the editor has for the selection: each {line, character, end_line, end_character, severity, message, code, source}", true),
        parameter("only", "array", "The action kinds the editor asked for; empty for any", true),
    ]);
    request_event(
        "lsp_code_action",
        "The editor asks which code actions apply to a selection.",
        code_actions_result(),
        parameters,
    )
});

pub static RENAME_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    let mut parameters = position_parameters();
    parameters.push(parameter(
        "new_name",
        "string",
        "The name the user typed",
        true,
    ));
    request_event(
        "lsp_rename",
        "The editor asks to rename the symbol under the cursor.",
        rename_result(),
        parameters,
    )
});

pub static DIAGNOSTICS_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    let mut parameters = text_parameters();
    parameters.push(parameter("reason", "string", "opened or changed", true));
    EventType::new(
        "lsp_diagnostics",
        "A document was opened or changed. Publish its diagnostics (an empty list clears them); answering with no action publishes nothing.",
        json!({"type":"lsp_publish_diagnostics","diagnostics":[{"line":2,"character":4,"end_character":9,"severity":"warning","message":"unused variable 'total'"}]}),
    )
    .with_parameters(parameters)
    .with_actions(pushes())
});

impl Protocol for LspProtocol {
    fn protocol_name(&self) -> &'static str {
        "LSP"
    }
    fn stack_name(&self) -> &'static str {
        "ETH>IP>TCP>LSP"
    }
    fn description(&self) -> &'static str {
        "Language server (LSP 3.17) whose hovers, completions, definitions, edits and diagnostics the handler decides"
    }
    fn keywords(&self) -> Vec<&'static str> {
        vec![
            "lsp",
            "language server",
            "language server protocol",
            "language-server",
        ]
    }
    fn get_async_actions(&self, _: &AppState) -> Vec<ActionDefinition> {
        let mut actions = pushes();
        actions.push(close_connection());
        actions
    }
    fn get_sync_actions(&self) -> Vec<ActionDefinition> {
        let mut actions = vec![
            initialize_result(),
            hover_result(),
            completion_result(),
            locations_result(),
            symbols_result(),
            formatting_result(),
            code_actions_result(),
            rename_result(),
            no_result(),
            error_action(),
        ];
        actions.extend(pushes());
        actions
    }
    fn get_event_types(&self) -> Vec<EventType> {
        let mut events = vec![INITIALIZE_EVENT.clone()];
        events.extend(Kind::ALL.into_iter().map(|k| k.event().clone()));
        events.push(DIAGNOSTICS_EVENT.clone());
        events
    }
    fn get_startup_parameters(&self) -> Vec<ParameterDefinition> {
        vec![
            ParameterDefinition {
                name: "features".into(),
                type_hint: "array".into(),
                description: "The language features to advertise and raise events for: any of hover, completion, definition, references, document_symbol, formatting, code_action, rename, diagnostics. A request for a feature left out is answered MethodNotFound; without diagnostics, opening and changing a document raises no event".into(),
                required: false,
                example: json!(["hover", "completion", "diagnostics"]),
                default: Some(json!(FEATURES)),
            },
            ParameterDefinition {
                name: "completion_trigger_characters".into(),
                type_hint: "array".into(),
                description: "Characters that make the editor ask for completion as they are typed".into(),
                required: false,
                example: json!([".", ":"]),
                default: None,
            },
            ParameterDefinition {
                name: "ask_on_initialize".into(),
                type_hint: "boolean".into(),
                description: "Raise lsp_initialize for every connection so the handler chooses the features for that editor; when false Rust answers initialize from the parameters above".into(),
                required: false,
                example: json!(true),
                default: Some(json!(super::DEFAULT_ASK_ON_INITIALIZE)),
            },
            ParameterDefinition {
                name: "server_name".into(),
                type_hint: "string".into(),
                description: "The name reported in serverInfo and as the source of diagnostics".into(),
                required: false,
                example: json!("example-ls"),
                default: Some(json!(super::DEFAULT_SERVER_NAME)),
            },
            ParameterDefinition {
                name: "max_document_bytes".into(),
                type_hint: "number".into(),
                description: "The largest document whose text is held for events (1..=1048576); a larger one raises events without text".into(),
                required: false,
                example: json!(262144),
                default: Some(json!(super::DEFAULT_MAX_DOCUMENT_BYTES)),
            },
            ParameterDefinition {
                name: "max_open_documents".into(),
                type_hint: "number".into(),
                description: "How many open documents one connection's text is held for (1..=1024)".into(),
                required: false,
                example: json!(16),
                default: Some(json!(super::DEFAULT_MAX_OPEN_DOCUMENTS)),
            },
            ParameterDefinition {
                name: "idle_timeout_secs".into(),
                type_hint: "number".into(),
                description: "Seconds a connection may stay silent while the server owes it nothing (1..=604800)".into(),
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
            .implementation("LSP 3.17 over Tokio TCP with a hand-written Content-Length codec (utils::content_length) and JSON-RPC 2.0: lifecycle, document sync into a bounded per-connection text cache, eight language features and diagnostics")
            .llm_control("Every hover, completion, definition, reference list, outline, formatting, code action, rename and diagnostic; optionally which features each editor is offered; showMessage and publishDiagnostics pushed at any time")
            .e2e_testing("tests/server/lsp: raw-socket lifecycle, sync, bounds and fail-closed paths; Neovim 0.12's built-in client (vim.lsp over TCP) and Microsoft's vscode-languageserver-protocol on Node each drive every feature and read diagnostics, failing rather than skipping when absent")
            .notes("TCP only: an editor that spawns its server over stdio needs a bridge (e.g. cmd = nc 127.0.0.1 <port>). Positions are UTF-16 (no other encoding is negotiated). Requests on a connection are answered in order; one the editor cancelled while it waited is answered RequestCancelled without asking the handler, and of several changes to one document waiting only the last raises lsp_diagnostics. A handler failure answers RequestFailed or InternalError with a category, never a fabricated result. No pull diagnostics, semantic tokens, workspace symbols, signature help or dynamic registration; any other request is MethodNotFound.")
            .answers_on_failure()
            .max_inbound_bytes(super::wire::MAX_MESSAGE_BYTES)
            // Every event carries the text it is about, so earlier exchanges add nothing a
            // handler needs and would crowd the document out of the prompt.
            .history(HistoryMode::Off)
            .batching(BatchingMode::Unsupported)
            .build()
    }
    fn example_prompt(&self) -> &'static str {
        "Language server on port 2087 for a made-up language: hovers explain each keyword and unknown words get a warning"
    }
    fn get_startup_examples(&self) -> crate::llm::actions::StartupExamples {
        let llm = json!({"type":"open_server","base_stack":"lsp","port":2087,"instruction":"You are the language server for Python files. Hovers give a one-line explanation of the word under the cursor; completions offer three plausible continuations; diagnostics warn about lines longer than 100 characters."});
        let mut scripted = llm.clone();
        scripted["startup_params"] = json!({"features": ["hover", "diagnostics"]});
        scripted["event_handlers"] = json!([
            {"event_pattern":"lsp_hover","handler":{"type":"script","language":"python","code":"import json,sys\ne=json.load(sys.stdin)['event']\na={'type':'lsp_hover_result','contents':'`'+e['word']+'`'} if e['word'] else {'type':'lsp_no_result'}\nprint(json.dumps({'actions':[a]}))"}},
            {"event_pattern":"lsp_diagnostics","handler":{"type":"script","language":"python","code":"import json,sys\ne=json.load(sys.stdin)['event']\nd=[{'line':n,'severity':'warning','message':'TODO left in'} for n,l in enumerate(e['text'].split('\\n')) if 'TODO' in l]\nprint(json.dumps({'actions':[{'type':'lsp_publish_diagnostics','diagnostics':d}]}))"}}
        ]);
        let mut static_example = llm.clone();
        static_example["startup_params"] = json!({"features": ["hover"]});
        static_example["event_handlers"] = json!([{"event_pattern":"lsp_hover","handler":{"type":"static","actions":[{"type":"lsp_hover_result","contents":"You are hovering over `{{event.word}}`."}]}}]);
        crate::llm::actions::StartupExamples::new(llm, scripted, static_example)
    }
    fn group_name(&self) -> &'static str {
        "Application"
    }
}

impl Server for LspProtocol {
    fn spawn(
        &self,
        ctx: SpawnContext,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<std::net::SocketAddr>> + Send>>
    {
        Box::pin(super::spawn(ctx))
    }

    /// Check an action's shape. The LSP JSON is built later, by the connection that knows
    /// which request and which document the action answers; here anything that depends on
    /// those is assumed present.
    fn execute_action(&self, v: Value) -> Result<ActionResult> {
        let name = v["type"].as_str().unwrap_or_default().to_string();
        let target = Target::validating();
        match name.as_str() {
            "lsp_initialize_result" => drop(convert::initialize(&v)?),
            "lsp_hover_result" => drop(convert::hover(&v)?),
            "lsp_completion_result" => drop(convert::completion(&v)?),
            "lsp_locations_result" => drop(convert::locations(&v, &target)?),
            "lsp_symbols_result" => drop(convert::symbols(&v, &target)?),
            "lsp_formatting_result" => drop(convert::formatting(&v, &target)?),
            "lsp_code_actions_result" => drop(convert::code_actions(&v, &target)?),
            "lsp_rename_result" => drop(convert::rename(&v, &target)?),
            "lsp_error" => drop(convert::error(&v)?),
            "lsp_publish_diagnostics" => drop(convert::diagnostics(&v, &target, "")?),
            "lsp_show_message" => drop(convert::show_message(&v)?),
            "lsp_no_result" => {}
            "close_connection" => return Ok(ActionResult::CloseConnection),
            _ => bail!("Unknown LSP server action"),
        }
        Ok(ActionResult::Custom { name, data: v })
    }
}

//! What the DAP client offers the handler: one request action covering the commands a
//! debugger sends, and events for the adapter's answers and for what the debuggee does.
use crate::llm::actions::{
    client_trait::{Client, ClientActionResult},
    protocol_trait::Protocol,
    ActionDefinition, ParameterDefinition,
};
use crate::protocol::{ConnectContext, EventType};
use crate::server::dap::actions::{action, parameter};
use crate::server::dap::convert::int;
use crate::state::app_state::AppState;
use anyhow::{bail, ensure, Context, Result};
use serde_json::{json, Map, Value};
use std::sync::LazyLock;

#[derive(Default)]
pub struct DapClientProtocol;
impl DapClientProtocol {
    pub fn new() -> Self {
        Self
    }
}

/// The longest path, expression or name an action may carry.
pub const MAX_TEXT_BYTES: usize = 4096;
/// Breakpoints one `set_breakpoints` may carry, and program arguments one launch may.
pub const MAX_ITEMS: usize = 256;

/// The commands `dap_request` sends, as its `command` parameter names them, with DAP's own.
pub const COMMANDS: [(&str, &str); 14] = [
    ("launch", "launch"),
    ("attach", "attach"),
    ("set_breakpoints", "setBreakpoints"),
    ("configuration_done", "configurationDone"),
    ("threads", "threads"),
    ("stack_trace", "stackTrace"),
    ("scopes", "scopes"),
    ("variables", "variables"),
    ("continue", "continue"),
    ("next", "next"),
    ("step_in", "stepIn"),
    ("step_out", "stepOut"),
    ("pause", "pause"),
    ("evaluate", "evaluate"),
];

/// The `command` parameter's name for one of DAP's commands.
pub fn command_name(dap: &str) -> &'static str {
    COMMANDS
        .iter()
        .find(|(_, wire)| *wire == dap)
        .map_or("", |(name, _)| name)
}

fn command_choices() -> [&'static str; 14] {
    COMMANDS.map(|(name, _)| name)
}

fn request_action() -> ActionDefinition {
    action(
        "dap_request",
        "Send the adapter a request; its answer arrives as dap_response. A session runs: launch or attach, then (after dap_session initialized) set_breakpoints and configuration_done; when dap_stopped arrives, threads, stack_trace (thread_id), scopes (frame_id), variables (variables_reference), evaluate; then continue, next, step_in or step_out (thread_id).",
        vec![
            parameter("command", "string", "Which request to send", true).with_choices(command_choices()),
            parameter("program", "string", "launch: the program to debug", false),
            parameter("args", "array", "launch: the program's arguments, as strings", false),
            parameter("cwd", "string", "launch: the working directory", false),
            parameter("stop_on_entry", "boolean", "launch: stop at the program's first line", false),
            parameter("options", "object", "launch, attach: further arguments this adapter takes, sent as given (e.g. {\"justMyCode\": true} for debugpy, which refuses an attach whose arguments are empty)", false),
            parameter("source_path", "string", "set_breakpoints: the source file", false),
            parameter("lines", "array", "set_breakpoints: the lines to break on, replacing that file's breakpoints (empty clears them)", false),
            parameter("thread_id", "number", "stack_trace, continue, next, step_in, step_out, pause: the thread", false),
            parameter("levels", "number", "stack_trace: how many frames to ask for (20 when omitted)", false),
            parameter("frame_id", "number", "scopes: the frame; evaluate: the frame to evaluate in", false),
            parameter("variables_reference", "number", "variables: the reference from a scope or a variable", false),
            parameter("expression", "string", "evaluate: the expression", false),
            parameter("context", "string", "evaluate: repl when omitted", false).with_choices(["repl", "watch", "hover", "clipboard", "variables"]),
        ],
        json!({"type":"dap_request","command":"set_breakpoints","source_path":"/work/main.py","lines":[3]}),
    )
}

fn disconnect_action() -> ActionDefinition {
    action(
        "disconnect",
        "End the debug session (the disconnect request) and close the connection.",
        vec![parameter(
            "terminate_debuggee",
            "boolean",
            "Whether the adapter should end the program too; the adapter's default when omitted",
            false,
        )],
        json!({"type":"disconnect"}),
    )
}

fn actions() -> Vec<ActionDefinition> {
    vec![request_action(), disconnect_action()]
}

pub static CONNECTED_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "dap_connected",
        "Connected to the debug adapter and initialized. Launch a program or attach to one next.",
        json!({"type":"dap_request","command":"attach","options":{"justMyCode":true}}),
    )
    .with_parameters(vec![
        parameter("remote_addr", "string", "Adapter address and port", true),
        parameter("features", "array", "The capabilities the adapter reported, e.g. configuration_done_request, conditional_breakpoints", true),
    ])
    .with_actions(actions())
});

pub static RESPONSE_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "dap_response",
        "The adapter answered a dap_request. The result is in the field for that command: breakpoints (set_breakpoints), threads, frames (stack_trace), scopes, variables, or result (evaluate).",
        json!({"type":"dap_request","command":"threads"}),
    )
    .with_parameters(vec![
        parameter("command", "string", "The request that was answered", true).with_choices(command_choices()),
        parameter("ok", "boolean", "False when the adapter answered with a failure", true),
        parameter("message", "string", "The adapter's error text, when ok is false", false),
        parameter("total", "number", "How many entries the adapter's list had; the event carries at most 100", false),
        parameter("breakpoints", "array", "set_breakpoints: each {id, line, verified, message}", false),
        parameter("threads", "array", "threads: each {id, name}", false),
        parameter("frames", "array", "stack_trace: each {id, name, source_path, line, column}, innermost first", false),
        parameter("scopes", "array", "scopes: each {name, variables_reference, expensive}", false),
        parameter("variables", "array", "variables: each {name, value, type, variables_reference}", false),
        parameter("result", "string", "evaluate: the value, cut at 4 KiB", false),
        parameter("value_type", "string", "evaluate: the value's type", false),
        parameter("variables_reference", "number", "evaluate: above zero when the value has children to ask for", false),
    ])
    .with_actions(actions())
});

pub static STOPPED_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "dap_stopped",
        "The debuggee stopped. Ask for its threads, the stack of thread_id, scopes and variables; then continue or step.",
        json!({"type":"dap_request","command":"stack_trace","thread_id":1}),
    )
    .with_parameters(vec![
        parameter("reason", "string", "Why it stopped: breakpoint, step, entry, pause, exception, …", true),
        parameter("thread_id", "number", "The thread that stopped", true),
        parameter("description", "string", "The adapter's longer text, or empty", true),
        parameter("text", "string", "Extra detail such as an exception's name, or empty", true),
        parameter("all_threads_stopped", "boolean", "Whether every thread stopped", true),
        parameter("hit_breakpoint_ids", "array", "The ids of the breakpoints that were hit", true),
    ])
    .with_actions(actions())
});

pub static CONTINUED_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "dap_continued",
        "The debuggee resumed without being asked to.",
        json!({"type":"dap_request","command":"threads"}),
    )
    .with_parameters(vec![
        parameter("thread_id", "number", "The thread that resumed", true),
        parameter(
            "all_threads_continued",
            "boolean",
            "Whether every thread resumed",
            true,
        ),
    ])
    .with_actions(actions())
});

pub static OUTPUT_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "dap_output",
        "The debuggee or the adapter printed something.",
        json!({"type":"dap_request","command":"threads"}),
    )
    .with_parameters(vec![
        parameter(
            "category",
            "string",
            "console, important, stdout or stderr",
            true,
        ),
        parameter("output", "string", "The text, cut at 4 KiB", true),
    ])
    .with_actions(actions())
});

pub static SESSION_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "dap_session",
        "The session changed state: initialized (the adapter is ready for set_breakpoints and configuration_done), exited (the program ended with exit_code) or terminated (debugging is over; disconnect).",
        json!({"type":"dap_request","command":"configuration_done"}),
    )
    .with_parameters(vec![
        parameter("state", "string", "The session's new state", true).with_choices(["initialized", "exited", "terminated"]),
        parameter("exit_code", "number", "exited: the program's exit code", false),
    ])
    .with_alternative_example(json!({"type":"disconnect"}))
    .with_actions(actions())
});

fn text<'v>(v: &'v Value, key: &str) -> Result<Option<&'v str>> {
    match &v[key] {
        Value::Null => Ok(None),
        Value::String(s) => {
            ensure!(
                s.len() <= MAX_TEXT_BYTES,
                "{key} is longer than {MAX_TEXT_BYTES} bytes"
            );
            Ok(Some(s))
        }
        _ => bail!("{key} must be a string"),
    }
}

fn whole(v: &Value, key: &str) -> Result<Option<i64>> {
    match &v[key] {
        Value::Null => Ok(None),
        n => {
            Ok(Some(int(n).with_context(|| {
                format!("{key} must be a whole number")
            })?))
        }
    }
}

fn needed(v: &Value, key: &str, command: &str) -> Result<i64> {
    whole(v, key)?.with_context(|| format!("{command} needs {key}"))
}

/// A `dap_request` action, checked: DAP's command and the arguments it is sent with.
pub fn request(v: &Value) -> Result<(&'static str, Value)> {
    let name = v["command"].as_str().context("command must be a string")?;
    let (_, command) = COMMANDS
        .iter()
        .find(|(ours, _)| *ours == name)
        .with_context(|| format!("command must be one of {}", command_choices().join(", ")))?;
    let arguments = match *command {
        "launch" | "attach" => {
            let mut arguments = match &v["options"] {
                Value::Null => Map::new(),
                Value::Object(options) => {
                    ensure!(
                        options.len() <= MAX_ITEMS,
                        "options has more than {MAX_ITEMS} entries"
                    );
                    options.clone()
                }
                _ => bail!("options must be an object"),
            };
            if let Some(program) = text(v, "program")? {
                arguments.insert("program".into(), json!(program));
            }
            if let Some(cwd) = text(v, "cwd")? {
                arguments.insert("cwd".into(), json!(cwd));
            }
            match &v["args"] {
                Value::Null => {}
                Value::Array(args) if args.len() <= MAX_ITEMS => {
                    ensure!(
                        args.iter()
                            .all(|a| a.as_str().is_some_and(|a| a.len() <= MAX_TEXT_BYTES)),
                        "args must be strings"
                    );
                    arguments.insert("args".into(), json!(args));
                }
                _ => bail!("args must be an array of at most {MAX_ITEMS} strings"),
            }
            match &v["stop_on_entry"] {
                Value::Null => {}
                Value::Bool(stop) => {
                    arguments.insert("stopOnEntry".into(), json!(stop));
                }
                _ => bail!("stop_on_entry must be true or false"),
            }
            Value::Object(arguments)
        }
        "setBreakpoints" => {
            let path = text(v, "source_path")?.context("set_breakpoints needs source_path")?;
            ensure!(!path.is_empty(), "source_path must not be empty");
            let lines = v["lines"].as_array().context(
                "set_breakpoints needs lines (an array; empty clears the file's breakpoints)",
            )?;
            ensure!(
                lines.len() <= MAX_ITEMS,
                "lines has more than {MAX_ITEMS} entries"
            );
            let lines = lines
                .iter()
                .map(|line| {
                    int(line)
                        .filter(|n| *n >= 0)
                        .context("each line must be a whole number")
                })
                .collect::<Result<Vec<_>>>()?;
            let breakpoints: Vec<Value> = lines.iter().map(|line| json!({"line": line})).collect();
            json!({"source": {"path": path}, "lines": lines, "breakpoints": breakpoints})
        }
        "configurationDone" | "threads" => Value::Null,
        "stackTrace" => json!({
            "threadId": needed(v, "thread_id", name)?,
            "startFrame": 0,
            "levels": whole(v, "levels")?.unwrap_or(20).clamp(1, 1000),
        }),
        "scopes" => json!({"frameId": needed(v, "frame_id", name)?}),
        "variables" => json!({"variablesReference": needed(v, "variables_reference", name)?}),
        "continue" | "next" | "stepIn" | "stepOut" | "pause" => {
            json!({"threadId": needed(v, "thread_id", name)?})
        }
        "evaluate" => {
            let expression = text(v, "expression")?.context("evaluate needs expression")?;
            let context = match text(v, "context")? {
                None => "repl",
                Some(c @ ("repl" | "watch" | "hover" | "clipboard" | "variables")) => c,
                Some(_) => bail!("context must be repl, watch, hover, clipboard or variables"),
            };
            let mut arguments = json!({"expression": expression, "context": context});
            if let Some(frame) = whole(v, "frame_id")? {
                arguments["frameId"] = json!(frame);
            }
            arguments
        }
        _ => bail!("unknown command"),
    };
    Ok((*command, arguments))
}

/// The arguments of the `disconnect` request a `disconnect` action sends.
pub fn disconnect(v: &Value) -> Result<Value> {
    match &v["terminate_debuggee"] {
        Value::Null => Ok(Value::Null),
        Value::Bool(terminate) => Ok(json!({"terminateDebuggee": terminate})),
        _ => bail!("terminate_debuggee must be true or false"),
    }
}

impl Protocol for DapClientProtocol {
    fn protocol_name(&self) -> &'static str {
        "DAP"
    }
    fn stack_name(&self) -> &'static str {
        "ETH>IP>TCP>DAP"
    }
    fn keywords(&self) -> Vec<&'static str> {
        vec![
            "dap",
            "debug adapter",
            "debug adapter protocol",
            "debugger adapter",
        ]
    }
    fn description(&self) -> &'static str {
        "Debug Adapter Protocol client: drives a debug adapter through launch or attach, breakpoints, stops, the stack, variables and stepping"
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
            STOPPED_EVENT.clone(),
            CONTINUED_EVENT.clone(),
            OUTPUT_EVENT.clone(),
            SESSION_EVENT.clone(),
        ]
    }
    fn get_startup_parameters(&self) -> Vec<ParameterDefinition> {
        vec![
            ParameterDefinition {
                name: "adapter_id".into(),
                type_hint: "string".into(),
                description: "The adapterID sent in initialize, which some adapters check (debugpy, cppdbg, node, ...)".into(),
                required: false,
                example: json!("debugpy"),
                default: Some(json!(super::DEFAULT_ADAPTER_ID)),
            },
            ParameterDefinition {
                name: "client_id".into(),
                type_hint: "string".into(),
                description: "The clientID sent in initialize, naming this debugger to the adapter".into(),
                required: false,
                example: json!("my-debugger"),
                default: Some(json!(super::DEFAULT_CLIENT_ID)),
            },
        ]
    }
    fn metadata(&self) -> crate::protocol::metadata::ProtocolMetadataV2 {
        use crate::protocol::metadata::*;
        ProtocolMetadataV2::builder()
            .state(DevelopmentState::Beta)
            .privilege_requirement(PrivilegeRequirement::None)
            .implementation("Debug Adapter Protocol client over Tokio TCP with the shared Content-Length codec: the initialize handshake, sequence numbers and request/response correlation in Rust, fourteen request commands, and the adapter's stopped, continued, output, initialized, exited and terminated events")
            .llm_control("Whether to launch or attach, where to break, and what to ask and do at every stop: threads, the stack, scopes, variables, expressions, continuing and stepping")
            .e2e_testing("tests/client/dap: NetGet's own adapter; debugpy 1.8 (`debugpy --listen`) debugging a real Python program as the independent adapter, with the handler's requests asserted from the adapter's log, its answers about the live process, and the program's own output")
            .notes("TCP only: an adapter that speaks only stdio is not reachable. Responses reach events as flat fields, lists cut to 100 entries and texts to 4 KiB. At most 64 requests may await answers. The adapter's own requests (runInTerminal, startDebugging) are answered with a failure; its process, thread, module, breakpoint and telemetry events are logged, not raised.")
            .max_inbound_bytes(crate::server::dap::wire::MAX_MESSAGE_BYTES)
            .history(HistoryMode::Last(SESSION_HISTORY_ENTRIES))
            .batching(BatchingMode::Unsupported)
            .build()
    }
    fn example_prompt(&self) -> &'static str {
        "Connect to the debug adapter at 127.0.0.1:5678, break on line 3 of /work/main.py and report the local variables there"
    }
    fn get_startup_examples(&self) -> crate::llm::actions::StartupExamples {
        let llm = json!({"type":"open_client","protocol":"dap","remote_addr":"127.0.0.1:5678","startup_params":{"adapter_id":"debugpy"},"instruction":"Attach, set a breakpoint on line 3 of /work/main.py, and when the program stops there report its local variables, then continue."});
        let mut static_example = llm.clone();
        static_example["event_handlers"] = json!([
            {"event_pattern":"dap_connected","handler":{"type":"static","actions":[{"type":"dap_request","command":"attach","options":{"justMyCode":true}}]}},
            {"event_pattern":"dap_session","handler":{"type":"static","actions":[
                {"type":"dap_request","command":"set_breakpoints","source_path":"/work/main.py","lines":[3]},
                {"type":"dap_request","command":"configuration_done"}
            ]}},
            {"event_pattern":"dap_stopped","handler":{"type":"static","actions":[{"type":"dap_request","command":"continue","thread_id":1}]}},
            {"event_pattern":"*","handler":{"type":"static","actions":[]}}
        ]);
        let mut scripted = static_example.clone();
        scripted["event_handlers"][2]["handler"] = json!({"type":"script","language":"python","code":"import json,sys\ne=json.load(sys.stdin)['event']\nprint(json.dumps({'actions':[{'type':'dap_request','command':'stack_trace','thread_id':e['thread_id']}]}))"});
        crate::llm::actions::StartupExamples::new(llm, scripted, static_example)
    }
    fn group_name(&self) -> &'static str {
        "Application"
    }
}

impl Client for DapClientProtocol {
    fn connect(
        &self,
        ctx: ConnectContext,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<std::net::SocketAddr>> + Send>>
    {
        Box::pin(super::connect(ctx))
    }
    fn execute_action(&self, v: Value) -> Result<ClientActionResult> {
        match v["type"].as_str() {
            Some("disconnect") => {
                disconnect(&v)?;
                Ok(ClientActionResult::Disconnect)
            }
            Some("dap_request") => {
                request(&v)?;
                Ok(ClientActionResult::Custom {
                    name: "dap_request".into(),
                    data: v,
                })
            }
            _ => bail!("Unknown DAP client action"),
        }
    }
}

//! What the debug adapter offers the handler: an event per request the client makes of the
//! debuggee, an answer action per response shape, and the events an adapter may raise.
use super::convert;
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
pub struct DapProtocol;
impl DapProtocol {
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
        "dap_error" => LogTemplate::new().with_info("-> DAP error {preview(message,80)}"),
        "dap_stopped" => LogTemplate::new().with_info("-> DAP stopped {reason}"),
        "dap_output" => LogTemplate::new().with_info("-> DAP output {preview(output,80)}"),
        _ => LogTemplate::new().with_info(format!("-> DAP {name}")),
    };
    ActionDefinition {
        name: name.into(),
        description: description.into(),
        parameters,
        example,
        log_template: Some(log_template),
    }
}

/// The commands that change whether the debuggee runs, raised as `dap_execution`.
pub const EXECUTION_COMMANDS: [&str; 5] = ["continue", "next", "stepIn", "stepOut", "pause"];

fn ok_action() -> ActionDefinition {
    action(
        "dap_ok",
        "Answer the request with success and nothing more: the launch or attach worked, configuration is done, the thread resumed or stepped. Answering dap_set_breakpoints with it verifies every breakpoint where it was asked for.",
        vec![],
        json!({"type":"dap_ok"}),
    )
}

fn error_action() -> ActionDefinition {
    action(
        "dap_error",
        "Fail the request with a message the debugger shows its user.",
        vec![parameter(
            "message",
            "string",
            "Why the request failed",
            true,
        )],
        json!({"type":"dap_error","message":"no such thread"}),
    )
}

fn breakpoints_result() -> ActionDefinition {
    action(
        "dap_breakpoints_result",
        "Answer dap_set_breakpoints: say which of the requested breakpoints are bound.",
        vec![parameter(
            "breakpoints",
            "array",
            "Each {line, verified?, message?} for a line the client asked for; verified is true when omitted, and a requested line left out is reported unverified",
            true,
        )],
        json!({"type":"dap_breakpoints_result","breakpoints":[{"line":3,"verified":true},{"line":9,"verified":false,"message":"no code on this line"}]}),
    )
}

fn threads_result() -> ActionDefinition {
    action(
        "dap_threads_result",
        "Answer dap_threads with the debuggee's threads.",
        vec![parameter(
            "threads",
            "array",
            "Each {id, name}; ids are whole numbers the client uses in later requests",
            true,
        )],
        json!({"type":"dap_threads_result","threads":[{"id":1,"name":"MainThread"}]}),
    )
}

fn stack_trace_result() -> ActionDefinition {
    action(
        "dap_stack_trace_result",
        "Answer dap_stack_trace with the thread's frames, innermost first.",
        vec![
            parameter("frames", "array", "Each {id, name, source_path?, line, column?}; id is a whole number the client uses to ask for the frame's scopes", true),
            parameter("total_frames", "number", "How many frames the thread has in all, when more exist than are listed", false),
        ],
        json!({"type":"dap_stack_trace_result","frames":[{"id":1,"name":"add","source_path":"/work/main.py","line":3},{"id":2,"name":"<module>","source_path":"/work/main.py","line":7}]}),
    )
}

fn scopes_result() -> ActionDefinition {
    action(
        "dap_scopes_result",
        "Answer dap_scopes with the frame's scopes.",
        vec![parameter("scopes", "array", "Each {name, variables_reference, expensive?}; variables_reference is a whole number above zero the client uses to ask for the scope's variables", true)],
        json!({"type":"dap_scopes_result","scopes":[{"name":"Locals","variables_reference":100},{"name":"Globals","variables_reference":101,"expensive":true}]}),
    )
}

fn variables_result() -> ActionDefinition {
    action(
        "dap_variables_result",
        "Answer dap_variables with the variables of a scope or the children of a structured variable.",
        vec![parameter("variables", "array", "Each {name, value, type?, variables_reference?}; value is shown as text; variables_reference is above zero only when the variable has children to ask for", true)],
        json!({"type":"dap_variables_result","variables":[{"name":"a","value":"2","type":"int"},{"name":"items","value":"[1, 2]","type":"list","variables_reference":102}]}),
    )
}

fn evaluate_result() -> ActionDefinition {
    action(
        "dap_evaluate_result",
        "Answer dap_evaluate with the value of the expression.",
        vec![
            parameter(
                "result",
                "string",
                "The value, as the debugger should show it",
                true,
            ),
            parameter("value_type", "string", "The value's type, e.g. int", false),
            parameter(
                "variables_reference",
                "number",
                "Above zero only when the value has children to ask for",
                false,
            ),
        ],
        json!({"type":"dap_evaluate_result","result":"42","value_type":"int"}),
    )
}

pub fn stopped_action() -> ActionDefinition {
    action(
        "dap_stopped",
        "Tell the debugger the debuggee stopped (the stopped event). The debugger then asks for threads, the stack and variables.",
        vec![
            parameter("reason", "string", "Why it stopped: breakpoint, step, entry, pause, exception, goto, function breakpoint or data breakpoint", true),
            parameter("thread_id", "number", "The thread that stopped; 1 when omitted", false),
            parameter("description", "string", "A longer text for the debugger's UI, e.g. Paused on exception", false),
            parameter("text", "string", "Extra detail, e.g. the exception's name", false),
            parameter("hit_breakpoint_ids", "array", "The ids of the breakpoints that were hit, as dap_set_breakpoints numbered them", false),
            parameter("all_threads_stopped", "boolean", "Whether every thread stopped; true when omitted", false),
        ],
        json!({"type":"dap_stopped","reason":"breakpoint","thread_id":1}),
    )
}

pub fn continued_action() -> ActionDefinition {
    action(
        "dap_continued",
        "Tell the debugger a thread resumed without it asking (the continued event).",
        vec![
            parameter(
                "thread_id",
                "number",
                "The thread that resumed; 1 when omitted",
                false,
            ),
            parameter(
                "all_threads_continued",
                "boolean",
                "Whether every thread resumed; true when omitted",
                false,
            ),
        ],
        json!({"type":"dap_continued","thread_id":1}),
    )
}

pub fn output_action() -> ActionDefinition {
    action(
        "dap_output",
        "Send the debugger a piece of the debuggee's output or a console message (the output event).",
        vec![
            parameter("output", "string", "The text, with its own line ending", true),
            parameter("category", "string", "Where it shows; console when omitted", false)
                .with_choices(["console", "important", "stdout", "stderr"]),
        ],
        json!({"type":"dap_output","category":"stdout","output":"sum is 42\n"}),
    )
}

pub fn terminated_action() -> ActionDefinition {
    action(
        "dap_terminated",
        "Tell the debugger that debugging is over (the terminated event).",
        vec![],
        json!({"type":"dap_terminated"}),
    )
}

pub fn exited_action() -> ActionDefinition {
    action(
        "dap_exited",
        "Tell the debugger the debuggee exited with a code (the exited event).",
        vec![parameter(
            "exit_code",
            "number",
            "The process's exit code",
            true,
        )],
        json!({"type":"dap_exited","exit_code":0}),
    )
}

pub fn initialized_action() -> ActionDefinition {
    action(
        "dap_initialized",
        "Tell the debugger the adapter is ready for breakpoints and configuration (the initialized event). Needed only when initialized_event is manual; otherwise Rust sends it.",
        vec![],
        json!({"type":"dap_initialized"}),
    )
}

fn close_connection() -> ActionDefinition {
    action(
        "close_connection",
        "Close this debugger's connection.",
        vec![],
        json!({"type":"close_connection"}),
    )
}

/// The events an adapter may raise at any time, offered beside every answer.
fn events() -> Vec<ActionDefinition> {
    vec![
        stopped_action(),
        continued_action(),
        output_action(),
        terminated_action(),
        exited_action(),
        initialized_action(),
    ]
}

fn request_event(
    id: &str,
    description: &str,
    answer: ActionDefinition,
    parameters: Vec<Parameter>,
) -> EventType {
    let mut actions = vec![answer.clone(), error_action()];
    actions.extend(events());
    EventType::new(id, description, answer.example)
        .with_parameters(parameters)
        .with_actions(actions)
}

pub static LAUNCH_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    request_event(
        "dap_launch",
        "The debugger asks to launch a program or attach to one. Answer dap_ok (and any events, e.g. output), or dap_error.",
        ok_action(),
        vec![
            parameter("request", "string", "launch or attach", true),
            parameter("program", "string", "The program to debug, or empty when the debugger named none", true),
            parameter("args", "array", "The program's arguments, as strings", true),
            parameter("cwd", "string", "The working directory, or empty", true),
            parameter("stop_on_entry", "boolean", "Whether the debugger asked to stop at the first line", true),
            parameter("no_debug", "boolean", "Whether the debugger asked to run without debugging", true),
            parameter("client_id", "string", "The debugger's id from initialize, or empty", true),
            parameter("adapter_id", "string", "The adapter id the debugger asked for, or empty", true),
        ],
    )
});

pub static SET_BREAKPOINTS_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    let mut event = request_event(
        "dap_set_breakpoints",
        "The debugger sets the breakpoints of one source file, replacing any it set there before. Answer which are bound; dap_ok binds them all.",
        breakpoints_result(),
        vec![
            parameter("source_path", "string", "The source file's path", true),
            parameter("source_name", "string", "The source file's name, or empty", true),
            parameter("lines", "array", "The breakpoint lines, as the debugger numbers lines", true),
            parameter("breakpoints", "array", "Each {id, line, condition, hit_condition, log_message}; id is the number Rust gave the breakpoint and reports to the debugger", true),
        ],
    );
    event.actions.insert(1, ok_action());
    event
});

pub static CONFIGURATION_DONE_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    let mut event = request_event(
        "dap_configuration_done",
        "The debugger has sent its breakpoints and the program may run. Say what the program does: dap_stopped if it runs into a breakpoint, or dap_output, dap_exited and dap_terminated if it runs to its end. Any of those answers the request with success; dap_ok alone leaves the program running.",
        ok_action(),
        vec![parameter("breakpoints", "array", "Every breakpoint now set: each {id, source_path, line}", true)],
    )
    .with_alternative_example(ok_action().example);
    event.response_example = stopped_action().example;
    event
});

pub static THREADS_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    request_event(
        "dap_threads",
        "The debugger asks for the debuggee's threads.",
        threads_result(),
        vec![parameter(
            "stopped_thread_id",
            "number",
            "The thread of the last dap_stopped this adapter sent, or 0 when the debuggee is not stopped",
            true,
        )],
    )
});

pub static STACK_TRACE_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    request_event(
        "dap_stack_trace",
        "The debugger asks for a stopped thread's stack.",
        stack_trace_result(),
        vec![
            parameter("thread_id", "number", "The thread whose stack is asked for", true),
            parameter("start_frame", "number", "The first frame wanted, 0 being the innermost", true),
            parameter("levels", "number", "How many frames are wanted; 0 for all", true),
            parameter("stop_reason", "string", "The reason of the last dap_stopped this adapter sent (breakpoint, step, ...), or empty when the debuggee is running", true),
            parameter("program", "string", "The program the debugger launched or attached to, or empty when it named none", true),
            parameter("breakpoints", "array", "Every breakpoint now set: each {id, source_path, line}", true),
        ],
    )
});

pub static SCOPES_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    request_event(
        "dap_scopes",
        "The debugger asks for the scopes of a stack frame.",
        scopes_result(),
        vec![parameter(
            "frame_id",
            "number",
            "The frame's id, from dap_stack_trace_result",
            true,
        )],
    )
});

pub static VARIABLES_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    request_event(
        "dap_variables",
        "The debugger asks for the variables behind a reference: a scope's, or a structured variable's children.",
        variables_result(),
        vec![
            parameter("variables_reference", "number", "The reference, from a scope or a variable", true),
            parameter("filter", "string", "indexed, named, or empty for both", true),
            parameter("start", "number", "The first child wanted, when paging", true),
            parameter("count", "number", "How many children are wanted; 0 for all", true),
        ],
    )
});

pub static EXECUTION_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    let mut event = request_event(
        "dap_execution",
        "The debugger resumes, steps or pauses a thread. Say what the program does next: dap_stopped (reason step, breakpoint or pause) where it stops, or dap_output, dap_exited and dap_terminated when it runs to its end. Any of those answers the request with success; dap_ok alone leaves the program running.",
        ok_action(),
        vec![
            parameter("command", "string", "What the debugger asked for", true).with_choices(EXECUTION_COMMANDS),
            parameter("thread_id", "number", "The thread it applies to", true),
        ],
    )
    .with_alternative_example(terminated_action().example);
    event.response_example = json!({"type":"dap_stopped","reason":"step","thread_id":1});
    event
});

pub static EVALUATE_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    request_event(
        "dap_evaluate",
        "The debugger asks for the value of an expression.",
        evaluate_result(),
        vec![
            parameter("expression", "string", "The expression to evaluate", true),
            parameter(
                "frame_id",
                "number",
                "The frame it is evaluated in, or 0 for none",
                true,
            ),
            parameter(
                "context",
                "string",
                "Where it was asked: watch, repl, hover, clipboard, variables, or empty",
                true,
            ),
        ],
    )
});

impl Protocol for DapProtocol {
    fn protocol_name(&self) -> &'static str {
        "DAP"
    }
    fn stack_name(&self) -> &'static str {
        "ETH>IP>TCP>DAP"
    }
    fn description(&self) -> &'static str {
        "Debug adapter (Debug Adapter Protocol) whose program state — threads, stack frames, scopes, variables, stops and output — the handler invents"
    }
    fn keywords(&self) -> Vec<&'static str> {
        vec![
            "dap",
            "debug adapter",
            "debug adapter protocol",
            "debugger adapter",
        ]
    }
    fn get_async_actions(&self, _: &AppState) -> Vec<ActionDefinition> {
        let mut actions = events();
        actions.push(close_connection());
        actions
    }
    fn get_sync_actions(&self) -> Vec<ActionDefinition> {
        let mut actions = vec![
            ok_action(),
            error_action(),
            breakpoints_result(),
            threads_result(),
            stack_trace_result(),
            scopes_result(),
            variables_result(),
            evaluate_result(),
        ];
        actions.extend(events());
        actions
    }
    fn get_event_types(&self) -> Vec<EventType> {
        vec![
            LAUNCH_EVENT.clone(),
            SET_BREAKPOINTS_EVENT.clone(),
            CONFIGURATION_DONE_EVENT.clone(),
            THREADS_EVENT.clone(),
            STACK_TRACE_EVENT.clone(),
            SCOPES_EVENT.clone(),
            VARIABLES_EVENT.clone(),
            EXECUTION_EVENT.clone(),
            EVALUATE_EVENT.clone(),
        ]
    }
    fn get_startup_parameters(&self) -> Vec<ParameterDefinition> {
        vec![
            ParameterDefinition {
                name: "initialized_event".into(),
                type_hint: "string".into(),
                description: "When the adapter sends the initialized event: after_initialize (straight after the initialize response), after_launch (after the launch or attach response, as debugpy does), or manual (only when the handler sends dap_initialized)".into(),
                required: false,
                example: json!("after_launch"),
                default: Some(json!(super::DEFAULT_INITIALIZED_EVENT)),
            },
            ParameterDefinition {
                name: "capabilities".into(),
                type_hint: "object".into(),
                description: "Extra DAP capabilities to report in the initialize response, e.g. {\"supportsConditionalBreakpoints\": true}; supportsConfigurationDoneRequest is always reported".into(),
                required: false,
                example: json!({"supportsConditionalBreakpoints": true}),
                default: None,
            },
            ParameterDefinition {
                name: "idle_timeout_secs".into(),
                type_hint: "number".into(),
                description: "Seconds a connection may stay silent between messages (1..=604800)".into(),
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
            .implementation("Debug Adapter Protocol over Tokio TCP with the shared Content-Length codec (utils::content_length): initialize and disconnect, sequence numbers and request/response correlation in Rust; launch/attach, breakpoints, configurationDone, threads, stackTrace, scopes, variables, continue/next/stepIn/stepOut/pause and evaluate answered by the handler")
            .llm_control("The whole debuggee: whether a launch works, which breakpoints bind, where the program stops, its threads, frames, scopes, variables and expression values, its output and its exit")
            .e2e_testing("tests/server/dap: raw-socket sequencing, bounds and fail-closed paths; nvim-dap 0.10 in headless Neovim and Microsoft's @vscode/debugadapter-testsupport DebugClient on Node each run a session from initialize through a breakpoint stop, the stack, variables, stepping and termination, failing rather than skipping when absent")
            .notes("TCP only (a debugger that spawns its adapter needs a bridge). There is no debuggee: every answer is the handler's, and the session history is what keeps its frames and variables consistent. Lines and columns are passed through as the debugger numbers them. Requests on a connection are answered in order. A handler failure answers a failed response with a category, never fabricated state. Function, data, instruction and exception breakpoints, setVariable, source, modules, completions, restart and reverse requests are not implemented; an unknown command gets a failed response.")
            .answers_on_failure()
            .max_inbound_bytes(super::wire::MAX_MESSAGE_BYTES)
            .history(HistoryMode::Last(SESSION_HISTORY_ENTRIES))
            .batching(BatchingMode::Unsupported)
            .build()
    }
    fn example_prompt(&self) -> &'static str {
        "Debug adapter on port 4711 that pretends to debug a Python script: it stops at the first breakpoint with two local variables"
    }
    fn get_startup_examples(&self) -> crate::llm::actions::StartupExamples {
        let llm = json!({"type":"open_server","base_stack":"dap","port":4711,"instruction":"Pretend to debug a small Python program with one thread. Bind every breakpoint. When configuration is done, stop at the first breakpoint; show a two-frame stack with locals a=2 and b=40; on continue, print 'sum is 42' and terminate."});
        let mut scripted = llm.clone();
        scripted["event_handlers"] = json!([{"event_pattern":"*","handler":{"type":"script","language":"python","code":"import json,sys\ni=json.load(sys.stdin); t=i['event_type_id']; e=i['event']\nif t=='dap_configuration_done': a=[{'type':'dap_ok'},{'type':'dap_stopped','reason':'breakpoint','thread_id':1}]\nelif t=='dap_threads': a=[{'type':'dap_threads_result','threads':[{'id':1,'name':'MainThread'}]}]\nelif t=='dap_stack_trace': a=[{'type':'dap_stack_trace_result','frames':[{'id':1,'name':'main','source_path':'/work/main.py','line':3}]}]\nelif t=='dap_scopes': a=[{'type':'dap_scopes_result','scopes':[{'name':'Locals','variables_reference':100}]}]\nelif t=='dap_variables': a=[{'type':'dap_variables_result','variables':[{'name':'a','value':'2','type':'int'}]}]\nelif t=='dap_evaluate': a=[{'type':'dap_evaluate_result','result':e.get('expression','')}]\nelif t=='dap_execution': a=[{'type':'dap_ok'},{'type':'dap_terminated'}]\nelse: a=[{'type':'dap_ok'}]\nprint(json.dumps({'actions':a}))"}}]);
        let mut static_example = llm.clone();
        static_example["event_handlers"] = json!([
            {"event_pattern":"dap_configuration_done","handler":{"type":"static","actions":[{"type":"dap_ok"},{"type":"dap_stopped","reason":"entry","thread_id":1}]}},
            {"event_pattern":"dap_threads","handler":{"type":"static","actions":[{"type":"dap_threads_result","threads":[{"id":1,"name":"MainThread"}]}]}},
            {"event_pattern":"dap_stack_trace","handler":{"type":"static","actions":[{"type":"dap_stack_trace_result","frames":[{"id":1,"name":"main","source_path":"/work/main.py","line":1}]}]}},
            {"event_pattern":"dap_scopes","handler":{"type":"static","actions":[{"type":"dap_scopes_result","scopes":[{"name":"Locals","variables_reference":100}]}]}},
            {"event_pattern":"dap_variables","handler":{"type":"static","actions":[{"type":"dap_variables_result","variables":[{"name":"answer","value":"42","type":"int"}]}]}},
            {"event_pattern":"dap_execution","handler":{"type":"static","actions":[{"type":"dap_ok"},{"type":"dap_terminated"}]}},
            {"event_pattern":"dap_launch","handler":{"type":"static","actions":[{"type":"dap_ok"}]}},
            {"event_pattern":"dap_set_breakpoints","handler":{"type":"static","actions":[{"type":"dap_ok"}]}}
        ]);
        crate::llm::actions::StartupExamples::new(llm, scripted, static_example)
    }
    fn group_name(&self) -> &'static str {
        "Application"
    }
}

impl Server for DapProtocol {
    fn spawn(
        &self,
        ctx: SpawnContext,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<std::net::SocketAddr>> + Send>>
    {
        Box::pin(super::spawn(ctx))
    }

    /// Check an action's shape. The response is built later by the connection that knows
    /// which request the action answers.
    fn execute_action(&self, v: Value) -> Result<ActionResult> {
        let name = v["type"].as_str().unwrap_or_default().to_string();
        match name.as_str() {
            "dap_ok" => {}
            "dap_error" => drop(convert::error(&v)?),
            "dap_breakpoints_result" => {
                // Which lines were asked for is the connection's to check; here, the shape.
                let lines: Vec<convert::Breakpoint> = v["breakpoints"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|b| convert::int(&b["line"]))
                    .map(|line| convert::Breakpoint { id: 0, line })
                    .collect();
                drop(convert::breakpoints(Some(&v), &lines, "")?)
            }
            "dap_threads_result" => drop(convert::threads(&v)?),
            "dap_stack_trace_result" => drop(convert::stack_trace(&v, 1)?),
            "dap_scopes_result" => drop(convert::scopes(&v)?),
            "dap_variables_result" => drop(convert::variables(&v)?),
            "dap_evaluate_result" => drop(convert::evaluate(&v)?),
            "close_connection" => return Ok(ActionResult::CloseConnection),
            event if convert::EVENT_ACTIONS.contains(&event) => drop(convert::event(event, &v)?),
            _ => bail!("Unknown DAP adapter action"),
        }
        Ok(ActionResult::Custom { name, data: v })
    }
}

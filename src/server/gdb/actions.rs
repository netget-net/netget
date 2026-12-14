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
pub struct GdbProtocol;
impl GdbProtocol {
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
        "gdb_stop_reply" => LogTemplate::new().with_info("-> GDB stop reason={reason}"),
        "gdb_memory" => LogTemplate::new().with_debug("-> GDB memory {preview(data,40)}"),
        "gdb_error" => LogTemplate::new().with_info("-> GDB error code={code}"),
        "gdb_monitor_output" => {
            LogTemplate::new().with_info("-> GDB monitor output {preview(output,80)}")
        }
        _ => LogTemplate::new().with_debug(format!("-> GDB {name}")),
    };
    ActionDefinition {
        name: name.into(),
        description: description.into(),
        parameters,
        example,
        log_template: Some(log_template),
    }
}

pub const STOP_REASONS: [&str; 6] = [
    "signal",
    "breakpoint",
    "hardware_breakpoint",
    "watchpoint",
    "exited",
    "terminated",
];

fn stop_reply_action() -> ActionDefinition {
    action(
        "gdb_stop_reply",
        "Say why the debugged program is stopped: on a signal, at a breakpoint or watchpoint, or because it exited or was killed. This is the answer to a resume and to the debugger asking for the current state.",
        vec![
            parameter("reason", "string", "One of signal, breakpoint, hardware_breakpoint, watchpoint, exited, terminated", true),
            parameter("signal", "number", "Signal number (1-255): the signal the program stopped on, or was killed by for terminated. Default 5 (SIGTRAP)", false),
            parameter("thread", "number", "Id of the thread that stopped, 1 or greater. Default 1", false),
            parameter("threads", "array", "Ids of every thread of the program, as numbers. Default: only the stopped thread", false),
            parameter("exit_code", "number", "Exit status (0-255) when the reason is exited", false),
            parameter("watch_address", "string", "Address the watchpoint covers, as 0x hex, when the reason is watchpoint", false),
        ],
        json!({"type":"gdb_stop_reply","reason":"breakpoint","thread":1}),
    )
}

fn registers_action() -> ActionDefinition {
    action(
        "gdb_registers",
        "Give the register values of the thread asked about. Registers left out are reported to the debugger as unavailable, not as zero.",
        vec![parameter(
            "registers",
            "object",
            "Register name to value: a 0x hex string or a non-negative number. Names are the event's register_names; pc, sp, fp and flags are accepted as aliases",
            true,
        )],
        json!({"type":"gdb_registers","registers":{"pc":"0x401000","sp":"0x7ffe0000"}}),
    )
}

fn memory_action() -> ActionDefinition {
    action(
        "gdb_memory",
        "Give the bytes at the address asked about. Fewer bytes than asked for is allowed; more is cut to the length asked for.",
        vec![
            parameter("data", "string", "The memory contents, in the given encoding", true),
            parameter("encoding", "string", "hex (two digits per byte, the default) or utf8 (the text's own bytes)", false),
        ],
        json!({"type":"gdb_memory","data":"554889e5","encoding":"hex"}),
    )
}

fn ok_action() -> ActionDefinition {
    action(
        "gdb_ok",
        "Report that the write, breakpoint change or other request succeeded",
        vec![],
        json!({"type":"gdb_ok"}),
    )
}

fn error_action() -> ActionDefinition {
    action(
        "gdb_error",
        "Refuse the request with an error number, for example memory that cannot be read",
        vec![parameter(
            "code",
            "number",
            "Error number 0-255, sent as two hex digits. Default 1",
            false,
        )],
        json!({"type":"gdb_error","code":1}),
    )
}

fn unsupported_action() -> ActionDefinition {
    action(
        "gdb_unsupported",
        "Say this kind of breakpoint or watchpoint is not supported, so the debugger falls back to another kind",
        vec![],
        json!({"type":"gdb_unsupported"}),
    )
}

fn monitor_output_action() -> ActionDefinition {
    action(
        "gdb_monitor_output",
        "Answer a monitor command with the text it prints on the debugger's console",
        vec![parameter(
            "output",
            "string",
            "Console text of the command; empty when it prints nothing",
            true,
        )],
        json!({"type":"gdb_monitor_output","output":"target halted\n"}),
    )
}

fn thread_parameter() -> Parameter {
    parameter(
        "thread",
        "number",
        "Id of the thread the request is about",
        true,
    )
}

pub static STOP_QUERY_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "gdb_stop_query",
        "A debugger attached and needs to know the state of the program: why it is stopped and which threads it has.",
        json!({"type":"gdb_stop_reply","reason":"signal","signal":5,"thread":1}),
    )
    .with_parameters(vec![parameter(
        "architecture",
        "string",
        "Architecture this stub describes: x86_64 or aarch64",
        true,
    )])
    .with_actions(vec![stop_reply_action()])
});

pub static RESUME_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "gdb_resume",
        "The debugger resumed the program (continue or single step). Decide what happens next and answer with why it stops again.",
        stop_reply_action().example.clone(),
    )
    .with_parameters(vec![
        parameter("action", "string", "continue or step", true),
        parameter("thread", "number", "Thread the action names, when it names one", false),
        parameter("signal", "number", "Signal the debugger delivers on resuming, when it passes one", false),
        parameter("address", "string", "Address to resume at, as 0x hex, when the debugger gives one", false),
    ])
    .with_actions(vec![stop_reply_action()])
});

pub static READ_REGISTERS_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "gdb_read_registers",
        "The debugger reads a thread's registers. The answer is reused for every register read until the program resumes or a register is written.",
        registers_action().example.clone(),
    )
    .with_parameters(vec![
        thread_parameter(),
        parameter("architecture", "string", "Architecture this stub describes: x86_64 or aarch64", true),
        parameter("register_names", "array", "Every register of the layout, in order", true),
    ])
    .with_actions(vec![registers_action(), error_action()])
});

pub static WRITE_REGISTERS_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "gdb_write_registers",
        "The debugger writes one or more registers of a thread.",
        ok_action().example.clone(),
    )
    .with_parameters(vec![
        thread_parameter(),
        parameter(
            "registers",
            "object",
            "Register name to the new value, as 0x hex",
            true,
        ),
    ])
    .with_actions(vec![ok_action(), error_action()])
});

pub static READ_MEMORY_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "gdb_read_memory",
        "The debugger reads memory. Answer with the bytes there, or an error where nothing is mapped.",
        memory_action().example.clone(),
    )
    .with_parameters(vec![
        parameter("address", "string", "Address of the first byte, as 0x hex", true),
        parameter("length", "number", "How many bytes are asked for", true),
    ])
    .with_actions(vec![memory_action(), error_action()])
});

pub static WRITE_MEMORY_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "gdb_write_memory",
        "The debugger writes memory.",
        ok_action().example.clone(),
    )
    .with_parameters(vec![
        parameter(
            "address",
            "string",
            "Address of the first byte, as 0x hex",
            true,
        ),
        parameter("length", "number", "How many bytes are written", true),
        parameter(
            "data",
            "string",
            "The bytes written, two hex digits each",
            true,
        ),
    ])
    .with_actions(vec![ok_action(), error_action()])
});

pub static BREAKPOINT_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "gdb_breakpoint",
        "The debugger inserts or removes a breakpoint or watchpoint.",
        ok_action().example.clone(),
    )
    .with_parameters(vec![
        parameter("operation", "string", "insert or remove", true),
        parameter(
            "kind",
            "string",
            "software, hardware, write_watchpoint, read_watchpoint or access_watchpoint",
            true,
        ),
        parameter("address", "string", "Address it covers, as 0x hex", true),
        parameter(
            "size",
            "number",
            "Breakpoint instruction size or watched length in bytes",
            true,
        ),
    ])
    .with_actions(vec![ok_action(), error_action(), unsupported_action()])
});

pub static MONITOR_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "gdb_monitor_command",
        "The user typed a monitor command, which a stub interprets itself (for example reset or halt).",
        monitor_output_action().example.clone(),
    )
    .with_parameters(vec![parameter(
        "command",
        "string",
        "The command text after the word monitor",
        true,
    )])
    .with_actions(vec![monitor_output_action(), error_action()])
});

/// A thread id from a handler: 1 up to what a signed 32-bit id can hold.
pub fn thread_id(value: &Value) -> Result<u64> {
    let id = value.as_u64().context("a thread id is a positive number")?;
    ensure!(
        (1..=i32::MAX as u64).contains(&id),
        "a thread id is between 1 and {}",
        i32::MAX
    );
    Ok(id)
}

fn byte_field(v: &Value, name: &str) -> Result<()> {
    if !v[name].is_null() {
        ensure!(
            v[name].as_u64().is_some_and(|n| n <= 255),
            "{name} must be a number from 0 to 255"
        );
    }
    Ok(())
}

/// The bytes a `gdb_memory` action carries.
pub fn memory_bytes(v: &Value) -> Result<Vec<u8>> {
    let data = v["data"].as_str().context("data must be a string")?;
    let bytes = match v["encoding"].as_str().unwrap_or("hex") {
        "hex" => hex::decode(data).ok().context("data is not hex")?,
        "utf8" => data.as_bytes().to_vec(),
        other => bail!("encoding must be hex or utf8, not {other}"),
    };
    ensure!(
        bytes.len() <= super::wire::MAX_MEMORY_READ,
        "data exceeds {} bytes",
        super::wire::MAX_MEMORY_READ
    );
    Ok(bytes)
}

impl Protocol for GdbProtocol {
    fn protocol_name(&self) -> &'static str {
        "GDB"
    }
    fn stack_name(&self) -> &'static str {
        "ETH>IP>TCP>GDB"
    }
    fn description(&self) -> &'static str {
        "GDB Remote Serial Protocol stub (a fake gdbserver): the handler supplies registers, memory and stop reasons to gdb or lldb"
    }
    fn keywords(&self) -> Vec<&'static str> {
        vec![
            "gdb",
            "gdbserver",
            "gdb remote",
            "gdb stub",
            "remote serial protocol",
            "debug stub",
        ]
    }
    fn get_async_actions(&self, _: &AppState) -> Vec<ActionDefinition> {
        vec![]
    }
    fn get_sync_actions(&self) -> Vec<ActionDefinition> {
        vec![
            stop_reply_action(),
            registers_action(),
            memory_action(),
            ok_action(),
            error_action(),
            unsupported_action(),
            monitor_output_action(),
        ]
    }
    fn get_event_types(&self) -> Vec<EventType> {
        vec![
            STOP_QUERY_EVENT.clone(),
            RESUME_EVENT.clone(),
            READ_REGISTERS_EVENT.clone(),
            WRITE_REGISTERS_EVENT.clone(),
            READ_MEMORY_EVENT.clone(),
            WRITE_MEMORY_EVENT.clone(),
            BREAKPOINT_EVENT.clone(),
            MONITOR_EVENT.clone(),
        ]
    }
    fn get_startup_parameters(&self) -> Vec<ParameterDefinition> {
        vec![
            ParameterDefinition {
                name: "architecture".into(),
                type_hint: "string".into(),
                description:
                    "Register layout described to the debugger in target.xml: x86_64 or aarch64"
                        .into(),
                required: false,
                example: json!("aarch64"),
                default: Some(json!(super::target::DEFAULT_ARCHITECTURE)),
            },
            ParameterDefinition {
                name: "idle_timeout_secs".into(),
                type_hint: "number".into(),
                description:
                    "Seconds a debugger may stay silent before its connection is closed (1..=86400)"
                        .into(),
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
            .implementation("GDB Remote Serial Protocol over Tokio TCP, hand-written: $packet#checksum framing with acks and QStartNoAckMode, qSupported, a fixed target.xml (x86_64 or aarch64 core registers) over qXfer:features:read, ?, g/G/p/P, m/M/X, c/s/C/S/vCont, Z/z, qfThreadInfo/qsThreadInfo/qC/qAttached/H/T, qRcmd, D, k and vKill; anything else gets the empty reply")
            .llm_control("Why the program is stopped and its threads, register values, memory contents, the outcome of writes and breakpoints, what a resume leads to, and monitor command output")
            .e2e_testing("tests/server/gdb: raw packets, bounds and fail-closed paths; GNU gdb and LLDB as independent debuggers, each attaching, reading registers and memory, breaking, continuing and stepping to exit, on both layouts")
            .notes("The stub is always stopped: a resume is answered with the handler's next stop reason, so a program that keeps running cannot be modelled and Ctrl-C has nothing to interrupt. One register answer per thread is reused until the program resumes or a register is written, and the stop reason and thread list until it resumes. Not implemented: non-stop mode, multiprocess ids, extended-remote (run/restart), qXfer objects other than features, tracepoints, the binary x read, vFile and reverse execution. A handler failure is answered E01. Packets are capped at 16384 bytes (PacketSize) and a memory read at 8192.")
            .request_only("The stub answers each packet the debugger sends; it never speaks first")
            .max_inbound_bytes(super::wire::PACKET_SIZE)
            .history(HistoryMode::Last(SESSION_HISTORY_ENTRIES))
            // Every packet owes its own reply before the debugger sends the next.
            .batching(BatchingMode::Unsupported)
            .build()
    }
    fn example_prompt(&self) -> &'static str {
        "GDB remote stub on port 1234 that looks like a stopped x86_64 Linux process at 0x401000"
    }
    fn get_startup_examples(&self) -> crate::llm::actions::StartupExamples {
        let llm = json!({"type":"open_server","base_stack":"gdb","port":1234,"instruction":"Be a stopped x86_64 process at 0x401000 whose code is all NOPs","startup_params":{"architecture":"x86_64"}});
        let mut scripted = llm.clone();
        scripted["event_handlers"] = json!([{"event_pattern":"*","handler":{"type":"script","language":"python","code":"import json,sys\ni=json.load(sys.stdin)\nt=i['event_type_id']\ne=i['event']\nif t in ('gdb_stop_query','gdb_resume'): a={'type':'gdb_stop_reply','reason':'signal','signal':5,'thread':1}\nelif t=='gdb_read_registers': a={'type':'gdb_registers','registers':{'pc':'0x401000','sp':'0x7ffe0000'}}\nelif t=='gdb_read_memory': a={'type':'gdb_memory','data':'90'*e['length']}\nelif t=='gdb_monitor_command': a={'type':'gdb_monitor_output','output':'ok\\n'}\nelse: a={'type':'gdb_ok'}\nprint(json.dumps({'actions':[a]}))"}}]);
        let mut static_example = llm.clone();
        static_example["event_handlers"] = json!([
            {"event_pattern":"gdb_stop_query","handler":{"type":"static","actions":[{"type":"gdb_stop_reply","reason":"signal","signal":5,"thread":1}]}},
            {"event_pattern":"gdb_read_registers","handler":{"type":"static","actions":[{"type":"gdb_registers","registers":{"pc":"0x401000","sp":"0x7ffe0000"}}]}},
            {"event_pattern":"gdb_read_memory","handler":{"type":"static","actions":[{"type":"gdb_error","code":1}]}}
        ]);
        crate::llm::actions::StartupExamples::new(llm, scripted, static_example)
    }
    fn group_name(&self) -> &'static str {
        "Application"
    }
}

impl Server for GdbProtocol {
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
            "gdb_stop_reply" => {
                let reason = v["reason"].as_str().context("reason must be a string")?;
                ensure!(
                    STOP_REASONS.contains(&reason),
                    "reason must be one of {}",
                    STOP_REASONS.join(", ")
                );
                byte_field(&v, "signal")?;
                ensure!(v["signal"] != json!(0), "signal must be 1 or greater");
                byte_field(&v, "exit_code")?;
                if !v["thread"].is_null() {
                    thread_id(&v["thread"])?;
                }
                if !v["threads"].is_null() {
                    let threads = v["threads"]
                        .as_array()
                        .context("threads must be an array")?;
                    ensure!(
                        !threads.is_empty() && threads.len() <= super::MAX_THREADS,
                        "threads must list 1 to {} ids",
                        super::MAX_THREADS
                    );
                    for thread in threads {
                        thread_id(thread)?;
                    }
                }
                if reason == "watchpoint" {
                    super::address(&v["watch_address"]).context("watch_address")?;
                }
            }
            "gdb_registers" => {
                let registers = v["registers"]
                    .as_object()
                    .context("registers must be an object")?;
                ensure!(
                    registers.len() <= super::MAX_REGISTERS,
                    "at most {} registers",
                    super::MAX_REGISTERS
                );
                for (name, value) in registers {
                    // Width is checked against the layout when the answer is used.
                    super::target::value_bytes(value, 10)
                        .with_context(|| format!("register {name}"))?;
                }
            }
            "gdb_memory" => {
                memory_bytes(&v)?;
            }
            "gdb_ok" | "gdb_unsupported" => {}
            "gdb_error" => byte_field(&v, "code")?,
            "gdb_monitor_output" => {
                let output = v["output"].as_str().context("output must be a string")?;
                ensure!(
                    output.len() <= super::MAX_MONITOR_OUTPUT,
                    "output exceeds {} bytes",
                    super::MAX_MONITOR_OUTPUT
                );
            }
            _ => bail!("Unknown GDB server action"),
        }
        Ok(ActionResult::Custom { name, data: v })
    }
}

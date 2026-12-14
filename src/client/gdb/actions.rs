use crate::llm::actions::{
    client_trait::{Client, ClientActionResult},
    protocol_trait::Protocol,
    ActionDefinition, ParameterDefinition,
};
use crate::protocol::{ConnectContext, EventType};
use crate::server::gdb::actions::{action, parameter};
use crate::state::app_state::AppState;
use anyhow::{bail, ensure, Context, Result};
use serde_json::{json, Value};
use std::sync::LazyLock;

#[derive(Default)]
pub struct GdbClientProtocol;
impl GdbClientProtocol {
    pub fn new() -> Self {
        Self
    }
}

/// Bytes one `gdb_read_memory` or `gdb_write_memory` action may cover.
pub const MAX_MEMORY: usize = 4096;
/// Registers one `gdb_read_registers` action may name.
pub const MAX_REGISTER_NAMES: usize = 256;
pub const BREAKPOINT_KINDS: [&str; 5] = [
    "software",
    "hardware",
    "write_watchpoint",
    "read_watchpoint",
    "access_watchpoint",
];

fn read_registers_action() -> ActionDefinition {
    action(
        "gdb_read_registers",
        "Read registers of the stopped program; the values arrive as gdb_registers.",
        vec![parameter(
            "names",
            "array",
            "Register names from the connected event (such as pc, sp, rip, x0). Leave out to read every register",
            false,
        )],
        json!({"type":"gdb_read_registers","names":["pc","sp"]}),
    )
}

fn write_register_action() -> ActionDefinition {
    action(
        "gdb_write_register",
        "Write one register of the stopped program; the outcome arrives as gdb_result.",
        vec![
            parameter(
                "name",
                "string",
                "Register name from the connected event",
                true,
            ),
            parameter(
                "value",
                "string",
                "New value as 0x hex (or a non-negative number)",
                true,
            ),
        ],
        json!({"type":"gdb_write_register","name":"pc","value":"0x401000"}),
    )
}

fn read_memory_action() -> ActionDefinition {
    action(
        "gdb_read_memory",
        "Read memory of the stopped program; the bytes arrive as gdb_memory, as hex.",
        vec![
            parameter(
                "address",
                "string",
                "Address of the first byte, as 0x hex",
                true,
            ),
            parameter(
                "length",
                "number",
                "How many bytes to read, 1 to 4096",
                true,
            ),
        ],
        json!({"type":"gdb_read_memory","address":"0x401000","length":16}),
    )
}

fn write_memory_action() -> ActionDefinition {
    action(
        "gdb_write_memory",
        "Write memory of the stopped program; the outcome arrives as gdb_result.",
        vec![
            parameter(
                "address",
                "string",
                "Address of the first byte, as 0x hex",
                true,
            ),
            parameter(
                "data",
                "string",
                "The bytes to write, in the given encoding (at most 4096 bytes)",
                true,
            ),
            parameter(
                "encoding",
                "string",
                "hex (two digits per byte, the default) or utf8 (the text's own bytes)",
                false,
            ),
        ],
        json!({"type":"gdb_write_memory","address":"0x7ffe0000","data":"90909090","encoding":"hex"}),
    )
}

fn continue_action() -> ActionDefinition {
    action(
        "gdb_continue",
        "Resume the program. When it stops again, or exits, gdb_stopped arrives with the reason and anything it printed.",
        vec![],
        json!({"type":"gdb_continue"}),
    )
}

fn step_action() -> ActionDefinition {
    action(
        "gdb_step",
        "Execute one machine instruction, then stop again; gdb_stopped arrives with the reason.",
        vec![],
        json!({"type":"gdb_step"}),
    )
}

fn interrupt_action() -> ActionDefinition {
    action(
        "gdb_interrupt",
        "Stop a running program (Ctrl-C). Only valid between gdb_continue and its gdb_stopped.",
        vec![],
        json!({"type":"gdb_interrupt"}),
    )
}

fn breakpoint_parameters() -> Vec<crate::llm::actions::Parameter> {
    vec![
        parameter(
            "address",
            "string",
            "Address the breakpoint or watchpoint covers, as 0x hex",
            true,
        ),
        parameter(
            "kind",
            "string",
            "software (default), hardware, write_watchpoint, read_watchpoint or access_watchpoint",
            false,
        ),
        parameter(
            "size",
            "number",
            "Breakpoint instruction size or watched length in bytes. Default 1",
            false,
        ),
    ]
}

fn insert_breakpoint_action() -> ActionDefinition {
    action(
        "gdb_insert_breakpoint",
        "Set a breakpoint or watchpoint; the outcome arrives as gdb_result.",
        breakpoint_parameters(),
        json!({"type":"gdb_insert_breakpoint","address":"0x401010","kind":"software","size":1}),
    )
}

fn remove_breakpoint_action() -> ActionDefinition {
    action(
        "gdb_remove_breakpoint",
        "Remove a breakpoint or watchpoint set earlier, naming the same address, kind and size.",
        breakpoint_parameters(),
        json!({"type":"gdb_remove_breakpoint","address":"0x401010","kind":"software","size":1}),
    )
}

fn monitor_action() -> ActionDefinition {
    action(
        "gdb_monitor",
        "Send a monitor command for the stub itself to interpret; what it prints arrives in gdb_result.",
        vec![parameter(
            "command",
            "string",
            "The command text, such as reset or help",
            true,
        )],
        json!({"type":"gdb_monitor","command":"help"}),
    )
}

fn detach_action() -> ActionDefinition {
    action(
        "gdb_detach",
        "Detach from the program, leaving it running, and close the connection",
        vec![],
        json!({"type":"gdb_detach"}),
    )
}

fn kill_action() -> ActionDefinition {
    action(
        "gdb_kill",
        "Kill the program being debugged and close the connection",
        vec![],
        json!({"type":"gdb_kill"}),
    )
}

fn disconnect_action() -> ActionDefinition {
    action(
        "disconnect",
        "Close the connection without detaching or killing",
        vec![],
        json!({"type":"disconnect"}),
    )
}

fn actions() -> Vec<ActionDefinition> {
    vec![
        read_registers_action(),
        write_register_action(),
        read_memory_action(),
        write_memory_action(),
        continue_action(),
        step_action(),
        interrupt_action(),
        insert_breakpoint_action(),
        remove_breakpoint_action(),
        monitor_action(),
        detach_action(),
        kill_action(),
        disconnect_action(),
    ]
}

fn stop_parameters() -> Vec<crate::llm::actions::Parameter> {
    vec![
        parameter(
            "reason",
            "string",
            "signal, breakpoint, hardware_breakpoint, watchpoint, exited or terminated",
            true,
        ),
        parameter(
            "signal",
            "number",
            "Signal number for signal and terminated",
            false,
        ),
        parameter(
            "thread",
            "number",
            "Id of the thread that stopped, when the stub names it",
            false,
        ),
        parameter(
            "exit_code",
            "number",
            "Exit status when the reason is exited",
            false,
        ),
        parameter(
            "watch_address",
            "string",
            "Address of the watchpoint hit, as 0x hex",
            false,
        ),
        parameter(
            "registers",
            "object",
            "Registers the stub sent with the stop, name to 0x hex value",
            false,
        ),
    ]
}

pub static CONNECTED_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "gdb_connected",
        "Connected to a GDB remote stub. The program is stopped; inspect it or resume it.",
        read_registers_action().example.clone(),
    )
    .with_parameters(vec![
        parameter("remote_addr", "string", "Address of the stub", true),
        parameter(
            "features",
            "array",
            "What the stub advertised in qSupported",
            true,
        ),
        parameter(
            "architecture",
            "string",
            "Architecture named by the stub's target description, when it has one",
            false,
        ),
        parameter(
            "register_names",
            "array",
            "Registers the target description lists, in order",
            true,
        ),
        parameter(
            "stop",
            "object",
            "Why the program is stopped now: the fields of a gdb_stopped event",
            true,
        ),
    ])
    .with_actions(actions())
});

pub static STOPPED_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "gdb_stopped",
        "The program stopped again after a continue or step, or it exited.",
        read_registers_action().example.clone(),
    )
    .with_parameters({
        let mut parameters = stop_parameters();
        parameters.push(parameter(
            "output",
            "string",
            "Console text the program printed while it ran",
            true,
        ));
        parameters
    })
    .with_actions(actions())
});

pub static REGISTERS_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "gdb_registers",
        "Register values read from the stopped program.",
        continue_action().example.clone(),
    )
    .with_parameters(vec![parameter(
        "registers",
        "object",
        "Register name to value as 0x hex; a register the stub would not give is left out",
        true,
    )])
    .with_actions(actions())
});

pub static MEMORY_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "gdb_memory",
        "Memory read from the stopped program.",
        continue_action().example.clone(),
    )
    .with_parameters(vec![
        parameter(
            "address",
            "string",
            "Address of the first byte, as 0x hex",
            true,
        ),
        parameter(
            "length",
            "number",
            "How many bytes were read (may be fewer than asked)",
            true,
        ),
        parameter("data", "string", "The bytes, two hex digits each", true),
    ])
    .with_actions(actions())
});

pub static RESULT_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "gdb_result",
        "The outcome of a write, breakpoint, monitor command or a read the stub refused.",
        continue_action().example.clone(),
    )
    .with_parameters(vec![
        parameter(
            "request",
            "string",
            "The action this answers, such as gdb_write_memory",
            true,
        ),
        parameter(
            "ok",
            "boolean",
            "True when the stub accepted the request",
            true,
        ),
        parameter(
            "error",
            "string",
            "The stub's error reply (such as E01) when it refused",
            false,
        ),
        parameter(
            "unsupported",
            "boolean",
            "True when the stub does not implement the request at all",
            false,
        ),
        parameter(
            "output",
            "string",
            "Console text a monitor command printed",
            false,
        ),
    ])
    .with_actions(actions())
});

/// A 0x hex address (or non-negative number) from an action.
pub fn address(v: &Value, name: &str) -> Result<u64> {
    crate::server::gdb::address(&v[name])
        .with_context(|| format!("{name} must be a 0x hex address"))
}

/// The bytes a `gdb_write_memory` action carries.
pub fn write_bytes(v: &Value) -> Result<Vec<u8>> {
    let data = v["data"].as_str().context("data must be a string")?;
    let bytes = match v["encoding"].as_str().unwrap_or("hex") {
        "hex" => hex::decode(data).ok().context("data is not hex")?,
        "utf8" => data.as_bytes().to_vec(),
        other => bail!("encoding must be hex or utf8, not {other}"),
    };
    ensure!(
        !bytes.is_empty() && bytes.len() <= MAX_MEMORY,
        "data must be 1 to {MAX_MEMORY} bytes"
    );
    Ok(bytes)
}

pub fn read_length(v: &Value) -> Result<usize> {
    let length = v["length"].as_u64().context("length must be a number")? as usize;
    ensure!(
        (1..=MAX_MEMORY).contains(&length),
        "length must be 1 to {MAX_MEMORY}"
    );
    Ok(length)
}

/// The `Z`/`z` type digit, address and size of a breakpoint action.
pub fn breakpoint(v: &Value) -> Result<(usize, u64, u64)> {
    let kind = v["kind"].as_str().unwrap_or("software");
    let digit = BREAKPOINT_KINDS
        .iter()
        .position(|k| *k == kind)
        .with_context(|| format!("kind must be one of {}", BREAKPOINT_KINDS.join(", ")))?;
    let size = match &v["size"] {
        Value::Null => 1,
        size => size
            .as_u64()
            .filter(|s| (1..=4096).contains(s))
            .context("size must be 1 to 4096")?,
    };
    Ok((digit, address(v, "address")?, size))
}

pub fn register_names(v: &Value) -> Result<Option<Vec<String>>> {
    if v["names"].is_null() {
        return Ok(None);
    }
    let names = v["names"].as_array().context("names must be an array")?;
    ensure!(
        !names.is_empty() && names.len() <= MAX_REGISTER_NAMES,
        "names must list 1 to {MAX_REGISTER_NAMES} registers"
    );
    names
        .iter()
        .map(|n| {
            n.as_str()
                .filter(|s| !s.is_empty() && s.len() <= 64)
                .map(str::to_string)
                .context("a register name is a short string")
        })
        .collect::<Result<Vec<_>>>()
        .map(Some)
}

pub fn monitor_command(v: &Value) -> Result<String> {
    let command = v["command"].as_str().context("command must be a string")?;
    ensure!(
        !command.is_empty() && command.len() <= 1024,
        "command must be 1 to 1024 bytes"
    );
    Ok(command.to_string())
}

impl Protocol for GdbClientProtocol {
    fn protocol_name(&self) -> &'static str {
        "GDB"
    }
    fn stack_name(&self) -> &'static str {
        "ETH>IP>TCP>GDB"
    }
    fn keywords(&self) -> Vec<&'static str> {
        vec![
            "gdb",
            "gdbserver",
            "gdb remote",
            "remote serial protocol",
            "debugserver",
        ]
    }
    fn description(&self) -> &'static str {
        "GDB Remote Serial Protocol client: drives a gdbserver or debugserver stub (registers, memory, breakpoints, continue and step)"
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
            STOPPED_EVENT.clone(),
            REGISTERS_EVENT.clone(),
            MEMORY_EVENT.clone(),
            RESULT_EVENT.clone(),
        ]
    }
    fn get_startup_parameters(&self) -> Vec<ParameterDefinition> {
        vec![]
    }
    fn metadata(&self) -> crate::protocol::metadata::ProtocolMetadataV2 {
        use crate::protocol::metadata::*;
        ProtocolMetadataV2::builder()
            .state(DevelopmentState::Beta)
            .privilege_requirement(PrivilegeRequirement::None)
            .implementation("GDB Remote Serial Protocol over Tokio TCP, hand-written: qSupported, QStartNoAckMode, the target description (with its includes) for register names, ?, g/p/P, m/M, c/s with console output and the interrupt byte, Z/z, qRcmd, D and k; replies are checksum-verified and run-length decoded")
            .llm_control("Which registers and memory to read or write, where to break, when to continue, step, interrupt, detach or kill, and what to do with each result")
            .e2e_testing("tests/client/gdb: a scripted stub asserting every packet, NetGet's own server, and Apple's debugserver running a compiled program as the independent peer")
            .notes("Little-endian targets only. Registers are named from the stub's target.xml; a stub without one can only be asked for registers by number (r0, r1, ...). One request is on the wire at a time; while the program runs only gdb_interrupt and disconnect act at once and other actions wait for the stop. No non-stop mode, no thread selection (the stub's current thread is used), no file transfer. A reply may be at most 256 KiB after run-length expansion and the target description 1 MiB.")
            .max_inbound_bytes(crate::server::gdb::wire::MAX_EXPANDED)
            .history(HistoryMode::Last(SESSION_HISTORY_ENTRIES))
            // Results of the model's later actions (and injected ones) queue while it answers
            // an earlier one; with batching on the dispatcher answers everything waiting.
            .batching(BatchingMode::On)
            .build()
    }
    fn example_prompt(&self) -> &'static str {
        "Connect to the GDB stub at 127.0.0.1:1234, read the program counter, then continue"
    }
    fn get_startup_examples(&self) -> crate::llm::actions::StartupExamples {
        let llm = json!({"type":"open_client","protocol":"gdb","remote_addr":"127.0.0.1:1234","instruction":"Read the program counter and the stack pointer, then let the program run"});
        let mut static_example = llm.clone();
        static_example["event_handlers"] = json!([
            {"event_pattern":"gdb_connected","handler":{"type":"static","actions":[{"type":"gdb_read_registers","names":["pc","sp"]}]}},
            {"event_pattern":"gdb_registers","handler":{"type":"static","actions":[{"type":"gdb_continue"}]}},
            {"event_pattern":"gdb_stopped","handler":{"type":"static","actions":[{"type":"disconnect"}]}}
        ]);
        let mut scripted = static_example.clone();
        scripted["event_handlers"][0]["handler"] = json!({"type":"script","language":"python","code":"import json\nprint(json.dumps({'actions':[{'type':'gdb_read_registers','names':['pc','sp']}]}))"});
        crate::llm::actions::StartupExamples::new(llm, scripted, static_example)
    }
    fn group_name(&self) -> &'static str {
        "Application"
    }
}

impl Client for GdbClientProtocol {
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
            "gdb_read_registers" => {
                register_names(&v)?;
            }
            "gdb_write_register" => {
                ensure!(
                    v["name"]
                        .as_str()
                        .is_some_and(|n| !n.is_empty() && n.len() <= 64),
                    "name must be a register name"
                );
                // Width is checked against the stub's description when the action runs.
                crate::server::gdb::target::value_bytes(&v["value"], 64).context("value")?;
            }
            "gdb_read_memory" => {
                address(&v, "address")?;
                read_length(&v)?;
            }
            "gdb_write_memory" => {
                address(&v, "address")?;
                write_bytes(&v)?;
            }
            "gdb_insert_breakpoint" | "gdb_remove_breakpoint" => {
                breakpoint(&v)?;
            }
            "gdb_monitor" => {
                monitor_command(&v)?;
            }
            "gdb_continue" | "gdb_step" | "gdb_interrupt" | "gdb_detach" | "gdb_kill" => {}
            "disconnect" => return Ok(ClientActionResult::Disconnect),
            _ => bail!("Unknown GDB client action"),
        }
        Ok(ClientActionResult::Custom { name, data: v })
    }
}

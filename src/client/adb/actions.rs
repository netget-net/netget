use crate::llm::actions::{
    client_trait::{Client, ClientActionResult},
    protocol_trait::Protocol,
    ActionDefinition, ParameterDefinition,
};
use crate::protocol::{ConnectContext, EventType};
use crate::server::adb::actions::{action, parameter};
use crate::server::adb::wire;
use crate::state::app_state::AppState;
use anyhow::{bail, ensure, Context, Result};
use serde_json::{json, Value};
use std::sync::LazyLock;

#[derive(Default)]
pub struct AdbClientProtocol;
impl AdbClientProtocol {
    pub fn new() -> Self {
        Self
    }
}

/// Largest file one `adb_push` may carry or one `adb_pull` may fetch.
pub const MAX_FILE_BYTES: usize = 1024 * 1024;
/// Longest shell command.
pub const MAX_COMMAND_BYTES: usize = 4000;

fn shell_action() -> ActionDefinition {
    action(
        "adb_shell",
        "Run a shell command on the device; what it printed arrives as adb_shell_result.",
        vec![parameter(
            "command",
            "string",
            "The command line, such as getprop ro.build.version.release",
            true,
        )],
        json!({"type":"adb_shell","command":"getprop ro.product.model"}),
    )
}

fn path_parameter() -> crate::llm::actions::Parameter {
    parameter("path", "string", "The path on the device", true)
}

fn list_action() -> ActionDefinition {
    action(
        "adb_list",
        "List a directory on the device; the entries arrive as adb_directory.",
        vec![path_parameter()],
        json!({"type":"adb_list","path":"/sdcard"}),
    )
}

fn stat_action() -> ActionDefinition {
    action(
        "adb_stat",
        "Ask what is at a path on the device; the answer arrives as adb_stat_result.",
        vec![path_parameter()],
        json!({"type":"adb_stat","path":"/sdcard/Download"}),
    )
}

fn pull_action() -> ActionDefinition {
    action(
        "adb_pull",
        "Download a file from the device (at most 1 MiB); its content arrives as adb_file.",
        vec![path_parameter()],
        json!({"type":"adb_pull","path":"/sdcard/notes.txt"}),
    )
}

fn push_action() -> ActionDefinition {
    action(
        "adb_push",
        "Upload a file to the device; the outcome arrives as adb_result.",
        vec![
            path_parameter(),
            parameter(
                "data",
                "string",
                "The file's content, in the given encoding (at most 1 MiB)",
                true,
            ),
            parameter(
                "encoding",
                "string",
                "utf8 (default) or hex for a binary file",
                false,
            ),
            parameter(
                "permissions",
                "string",
                "Permission bits as octal digits. Default 644",
                false,
            ),
        ],
        json!({"type":"adb_push","path":"/sdcard/notes.txt","data":"hello\n","encoding":"utf8"}),
    )
}

fn disconnect_action() -> ActionDefinition {
    action(
        "disconnect",
        "Close the connection to the device",
        vec![],
        json!({"type":"disconnect"}),
    )
}

fn actions() -> Vec<ActionDefinition> {
    vec![
        shell_action(),
        list_action(),
        stat_action(),
        pull_action(),
        push_action(),
        disconnect_action(),
    ]
}

fn stat_parameters() -> Vec<crate::llm::actions::Parameter> {
    vec![
        parameter("kind", "string", "file, directory, link or other", false),
        parameter(
            "size",
            "number",
            "Size of the file in bytes, as the device reports it",
            false,
        ),
        parameter(
            "permissions",
            "string",
            "Permission bits as octal digits",
            false,
        ),
        parameter(
            "mtime",
            "number",
            "Modification time, seconds since 1970",
            false,
        ),
    ]
}

pub static CONNECTED_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "adb_connected",
        "Connected to an Android device's adbd. Run a command or transfer a file.",
        shell_action().example.clone(),
    )
    .with_parameters(vec![
        parameter("remote_addr", "string", "Address of the device", true),
        parameter("product", "string", "The device's ro.product.name", false),
        parameter("model", "string", "The device's ro.product.model", false),
        parameter("device", "string", "The device's ro.product.device", false),
        parameter(
            "features",
            "array",
            "Features the device announced, such as shell_v2",
            true,
        ),
        parameter(
            "authenticated",
            "boolean",
            "True when the device asked for a key signature before connecting",
            true,
        ),
    ])
    .with_actions(actions())
});

pub static SHELL_RESULT_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "adb_shell_result",
        "A shell command finished on the device.",
        disconnect_action().example.clone(),
    )
    .with_parameters(vec![
        parameter("command", "string", "The command that was run", true),
        parameter(
            "stdout",
            "string",
            "What it printed (on a device without the v2 shell protocol, stderr is mixed in)",
            true,
        ),
        parameter(
            "stderr",
            "string",
            "What it printed on standard error, when the device separates it",
            false,
        ),
        parameter(
            "exit_code",
            "number",
            "Its exit status, when the device reports one",
            false,
        ),
    ])
    .with_actions(actions())
});

pub static DIRECTORY_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "adb_directory",
        "A directory listing from the device.",
        disconnect_action().example.clone(),
    )
    .with_parameters(vec![
        path_parameter(),
        parameter("entries", "array", "One object per entry: name, kind (file, directory, link, other), size, permissions (octal digits), mtime", true),
    ])
    .with_actions(actions())
});

pub static STAT_RESULT_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "adb_stat_result",
        "What the device has at a path.",
        disconnect_action().example.clone(),
    )
    .with_parameters({
        let mut parameters = vec![
            path_parameter(),
            parameter(
                "exists",
                "boolean",
                "False when there is nothing at the path",
                true,
            ),
        ];
        parameters.extend(stat_parameters());
        parameters
    })
    .with_actions(actions())
});

pub static FILE_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "adb_file",
        "A file pulled from the device.",
        disconnect_action().example.clone(),
    )
    .with_parameters(vec![
        path_parameter(),
        parameter("size", "number", "Size of the file in bytes", true),
        parameter(
            "data",
            "string",
            "The file's content, in the given encoding",
            true,
        ),
        parameter(
            "encoding",
            "string",
            "utf8 when the content is text, hex otherwise",
            true,
        ),
    ])
    .with_actions(actions())
});

pub static RESULT_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "adb_result",
        "The outcome of a push, or of any request the device refused.",
        disconnect_action().example.clone(),
    )
    .with_parameters(vec![
        parameter(
            "request",
            "string",
            "The action this answers, such as adb_push",
            true,
        ),
        parameter(
            "path",
            "string",
            "The path the request named, when it named one",
            false,
        ),
        parameter(
            "ok",
            "boolean",
            "True when the device accepted the request",
            true,
        ),
        parameter(
            "message",
            "string",
            "The device's error text when it refused",
            false,
        ),
    ])
    .with_actions(actions())
});

pub fn path(v: &Value) -> Result<String> {
    let path = v["path"].as_str().context("path must be a string")?;
    ensure!(
        !path.is_empty() && path.len() <= wire::SYNC_PATH_MAX - 16 && !path.contains('\0'),
        "path must be 1 to {} bytes without NUL",
        wire::SYNC_PATH_MAX - 16
    );
    Ok(path.to_string())
}

pub fn command(v: &Value) -> Result<String> {
    let command = v["command"].as_str().context("command must be a string")?;
    ensure!(
        !command.is_empty() && command.len() <= MAX_COMMAND_BYTES && !command.contains('\0'),
        "command must be 1 to {MAX_COMMAND_BYTES} bytes without NUL"
    );
    Ok(command.to_string())
}

/// The content and permission bits of an `adb_push` action.
pub fn push(v: &Value) -> Result<(Vec<u8>, u32)> {
    ensure!(v["data"].is_string(), "data must be a string");
    let data = crate::server::adb::actions::content(v, "data", MAX_FILE_BYTES)?;
    let permissions = match &v["permissions"] {
        Value::Null => 0o644,
        Value::String(digits) => u32::from_str_radix(digits, 8)
            .ok()
            .filter(|bits| *bits <= 0o7777)
            .context("permissions must be octal digits, such as 644")?,
        _ => bail!("permissions must be a string of octal digits"),
    };
    Ok((data, permissions))
}

impl Protocol for AdbClientProtocol {
    fn protocol_name(&self) -> &'static str {
        "ADB"
    }
    fn stack_name(&self) -> &'static str {
        "ETH>IP>TCP>ADB"
    }
    fn keywords(&self) -> Vec<&'static str> {
        vec!["adb", "adbd", "android debug bridge", "android device"]
    }
    fn description(&self) -> &'static str {
        "Android Debug Bridge host: connects to a device's adbd over TCP, runs shell commands and lists, pulls and pushes files"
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
            SHELL_RESULT_EVENT.clone(),
            DIRECTORY_EVENT.clone(),
            STAT_RESULT_EVENT.clone(),
            FILE_EVENT.clone(),
            RESULT_EVENT.clone(),
        ]
    }
    fn get_startup_parameters(&self) -> Vec<ParameterDefinition> {
        vec![ParameterDefinition {
            name: "private_key_path".into(),
            type_hint: "string".into(),
            description: "Path of the RSA private key (PEM, as adb's own adbkey file) to answer a device that asks for authentication. Without it such a device cannot be connected to".into(),
            required: false,
            example: json!("/home/user/.android/adbkey"),
            default: None,
        }]
    }
    fn metadata(&self) -> crate::protocol::metadata::ProtocolMetadataV2 {
        use crate::protocol::metadata::*;
        ProtocolMetadataV2::builder()
            .state(DevelopmentState::Experimental)
            .privilege_requirement(PrivilegeRequirement::None)
            .well_known_port(5555)
            .implementation("The ADB transport protocol over Tokio TCP, hand-written, as an adb host speaks it to a device: CNXN, AUTH with an RSA signature and then the public key, one stream at a time for shell (the v2 shell protocol when the device has it), and sync version 1 (LIST, STAT, RECV, SEND)")
            .llm_control("Which shell commands to run, which paths to list, stat, pull and push, and what to do with each result")
            .e2e_testing("tests/client/adb: a scripted device asserting every message, and NetGet's own ADB server including the RSA handshake. No real adbd: self-served only")
            .notes("Experimental because no third-party adbd is on the other end in its tests: the only real adbd on the development machine is inside an Android emulator, which the CI runners cannot boot. This talks to a device directly (port 5555), not to a local adb server (port 5037). One request at a time. Shell output is read as text. Files are limited to 1 MiB, a payload to 256 KiB. With no private_key_path a device that demands authentication fails the connect; with one, a device that does not know the key is sent the public key and has 60 seconds to approve it.")
            .max_inbound_bytes(wire::MAX_PAYLOAD)
            .history(HistoryMode::Last(SESSION_HISTORY_ENTRIES))
            // Results of the model's later actions (and injected ones) queue while it answers
            // an earlier one; with batching on the dispatcher answers everything waiting.
            .batching(BatchingMode::On)
            .build()
    }
    fn example_prompt(&self) -> &'static str {
        "Connect to the Android device at 192.168.1.50:5555 over ADB and report its model and Android version"
    }
    fn get_startup_examples(&self) -> crate::llm::actions::StartupExamples {
        let llm = json!({"type":"open_client","protocol":"adb","remote_addr":"127.0.0.1:5555","instruction":"Report the device's Android version"});
        let mut static_example = llm.clone();
        static_example["event_handlers"] = json!([
            {"event_pattern":"adb_connected","handler":{"type":"static","actions":[{"type":"adb_shell","command":"getprop ro.build.version.release"}]}},
            {"event_pattern":"adb_shell_result","handler":{"type":"static","actions":[{"type":"disconnect"}]}}
        ]);
        let mut scripted = static_example.clone();
        scripted["event_handlers"][0]["handler"] = json!({"type":"script","language":"python","code":"import json\nprint(json.dumps({'actions':[{'type':'adb_shell','command':'getprop ro.build.version.release'}]}))"});
        crate::llm::actions::StartupExamples::new(llm, scripted, static_example)
    }
    fn group_name(&self) -> &'static str {
        "Application"
    }
}

impl Client for AdbClientProtocol {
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
            "adb_shell" => {
                command(&v)?;
            }
            "adb_list" | "adb_stat" | "adb_pull" => {
                path(&v)?;
            }
            "adb_push" => {
                path(&v)?;
                push(&v)?;
            }
            "disconnect" => return Ok(ClientActionResult::Disconnect),
            _ => bail!("Unknown ADB client action"),
        }
        Ok(ClientActionResult::Custom { name, data: v })
    }
}

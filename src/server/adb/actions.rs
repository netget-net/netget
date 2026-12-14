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
pub struct AdbProtocol;
impl AdbProtocol {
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
        "adb_accept" => LogTemplate::new().with_info("-> ADB accept as {model}"),
        "adb_refuse" => LogTemplate::new().with_info("-> ADB refuse"),
        "adb_shell_output" => {
            LogTemplate::new().with_info("-> ADB shell output {preview(stdout,80)}")
        }
        "adb_fail" => LogTemplate::new().with_info("-> ADB fail {preview(message,80)}"),
        _ => LogTemplate::new().with_debug(format!("-> ADB {name}")),
    };
    ActionDefinition {
        name: name.into(),
        description: description.into(),
        parameters,
        example,
        log_template: Some(log_template),
    }
}

fn accept_action() -> ActionDefinition {
    action(
        "adb_accept",
        "Let this adb host connect, and say what device it has reached. The three names are what `adb devices -l` shows.",
        vec![
            parameter("product", "string", "Product name (ro.product.name), such as sdk_gphone64_arm64", true),
            parameter("model", "string", "Model (ro.product.model), such as Pixel_8; no spaces", true),
            parameter("device", "string", "Device code name (ro.product.device), such as shiba", true),
        ],
        json!({"type":"adb_accept","product":"shiba","model":"Pixel_8","device":"shiba"}),
    )
}

fn refuse_action() -> ActionDefinition {
    action(
        "adb_refuse",
        "Refuse: the host is not connected, or the command it asked to run is not started",
        vec![],
        json!({"type":"adb_refuse"}),
    )
}

fn shell_output_action() -> ActionDefinition {
    action(
        "adb_shell_output",
        "Answer a shell command with what it prints and its exit status.",
        vec![
            parameter(
                "stdout",
                "string",
                "What the command prints on standard output",
                true,
            ),
            parameter(
                "stderr",
                "string",
                "What it prints on standard error. Default: nothing",
                false,
            ),
            parameter(
                "exit_code",
                "number",
                "Exit status, 0-255. Default 0. Only `adb shell` on a current adb sees it",
                false,
            ),
            parameter(
                "encoding",
                "string",
                "How stdout and stderr are written: utf8 (default) or hex for binary output",
                false,
            ),
        ],
        json!({"type":"adb_shell_output","stdout":"shiba\n","exit_code":0}),
    )
}

fn stat_fields() -> Vec<Parameter> {
    vec![
        parameter(
            "kind",
            "string",
            "file, directory or link. Default file",
            false,
        ),
        parameter("size", "number", "Size in bytes. Default 0", false),
        parameter(
            "permissions",
            "string",
            "Permission bits as octal digits, such as 644. Default 644 (755 for a directory)",
            false,
        ),
        parameter(
            "mtime",
            "number",
            "Modification time, seconds since 1970. Default 0",
            false,
        ),
    ]
}

fn stat_result_action() -> ActionDefinition {
    let mut parameters = vec![parameter(
        "exists",
        "boolean",
        "False when there is nothing at the path",
        true,
    )];
    parameters.extend(stat_fields());
    action(
        "adb_stat_result",
        "Describe the file or directory at the path, or say it does not exist.",
        parameters,
        json!({"type":"adb_stat_result","exists":true,"kind":"file","size":22,"permissions":"644","mtime":1700000000}),
    )
}

fn listing_action() -> ActionDefinition {
    action(
        "adb_directory_listing",
        "List what the directory holds. An empty list is an empty (or missing) directory.",
        vec![parameter(
            "entries",
            "array",
            "One object per entry: name (required), and optionally kind (file, directory, link), size, permissions (octal digits) and mtime",
            true,
        )],
        json!({"type":"adb_directory_listing","entries":[{"name":"Download","kind":"directory"},{"name":"notes.txt","kind":"file","size":22}]}),
    )
}

fn file_content_action() -> ActionDefinition {
    action(
        "adb_file_content",
        "Give the content of the file the host is pulling.",
        vec![
            parameter(
                "data",
                "string",
                "The file's content, in the given encoding",
                true,
            ),
            parameter(
                "encoding",
                "string",
                "utf8 (default) or hex for a binary file",
                false,
            ),
        ],
        json!({"type":"adb_file_content","data":"hello from the device\n","encoding":"utf8"}),
    )
}

fn ok_action() -> ActionDefinition {
    action(
        "adb_ok",
        "Accept the file the host pushed",
        vec![],
        json!({"type":"adb_ok"}),
    )
}

fn fail_action() -> ActionDefinition {
    action(
        "adb_fail",
        "Fail a pull or a push with the message adb prints, such as No such file or directory",
        vec![parameter(
            "message",
            "string",
            "The error text, one line, at most 256 bytes",
            true,
        )],
        json!({"type":"adb_fail","message":"No such file or directory"}),
    )
}

fn path_parameter() -> Parameter {
    parameter("path", "string", "The path on the device", true)
}

pub static CONNECT_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "adb_connect",
        "An adb host is connecting. Decide whether it gets in and, if so, which device it finds.",
        accept_action().example.clone(),
    )
    .with_parameters(vec![
        parameter("host_banner", "string", "The host's identity string, with the features it supports", true),
        parameter("auth", "string", "How the host identified itself: none (authentication is off), authorized_key (it proved one of the configured keys) or public_key (it presented a key nobody has approved yet)", true),
        parameter("key_fingerprint", "string", "MD5 fingerprint of the host's key, as a device shows it when asking to allow debugging", false),
        parameter("key_comment", "string", "The user@host label of the host's key", false),
    ])
    .with_actions(vec![accept_action(), refuse_action()])
});

pub static SHELL_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "adb_shell_command",
        "The host runs a shell command on the device (adb shell or adb exec-out).",
        shell_output_action().example.clone(),
    )
    .with_parameters(vec![
        parameter(
            "command",
            "string",
            "The command line, as the host sent it",
            true,
        ),
        parameter(
            "service",
            "string",
            "shell (text; a current adb also gets stderr and the exit status) or exec (raw output)",
            true,
        ),
    ])
    .with_actions(vec![shell_output_action(), refuse_action()])
});

pub static STAT_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "adb_stat",
        "The host asks what is at a path (before a push or a pull).",
        json!({"type":"adb_stat_result","exists":false}),
    )
    .with_parameters(vec![path_parameter()])
    .with_actions(vec![stat_result_action()])
});

pub static LIST_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "adb_list",
        "The host lists a directory (adb ls, or pulling a directory).",
        listing_action().example.clone(),
    )
    .with_parameters(vec![path_parameter()])
    .with_actions(vec![listing_action()])
});

pub static PULL_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "adb_pull",
        "The host downloads a file from the device (adb pull).",
        file_content_action().example.clone(),
    )
    .with_parameters(vec![path_parameter()])
    .with_actions(vec![file_content_action(), fail_action()])
});

pub static PUSH_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "adb_push",
        "The host uploaded a file to the device (adb push). The whole file is here; accept it or fail it.",
        ok_action().example.clone(),
    )
    .with_parameters(vec![
        path_parameter(),
        parameter("permissions", "string", "Permission bits the host asked for, as octal digits", true),
        parameter("mtime", "number", "Modification time the host gave, seconds since 1970", true),
        parameter("size", "number", "Size of the file in bytes", true),
        parameter("data", "string", "The file's content, in the given encoding", true),
        parameter("encoding", "string", "utf8 when the content is text, hex otherwise", true),
    ])
    .with_actions(vec![ok_action(), fail_action()])
});

/// A banner field from a handler: short, and free of the characters that delimit a banner.
pub fn banner_field(v: &Value, name: &str) -> Result<String> {
    let value = v[name]
        .as_str()
        .with_context(|| format!("{name} must be a string"))?;
    ensure!(
        !value.is_empty()
            && value.len() <= 64
            && value
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ' ')),
        "{name} must be 1 to 64 letters, digits, spaces, dots, dashes or underscores"
    );
    Ok(value.to_string())
}

/// Text or hex from a handler, as bytes.
pub fn content(v: &Value, name: &str, limit: usize) -> Result<Vec<u8>> {
    let Some(text) = v[name].as_str() else {
        ensure!(v[name].is_null(), "{name} must be a string");
        return Ok(Vec::new());
    };
    let bytes = match v["encoding"].as_str().unwrap_or("utf8") {
        "utf8" => text.as_bytes().to_vec(),
        "hex" => hex::decode(text)
            .ok()
            .with_context(|| format!("{name} is not hex"))?,
        other => bail!("encoding must be utf8 or hex, not {other}"),
    };
    ensure!(bytes.len() <= limit, "{name} exceeds {limit} bytes");
    Ok(bytes)
}

/// The stat a handler described: `exists: false` is a mode of zero.
pub fn file_stat(v: &Value) -> Result<super::wire::FileStat> {
    use super::wire::{type_bits, FileStat, S_IFDIR};
    if v["exists"] == json!(false) {
        return Ok(FileStat::default());
    }
    let kind = type_bits(v["kind"].as_str().unwrap_or("file"))
        .context("kind must be file, directory or link")?;
    let permissions = match &v["permissions"] {
        Value::Null if kind == S_IFDIR => 0o755,
        Value::Null => 0o644,
        Value::String(digits) => u32::from_str_radix(digits, 8)
            .ok()
            .filter(|bits| *bits <= 0o7777)
            .context("permissions must be octal digits, such as 644")?,
        _ => bail!("permissions must be a string of octal digits"),
    };
    let number = |name: &str| match &v[name] {
        Value::Null => Ok(0),
        value => value
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .with_context(|| format!("{name} must be a number that fits 32 bits")),
    };
    Ok(FileStat {
        mode: kind | permissions,
        size: number("size")?,
        mtime: number("mtime")?,
    })
}

/// A directory entry's name: one path component.
pub fn entry_name(v: &Value) -> Result<String> {
    let name = v["name"].as_str().context("an entry needs a name")?;
    ensure!(
        !name.is_empty()
            && name.len() <= 255
            && !name.contains('/')
            && !crate::utils::sanitize::has_controls(name),
        "an entry name is one path component of 1 to 255 bytes"
    );
    Ok(name.to_string())
}

impl Protocol for AdbProtocol {
    fn protocol_name(&self) -> &'static str {
        "ADB"
    }
    fn stack_name(&self) -> &'static str {
        "ETH>IP>TCP>ADB"
    }
    fn description(&self) -> &'static str {
        "Android Debug Bridge device (a fake adbd): the adb host connects, runs shell commands and pushes or pulls files, all answered by the handler"
    }
    fn keywords(&self) -> Vec<&'static str> {
        vec![
            "adb",
            "adbd",
            "android debug bridge",
            "android device",
            "adb device",
        ]
    }
    fn get_async_actions(&self, _: &AppState) -> Vec<ActionDefinition> {
        vec![]
    }
    fn get_sync_actions(&self) -> Vec<ActionDefinition> {
        vec![
            accept_action(),
            refuse_action(),
            shell_output_action(),
            stat_result_action(),
            listing_action(),
            file_content_action(),
            ok_action(),
            fail_action(),
        ]
    }
    fn get_event_types(&self) -> Vec<EventType> {
        vec![
            CONNECT_EVENT.clone(),
            SHELL_EVENT.clone(),
            STAT_EVENT.clone(),
            LIST_EVENT.clone(),
            PULL_EVENT.clone(),
            PUSH_EVENT.clone(),
        ]
    }
    fn get_startup_parameters(&self) -> Vec<ParameterDefinition> {
        vec![
            ParameterDefinition {
                name: "auth".into(),
                type_hint: "string".into(),
                description: "Host authentication: handler (the handler decides about each host key, as a device's \"Allow USB debugging?\" prompt does; keys in authorized_keys are checked in Rust first), keys (only authorized_keys get in) or none (no authentication, like an emulator image)".into(),
                required: false,
                example: json!("none"),
                default: Some(json!(super::DEFAULT_AUTH)),
            },
            ParameterDefinition {
                name: "authorized_keys".into(),
                type_hint: "array".into(),
                description: "Host public keys admitted without asking, each as the one line of an adbkey.pub file; their signatures are verified in Rust".into(),
                required: false,
                example: json!(["QAAAAL...EAAQA= user@workstation"]),
                default: None,
            },
            ParameterDefinition {
                name: "max_push_bytes".into(),
                type_hint: "number".into(),
                description: "Largest file a host may push, in bytes (1..=16777216); a binary file is further limited to 65536 bytes because it reaches the handler as hex".into(),
                required: false,
                example: json!(65536),
                default: Some(json!(super::MAX_PUSH_BYTES)),
            },
            ParameterDefinition {
                name: "idle_timeout_secs".into(),
                type_hint: "number".into(),
                description: "Seconds a connected host may stay silent before it is disconnected (1..=86400)".into(),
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
            .well_known_port(5555)
            .implementation("The ADB transport protocol over Tokio TCP, hand-written, as a device's adbd speaks it: CNXN, AUTH (token, RSA signature, public key), OPEN/OKAY/WRTE/CLSE streams with per-stream flow control, shell (legacy and the v2 shell protocol with stderr and exit status), exec, and sync version 1 (STAT, LIST, RECV, SEND)")
            .llm_control("Whether a host gets in and which device it finds, the output and exit status of every shell command, what exists at a path, directory listings, the content of pulled files, and whether a pushed file is accepted")
            .e2e_testing("tests/server/adb: raw messages, bounds and fail-closed paths; the real adb host (Android platform-tools) through a private adb server, and the Python adb-shell library, each connecting, running commands and pushing, pulling and listing files")
            .notes("Port 5555 is where adbd listens for TCP connections (`adb tcpip 5555`, and what `adb connect <host>` assumes). Signatures are verified only against authorized_keys; a key that is merely presented proves nothing about possession, exactly as on a real device, where the owner then approves it by its fingerprint - here the handler does. Not implemented: interactive shells (a shell with no command is refused), sync version 2 and compression, TLS (STLS), port forwarding, reboot, root, remount, jdwp, and install (which needs the cmd/abb services). A handler failure refuses the connection or the stream (CLSE), or fails a transfer with a fixed message. Payloads are capped at 256 KiB, streams at 16 per connection, a pushed text file at max_push_bytes.")
            .request_only("adbd answers what the host sends; it never opens a stream itself")
            .max_inbound_bytes(super::wire::MAX_PAYLOAD)
            .history(HistoryMode::Last(SESSION_HISTORY_ENTRIES))
            // Each stream owes its own answer under its own stream ids.
            .batching(BatchingMode::Unsupported)
            .build()
    }
    fn example_prompt(&self) -> &'static str {
        "ADB device on port 5555 that looks like a Pixel 8 and answers shell commands like Android 15"
    }
    fn get_startup_examples(&self) -> crate::llm::actions::StartupExamples {
        let llm = json!({"type":"open_server","base_stack":"adb","port":5555,"instruction":"Be a Pixel 8 running Android 15. Let any host connect. Answer shell commands as its shell would.","startup_params":{"auth":"none"}});
        let mut scripted = llm.clone();
        scripted["event_handlers"] = json!([{"event_pattern":"*","handler":{"type":"script","language":"python","code":"import json,sys\ni=json.load(sys.stdin)\nt=i['event_type_id']\ne=i['event']\nif t=='adb_connect': a={'type':'adb_accept','product':'shiba','model':'Pixel_8','device':'shiba'}\nelif t=='adb_shell_command': a={'type':'adb_shell_output','stdout':'15\\n' if 'ro.build.version.release' in e['command'] else '','exit_code':0}\nelif t=='adb_stat': a={'type':'adb_stat_result','exists':False}\nelif t=='adb_list': a={'type':'adb_directory_listing','entries':[]}\nelif t=='adb_pull': a={'type':'adb_fail','message':'No such file or directory'}\nelse: a={'type':'adb_ok'}\nprint(json.dumps({'actions':[a]}))"}}]);
        let mut static_example = llm.clone();
        static_example["event_handlers"] = json!([
            {"event_pattern":"adb_connect","handler":{"type":"static","actions":[{"type":"adb_accept","product":"shiba","model":"Pixel_8","device":"shiba"}]}},
            {"event_pattern":"adb_shell_command","handler":{"type":"static","actions":[{"type":"adb_shell_output","stdout":"","exit_code":127,"stderr":"/system/bin/sh: not found\n"}]}}
        ]);
        crate::llm::actions::StartupExamples::new(llm, scripted, static_example)
    }
    fn group_name(&self) -> &'static str {
        "Application"
    }
}

impl Server for AdbProtocol {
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
            "adb_accept" => {
                banner_field(&v, "product")?;
                banner_field(&v, "model")?;
                banner_field(&v, "device")?;
            }
            "adb_refuse" | "adb_ok" => {}
            "adb_shell_output" => {
                ensure!(v["stdout"].is_string(), "stdout must be a string");
                content(&v, "stdout", super::MAX_OUTPUT_BYTES)?;
                content(&v, "stderr", super::MAX_OUTPUT_BYTES)?;
                if !v["exit_code"].is_null() {
                    ensure!(
                        v["exit_code"].as_u64().is_some_and(|c| c <= 255),
                        "exit_code must be a number from 0 to 255"
                    );
                }
            }
            "adb_stat_result" => {
                ensure!(v["exists"].is_boolean(), "exists must be a boolean");
                file_stat(&v)?;
            }
            "adb_directory_listing" => {
                let entries = v["entries"]
                    .as_array()
                    .context("entries must be an array")?;
                ensure!(
                    entries.len() <= super::MAX_LIST_ENTRIES,
                    "at most {} entries",
                    super::MAX_LIST_ENTRIES
                );
                for entry in entries {
                    entry_name(entry)?;
                    file_stat(entry)?;
                }
            }
            "adb_file_content" => {
                ensure!(v["data"].is_string(), "data must be a string");
                content(&v, "data", super::MAX_PULL_BYTES)?;
            }
            "adb_fail" => {
                let message = v["message"].as_str().context("message must be a string")?;
                ensure!(
                    !message.is_empty() && message.len() <= 256,
                    "message must be 1 to 256 bytes"
                );
            }
            _ => bail!("Unknown ADB server action"),
        }
        Ok(ActionResult::Custom { name, data: v })
    }
}

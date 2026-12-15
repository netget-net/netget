use crate::llm::actions::{
    client_trait::{Client, ClientActionResult},
    protocol_trait::Protocol,
    ActionDefinition,
};
use crate::protocol::{ConnectContext, EventType};
use crate::server::jetdirect::{
    actions::{action, parameter},
    wire,
};
use crate::state::app_state::AppState;
use anyhow::{bail, ensure, Context, Result};
use serde_json::{json, Value};
use std::sync::LazyLock;

/// The largest document one `jetdirect_print` action may carry, after decoding.
pub const MAX_DOCUMENT_BYTES: usize = 1024 * 1024;
/// Characters a job name, an INQUIRE variable or an ECHO text may have.
pub const MAX_ARGUMENT_CHARS: usize = 128;

#[derive(Default)]
pub struct JetDirectClientProtocol;
impl JetDirectClientProtocol {
    pub fn new() -> Self {
        Self
    }
}

fn print_action() -> ActionDefinition {
    action(
        "jetdirect_print",
        "Send a document to the printer. With job_name, language or job_status it is wrapped in a PJL job (UEL, @PJL JOB, ENTER LANGUAGE, the document, @PJL EOJ); without them the bytes go out raw. The printer's job status messages, when asked for, arrive as jetdirect_pjl_message events.",
        vec![
            parameter("document", "string", "The document, in the given encoding", true),
            parameter("encoding", "string", "utf8 (the text's own bytes, the default) or hex (two digits per byte, for PCL or other binary data)", false),
            parameter("job_name", "string", "Name for the PJL JOB and EOJ commands, which the printer repeats in its USTATUS JOB messages; no quotes", false),
            parameter("language", "string", "Printer language to enter: PCL, POSTSCRIPT, PDF, ...", false),
            parameter("job_status", "boolean", "Ask for USTATUS JOB messages (START and END with the page count)", false),
        ],
        json!({"type":"jetdirect_print","document":"Hello from NetGet\x0c","job_name":"hello"}),
    )
}

fn query_action() -> ActionDefinition {
    action(
        "jetdirect_pjl_query",
        "Ask the printer something in PJL. The answer arrives as a jetdirect_pjl_message event.",
        vec![
            parameter("command", "string", "INFO (status, id, pagecount, config, variables, ...), INQUIRE or DINQUIRE (a variable's current or default value), or ECHO (the printer repeats the text)", true),
            parameter("argument", "string", "The INFO category (STATUS, ID, PAGECOUNT, ...), the variable name, or the text to echo", true),
        ],
        json!({"type":"jetdirect_pjl_query","command":"INFO","argument":"STATUS"}),
    )
}

fn disconnect_action() -> ActionDefinition {
    action(
        "disconnect",
        "End the job and the connection: close the sending side, wait for the printer to finish and close",
        vec![],
        json!({"type":"disconnect"}),
    )
}

fn actions() -> Vec<ActionDefinition> {
    vec![print_action(), query_action(), disconnect_action()]
}

pub static CONNECTED_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "jetdirect_connected",
        "Connected to the printer's raw port: print a document or ask it something in PJL",
        query_action().example.clone(),
    )
    .with_parameters(vec![parameter(
        "remote_addr",
        "string",
        "Printer address",
        true,
    )])
    .with_actions(actions())
});

pub static JOB_SENT_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "jetdirect_job_sent",
        "A document was written to the printer. A raw port acknowledges nothing; disconnect to end the job.",
        disconnect_action().example.clone(),
    )
    .with_parameters(vec![
        parameter("bytes_sent", "number", "Bytes written, PJL wrapping included", true),
        parameter("job_name", "string", "PJL job name, empty for a raw document", true),
        parameter("wrapped", "boolean", "Whether the document went out inside a PJL job", true),
    ])
    .with_actions(actions())
});

pub static MESSAGE_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "jetdirect_pjl_message",
        "The printer sent a PJL message: the answer to a query, or a USTATUS job message",
        disconnect_action().example.clone(),
    )
    .with_parameters(vec![
        parameter(
            "command",
            "string",
            "The command the message answers, such as INFO STATUS or USTATUS JOB",
            true,
        ),
        parameter(
            "lines",
            "array",
            "The message's lines after its header",
            true,
        ),
        parameter(
            "fields",
            "object",
            "KEY=VALUE lines as fields, quotes removed (CODE, DISPLAY, ONLINE, ...)",
            true,
        ),
    ])
    .with_actions(actions())
});

fn argument_text(value: &str, what: &str) -> Result<()> {
    ensure!(
        !crate::utils::sanitize::has_controls(value),
        "{what} may not hold control characters"
    );
    ensure!(
        value.chars().count() <= MAX_ARGUMENT_CHARS,
        "{what} is at most {MAX_ARGUMENT_CHARS} characters"
    );
    Ok(())
}

fn word(value: &str, what: &str) -> Result<String> {
    ensure!(
        !value.is_empty()
            && value.len() <= 32
            && value
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-'),
        "{what} must be one word of letters, digits, _ or -"
    );
    Ok(value.to_ascii_uppercase())
}

/// The bytes a `jetdirect_print` action puts on the wire.
pub fn print_bytes(v: &Value) -> Result<Vec<u8>> {
    let document = v["document"]
        .as_str()
        .context("document must be a string")?;
    let body = match v["encoding"].as_str().unwrap_or("utf8") {
        "utf8" => document.as_bytes().to_vec(),
        "hex" => hex::decode(document).ok().context("document is not hex")?,
        other => bail!("encoding must be utf8 or hex, not {other}"),
    };
    ensure!(
        body.len() <= MAX_DOCUMENT_BYTES,
        "document exceeds {MAX_DOCUMENT_BYTES} bytes"
    );
    let name = match &v["job_name"] {
        Value::Null => None,
        value => {
            let name = value.as_str().context("job_name must be a string")?;
            argument_text(name, "job_name")?;
            ensure!(!name.contains('"'), "job_name may not contain a quote");
            Some(name.to_string())
        }
    };
    let language = match &v["language"] {
        Value::Null => None,
        value => Some(word(
            value.as_str().context("language must be a string")?,
            "language",
        )?),
    };
    ensure!(
        v["job_status"].is_null() || v["job_status"].is_boolean(),
        "job_status must be a boolean"
    );
    let status = v["job_status"] == json!(true);
    if name.is_none() && language.is_none() && !status {
        return Ok(body);
    }
    let name = name.unwrap_or_default();
    let mut out = wire::UEL.to_vec();
    out.extend_from_slice(b"@PJL\r\n");
    if status {
        out.extend_from_slice(b"@PJL USTATUS JOB=ON\r\n");
    }
    out.extend_from_slice(format!("@PJL JOB NAME=\"{name}\"\r\n").as_bytes());
    if let Some(language) = language {
        out.extend_from_slice(format!("@PJL ENTER LANGUAGE={language}\r\n").as_bytes());
    }
    out.extend_from_slice(&body);
    out.extend_from_slice(wire::UEL);
    out.extend_from_slice(format!("@PJL EOJ NAME=\"{name}\"\r\n").as_bytes());
    out.extend_from_slice(wire::UEL);
    Ok(out)
}

/// The bytes a `jetdirect_pjl_query` action puts on the wire.
pub fn query_bytes(v: &Value) -> Result<Vec<u8>> {
    let command = v["command"]
        .as_str()
        .context("command must be a string")?
        .to_ascii_uppercase();
    let argument = v["argument"].as_str().unwrap_or_default();
    let line = match command.as_str() {
        "INFO" => format!("@PJL INFO {}", word(argument, "the INFO category")?),
        "INQUIRE" | "DINQUIRE" => {
            ensure!(
                !argument.trim().is_empty(),
                "name the variable to ask about"
            );
            argument_text(argument, "the variable")?;
            format!("@PJL {command} {}", argument.trim())
        }
        "ECHO" => {
            argument_text(argument, "the echo text")?;
            format!("@PJL ECHO {argument}").trim_end().to_string()
        }
        other => bail!("command must be INFO, INQUIRE, DINQUIRE or ECHO, not {other}"),
    };
    let mut out = wire::UEL.to_vec();
    out.extend_from_slice(b"@PJL\r\n");
    out.extend_from_slice(line.as_bytes());
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(wire::UEL);
    Ok(out)
}

impl Protocol for JetDirectClientProtocol {
    fn protocol_name(&self) -> &'static str {
        "JetDirect"
    }
    fn stack_name(&self) -> &'static str {
        "ETH>IP>TCP>JETDIRECT"
    }
    fn keywords(&self) -> Vec<&'static str> {
        vec![
            "jetdirect",
            "appsocket",
            "raw printing",
            "port 9100",
            "pjl",
            "print client",
        ]
    }
    fn description(&self) -> &'static str {
        "JetDirect / AppSocket raw print client: sends documents, optionally wrapped in a PJL job, and asks PJL status, information and variable queries"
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
            JOB_SENT_EVENT.clone(),
            MESSAGE_EVENT.clone(),
        ]
    }
    fn metadata(&self) -> crate::protocol::metadata::ProtocolMetadataV2 {
        use crate::protocol::metadata::*;
        ProtocolMetadataV2::builder()
            .state(DevelopmentState::Experimental)
            .privilege_requirement(PrivilegeRequirement::None)
            .well_known_port(9100)
            .implementation("Tokio TCP raw print client: documents raw or wrapped in a PJL job (USTATUS JOB, JOB, ENTER LANGUAGE, EOJ), PJL INFO/INQUIRE/DINQUIRE/ECHO queries, form-feed-terminated printer messages parsed into lines and KEY=VALUE fields")
            .llm_control("What to print (text or hex, job name, language, job status), which PJL queries to ask, and when to end the job")
            .e2e_testing("tests/client/jetdirect: the pair with NetGet's own JetDirect server (a status query, a wrapped job with USTATUS JOB START and END, disconnect), a hand-written printer for the exact bytes of injected actions and both sides of the message bound, and a mocked-model session; no third-party printer is exercised")
            .notes("A raw port acknowledges nothing, so jetdirect_job_sent only says the bytes were written; the job ends when the client closes its sending side (disconnect), after which the printer's last messages are still read for 30 seconds. A query the printer never answers raises no event. Documents are at most 1 MiB per action; one printer message at most 64 KiB.")
            .max_inbound_bytes(wire::MAX_MESSAGE_BYTES)
            .history(HistoryMode::Last(SESSION_HISTORY_ENTRIES))
            .batching(BatchingMode::Unsupported)
            .build()
    }
    fn example_prompt(&self) -> &'static str {
        "Connect to the printer at localhost:9100, ask its status, then print a one-line test page"
    }
    fn get_startup_examples(&self) -> crate::llm::actions::StartupExamples {
        let llm = json!({"type":"open_client","protocol":"jetdirect","remote_addr":"127.0.0.1:9100","instruction":"Ask the printer's status, then print a test page and disconnect"});
        let mut static_example = llm.clone();
        static_example["event_handlers"] = json!([
            {"event_pattern":"jetdirect_connected","handler":{"type":"static","actions":[{"type":"jetdirect_print","document":"Test page\x0c","job_name":"test"}]}},
            {"event_pattern":"jetdirect_job_sent","handler":{"type":"static","actions":[{"type":"disconnect"}]}},
            {"event_pattern":"jetdirect_pjl_message","handler":{"type":"static","actions":[]}}
        ]);
        let mut scripted = static_example.clone();
        scripted["event_handlers"][0]["handler"] = json!({"type":"script","language":"python","code":"respond([{'type':'jetdirect_pjl_query','command':'INFO','argument':'STATUS'}])"});
        scripted["event_handlers"][2]["handler"] = json!({"type":"script","language":"python","code":"import json,sys\ne=json.load(sys.stdin)['event']\nif e['fields'].get('ONLINE')=='TRUE': respond([{'type':'jetdirect_print','document':'Test page\\f','job_name':'test'}])\nelse: respond([{'type':'disconnect'}])"});
        crate::llm::actions::StartupExamples::new(llm, scripted, static_example)
    }
    fn group_name(&self) -> &'static str {
        "Web & File"
    }
}

impl Client for JetDirectClientProtocol {
    fn connect(
        &self,
        ctx: ConnectContext,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<std::net::SocketAddr>> + Send>>
    {
        Box::pin(super::connect(ctx))
    }
    fn execute_action(&self, v: Value) -> Result<ClientActionResult> {
        match v["type"].as_str() {
            Some("jetdirect_print") => {
                print_bytes(&v)?;
                Ok(ClientActionResult::Custom {
                    name: "jetdirect_print".into(),
                    data: v,
                })
            }
            Some("jetdirect_pjl_query") => {
                query_bytes(&v)?;
                Ok(ClientActionResult::Custom {
                    name: "jetdirect_pjl_query".into(),
                    data: v,
                })
            }
            Some("disconnect") => Ok(ClientActionResult::Disconnect),
            _ => bail!("Unknown JetDirect client action"),
        }
    }
}

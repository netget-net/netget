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
pub struct JetDirectProtocol;
impl JetDirectProtocol {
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
        "jetdirect_status" => LogTemplate::new()
            .with_info("-> JetDirect status code={code} display={display} online={online}"),
        "jetdirect_info" => LogTemplate::new().with_info("-> JetDirect info {preview(lines,120)}"),
        "jetdirect_variable" => LogTemplate::new()
            .with_info("-> JetDirect variable value={value} supported={supported}"),
        "jetdirect_job_done" => LogTemplate::new().with_info("-> JetDirect job done pages={pages}"),
        "jetdirect_print" => LogTemplate::new()
            .with_info("-> JetDirect print job_name={job_name} language={language}"),
        "jetdirect_pjl_query" => {
            LogTemplate::new().with_info("-> JetDirect PJL {command} {target}")
        }
        _ => LogTemplate::new().with_info(format!("-> JetDirect {name}")),
    };
    ActionDefinition {
        name: name.into(),
        description: description.into(),
        parameters,
        example,
        log_template: Some(log_template),
    }
}

fn status_action() -> ActionDefinition {
    action(
        "jetdirect_status",
        "Answer @PJL INFO STATUS: the printer's status code, its control-panel text and whether it is online.",
        vec![
            parameter("code", "number", "Five-digit PJL status code: 10001 ready, 10002 offline, 10003 warming up, 10023 printing, 40xxx needs attention (jam, door open, out of paper)", true),
            parameter("display", "string", "Control-panel text, such as Ready", true),
            parameter("online", "boolean", "Whether the printer is online", true),
        ],
        json!({"type":"jetdirect_status","code":10001,"display":"Ready","online":true}),
    )
}

fn info_action() -> ActionDefinition {
    action(
        "jetdirect_info",
        "Answer @PJL INFO <category> (ID, CONFIG, MEMORY, PAGECOUNT, VARIABLES, USTATUS, ...): the reply's lines, written as the printer would. INFO ID is one quoted model name.",
        vec![parameter(
            "lines",
            "array",
            "Reply lines as strings, without line endings, for example [\"\\\"HP LaserJet 4250\\\"\"] for ID or [\"1234\"] for PAGECOUNT",
            true,
        )],
        json!({"type":"jetdirect_info","lines":["\"HP LaserJet 4250\""]}),
    )
}

fn variable_action() -> ActionDefinition {
    action(
        "jetdirect_variable",
        "Answer @PJL INQUIRE or DINQUIRE: the variable's current (or default) value, or that the printer does not support it (answered \"?\").",
        vec![
            parameter("value", "string", "The value as the printer writes it, such as 1, LETTER or ON", false),
            parameter("supported", "boolean", "False when the printer has no such variable. Default true", false),
        ],
        json!({"type":"jetdirect_variable","value":"1"}),
    )
}

fn job_done_action() -> ActionDefinition {
    action(
        "jetdirect_job_done",
        "Acknowledge a printed job. When the sender enabled job status (USTATUS JOB=ON) it receives USTATUS JOB END with this page count; otherwise the answer only reaches the log.",
        vec![parameter(
            "pages",
            "number",
            "Pages the job printed (0-100000). Default 1",
            false,
        )],
        json!({"type":"jetdirect_job_done","pages":1}),
    )
}

pub static STATUS_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "jetdirect_status_query",
        "A client asked the printer for its status (@PJL INFO STATUS).",
        status_action().example.clone(),
    )
    .with_actions(vec![status_action()])
});

pub static INFO_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "jetdirect_info_query",
        "A client asked for printer information (@PJL INFO <category>) other than status.",
        info_action().example.clone(),
    )
    .with_parameters(vec![parameter(
        "category",
        "string",
        "The INFO category in upper case: ID, CONFIG, MEMORY, PAGECOUNT, VARIABLES, USTATUS, FILESYS, ...",
        true,
    )])
    .with_actions(vec![info_action()])
});

pub static VARIABLE_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "jetdirect_variable_query",
        "A client asked for one PJL environment variable (@PJL INQUIRE for its current value, @PJL DINQUIRE for its default).",
        variable_action().example.clone(),
    )
    .with_parameters(vec![
        parameter("variable", "string", "The variable as sent, such as COPIES or LPARM:PCL FONTSOURCE", true),
        parameter("default", "boolean", "True for DINQUIRE (the default value)", true),
    ])
    .with_actions(vec![variable_action()])
});

pub static JOB_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "jetdirect_job_received",
        "A print job arrived: at @PJL EOJ for a job opened with @PJL JOB, otherwise when the sender closed its side of the connection. The document itself is summarised, never stored.",
        job_done_action().example.clone(),
    )
    .with_parameters(vec![
        parameter("name", "string", "Job name from @PJL JOB NAME, empty when none", true),
        parameter("language", "string", "Printer language from @PJL ENTER LANGUAGE, else judged from the document's first bytes: POSTSCRIPT, PDF, PCL, UNKNOWN, or NONE when no document came", true),
        parameter("size", "number", "Document bytes, PJL lines excluded", true),
        parameter("sha256", "string", "SHA-256 of the document bytes, as hex", true),
        parameter("form_feeds", "number", "Form feeds in the document: a page count for plain text", true),
        parameter("text", "string", "The document's first 4096 bytes when they are text (PostScript and plain text are), null when binary", false),
        parameter("settings", "object", "@PJL SET and DEFAULT variables the job set, name to value", true),
        parameter("commands", "array", "Other PJL commands the job carried, as text", true),
        parameter("ended_by", "string", "eoj or end_of_connection", true),
        parameter("job_status_requested", "boolean", "Whether the sender asked for USTATUS JOB messages and so sees the page count", true),
    ])
    .with_actions(vec![job_done_action()])
});

/// Codes a handler may answer with: the five-digit range PJL status codes occupy.
pub const STATUS_CODES: std::ops::RangeInclusive<u64> = 10000..=99999;
/// The most pages a job may report.
pub const MAX_PAGES: u64 = 100_000;

impl Protocol for JetDirectProtocol {
    fn protocol_name(&self) -> &'static str {
        "JetDirect"
    }
    fn stack_name(&self) -> &'static str {
        "ETH>IP>TCP>JETDIRECT"
    }
    fn description(&self) -> &'static str {
        "JetDirect / AppSocket raw printer port with PJL: receives print jobs and answers PJL status, information and variable queries"
    }
    fn keywords(&self) -> Vec<&'static str> {
        vec![
            "jetdirect",
            "appsocket",
            "raw printing",
            "raw print",
            "port 9100",
            "pjl",
            "printer job language",
            "network printer",
        ]
    }
    fn get_async_actions(&self, _: &AppState) -> Vec<ActionDefinition> {
        vec![]
    }
    fn get_sync_actions(&self) -> Vec<ActionDefinition> {
        vec![
            status_action(),
            info_action(),
            variable_action(),
            job_done_action(),
        ]
    }
    fn get_event_types(&self) -> Vec<EventType> {
        vec![
            STATUS_EVENT.clone(),
            INFO_EVENT.clone(),
            VARIABLE_EVENT.clone(),
            JOB_EVENT.clone(),
        ]
    }
    fn get_startup_parameters(&self) -> Vec<ParameterDefinition> {
        vec![
            ParameterDefinition {
                name: "max_job_bytes".into(),
                type_hint: "number".into(),
                description: format!(
                    "Bytes one connection may send, PJL lines included (1..={}). More ends the connection without reporting the job.",
                    super::wire::MAX_JOB_BYTES_LIMIT
                ),
                required: false,
                example: json!(1048576),
                default: Some(json!(super::wire::DEFAULT_MAX_JOB_BYTES)),
            },
            ParameterDefinition {
                name: "idle_timeout_secs".into(),
                type_hint: "number".into(),
                description: format!(
                    "Seconds a sender may stay silent before its connection is closed (1..={})",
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
            .well_known_port(9100)
            // A PJL status query, answered from the handler; with no document after it, the
            // half-close at the end of nc's input reports no job.
            .connect_hint(r#"printf '\033%%-12345X@PJL INFO STATUS\r\n' | nc {host} {port}"#)
            .implementation("AppSocket raw print port over Tokio TCP with a hand-written PJL reader: UEL, @PJL command lines, ENTER LANGUAGE, JOB/EOJ, SET/DEFAULT, INFO, INQUIRE/DINQUIRE, ECHO, USTATUS JOB and USTATUSOFF; the document between is streamed, counted and hashed, never kept")
            .llm_control("PJL status (code, panel text, online), INFO replies (ID, CONFIG, PAGECOUNT, VARIABLES, ...), INQUIRE/DINQUIRE values, and the page count reported for each received job")
            .e2e_testing("tests/server/jetdirect: raw-wire jobs, PJL replies, bounds and fail-closed paths; CUPS's socket backend as a real AppSocket sender of plain and PJL-wrapped jobs (job reception only - no third-party PJL query client is exercised)")
            .notes("No spool: a job is reported to the handler as its name, language, size, SHA-256, form-feed count, settings, commands and a text preview (first 4096 bytes, null when binary), and nothing is printed or kept. One job per JOB/EOJ pair, or one per connection for a document sent without them. ECHO is answered by Rust; USTATUS DEVICE/PAGE/TIMED are accepted but never fire, because nothing changes state. On handler failure INFO STATUS answers ONLINE=FALSE (10002 offline, or 10003 warming up when the backend is saturated), INFO and INQUIRE answer ?, and a job opened with USTATUS JOB=ON gets no END (every END asserts the job printed); the log carries decision=. Bounds: 1024-byte PJL lines, max_job_bytes per connection, 256 handler calls per connection, an idle deadline per read.")
            .request_only("The printer writes only in answer to a PJL command the sender wrote; it never speaks first")
            // Failure answers: ONLINE=FALSE status, "?" for INFO and INQUIRE, no USTATUS JOB END.
            .answers_on_failure()
            .max_inbound_bytes(super::wire::MAX_PJL_LINE)
            .history(HistoryMode::Last(SESSION_HISTORY_ENTRIES))
            // Each query owes its reply before the next line is read.
            .batching(BatchingMode::Unsupported)
            .build()
    }
    fn example_prompt(&self) -> &'static str {
        "JetDirect printer on port 9100 that reports itself as an HP LaserJet 4250, ready and online"
    }
    fn get_startup_examples(&self) -> crate::llm::actions::StartupExamples {
        let llm = json!({"type":"open_server","base_stack":"jetdirect","port":9100,"instruction":"Be an HP LaserJet 4250 that is ready and online and has printed 1234 pages"});
        let mut scripted = llm.clone();
        scripted["event_handlers"] = json!([{"event_pattern":"*","handler":{"type":"script","language":"python","code":"import json,sys\ni=json.load(sys.stdin)\nt=i['event_type_id']\ne=i['event']\nif t=='jetdirect_status_query': a={'type':'jetdirect_status','code':10001,'display':'Ready','online':True}\nelif t=='jetdirect_info_query': a={'type':'jetdirect_info','lines':['\"HP LaserJet 4250\"'] if e['category']=='ID' else ['1234']}\nelif t=='jetdirect_variable_query': a={'type':'jetdirect_variable','value':'1'} if e['variable']=='COPIES' else {'type':'jetdirect_variable','supported':False}\nelse: a={'type':'jetdirect_job_done','pages':max(1,e['form_feeds'])}\nprint(json.dumps({'actions':[a]}))"}}]);
        let mut static_example = llm.clone();
        static_example["event_handlers"] = json!([
            {"event_pattern":"jetdirect_status_query","handler":{"type":"static","actions":[{"type":"jetdirect_status","code":10001,"display":"Ready","online":true}]}},
            {"event_pattern":"jetdirect_info_query","handler":{"type":"static","actions":[{"type":"jetdirect_info","lines":["\"HP LaserJet 4250\""]}]}},
            {"event_pattern":"jetdirect_variable_query","handler":{"type":"static","actions":[{"type":"jetdirect_variable","supported":false}]}},
            {"event_pattern":"jetdirect_job_received","handler":{"type":"static","actions":[{"type":"jetdirect_job_done","pages":1}]}}
        ]);
        crate::llm::actions::StartupExamples::new(llm, scripted, static_example)
    }
    fn group_name(&self) -> &'static str {
        "Web & File"
    }
}

/// The lines of a `jetdirect_info` answer, each checked.
pub fn info_lines(v: &Value) -> Result<Vec<String>> {
    let lines = v["lines"].as_array().context("lines must be an array")?;
    ensure!(
        lines.len() <= super::wire::MAX_REPLY_LINES,
        "at most {} lines",
        super::wire::MAX_REPLY_LINES
    );
    let mut out = Vec::new();
    for line in lines {
        let line = line.as_str().context("each line must be a string")?;
        super::wire::handler_line(line)?;
        out.push(line.to_string());
    }
    Ok(out)
}

impl Server for JetDirectProtocol {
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
            "jetdirect_status" => {
                let code = v["code"].as_u64().context("code must be a number")?;
                ensure!(
                    STATUS_CODES.contains(&code),
                    "code must be a five-digit PJL status code"
                );
                let display = v["display"].as_str().context("display must be a string")?;
                super::wire::handler_line(display)?;
                ensure!(!display.contains('"'), "display may not contain a quote");
                ensure!(v["online"].is_boolean(), "online must be a boolean");
            }
            "jetdirect_info" => {
                info_lines(&v)?;
            }
            "jetdirect_variable" => {
                ensure!(
                    v["supported"].is_null() || v["supported"].is_boolean(),
                    "supported must be a boolean"
                );
                if v["supported"] != json!(false) {
                    let value = v["value"]
                        .as_str()
                        .context("value must be a string unless supported is false")?;
                    super::wire::handler_line(value)?;
                }
            }
            "jetdirect_job_done" => {
                if !v["pages"].is_null() {
                    ensure!(
                        v["pages"].as_u64().is_some_and(|p| p <= MAX_PAGES),
                        "pages must be a number from 0 to {MAX_PAGES}"
                    );
                }
            }
            _ => bail!("Unknown JetDirect server action"),
        }
        Ok(ActionResult::Custom { name, data: v })
    }
}

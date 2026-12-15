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
pub struct EsclProtocol;
impl EsclProtocol {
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
        "escl_reject_job" => LogTemplate::new().with_info("-> eSCL reject job reason={reason}"),
        "escl_document" => LogTemplate::new().with_info("-> eSCL document"),
        _ => LogTemplate::new().with_info(format!("-> eSCL {name}")),
    };
    ActionDefinition {
        name: name.into(),
        description: description.into(),
        parameters,
        example,
        log_template: Some(log_template),
    }
}

/// Why a job is refused, and the HTTP status each becomes.
pub const REJECT_REASONS: [(&str, u16); 3] = [("busy", 503), ("conflict", 409), ("invalid", 400)];

fn accept_action() -> ActionDefinition {
    action(
        "escl_accept_job",
        "Start the scan job: the client gets 201 Created with the job's Location and then asks for its pages",
        vec![],
        json!({"type":"escl_accept_job"}),
    )
}

fn reject_action() -> ActionDefinition {
    action(
        "escl_reject_job",
        "Refuse the scan job: busy (503, the scanner is in use), conflict (409, e.g. the feeder is empty) or invalid (400, settings this scanner will not do)",
        vec![parameter("reason", "string", "busy, conflict or invalid", true)],
        json!({"type":"escl_reject_job","reason":"conflict"}),
    )
}

fn document_action() -> ActionDefinition {
    action(
        "escl_document",
        "Hand over the next scanned page. Give `text` and NetGet renders it as a one-page PDF (only when the job asked for application/pdf); or give the file itself as `data` with its `encoding` and `content_type`.",
        vec![
            parameter("text", "string", "What is printed on the page, as plain text; rendered into a PDF page the size of the scan region", false),
            parameter("data", "string", "The page as a file, in the given encoding (instead of text)", false),
            parameter("encoding", "string", "Encoding of data: hex (two digits per byte) or utf8", false),
            parameter("content_type", "string", "Format of data: application/pdf, image/jpeg or image/png. Default: the format the job asked for", false),
        ],
        json!({"type":"escl_document","text":"INVOICE 1042\nTotal due: 128.00 EUR"}),
    )
}

fn no_more_pages_action() -> ActionDefinition {
    action(
        "escl_no_more_pages",
        "The job has no further pages: the client gets 404, which in eSCL means the job is complete",
        vec![],
        json!({"type":"escl_no_more_pages"}),
    )
}

pub static SCAN_JOB_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "escl_scan_job",
        "A client asks the scanner to start a scan job with these settings (already checked against the scanner's capabilities). Accept it or refuse it.",
        accept_action().example.clone(),
    )
    .with_parameters(vec![
        parameter("job_id", "string", "The job's id, as it will appear in its URL", true),
        parameter("input_source", "string", "Platen or Feeder", true),
        parameter("color_mode", "string", "BlackAndWhite1, Grayscale8 or RGB24", true),
        parameter("document_format", "string", "application/pdf, image/jpeg or image/png", true),
        parameter("intent", "string", "Document, TextAndGraphic, Photo or Preview", true),
        parameter("x_resolution", "number", "Horizontal resolution in dpi", true),
        parameter("y_resolution", "number", "Vertical resolution in dpi", true),
        parameter("region", "object", "Area to scan in 1/300 inch: x_offset, y_offset, width, height", true),
    ])
    .with_actions(vec![accept_action(), reject_action()])
    .decision_only()
});

pub static NEXT_DOCUMENT_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "escl_next_document",
        "The client asks for the next page of an accepted job. Hand over the page, or say there are no more pages.",
        document_action().example.clone(),
    )
    .with_parameters(vec![
        parameter("job_id", "string", "The job the page belongs to", true),
        parameter("page", "number", "Which page this is, from 1", true),
        parameter("input_source", "string", "Platen or Feeder", true),
        parameter("color_mode", "string", "BlackAndWhite1, Grayscale8 or RGB24", true),
        parameter("document_format", "string", "The format the job asked for", true),
        parameter("intent", "string", "Document, TextAndGraphic, Photo or Preview", true),
        parameter("x_resolution", "number", "Horizontal resolution in dpi", true),
        parameter("y_resolution", "number", "Vertical resolution in dpi", true),
        parameter("region", "object", "Area scanned in 1/300 inch: x_offset, y_offset, width, height", true),
    ])
    .with_actions(vec![document_action(), no_more_pages_action()])
});

fn startup(
    name: &str,
    kind: &str,
    description: &str,
    example: Value,
    default: Value,
) -> ParameterDefinition {
    ParameterDefinition {
        name: name.into(),
        type_hint: kind.into(),
        description: description.into(),
        required: false,
        example,
        default: Some(default),
    }
}

/// The bytes and content type an `escl_document` action carries, `None` for a text page.
pub fn document_file(v: &Value) -> Result<Option<(Vec<u8>, Option<String>)>> {
    let has_text = !v["text"].is_null();
    let has_data = !v["data"].is_null();
    ensure!(has_text != has_data, "give exactly one of text and data");
    if has_text {
        let text = v["text"].as_str().context("text must be a string")?;
        ensure!(
            text.len() <= super::MAX_TEXT_BYTES,
            "text exceeds {} bytes",
            super::MAX_TEXT_BYTES
        );
        return Ok(None);
    }
    let data = v["data"].as_str().context("data must be a string")?;
    let bytes = match v["encoding"].as_str() {
        Some("hex") => hex::decode(data).ok().context("data is not hex")?,
        Some("utf8") => data.as_bytes().to_vec(),
        Some(other) => bail!("encoding must be hex or utf8, not {other}"),
        None => bail!("data needs an encoding: hex or utf8"),
    };
    ensure!(!bytes.is_empty(), "data is empty");
    ensure!(
        bytes.len() <= super::MAX_DOCUMENT_BYTES,
        "data exceeds {} bytes",
        super::MAX_DOCUMENT_BYTES
    );
    let content_type = match &v["content_type"] {
        Value::Null => None,
        Value::String(t) => {
            ensure!(
                super::xml::DOCUMENT_FORMATS.contains(&t.as_str()),
                "content_type must be one of {}",
                super::xml::DOCUMENT_FORMATS.join(", ")
            );
            Some(t.clone())
        }
        _ => bail!("content_type must be a string"),
    };
    Ok(Some((bytes, content_type)))
}

impl Protocol for EsclProtocol {
    fn protocol_name(&self) -> &'static str {
        "eSCL"
    }
    fn stack_name(&self) -> &'static str {
        "ETH>IP>TCP>HTTP>eSCL"
    }
    fn description(&self) -> &'static str {
        "eSCL (Apple AirScan / Mopria) network scanner: capabilities and status from Rust, scan jobs and the pages they produce from the handler"
    }
    fn keywords(&self) -> Vec<&'static str> {
        vec![
            "escl",
            "airscan",
            "mopria scan",
            "network scanner",
            "scanner",
            "uscan",
        ]
    }
    fn get_async_actions(&self, _: &AppState) -> Vec<ActionDefinition> {
        vec![]
    }
    fn get_sync_actions(&self) -> Vec<ActionDefinition> {
        vec![
            accept_action(),
            reject_action(),
            document_action(),
            no_more_pages_action(),
        ]
    }
    fn get_event_types(&self) -> Vec<EventType> {
        vec![SCAN_JOB_EVENT.clone(), NEXT_DOCUMENT_EVENT.clone()]
    }
    fn get_startup_parameters(&self) -> Vec<ParameterDefinition> {
        vec![
            startup("make_and_model", "string", "pwg:MakeAndModel in the capabilities", json!("Contoso ScanJet 4200"), json!(super::DEFAULT_MAKE_AND_MODEL)),
            startup("serial_number", "string", "pwg:SerialNumber in the capabilities", json!("CN12345678"), json!(super::DEFAULT_SERIAL_NUMBER)),
            startup("uuid", "string", "scan:UUID in the capabilities", json!("4509a320-00a0-008f-00b6-002507510eca"), json!(super::DEFAULT_UUID)),
            startup("adf", "boolean", "Whether the scanner also has a document feeder (Adf in the capabilities, Feeder accepted as an InputSource)", json!(true), json!(super::DEFAULT_ADF)),
            startup("job_timeout_secs", "number", "Seconds a job is kept after it was created; older jobs are forgotten (10..=86400)", json!(600), json!(super::JOB_TIMEOUT.as_secs())),
        ]
    }
    fn metadata(&self) -> crate::protocol::metadata::ProtocolMetadataV2 {
        use crate::protocol::metadata::*;
        ProtocolMetadataV2::builder()
            .state(DevelopmentState::Experimental)
            .privilege_requirement(PrivilegeRequirement::None)
            // Rust serves the capabilities, without asking the handler.
            .connect_hint("curl http://{addr}/eSCL/ScannerCapabilities")
            .implementation("hyper HTTP/1.1 under /eSCL: Rust serves ScannerCapabilities (platen and optional feeder; PDF, JPEG, PNG; 75-600 dpi; three colour modes), ScannerStatus with the job list, ScanImageInfo and job DELETE; POST ScanJobs parses and checks ScanSettings with quick-xml (64 KiB, depth 16, 4096 elements) before the handler decides; NextDocument pages come from the handler, text rendered into a one-page PDF")
            .llm_control("Whether each scan job starts, and the content of every page a job produces, until the handler says there are no more")
            .e2e_testing("tests/server/escl: hand-written HTTP for every resource, both sides of the body, depth and page bounds, the rendered PDF's cross-reference table, refusals and fail-closed paths; a mocked-model e2e. No third-party eSCL client runs here (sane-airscan needs sane-backends)")
            .notes("Plain HTTP only (no _uscans TLS), no mDNS advertisement (point the client at the address), one scan region, no ScanBufferInfo. Image pages must come from the handler as files: text is rendered only into PDF. Jobs live in memory (at most 16, forgotten after job_timeout_secs) and a job yields at most 64 pages. A handler failure is 503 (backend at capacity) or 500, never a fabricated page.")
            .request_only("The scanner answers each HTTP request; eSCL has no unsolicited messages")
            .answers_on_failure()
            .max_inbound_bytes(super::MAX_BODY_BYTES)
            .history(HistoryMode::Off)
            .batching(BatchingMode::Unsupported)
            .build()
    }
    fn example_prompt(&self) -> &'static str {
        "eSCL scanner on port 8080 whose platen holds a one-page invoice from Contoso for 128 EUR"
    }
    fn get_startup_examples(&self) -> crate::llm::actions::StartupExamples {
        let llm = json!({"type":"open_server","base_stack":"escl","port":8080,"instruction":"A scanner whose platen holds one page: an invoice from Contoso for 128 EUR","startup_params":{"make_and_model":"Contoso ScanJet 4200"}});
        let mut static_example = llm.clone();
        static_example["event_handlers"] = json!([
            {"event_pattern":"escl_scan_job","handler":{"type":"static","actions":[{"type":"escl_accept_job"}]}},
            {"event_pattern":"escl_next_document","handler":{"type":"static","actions":[{"type":"escl_no_more_pages"}]}}
        ]);
        let mut scripted = static_example.clone();
        scripted["event_handlers"][1]["handler"] = json!({"type":"script","language":"python","code":"import json,sys\ne=json.load(sys.stdin)['event']\na={'type':'escl_document','text':'INVOICE 1042\\nContoso\\nTotal 128.00 EUR'} if e['page']==1 else {'type':'escl_no_more_pages'}\nprint(json.dumps({'actions':[a]}))"});
        crate::llm::actions::StartupExamples::new(llm, scripted, static_example)
    }
    fn group_name(&self) -> &'static str {
        "Application"
    }
}

impl Server for EsclProtocol {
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
            "escl_accept_job" | "escl_no_more_pages" => {}
            "escl_reject_job" => {
                let reason = v["reason"].as_str().context("reason must be a string")?;
                ensure!(
                    REJECT_REASONS.iter().any(|(r, _)| *r == reason),
                    "reason must be busy, conflict or invalid"
                );
            }
            "escl_document" => {
                document_file(&v)?;
            }
            _ => bail!("Unknown eSCL server action"),
        }
        Ok(ActionResult::Custom { name, data: v })
    }
}

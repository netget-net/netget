use crate::llm::actions::{
    client_trait::{Client, ClientActionResult},
    protocol_trait::Protocol,
    ActionDefinition, ParameterDefinition,
};
use crate::protocol::{ConnectContext, EventType};
use crate::server::escl::actions::{action, parameter};
use crate::server::escl::xml;
use anyhow::{bail, ensure, Context, Result};
use serde_json::{json, Value};
use std::sync::LazyLock;

#[derive(Default)]
pub struct EsclClientProtocol;
impl EsclClientProtocol {
    pub fn new() -> Self {
        Self
    }
}

fn capabilities_action() -> ActionDefinition {
    action(
        "escl_get_capabilities",
        "Read the scanner's capabilities again (GET ScannerCapabilities)",
        vec![],
        json!({"type":"escl_get_capabilities"}),
    )
}

fn status_action() -> ActionDefinition {
    action(
        "escl_get_status",
        "Read the scanner's state and its job list (GET ScannerStatus)",
        vec![],
        json!({"type":"escl_get_status"}),
    )
}

fn scan_action() -> ActionDefinition {
    action(
        "escl_scan",
        "Start a scan job and fetch its pages until the scanner says there are no more: each page is reported as an escl_page event, the end of the job as escl_job_finished",
        vec![
            parameter("input_source", "string", "Platen (default) or Feeder", false),
            parameter("color_mode", "string", "BlackAndWhite1, Grayscale8 or RGB24 (default)", false),
            parameter("document_format", "string", "application/pdf (default), image/jpeg or image/png", false),
            parameter("intent", "string", "Document (default), TextAndGraphic, Photo or Preview", false),
            parameter("x_resolution", "number", "Resolution in dpi, one of those escl_connected listed (default 300)", false),
            parameter("y_resolution", "number", "Vertical resolution in dpi, default the same as x_resolution", false),
            parameter("region", "object", "Area to scan in 1/300 inch: x_offset, y_offset, width, height (default the whole US Letter page)", false),
            parameter("max_pages", "number", "Stop fetching after this many pages, leaving the job to escl_cancel (1-64, default 64)", false),
        ],
        json!({"type":"escl_scan","color_mode":"Grayscale8","x_resolution":300,"document_format":"application/pdf"}),
    )
}

fn cancel_action() -> ActionDefinition {
    action(
        "escl_cancel",
        "Cancel a scan job (DELETE ScanJobs/<job_id>)",
        vec![parameter(
            "job_id",
            "string",
            "The job, as escl_job_finished named it",
            true,
        )],
        json!({"type":"escl_cancel","job_id":"4509a320-00a0-008f-00b6-002507510eca"}),
    )
}

fn disconnect_action() -> ActionDefinition {
    action(
        "disconnect",
        "Stop this eSCL client",
        vec![],
        json!({"type":"disconnect"}),
    )
}

fn actions() -> Vec<ActionDefinition> {
    vec![
        capabilities_action(),
        status_action(),
        scan_action(),
        cancel_action(),
        disconnect_action(),
    ]
}

fn capability_parameters() -> Vec<crate::llm::actions::Parameter> {
    vec![
        parameter("make_and_model", "string", "pwg:MakeAndModel", false),
        parameter(
            "version",
            "string",
            "The eSCL version the scanner speaks",
            false,
        ),
        parameter("input_sources", "array", "Platen and/or Feeder", true),
        parameter(
            "color_modes",
            "array",
            "Colour modes the scanner offers",
            true,
        ),
        parameter(
            "document_formats",
            "array",
            "Formats the scanner can produce",
            true,
        ),
        parameter("resolutions", "array", "Resolutions in dpi", true),
        parameter("max_width", "number", "Widest scan in 1/300 inch", false),
        parameter("max_height", "number", "Tallest scan in 1/300 inch", false),
    ]
}

pub static CONNECTED_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "escl_connected",
        "The scanner's capabilities were read; start a scan or ask for its status",
        scan_action().example.clone(),
    )
    .with_parameters(capability_parameters())
    .with_actions(actions())
});

pub static CAPABILITIES_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "escl_capabilities",
        "The scanner's capabilities, read again on request",
        scan_action().example.clone(),
    )
    .with_parameters(capability_parameters())
    .with_actions(actions())
});

pub static STATUS_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "escl_status",
        "The scanner's state and the jobs it holds",
        scan_action().example.clone(),
    )
    .with_parameters(vec![
        parameter(
            "state",
            "string",
            "Idle, Processing, Testing or Stopped",
            true,
        ),
        parameter(
            "adf_state",
            "string",
            "The feeder's state, when the scanner reports one",
            false,
        ),
        parameter(
            "jobs",
            "array",
            "Each job: job_id, state, images_completed",
            true,
        ),
    ])
    .with_actions(actions())
});

pub static PAGE_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "escl_page",
        "One page of a scan job arrived. The bytes are not shown: only their format, size, digest and, for a simple PDF, its text",
        disconnect_action().example.clone(),
    )
    .with_parameters(vec![
        parameter("job_id", "string", "The job the page belongs to", true),
        parameter("page", "number", "Which page, from 1", true),
        parameter("content_type", "string", "The page's format", true),
        parameter("size", "number", "The page's size in bytes", true),
        parameter("sha256", "string", "SHA-256 of the page, hex", true),
        parameter("text", "string", "Text drawn on the page, when it is a PDF with uncompressed text", false),
    ])
    .with_actions(actions())
});

pub static JOB_FINISHED_EVENT: LazyLock<EventType> = LazyLock::new(|| {
    EventType::new(
        "escl_job_finished",
        "A scan job ended, was refused, or stopped at max_pages; or a cancel was answered",
        status_action().example.clone(),
    )
    .with_parameters(vec![
        parameter("job_id", "string", "The job, when the scanner created one", false),
        parameter("outcome", "string", "completed (no more pages), page_limit (max_pages reached; the job is still open), rejected (the scanner refused to start it), failed (a page could not be fetched), canceled (the answer to escl_cancel)", true),
        parameter("pages", "number", "How many pages the job delivered before it ended", true),
        parameter("status", "number", "The HTTP status that ended it", true),
    ])
    .with_actions(actions())
});

fn one_of(v: &Value, key: &str, allowed: &[&str]) -> Result<()> {
    if let Some(value) = v.get(key).filter(|x| !x.is_null()) {
        let value = value
            .as_str()
            .with_context(|| format!("{key} must be a string"))?;
        ensure!(
            allowed.contains(&value),
            "{key} must be one of {}",
            allowed.join(", ")
        );
    }
    Ok(())
}

/// The settings an `escl_scan` asks for, every field checked against eSCL's vocabulary.
pub fn check_scan(v: &Value) -> Result<()> {
    one_of(v, "input_source", &xml::INPUT_SOURCES)?;
    one_of(v, "color_mode", &xml::COLOR_MODES)?;
    one_of(v, "document_format", &xml::DOCUMENT_FORMATS)?;
    one_of(v, "intent", &xml::INTENTS)?;
    for key in ["x_resolution", "y_resolution"] {
        if let Some(r) = v.get(key).filter(|x| !x.is_null()) {
            ensure!(
                r.as_u64()
                    .is_some_and(|r| (1..=super::MAX_RESOLUTION).contains(&r)),
                "{key} must be 1 to {} dpi, one the scanner offers",
                super::MAX_RESOLUTION
            );
        }
    }
    if let Some(region) = v.get("region").filter(|x| !x.is_null()) {
        let region = region.as_object().context("region must be an object")?;
        for key in ["x_offset", "y_offset", "width", "height"] {
            if let Some(n) = region.get(key) {
                ensure!(
                    n.as_u64().is_some_and(|n| n <= xml::MAX_HEIGHT),
                    "region.{key} must be a number of 1/300 inch up to {}",
                    xml::MAX_HEIGHT
                );
            }
        }
    }
    if let Some(n) = v.get("max_pages").filter(|x| !x.is_null()) {
        ensure!(
            n.as_u64()
                .is_some_and(|n| (1..=crate::server::escl::MAX_PAGES).contains(&n)),
            "max_pages must be 1 to {}",
            crate::server::escl::MAX_PAGES
        );
    }
    Ok(())
}

/// A job id as it may appear in a URL path segment.
pub fn check_job_id(id: &str) -> Result<()> {
    ensure!(
        !id.is_empty()
            && id.len() <= 128
            && id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.'),
        "job_id is an id from a ScanJobs URL"
    );
    ensure!(
        id != "." && id != "..",
        "job_id is an id from a ScanJobs URL"
    );
    Ok(())
}

impl Protocol for EsclClientProtocol {
    fn protocol_name(&self) -> &'static str {
        "eSCL"
    }
    fn stack_name(&self) -> &'static str {
        "ETH>IP>TCP>HTTP>eSCL"
    }
    fn keywords(&self) -> Vec<&'static str> {
        vec![
            "escl",
            "airscan",
            "escl client",
            "scan client",
            "mopria scan",
        ]
    }
    fn description(&self) -> &'static str {
        "eSCL (AirScan) client: reads a scanner's capabilities and status, runs scan jobs and reports each page by format, size and digest"
    }
    fn get_async_actions(&self, _: &crate::state::app_state::AppState) -> Vec<ActionDefinition> {
        actions()
    }
    fn get_sync_actions(&self) -> Vec<ActionDefinition> {
        vec![]
    }
    fn get_event_types(&self) -> Vec<EventType> {
        vec![
            CONNECTED_EVENT.clone(),
            CAPABILITIES_EVENT.clone(),
            STATUS_EVENT.clone(),
            PAGE_EVENT.clone(),
            JOB_FINISHED_EVENT.clone(),
        ]
    }
    fn get_startup_parameters(&self) -> Vec<ParameterDefinition> {
        let p = |name: &str, kind: &str, description: &str, example: Value, default: Value| {
            ParameterDefinition {
                name: name.into(),
                type_hint: kind.into(),
                description: description.into(),
                required: false,
                example,
                default: Some(default),
            }
        };
        vec![
            p(
                "scheme",
                "string",
                "http, or https for a scanner advertised as _uscans",
                json!("https"),
                json!(super::DEFAULT_SCHEME),
            ),
            p(
                "root",
                "string",
                "The eSCL resource root, the rs value of the scanner's DNS-SD record",
                json!("/eSCL"),
                json!(super::DEFAULT_ROOT),
            ),
            p(
                "insecure",
                "boolean",
                "Accept a self-signed certificate over https",
                json!(true),
                json!(super::DEFAULT_INSECURE),
            ),
        ]
    }
    fn metadata(&self) -> crate::protocol::metadata::ProtocolMetadataV2 {
        use crate::protocol::metadata::*;
        ProtocolMetadataV2::builder()
            .state(DevelopmentState::Experimental)
            .privilege_requirement(PrivilegeRequirement::None)
            .implementation("Shared http_fetch client (reqwest, no redirects): ScannerCapabilities on connect, ScannerStatus, POST ScanJobs with a ScanSettings document, NextDocument until 404 (503 retried up to 5 times), DELETE to cancel; XML parsed with quick-xml within 1 MiB, depth 16 and 4096 elements; each page summarised by type, size, SHA-256 and, for an uncompressed PDF, its text")
            .llm_control("When to scan and with which settings, how many pages to take, which jobs to cancel, and what to do with each page")
            .e2e_testing("tests/client/escl: a hand-written scanner fixture asserting the ScanSettings sent, the Location kept to the scanner's own origin, 503 retries and the page limit; the pair against NetGet's own eSCL server; a mocked-model e2e. No third-party eSCL scanner runs here")
            .notes("Pages are never shown to the model or kept: an event carries only their digest and size. A Location naming another host is read as a path on the scanner the client connected to. No mDNS discovery: give the address. 32 MiB pages.")
            .max_inbound_bytes(super::MAX_PAGE_BYTES)
            .history(HistoryMode::Last(SESSION_HISTORY_ENTRIES))
            .batching(BatchingMode::Unsupported)
            .build()
    }
    fn example_prompt(&self) -> &'static str {
        "Scan the page on the platen of the scanner at 192.168.1.40:80 as a greyscale PDF"
    }
    fn get_startup_examples(&self) -> crate::llm::actions::StartupExamples {
        let llm = json!({"type":"open_client","protocol":"escl","remote_addr":"192.168.1.40:80","instruction":"Scan the platen as a greyscale PDF at 300 dpi, then disconnect"});
        let mut static_example = llm.clone();
        static_example["event_handlers"] = json!([
            {"event_pattern":"escl_connected","handler":{"type":"static","actions":[scan_action().example]}},
            {"event_pattern":"escl_page","handler":{"type":"static","actions":[]}},
            {"event_pattern":"escl_job_finished","handler":{"type":"static","actions":[{"type":"disconnect"}]}}
        ]);
        let mut scripted = static_example.clone();
        scripted["event_handlers"][1]["handler"] = json!({"type":"script","language":"python","code":"import json,sys\ne=json.load(sys.stdin)['event']\nprint(json.dumps({'actions':[]}))"});
        crate::llm::actions::StartupExamples::new(llm, scripted, static_example)
    }
    fn group_name(&self) -> &'static str {
        "Application"
    }
}

impl Client for EsclClientProtocol {
    fn connect(
        &self,
        ctx: ConnectContext,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<std::net::SocketAddr>> + Send>>
    {
        Box::pin(super::connect(ctx))
    }
    fn execute_action(&self, v: Value) -> Result<ClientActionResult> {
        match v["type"].as_str() {
            Some("escl_get_capabilities" | "escl_get_status") => {}
            Some("escl_scan") => check_scan(&v)?,
            Some("escl_cancel") => {
                check_job_id(v["job_id"].as_str().context("job_id is required")?)?
            }
            Some("disconnect") => return Ok(ClientActionResult::Disconnect),
            _ => bail!("Unknown eSCL client action"),
        }
        Ok(ClientActionResult::Custom {
            name: v["type"].as_str().unwrap_or_default().into(),
            data: v,
        })
    }
}

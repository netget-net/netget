//! eSCL (Apple AirScan, Mopria Scan) over HTTP/1.1. Rust serves what a scanner knows about
//! itself - its capabilities, its status and the jobs it holds - and checks every ScanSettings
//! against those capabilities; the handler decides whether a job starts and what each page of
//! it contains.
pub mod actions;
pub mod pdf;
pub mod xml;

use crate::llm::action_helper::call_llm;
use crate::llm::actions::protocol_trait::ActionResult;
use crate::logging::emit::Log;
use crate::protocol::{Event, SpawnContext};
use crate::server::accept_bounded::{accept_bounded, ConnectionLimiter, DEFAULT_MAX_CONNECTIONS};
use crate::server::connection::ConnectionId;
use crate::state::server::{ConnectionState, ConnectionStatus, ProtocolConnectionInfo};
use crate::utils::clock::Instant;
use crate::utils::wire_failure::WireFailure;
use anyhow::ensure;
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{
    body::Incoming, header, server::conn::http1, service::service_fn, Method, Request, Response,
    StatusCode,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::sync::Mutex;
use std::{convert::Infallible, net::SocketAddr, sync::Arc, time::Duration};

pub const DEFAULT_MAKE_AND_MODEL: &str = "NetGet eSCL Scanner";
pub const DEFAULT_SERIAL_NUMBER: &str = "NG-ESCL-0001";
pub const DEFAULT_UUID: &str = "6e657467-6574-4000-8000-657363616c31";
pub const DEFAULT_ADF: bool = false;
/// How long a job is kept after it was created.
pub const JOB_TIMEOUT: Duration = Duration::from_secs(300);
pub const MIN_JOB_TIMEOUT_SECS: u64 = 10;
pub const MAX_JOB_TIMEOUT_SECS: u64 = 86_400;
/// The largest request body: a ScanSettings is well under 2 KiB.
pub const MAX_BODY_BYTES: usize = 64 * 1024;
/// Jobs held at once, finished ones included until they expire or make room.
pub const MAX_JOBS: usize = 16;
/// Pages one job may produce; the next NextDocument is 404, the end of the job.
pub const MAX_PAGES: u64 = 64;
/// Text one page may carry.
pub const MAX_TEXT_BYTES: usize = 64 * 1024;
/// The largest page a handler may hand over as a file.
pub const MAX_DOCUMENT_BYTES: usize = 8 * 1024 * 1024;
const HEADER_TIMEOUT: Duration = Duration::from_secs(30);
const BODY_TIMEOUT: Duration = Duration::from_secs(30);
const ROOT: &str = "/eSCL";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum JobState {
    Processing,
    Completed,
    Canceled,
    Aborted,
}

impl JobState {
    fn name(self) -> &'static str {
        match self {
            Self::Processing => "Processing",
            Self::Completed => "Completed",
            Self::Canceled => "Canceled",
            Self::Aborted => "Aborted",
        }
    }
    fn reason(self) -> &'static str {
        match self {
            Self::Processing => "JobScanning",
            Self::Completed => "JobCompletedSuccessfully",
            Self::Canceled => "JobCanceledByUser",
            Self::Aborted => "AbortedBySystem",
        }
    }
}

struct Job {
    settings: Map<String, Value>,
    state: JobState,
    pages: u64,
    created: Instant,
    /// A NextDocument for this job is waiting on the handler.
    fetching: bool,
}

struct Shared {
    ctx: SpawnContext,
    make_and_model: String,
    serial_number: String,
    uuid: String,
    adf: bool,
    job_timeout: Duration,
    jobs: Mutex<HashMap<String, Job>>,
}

impl Shared {
    /// The job table with expired jobs dropped. Never held across an `.await`.
    fn jobs(&self) -> std::sync::MutexGuard<'_, HashMap<String, Job>> {
        let mut jobs = self.jobs.lock().unwrap_or_else(|e| e.into_inner());
        let timeout = self.job_timeout;
        jobs.retain(|_, j| j.created.elapsed() < timeout);
        jobs
    }
}

pub async fn spawn(ctx: SpawnContext) -> anyhow::Result<SocketAddr> {
    let p = ctx.startup_params.as_ref();
    let s = |k: &str, d: &str| -> anyhow::Result<String> {
        Ok(p.map(|p| p.get_optional_string(k))
            .transpose()?
            .flatten()
            .unwrap_or_else(|| d.to_owned()))
    };
    let make_and_model = s("make_and_model", DEFAULT_MAKE_AND_MODEL)?;
    let serial_number = s("serial_number", DEFAULT_SERIAL_NUMBER)?;
    let uuid = s("uuid", DEFAULT_UUID)?;
    for (name, value) in [
        ("make_and_model", &make_and_model),
        ("serial_number", &serial_number),
    ] {
        ensure!(
            !value.is_empty() && value.len() <= 256 && !crate::utils::sanitize::has_controls(value),
            "{name} is 1 to 256 bytes of text"
        );
    }
    ensure!(uuid::Uuid::parse_str(&uuid).is_ok(), "uuid must be a UUID");
    let adf = p
        .map(|p| p.get_optional_bool("adf"))
        .transpose()?
        .flatten()
        .unwrap_or(DEFAULT_ADF);
    let job_timeout = p
        .map(|p| p.get_optional_u64("job_timeout_secs"))
        .transpose()?
        .flatten()
        .unwrap_or(JOB_TIMEOUT.as_secs());
    ensure!(
        (MIN_JOB_TIMEOUT_SECS..=MAX_JOB_TIMEOUT_SECS).contains(&job_timeout),
        "job_timeout_secs must be {MIN_JOB_TIMEOUT_SECS}..={MAX_JOB_TIMEOUT_SECS}"
    );
    let listener = tokio::net::TcpListener::bind(ctx.legacy_listen_addr()).await?;
    let local = listener.local_addr()?;
    Log::new(Some(&ctx.status_tx)).info(format!(
        "eSCL scanner \"{make_and_model}\" at http://{local}{ROOT}/ScannerCapabilities"
    ));
    let shared = Arc::new(Shared {
        ctx: ctx.clone(),
        make_and_model,
        serial_number,
        uuid,
        adf,
        job_timeout: Duration::from_secs(job_timeout),
        jobs: Mutex::default(),
    });
    let server_id = ctx.server_id;
    let accept = tokio::spawn(async move {
        let limiter = ConnectionLimiter::new(DEFAULT_MAX_CONNECTIONS);
        loop {
            let (stream, peer, permit) = match accept_bounded(
                &listener,
                &limiter,
                b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                "eSCL",
                Some(&shared.ctx.status_tx),
            )
            .await
            {
                Ok(v) => v,
                Err(_) => break,
            };
            let id = ConnectionId::new(shared.ctx.state.get_next_unified_id().await);
            let now = Instant::now();
            shared
                .ctx
                .state
                .add_connection_to_server(
                    server_id,
                    ConnectionState {
                        id,
                        remote_addr: peer,
                        local_addr: local,
                        bytes_sent: 0,
                        bytes_received: 0,
                        packets_sent: 0,
                        packets_received: 0,
                        last_activity: now,
                        status: ConnectionStatus::Active,
                        status_changed_at: now,
                        protocol_info: ProtocolConnectionInfo::empty(),
                    },
                )
                .await;
            let child = shared.clone();
            shared
                .ctx
                .state
                .spawn_server_task(server_id, async move {
                    let _permit = permit;
                    let svc_shared = child.clone();
                    let service = service_fn(move |req| {
                        let shared = svc_shared.clone();
                        async move { Ok::<_, Infallible>(handle(&shared, id, req).await) }
                    });
                    let mut builder = http1::Builder::new();
                    builder
                        .timer(TokioTimer::new())
                        .header_read_timeout(HEADER_TIMEOUT)
                        .max_headers(64)
                        .max_buf_size(32 * 1024);
                    if let Err(e) = builder
                        .serve_connection(TokioIo::new(stream), service)
                        .await
                    {
                        Log::new(Some(&child.ctx.status_tx))
                            .debug(format!("eSCL connection {id}: {e}"));
                    }
                    child
                        .ctx
                        .state
                        .update_connection_status(server_id, id, ConnectionStatus::Closed)
                        .await;
                    let _ = child.ctx.status_tx.send("__UPDATE_UI__".into());
                })
                .await;
        }
    });
    ctx.state.register_server_task(server_id, accept).await;
    Ok(local)
}

type Reply = Response<Full<Bytes>>;

fn reply(
    status: u16,
    content_type: Option<&str>,
    body: Vec<u8>,
    headers: &[(&'static str, String)],
) -> Reply {
    let mut r = Response::new(Full::new(Bytes::from(body)));
    *r.status_mut() = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let h = r.headers_mut();
    if let Some(t) = content_type.and_then(|t| header::HeaderValue::from_str(t).ok()) {
        h.insert(header::CONTENT_TYPE, t);
    }
    h.insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-cache"),
    );
    for (k, v) in headers {
        if let Ok(v) = header::HeaderValue::from_str(v) {
            h.insert(*k, v);
        }
    }
    r
}

fn empty(status: u16) -> Reply {
    reply(status, None, Vec::new(), &[])
}

fn xml_reply(body: String) -> Reply {
    reply(200, Some("text/xml"), body.into_bytes(), &[])
}

fn not_allowed(allow: &'static str) -> Reply {
    reply(405, None, Vec::new(), &[("Allow", allow.to_string())])
}

/// The peer gets a category, the log has the error: 503 for a backend at capacity, else 500.
fn failure(category: WireFailure) -> Reply {
    if category.is_overloaded() {
        reply(
            503,
            Some("text/plain"),
            category.text().as_bytes().to_vec(),
            &[("Retry-After", "5".into())],
        )
    } else {
        reply(
            500,
            Some("text/plain"),
            category.text().as_bytes().to_vec(),
            &[],
        )
    }
}

fn outcome(ctx: &SpawnContext, id: ConnectionId, operation: &str, decision: &str) {
    let summary = format!("eSCL connection {id} operation={operation} decision={decision}");
    let log = Log::new(Some(&ctx.status_tx));
    if decision.starts_with("fail_closed_") || decision == "model_silent" {
        log.error(summary);
    } else {
        log.info(summary);
    }
}

async fn handle(shared: &Arc<Shared>, id: ConnectionId, req: Request<Incoming>) -> Reply {
    let ctx = &shared.ctx;
    let declared = req
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
    ctx.state
        .update_connection_stats(
            ctx.server_id,
            id,
            Some(req.uri().to_string().len() as u64 + declared.min(MAX_BODY_BYTES as u64)),
            None,
            Some(1),
            None,
        )
        .await;
    let response = route(shared, id, req).await;
    let sent = hyper::body::Body::size_hint(response.body())
        .exact()
        .unwrap_or(0);
    ctx.state
        .update_connection_stats(ctx.server_id, id, None, Some(sent), None, Some(1))
        .await;
    response
}

async fn route(shared: &Arc<Shared>, id: ConnectionId, req: Request<Incoming>) -> Reply {
    let path = req.uri().path().to_owned();
    let method = req.method().clone();
    let Some(rest) = path.strip_prefix(ROOT) else {
        return empty(404);
    };
    let segments: Vec<&str> = rest.trim_start_matches('/').split('/').collect();
    match segments.as_slice() {
        ["ScannerCapabilities"] => match method {
            Method::GET => xml_reply(xml::capabilities(&xml::Scanner {
                make_and_model: &shared.make_and_model,
                serial_number: &shared.serial_number,
                uuid: &shared.uuid,
                adf: shared.adf,
            })),
            _ => not_allowed("GET"),
        },
        ["ScannerStatus"] => match method {
            Method::GET => xml_reply(status(shared)),
            _ => not_allowed("GET"),
        },
        ["ScanJobs"] => match method {
            Method::POST => create_job(shared, id, req).await,
            _ => not_allowed("POST"),
        },
        ["ScanJobs", job] => match method {
            Method::DELETE => cancel(shared, job),
            _ => not_allowed("DELETE"),
        },
        ["ScanJobs", job, "NextDocument"] => match method {
            Method::GET => next_document(shared, id, job).await,
            _ => not_allowed("GET"),
        },
        ["ScanJobs", job, "ScanImageInfo"] => match method {
            Method::GET => image_info(shared, job),
            _ => not_allowed("GET"),
        },
        _ => empty(404),
    }
}

fn status(shared: &Shared) -> String {
    let jobs = shared.jobs();
    let mut list: Vec<(&String, &Job)> = jobs.iter().collect();
    list.sort_by_key(|(_, j)| std::cmp::Reverse(j.created.elapsed()));
    let busy = list.iter().any(|(_, j)| j.state == JobState::Processing);
    let infos: Vec<xml::JobInfo> = list
        .iter()
        .map(|(id, j)| xml::JobInfo {
            id: id.to_string(),
            age_secs: j.created.elapsed().as_secs(),
            images_completed: j.pages,
            state: j.state.name(),
            reason: j.state.reason(),
        })
        .collect();
    xml::status(
        if busy { "Processing" } else { "Idle" },
        shared.adf.then_some("ScannerAdfLoaded"),
        &infos,
    )
}

fn cancel(shared: &Shared, job: &str) -> Reply {
    let mut jobs = shared.jobs();
    match jobs.get_mut(job) {
        Some(j) => {
            if j.state == JobState::Processing {
                j.state = JobState::Canceled;
            }
            empty(200)
        }
        None => empty(404),
    }
}

fn image_info(shared: &Shared, job: &str) -> Reply {
    let jobs = shared.jobs();
    let Some(j) = jobs.get(job) else {
        return empty(404);
    };
    let region = j.settings.get("region").cloned().unwrap_or_default();
    xml_reply(xml::image_info(
        job,
        region["width"].as_u64().unwrap_or(0),
        region["height"].as_u64().unwrap_or(0),
        j.settings
            .get("x_resolution")
            .and_then(Value::as_u64)
            .unwrap_or(300),
    ))
}

/// The body, read within [`MAX_BODY_BYTES`] and [`BODY_TIMEOUT`], or the reply refusing it.
async fn read_body(req: Request<Incoming>) -> Result<Bytes, Reply> {
    let declared = req
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok());
    if declared.is_some_and(|n| n > MAX_BODY_BYTES as u64) {
        return Err(empty(413));
    }
    match tokio::time::timeout(
        BODY_TIMEOUT,
        Limited::new(req.into_body(), MAX_BODY_BYTES).collect(),
    )
    .await
    {
        Ok(Ok(body)) => Ok(body.to_bytes()),
        Ok(Err(_)) => Err(empty(413)),
        Err(_) => Err(empty(408)),
    }
}

/// The Location of a new job: absolute when the request named a plain host, else a path.
fn job_location(host: Option<&str>, job_id: &str) -> String {
    match host.filter(|h| {
        !h.is_empty()
            && h.len() <= 255
            && h.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".-:[]_".contains(&b))
    }) {
        Some(host) => format!("http://{host}{ROOT}/ScanJobs/{job_id}"),
        None => format!("{ROOT}/ScanJobs/{job_id}"),
    }
}

/// Ask the handler about one request. `Ok` is the one answer it gave among `expected`; `Err`
/// is the category the peer is told, the log line already written.
async fn ask(
    shared: &Shared,
    id: ConnectionId,
    event: Event,
    expected: &[&str],
) -> Result<Value, WireFailure> {
    let ctx = &shared.ctx;
    let operation = event.id().to_string();
    let result = match call_llm(
        &ctx.llm_client,
        &ctx.state,
        ctx.server_id,
        Some(id),
        &event,
        &actions::EsclProtocol,
    )
    .await
    {
        Ok(r) => r,
        Err(e) => {
            outcome(ctx, id, &operation, "fail_closed_llm_error");
            Log::new(Some(&ctx.status_tx)).debug(format!("eSCL {operation} handler error: {e:#}"));
            return Err(WireFailure::classify(&e));
        }
    };
    if !result.failures.is_empty() {
        outcome(ctx, id, &operation, "fail_closed_invalid_reply");
        return Err(WireFailure::Unavailable);
    }
    let mut found = Vec::new();
    let mut pending = result.protocol_results;
    while let Some(r) = pending.pop() {
        match r {
            ActionResult::Custom { name, data } if expected.contains(&name.as_str()) => {
                found.push(data)
            }
            ActionResult::Multiple(items) => pending.extend(items),
            _ => {}
        }
    }
    match found.as_slice() {
        [one] => {
            let decision = if one["type"] == "escl_reject_job" {
                "model_reject"
            } else {
                "model_answer"
            };
            outcome(ctx, id, &operation, decision);
            Ok(one.clone())
        }
        [] => {
            outcome(ctx, id, &operation, "model_silent");
            Err(WireFailure::Unavailable)
        }
        _ => {
            outcome(ctx, id, &operation, "fail_closed_invalid_reply");
            Err(WireFailure::Unavailable)
        }
    }
}

/// Room for one more job: forget the oldest finished one when the table is full.
fn make_room(jobs: &mut HashMap<String, Job>) -> bool {
    if jobs.len() < MAX_JOBS {
        return true;
    }
    let oldest = jobs
        .iter()
        .filter(|(_, j)| j.state != JobState::Processing)
        .max_by_key(|(_, j)| j.created.elapsed())
        .map(|(k, _)| k.clone());
    match oldest {
        Some(k) => {
            jobs.remove(&k);
            true
        }
        None => false,
    }
}

async fn create_job(shared: &Arc<Shared>, id: ConnectionId, req: Request<Incoming>) -> Reply {
    let ctx = &shared.ctx;
    let host = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let body = match read_body(req).await {
        Ok(b) => b,
        Err(r) => return r,
    };
    let settings =
        match xml::parse(&body, MAX_BODY_BYTES).and_then(|root| xml::scan_settings(&root)) {
            Ok(s) => s,
            Err(e) => {
                Log::new(Some(&ctx.status_tx))
                    .warn(format!("eSCL connection {id}: ScanSettings refused: {e}"));
                return reply(
                    400,
                    Some("text/plain"),
                    b"invalid ScanSettings".to_vec(),
                    &[],
                );
            }
        };
    if settings.get("input_source").and_then(Value::as_str) == Some("Feeder") && !shared.adf {
        return reply(
            400,
            Some("text/plain"),
            b"this scanner has no feeder".to_vec(),
            &[],
        );
    }
    if !make_room(&mut shared.jobs()) {
        Log::new(Some(&ctx.status_tx)).warn(format!(
            "eSCL connection {id}: {MAX_JOBS} jobs in progress, ScanJobs answered 503"
        ));
        return reply(503, None, Vec::new(), &[("Retry-After", "5".into())]);
    }
    let job_id = uuid::Uuid::new_v4().to_string();
    let mut data = settings.clone();
    data.insert("job_id".into(), json!(job_id));
    let event = Event::new(&actions::SCAN_JOB_EVENT, Value::Object(data));
    let answer = match ask(shared, id, event, &["escl_accept_job", "escl_reject_job"]).await {
        Ok(a) => a,
        Err(category) => return failure(category),
    };
    if answer["type"] == "escl_reject_job" {
        let reason = answer["reason"].as_str().unwrap_or("busy");
        let status = actions::REJECT_REASONS
            .iter()
            .find(|(r, _)| *r == reason)
            .map_or(503, |(_, s)| *s);
        let retry = if status == 503 {
            vec![("Retry-After", "5".to_string())]
        } else {
            vec![]
        };
        return reply(status, None, Vec::new(), &retry);
    }
    {
        let mut jobs = shared.jobs();
        if !make_room(&mut jobs) {
            return reply(503, None, Vec::new(), &[("Retry-After", "5".into())]);
        }
        jobs.insert(
            job_id.clone(),
            Job {
                settings,
                state: JobState::Processing,
                pages: 0,
                created: Instant::now(),
                fetching: false,
            },
        );
    }
    reply(
        201,
        None,
        Vec::new(),
        &[("Location", job_location(host.as_deref(), &job_id))],
    )
}

/// What a NextDocument may do, decided under the job table's lock.
enum Next {
    Page(u64, Map<String, Value>),
    Reply(Reply),
}

async fn next_document(shared: &Arc<Shared>, id: ConnectionId, job: &str) -> Reply {
    let ctx = &shared.ctx;
    let next = {
        let mut jobs = shared.jobs();
        match jobs.get_mut(job) {
            None => Next::Reply(empty(404)),
            Some(j) if j.state != JobState::Processing => Next::Reply(empty(404)),
            Some(j) if j.fetching => {
                Next::Reply(reply(503, None, Vec::new(), &[("Retry-After", "1".into())]))
            }
            Some(j) if j.pages >= MAX_PAGES => {
                j.state = JobState::Completed;
                Next::Reply(empty(404))
            }
            Some(j) => {
                j.fetching = true;
                Next::Page(j.pages + 1, j.settings.clone())
            }
        }
    };
    let (page, settings) = match next {
        Next::Reply(r) => return r,
        Next::Page(page, settings) => (page, settings),
    };
    let mut data = settings.clone();
    data.insert("job_id".into(), json!(job));
    data.insert("page".into(), json!(page));
    let event = Event::new(&actions::NEXT_DOCUMENT_EVENT, Value::Object(data));
    let answer = ask(shared, id, event, &["escl_document", "escl_no_more_pages"]).await;
    // The page the client gets, and what becomes of the job.
    let (response, state, served) = match answer {
        Err(category) => {
            // A backend at capacity may be asked again; anything else ends the job.
            let state = if category.is_overloaded() {
                JobState::Processing
            } else {
                JobState::Aborted
            };
            (failure(category), state, false)
        }
        Ok(a) if a["type"] == "escl_no_more_pages" => (empty(404), JobState::Completed, false),
        Ok(a) => match page_bytes(&a, &settings) {
            Ok((bytes, content_type)) => (
                reply(200, Some(content_type.as_str()), bytes, &[]),
                JobState::Processing,
                true,
            ),
            Err(e) => {
                outcome(ctx, id, "escl_next_document", "fail_closed_invalid_reply");
                Log::new(Some(&ctx.status_tx)).debug(format!("eSCL page refused: {e:#}"));
                (failure(WireFailure::Unavailable), JobState::Aborted, false)
            }
        },
    };
    let mut jobs = shared.jobs();
    if let Some(j) = jobs.get_mut(job) {
        j.fetching = false;
        // A DELETE while the handler was out wins over what the handler said.
        if j.state == JobState::Processing {
            j.state = state;
            if served {
                j.pages = page;
            }
        }
    }
    response
}

/// The bytes and content type of a page the handler handed over.
fn page_bytes(answer: &Value, settings: &Map<String, Value>) -> anyhow::Result<(Vec<u8>, String)> {
    let format = settings
        .get("document_format")
        .and_then(Value::as_str)
        .unwrap_or("application/pdf")
        .to_string();
    match actions::document_file(answer)? {
        Some((bytes, content_type)) => Ok((bytes, content_type.unwrap_or(format))),
        None => {
            ensure!(
                format == "application/pdf",
                "a text page can only be rendered as application/pdf, and the job asked for {format}"
            );
            let region = settings.get("region").cloned().unwrap_or_default();
            let points = |k: &str, d: u64| region[k].as_u64().unwrap_or(d) * 72 / 300;
            let text = answer["text"].as_str().unwrap_or_default();
            Ok((
                pdf::render(text, points("width", 2550), points("height", 3300)),
                format,
            ))
        }
    }
}

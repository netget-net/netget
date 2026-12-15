//! eSCL (AirScan) client: reads the scanner's capabilities on connect, then runs one action at
//! a time - status, a scan job with all its pages, a cancel - and reports each result as an
//! event. Pages are summarised (format, size, digest, simple PDF text), never shown or kept.
pub mod actions;

use crate::client::http_fetch::{FetchClient, FetchResponse};
use crate::client::llm_budget::call_llm_for_client;
use crate::llm::actions::client_trait::{Client, ClientActionResult};
use crate::logging::emit::Log;
use crate::protocol::{ConnectContext, Event, EventType};
use crate::server::escl::{pdf, xml};
use crate::state::client_handles::{ClientCommand, ClientSendOutcome};
use crate::state::{AccessLogOwner, ClientStatus};
pub use actions::EsclClientProtocol;
use anyhow::{bail, ensure, Context, Result};
use hyper::Method;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::net::SocketAddr;
use std::time::Duration;
use tokio::sync::mpsc;

pub const DEFAULT_SCHEME: &str = "http";
pub const DEFAULT_ROOT: &str = "/eSCL";
pub const DEFAULT_INSECURE: bool = false;
/// The largest XML document read from the scanner.
pub const MAX_XML_BYTES: usize = 1024 * 1024;
/// The largest page read from the scanner.
pub const MAX_PAGE_BYTES: usize = 32 * 1024 * 1024;
/// The highest resolution an action may ask for: scanners advertise their own list, which
/// the model sees in `escl_connected`.
pub const MAX_RESOLUTION: u64 = 4800;
/// Times one NextDocument answered 503 is asked again.
pub const MAX_BUSY_RETRIES: u32 = 5;
/// The longest Retry-After honoured; a longer one is cut to this.
pub const MAX_RETRY_AFTER: Duration = Duration::from_secs(5);
/// Characters of a page's text put in its event.
pub const MAX_PAGE_TEXT: usize = 4096;
const TIMEOUT: Duration = Duration::from_secs(60);

struct Conn {
    fetch: FetchClient,
    base: String,
    root: String,
}

impl Conn {
    async fn send(
        &self,
        method: Method,
        path: &str,
        body: Option<String>,
    ) -> Result<FetchResponse> {
        let mut r = self.fetch.request(method, &format!("{}{path}", self.base));
        if let Some(b) = body {
            r = r.header("Content-Type", "text/xml").body(b);
        }
        r.send().await
    }

    /// GET an eSCL XML document under the root: `(status, root element)`.
    async fn document(&self, name: &str) -> Result<(u16, Option<xml::Element>)> {
        let response = self
            .send(Method::GET, &format!("{}/{name}", self.root), None)
            .await?;
        let status = response.status().as_u16();
        if status != 200 {
            return Ok((status, None));
        }
        let body = response.bytes().await?;
        Ok((status, Some(xml::parse(&body, MAX_XML_BYTES)?)))
    }
}

/// A `ScannerCapabilities` as the fields of a capabilities event.
pub fn summarise_capabilities(root: &xml::Element) -> Result<Value> {
    ensure!(
        root.name == "ScannerCapabilities",
        "the scanner answered a {}, not ScannerCapabilities",
        crate::utils::sanitize::token(&root.name, 64)
    );
    let text = |v: Option<String>| v.map(|s| crate::utils::sanitize::token(&s, 256));
    let mut sources = Vec::new();
    let mut caps = Vec::new();
    if let Some(platen) = root.find_all(&["Platen", "PlatenInputCaps"]).first() {
        sources.push("Platen");
        caps.push(*platen);
    }
    if let Some(feeder) = root.find_all(&["Adf", "AdfSimplexInputCaps"]).first() {
        sources.push("Feeder");
        caps.push(*feeder);
    }
    ensure!(!caps.is_empty(), "the scanner advertises no input source");
    let mut color_modes = Vec::new();
    let mut formats = Vec::new();
    let mut resolutions = Vec::new();
    for c in &caps {
        for profile in c.find_all(&["SettingProfiles", "SettingProfile"]) {
            for m in profile.find_all(&["ColorModes", "ColorMode"]) {
                let m = crate::utils::sanitize::token(&m.text, 64);
                if !m.is_empty() && !color_modes.contains(&m) && color_modes.len() < 16 {
                    color_modes.push(m);
                }
            }
            for name in ["DocumentFormatExt", "DocumentFormat"] {
                for f in profile.find_all(&["DocumentFormats", name]) {
                    let f = crate::utils::sanitize::token(&f.text, 128);
                    if !f.is_empty() && !formats.contains(&f) && formats.len() < 16 {
                        formats.push(f);
                    }
                }
            }
            for r in profile.find_all(&[
                "SupportedResolutions",
                "DiscreteResolutions",
                "DiscreteResolution",
            ]) {
                if let Some(x) = r
                    .text_at(&["XResolution"])
                    .and_then(|x| x.parse::<u64>().ok())
                {
                    if !resolutions.contains(&x) && resolutions.len() < 32 {
                        resolutions.push(x);
                    }
                }
            }
        }
    }
    resolutions.sort_unstable();
    let number = |name: &str| -> Option<u64> { caps[0].text_at(&[name])?.parse().ok() };
    let mut out = json!({
        "input_sources": sources,
        "color_modes": color_modes,
        "document_formats": formats,
        "resolutions": resolutions,
    });
    if let Some(v) = text(root.text_at(&["MakeAndModel"])) {
        out["make_and_model"] = json!(v);
    }
    if let Some(v) = text(root.text_at(&["Version"])) {
        out["version"] = json!(v);
    }
    if let Some(v) = number("MaxWidth") {
        out["max_width"] = json!(v);
    }
    if let Some(v) = number("MaxHeight") {
        out["max_height"] = json!(v);
    }
    Ok(out)
}

/// A `ScannerStatus` as the fields of an `escl_status` event.
pub fn summarise_status(root: &xml::Element) -> Result<Value> {
    ensure!(
        root.name == "ScannerStatus",
        "the scanner answered a {}, not ScannerStatus",
        crate::utils::sanitize::token(&root.name, 64)
    );
    let token = |v: Option<String>| v.map(|s| crate::utils::sanitize::token(&s, 128));
    let jobs: Vec<Value> = root
        .find_all(&["Jobs", "JobInfo"])
        .into_iter()
        .take(64)
        .map(|j| {
            let id = token(j.text_at(&["JobUuid"])).or_else(|| {
                token(j.text_at(&["JobUri"]))
                    .and_then(|u| u.rsplit('/').next().map(str::to_string))
            });
            json!({
                "job_id": id,
                "state": token(j.text_at(&["JobState"])),
                "images_completed": j.text_at(&["ImagesCompleted"]).and_then(|n| n.parse::<u64>().ok()),
            })
        })
        .collect();
    let mut out = json!({
        "state": token(root.text_at(&["State"])).unwrap_or_default(),
        "jobs": jobs,
    });
    if let Some(adf) = token(root.text_at(&["AdfState"])) {
        out["adf_state"] = json!(adf);
    }
    Ok(out)
}

/// The path of a Location header, whatever host it names: the client only ever talks to the
/// scanner it connected to.
pub fn location_path(v: &str) -> String {
    match v.split_once("://") {
        Some((_, rest)) => rest
            .find('/')
            .map(|i| rest[i..].to_owned())
            .unwrap_or_else(|| "/".into()),
        None => v.to_owned(),
    }
}

/// What one page is, without its bytes.
pub fn summarise_page(bytes: &[u8], content_type: &str) -> Value {
    let mut out = json!({
        "content_type": content_type,
        "size": bytes.len(),
        "sha256": hex::encode(Sha256::digest(bytes)),
    });
    if content_type.starts_with("application/pdf") && bytes.starts_with(b"%PDF") {
        let text = pdf::extract_text(bytes, MAX_PAGE_TEXT);
        if !text.trim().is_empty() {
            out["text"] = json!(text);
        }
    }
    out
}

pub async fn connect(ctx: ConnectContext) -> Result<SocketAddr> {
    ensure!(
        !ctx.remote_addr.trim().is_empty(),
        "an eSCL client needs the scanner's address"
    );
    let p = ctx.startup_params.as_ref();
    let opt = |k: &str| -> Result<Option<String>> {
        Ok(p.map(|p| p.get_optional_string(k)).transpose()?.flatten())
    };
    let scheme = opt("scheme")?.unwrap_or_else(|| DEFAULT_SCHEME.to_owned());
    ensure!(
        scheme == "http" || scheme == "https",
        "scheme must be http or https"
    );
    let root = opt("root")?.unwrap_or_else(|| DEFAULT_ROOT.to_owned());
    let root = format!("/{}", root.trim_matches('/'));
    ensure!(
        root.len() <= 128
            && root
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/-_.".contains(&b))
            && !root.contains(".."),
        "root is a path such as /eSCL"
    );
    let insecure = p
        .map(|p| p.get_optional_bool("insecure"))
        .transpose()?
        .flatten()
        .unwrap_or(DEFAULT_INSECURE);
    let base = format!("{scheme}://{}", ctx.remote_addr);
    crate::client::http_fetch::check_url(&base)?;
    let fetch = FetchClient::from_reqwest(
        crate::llm::ollama_client::configured_for_endpoint(
            reqwest::Client::builder()
                .timeout(TIMEOUT)
                .redirect(reqwest::redirect::Policy::none())
                .danger_accept_invalid_certs(insecure),
            &base,
        )
        .build()?,
    )
    .with_max_body(MAX_PAGE_BYTES)
    .with_user_agent("netget-escl");
    let conn = Conn { fetch, base, root };
    let (status, caps) = conn
        .document("ScannerCapabilities")
        .await
        .context("reading the scanner's capabilities")?;
    let caps = caps.with_context(|| format!("ScannerCapabilities answered HTTP {status}"))?;
    let connected = summarise_capabilities(&caps)?;
    let local: SocketAddr = "0.0.0.0:0".parse()?;
    ctx.state
        .update_client_status(ctx.client_id, ClientStatus::Connected)
        .await;
    let external =
        crate::client::command_support::register_command_channel(&ctx.state, ctx.client_id).await;
    let (internal_tx, internal_rx) = mpsc::channel::<Value>(16);
    let (event_tx, mut event_rx) = mpsc::channel::<Event>(16);
    event_tx.try_send(Event::new(&actions::CONNECTED_EVENT, connected))?;
    let events_ctx = ctx.clone();
    let dispatcher = tokio::spawn(async move {
        let protocol = EsclClientProtocol;
        while let Some(event) = event_rx.recv().await {
            let instruction = events_ctx
                .state
                .get_instruction_for_client(events_ctx.client_id)
                .await
                .unwrap_or_default();
            let memory = events_ctx
                .state
                .get_memory_for_client(events_ctx.client_id)
                .await
                .unwrap_or_default();
            match call_llm_for_client(
                &events_ctx.llm_client,
                &events_ctx.state,
                events_ctx.client_id.to_string(),
                &instruction,
                &memory,
                Some(&event),
                &protocol,
                &events_ctx.status_tx,
            )
            .await
            {
                Ok(result) => {
                    if let Some(memory) = result.memory_updates {
                        events_ctx
                            .state
                            .set_memory_for_client(events_ctx.client_id, memory)
                            .await;
                    }
                    for action in result.actions {
                        if internal_tx.send(action).await.is_err() {
                            return;
                        }
                    }
                }
                Err(e) => {
                    Log::new(Some(&events_ctx.status_tx)).warn(format!("eSCL client handler: {e}"))
                }
            }
        }
    });
    ctx.state
        .register_client_task(ctx.client_id, dispatcher)
        .await;
    let session_ctx = ctx.clone();
    let task = tokio::spawn(async move {
        let result = session(&session_ctx, &conn, external, internal_rx, event_tx).await;
        let status = match result {
            Ok(()) => ClientStatus::Disconnected,
            Err(e) => {
                Log::new(Some(&session_ctx.status_tx)).warn(format!("eSCL client ended: {e}"));
                ClientStatus::Error(e.to_string())
            }
        };
        session_ctx
            .state
            .update_client_status(session_ctx.client_id, status)
            .await;
        session_ctx
            .state
            .remove_client_handle(session_ctx.client_id)
            .await;
        let _ = session_ctx.status_tx.send("__UPDATE_UI__".into());
    });
    ctx.state.register_client_task(ctx.client_id, task).await;
    Ok(local)
}

fn reply(command: Option<ClientCommand>, outcome: Result<ClientSendOutcome>) {
    if let Some(c) = command {
        crate::client::command_support::reply(c, outcome);
    }
}

async fn session(
    ctx: &ConnectContext,
    conn: &Conn,
    mut external: mpsc::Receiver<ClientCommand>,
    mut internal: mpsc::Receiver<Value>,
    events: mpsc::Sender<Event>,
) -> Result<()> {
    loop {
        let (action, command) = tokio::select! {
            c = external.recv() => match c { Some(c) => (c.action.clone(), Some(c)), None => return Ok(()) },
            a = internal.recv() => match a { Some(a) => (a, None), None => return Ok(()) },
        };
        match EsclClientProtocol.execute_action(action.clone()) {
            Ok(ClientActionResult::Disconnect) => {
                reply(command, Ok(ClientSendOutcome::Disconnected));
                return Ok(());
            }
            Ok(_) => {}
            Err(e) => {
                if command.is_none() {
                    Log::new(Some(&ctx.status_tx))
                        .warn(format!("eSCL client refused the handler's action: {e}"));
                }
                reply(
                    command,
                    Ok(ClientSendOutcome::Rejected {
                        error: e.to_string(),
                    }),
                );
                continue;
            }
        }
        if command.is_some() {
            ctx.state
                .record_access_log(
                    AccessLogOwner::Client(ctx.client_id.as_u32()),
                    "eSCL",
                    None,
                    "injected_action",
                    action.clone(),
                    vec![],
                )
                .await;
            // The action runs to its end (a whole scan job); say so now rather than then.
            reply(
                command,
                Ok(ClientSendOutcome::Executed {
                    detail: format!("{} started", action["type"].as_str().unwrap_or_default()),
                }),
            );
        }
        if let Err(e) = perform(ctx, conn, &action, &events).await {
            Log::new(Some(&ctx.status_tx)).warn(format!("eSCL request failed: {e:#}"));
        }
    }
}

async fn emit(events: &mpsc::Sender<Event>, event: &'static EventType, data: Value) -> Result<()> {
    events
        .send(Event::new(event, data))
        .await
        .context("eSCL event consumer stopped")
}

async fn perform(
    ctx: &ConnectContext,
    conn: &Conn,
    action: &Value,
    events: &mpsc::Sender<Event>,
) -> Result<()> {
    match action["type"].as_str().unwrap_or_default() {
        "escl_get_capabilities" => {
            let (status, root) = conn.document("ScannerCapabilities").await?;
            let root =
                root.with_context(|| format!("ScannerCapabilities answered HTTP {status}"))?;
            emit(
                events,
                &actions::CAPABILITIES_EVENT,
                summarise_capabilities(&root)?,
            )
            .await
        }
        "escl_get_status" => {
            let (status, root) = conn.document("ScannerStatus").await?;
            let root = root.with_context(|| format!("ScannerStatus answered HTTP {status}"))?;
            emit(events, &actions::STATUS_EVENT, summarise_status(&root)?).await
        }
        "escl_cancel" => {
            let job = action["job_id"].as_str().unwrap_or_default();
            let response = conn
                .send(
                    Method::DELETE,
                    &format!("{}/ScanJobs/{job}", conn.root),
                    None,
                )
                .await?;
            let status = response.status().as_u16();
            emit(
                events,
                &actions::JOB_FINISHED_EVENT,
                json!({"job_id": job, "outcome": "canceled", "pages": 0, "status": status}),
            )
            .await
        }
        "escl_scan" => scan(ctx, conn, action, events).await,
        other => bail!("eSCL client cannot run {other}"),
    }
}

async fn scan(
    ctx: &ConnectContext,
    conn: &Conn,
    action: &Value,
    events: &mpsc::Sender<Event>,
) -> Result<()> {
    let finished = |job: Option<&str>, outcome: &str, pages: u64, status: u16| {
        let mut data = json!({"outcome": outcome, "pages": pages, "status": status});
        if let Some(job) = job {
            data["job_id"] = json!(job);
        }
        data
    };
    let response = conn
        .send(
            Method::POST,
            &format!("{}/ScanJobs", conn.root),
            Some(xml::scan_settings_xml(action)),
        )
        .await?;
    let status = response.status().as_u16();
    let location = response
        .headers()
        .get("location")
        .and_then(|v| v.to_str().ok())
        .map(location_path);
    let prefix = format!("{}/ScanJobs/", conn.root);
    let job = match (status, location) {
        (201, Some(path)) => match path.strip_prefix(&prefix) {
            Some(id) if actions::check_job_id(id.trim_end_matches('/')).is_ok() => {
                id.trim_end_matches('/').to_string()
            }
            _ => {
                Log::new(Some(&ctx.status_tx))
                    .warn(format!("eSCL scanner gave a job Location outside {prefix}"));
                return emit(
                    events,
                    &actions::JOB_FINISHED_EVENT,
                    finished(None, "failed", 0, status),
                )
                .await;
            }
        },
        (status, _) => {
            let outcome = if status == 201 { "failed" } else { "rejected" };
            return emit(
                events,
                &actions::JOB_FINISHED_EVENT,
                finished(None, outcome, 0, status),
            )
            .await;
        }
    };
    let max_pages = action["max_pages"]
        .as_u64()
        .unwrap_or(crate::server::escl::MAX_PAGES);
    let mut pages = 0u64;
    let mut busy = 0u32;
    loop {
        if pages >= max_pages {
            return emit(
                events,
                &actions::JOB_FINISHED_EVENT,
                finished(Some(&job), "page_limit", pages, 200),
            )
            .await;
        }
        let response = conn
            .send(Method::GET, &format!("{prefix}{job}/NextDocument"), None)
            .await?;
        let status = response.status().as_u16();
        match status {
            200 => {
                busy = 0;
                let content_type = response
                    .headers()
                    .get("content-type")
                    .and_then(|v| v.to_str().ok())
                    .map(|t| crate::utils::sanitize::token(t, 128))
                    .unwrap_or_else(|| "application/octet-stream".into());
                let bytes = response.bytes().await?;
                pages += 1;
                let mut data = summarise_page(&bytes, &content_type);
                data["job_id"] = json!(job);
                data["page"] = json!(pages);
                emit(events, &actions::PAGE_EVENT, data).await?;
            }
            404 => {
                return emit(
                    events,
                    &actions::JOB_FINISHED_EVENT,
                    finished(Some(&job), "completed", pages, status),
                )
                .await
            }
            503 if busy < MAX_BUSY_RETRIES => {
                busy += 1;
                let wait = response
                    .headers()
                    .get("retry-after")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| v.trim().parse::<u64>().ok())
                    .map(Duration::from_secs)
                    .unwrap_or(Duration::from_secs(1))
                    .min(MAX_RETRY_AFTER);
                tokio::time::sleep(wait).await;
            }
            _ => {
                return emit(
                    events,
                    &actions::JOB_FINISHED_EVENT,
                    finished(Some(&job), "failed", pages, status),
                )
                .await
            }
        }
    }
}

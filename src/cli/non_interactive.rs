//! Non-interactive mode execution
//!
//! This module handles execution when NetGet runs without the TUI,
//! processing a single prompt and outputting results to stdout/stderr.

use anyhow::{Context, Result};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;
use tokio::sync::Mutex;
use tracing::{debug, info};

use crate::events::EventHandler;
use crate::llm::actions::common::CommonAction;
use crate::llm::OllamaClient;
use crate::settings::Settings;
use crate::state::app_state::{AppState, Mode};

/// True for a protocol that writes the model's payload to the process's own real
/// stdout — currently only the `stdio` pipe-filter. While such a server runs,
/// NetGet's own status/log lines must be kept OFF stdout (routed to stderr) so a
/// downstream pipe (`prog | netget | prog`) receives only the payload bytes. The
/// match is case-insensitive because the protocol name reaches state as both
/// `stdio` (base_stack) and `STDIO` (registry canonical name).
pub(crate) fn protocol_owns_stdout(protocol: &str) -> bool {
    protocol.eq_ignore_ascii_case("stdio")
}

/// Whether any currently-registered server owns the process's stdout (see
/// [`protocol_owns_stdout`]). Checked per status message so routing flips to
/// stderr the instant a stdio server is registered, leaving stdout pristine.
pub(crate) async fn server_owns_stdout(state: &AppState) -> bool {
    state
        .get_all_servers()
        .await
        .iter()
        .any(|s| protocol_owns_stdout(&s.protocol_name))
}

/// Write one status line to the correct stream — stderr when a stdio server owns stdout,
/// otherwise stdout (the default the test harness parses) — and **never die trying**.
///
/// `println!` and `eprintln!` panic when the underlying write fails. On a status line that
/// makes a closed downstream pipe fatal: `netget "serve …" | head -1` exits `head` after the
/// first line, the next `[STATUS]` write gets `EPIPE`, and a running server with live
/// connections dies inside its own diagnostics. Nothing about the *service* has failed — only
/// the thing that was reading about it — so the write is made fallibly and the error dropped.
///
/// This used to be a load-bearing accident. A netget whose stdout reader had gone away died
/// within a second, which is the only reason orphaned test binaries did not accumulate faster
/// than they did; a *quiet* one, which is the kind that sits on a port doing nothing, never
/// learned and never exited. That backstop now belongs to `tests/helpers/child_guard.rs`,
/// which ties a child's life to its parent's at the OS level and covers the quiet case too.
/// Exiting on a closed pipe is a defensible policy; doing it by panicking from a status line —
/// and only when the process happens to be chatty — is not.
/// The most status lines a forwarder writes from one drain of its channel; what was queued
/// beyond that is dropped and counted (`logging::status_drain`). A forwarder writes each line
/// synchronously, so this bounds the queue to what arrives while one batch is written.
pub(crate) const FORWARD_LINES_PER_BATCH: usize = 1_000;

pub(crate) fn emit_status_line(line: &str, to_stderr: bool) {
    use std::io::Write;
    // This is a real terminal more often than not, and the line may quote a peer.
    let line = crate::utils::sanitize::multiline(line);
    if to_stderr {
        let mut sink = std::io::stderr().lock();
        let _ = writeln!(sink, "{line}");
        let _ = sink.flush();
    } else {
        let mut sink = std::io::stdout().lock();
        let _ = writeln!(sink, "{line}");
        let _ = sink.flush();
    }
}

/// When a non-interactive run ends on its own, besides Ctrl+C and every instance stopping.
///
/// Built once at the start of a run from `--run-for` and `--exit-after-events`, so the clock
/// and the event count both cover startup as well as the wait loop. Checked by every
/// non-interactive wait loop — [`run_server`], [`run_clients`] and `--client`'s own loop — so
/// both flags mean the same thing in server and client mode.
///
/// Events are counted with [`AppState::access_log_total`]: every network event a server or
/// client handles is recorded in the access log exactly once, whichever of handler, model or
/// operator answered it, so that counter already is "events handled across all instances" and
/// no parallel one is kept.
///
/// It also carries `--ready-file`, because the runners that check the limits are the same ones
/// that know when everything has started: see [`RunLimits::announce_ready`].
#[derive(Debug, Clone)]
pub(crate) struct RunLimits {
    exit_after_events: Option<u64>,
    run_for: Option<Duration>,
    started: crate::utils::clock::Instant,
    ready_file: Option<std::path::PathBuf>,
    /// `--export-rules` / `--export-fallback`: what [`RunLimits::finish`] writes.
    export_rules: Option<std::path::PathBuf>,
    export_fallback: String,
    /// `--synthesize-script` / `--script-language`.
    synthesize_script: Option<std::path::PathBuf>,
    script_language: String,
}

impl RunLimits {
    pub(crate) fn from_args(args: &super::Args) -> Self {
        Self {
            exit_after_events: args.exit_after_events,
            run_for: args.run_for.map(Duration::from_secs),
            started: crate::utils::clock::Instant::now(),
            ready_file: args.ready_file.clone(),
            export_rules: args.export_rules.clone(),
            export_fallback: args.export_fallback.clone(),
            synthesize_script: args.synthesize_script.clone(),
            script_language: args.script_language.clone(),
        }
    }

    /// What a run does after its servers have been served: `--export-rules` and
    /// `--synthesize-script`, each on the run's one server. An `Err` makes the run exit
    /// non-zero; neither writes a file it could not stand behind (no derived rule, or a script
    /// that disagrees with the recording).
    pub(crate) async fn finish(
        &self,
        state: &AppState,
        llm: &OllamaClient,
        to_stderr: bool,
    ) -> Result<()> {
        if self.export_rules.is_none() && self.synthesize_script.is_none() {
            return Ok(());
        }
        let servers = state.get_all_servers().await;
        let [server] = servers.as_slice() else {
            anyhow::bail!(
                "--export-rules and --synthesize-script work on a run with exactly one server; \
                 this one has {}",
                servers.len()
            );
        };
        let id = server.id.as_u32();
        let owner = crate::state::AccessLogOwner::Server(id);
        if let Some(path) = &self.export_rules {
            let fallback = crate::llm::rule_export::Fallback::parse(&self.export_fallback)?;
            let export = crate::llm::rule_export::export_rules(state, owner, fallback).await?;
            for line in crate::llm::rule_export::describe_export(&export).lines() {
                emit_status_line(&format!("[EXPORT] {line}"), to_stderr);
            }
            if export.derived.rules.is_empty() {
                anyhow::bail!(
                    "--export-rules: no rule could be derived from server #{id}'s recording; \
                     {} was not written",
                    path.display()
                );
            }
            let written = crate::utils::save_load::save_with_handlers(
                state,
                owner,
                &export.event_handlers,
                &path.to_string_lossy(),
            )
            .await?;
            emit_status_line(
                &format!(
                    "[EXPORT] Wrote {} (replay with `netget --load {}`).",
                    written.display(),
                    written.display()
                ),
                to_stderr,
            );
        }
        if let Some(path) = &self.synthesize_script {
            use crate::llm::script_synthesis as synthesis;
            let language = synthesis::parse_language(Some(&self.script_language))?;
            let report =
                synthesis::synthesize_script(state, llm, id, language, synthesis::DEFAULT_ATTEMPTS)
                    .await?;
            for line in synthesis::describe_synthesis(&report).lines() {
                emit_status_line(&format!("[SYNTHESIZE] {line}"), to_stderr);
            }
            if !report.installable {
                anyhow::bail!(
                    "--synthesize-script: the script agreed with {} of {} recorded answers, so \
                     {} was not written (only a script that agrees with all of them is)",
                    report.agreement.agreed,
                    report.agreement.validated,
                    path.display()
                );
            }
            let written = crate::utils::save_load::save_with_handlers(
                state,
                owner,
                &report.event_handlers,
                &path.to_string_lossy(),
            )
            .await?;
            emit_status_line(
                &format!(
                    "[SYNTHESIZE] Wrote {} (run it with `netget --load {}`).",
                    written.display(),
                    written.display()
                ),
                to_stderr,
            );
        }
        Ok(())
    }

    /// Write the `--ready-file` report: every server with the address it actually bound, and
    /// every client with its target and status.
    ///
    /// Called once per run, by whichever runner started the instances, after the last one
    /// started — so for a server, `Running` with a `local_addr`, which `server_startup` sets
    /// only once `spawn()` has returned the bound socket. The write is atomic (staged and
    /// renamed), so a reader that sees the file sees all of it; that is the whole contract a
    /// test fixture needs. A failure to write fails the run: a fixture waiting on a file that
    /// will never appear would otherwise hang until its own timeout.
    pub(crate) async fn announce_ready(&self, state: &AppState) -> Result<()> {
        let Some(path) = &self.ready_file else {
            return Ok(());
        };
        let report = ready_report(state).await;
        let mut bytes = serde_json::to_vec_pretty(&report)?;
        bytes.push(b'\n');
        crate::utils::file_io::write_atomic(path, &bytes)
            .with_context(|| format!("write --ready-file {}", path.display()))?;
        info!("Wrote readiness report to {}", path.display());
        Ok(())
    }

    /// `Some(reason)` once a limit has been reached.
    pub(crate) async fn reached(&self, state: &AppState) -> Option<String> {
        if let Some(run_for) = self.run_for {
            if self.started.elapsed() >= run_for {
                return Some(format!("--run-for {}s elapsed", run_for.as_secs()));
            }
        }
        if let Some(limit) = self.exit_after_events {
            let handled = state.access_log_total().await;
            if handled >= limit {
                return Some(format!(
                    "--exit-after-events {limit}: {handled} network event(s) handled"
                ));
            }
        }
        None
    }
}

/// The `--ready-file` document. `version` is bumped only for an incompatible change; new keys
/// may be added without one. A server with no listening socket (a pipe, a device) has
/// `host`/`port`/`address` null.
pub(crate) async fn ready_report(state: &AppState) -> serde_json::Value {
    let mut servers = state.get_all_servers().await;
    servers.sort_by_key(|s| s.id.as_u32());
    let mut clients = state.get_all_clients().await;
    clients.sort_by_key(|c| c.id.as_u32());
    serde_json::json!({
        "version": 1,
        "pid": std::process::id(),
        "servers": servers.iter().map(|s| serde_json::json!({
            "id": s.id.as_u32(),
            // The registry name (`TCP`, `Redis`), whatever spelling the configuration used.
            "protocol": crate::protocol::server_registry::registry()
                .resolve(&s.protocol_name)
                .map(|p| p.protocol_name().to_string())
                .unwrap_or_else(|_| s.protocol_name.clone()),
            "host": s.local_addr.map(|a| a.ip().to_string()),
            "port": s.local_addr.map(|a| a.port()),
            "address": s.local_addr.map(|a| a.to_string()),
            "status": s.status.to_string(),
            // The command that reaches it, where its protocol declares one
            // (`crate::protocol::connect_hint`); null otherwise.
            "connect_hint": crate::protocol::connect_hint::for_server(
                &s.protocol_name,
                s.startup_params.as_ref(),
                s.local_addr,
            ),
        })).collect::<Vec<_>>(),
        // `--metrics-port`'s address, and `--access-log-file`'s path; null when not given.
        "metrics_address": state.metrics_endpoint().map(|a| a.to_string()),
        "access_log_file": state.access_log_file_path().map(|p| p.display().to_string()),
        "clients": clients.iter().map(|c| serde_json::json!({
            "id": c.id.as_u32(),
            "protocol": c.protocol_name,
            "remote_addr": c.remote_addr,
            "status": c.status.as_str(),
        })).collect::<Vec<_>>(),
    })
}

/// Resolve on Ctrl+C. Spawned once per wait loop; the loop polls the flag.
fn ctrl_c_flag() -> Arc<Mutex<bool>> {
    let shutdown = Arc::new(Mutex::new(false));
    let shutdown_clone = shutdown.clone();
    tokio::spawn(async move {
        tokio::signal::ctrl_c().await.ok();
        *shutdown_clone.lock().await = true;
    });
    shutdown
}

/// Run NetGet in non-interactive mode with the given prompt
pub async fn run_non_interactive(
    prompt: String,
    args: &super::Args,
    settings: Settings,
) -> Result<()> {
    if args.no_model {
        anyhow::bail!("--no-model requires explicit startup actions or --server/--client");
    }
    info!("Starting NetGet in non-interactive mode");
    debug!("Prompt: {}", prompt);
    let limits = RunLimits::from_args(args);

    // Create application state
    let base_url = args
        .openai_url
        .clone()
        .or_else(|| args.ollama_url.clone())
        .unwrap_or_else(|| "http://localhost:11434".to_string());
    let state = AppState::new_with_options(args.include_disabled_protocols, base_url);
    state.set_min_stability(args.parse_min_stability()?).await;
    state.capture.set_capture_all_dir(args.capture.clone())?;
    super::observability::apply(args, &state).await?;

    // Configure rate limiter from CLI args
    let rate_limiter_config = args.build_rate_limiter_config();
    state.configure_rate_limiter(rate_limiter_config).await?;

    // Determine configured model: args override settings
    let configured_model = args.model.clone().or(settings.model.clone());

    // Select or validate model
    let is_openai = args.openai_url.is_some();
    let selected_model = if is_openai {
        // OpenAI mode: --model is required (validated in create_llm_client)
        configured_model
            .ok_or_else(|| anyhow::anyhow!("--model is required when using --openai-url"))?
    } else {
        let ollama_url_for_model = args
            .ollama_url
            .as_deref()
            .unwrap_or("http://localhost:11434");
        crate::llm::select_or_validate_model(configured_model, false, ollama_url_for_model)
            .await?
            .ok_or_else(|| anyhow::anyhow!("No model available"))?
    };

    info!("✓  Using model: {}", selected_model);
    state.set_ollama_model(Some(selected_model)).await;

    // Determine scripting mode with priority: CLI arg > saved setting > auto-detected
    let mode_to_set = if let Some(mode) = args.parse_scripting_mode()? {
        Some(mode)
    } else {
        settings.parse_scripting_mode()
    };

    if let Some(mode) = mode_to_set {
        // Validate that the requested environment is available
        let available = state.scripting_mode_available(mode).await;

        if !available {
            anyhow::bail!(
                "{} environment is not available on this system. Please install it or choose a different environment.",
                mode
            );
        }

        state.set_selected_scripting_mode(mode).await;
        debug!("Using scripting mode: {}", mode);
    }

    // Apply event handler mode from CLI if provided
    if let Some(handler_mode) = args.parse_event_handler_mode()? {
        state.set_event_handler_mode(handler_mode).await;
        debug!("Using event handler mode: {}", handler_mode);
    }

    // Load web search setting from settings file
    // In non-interactive mode, ASK mode is not supported (no way to prompt user)
    // so we convert ASK to OFF
    let mut web_search_mode = settings.get_web_search_mode();
    if web_search_mode == crate::state::app_state::WebSearchMode::Ask {
        debug!("Web search mode ASK is not supported in non-interactive mode, using OFF instead");
        web_search_mode = crate::state::app_state::WebSearchMode::Off;
    }
    state.set_web_search_mode(web_search_mode).await;
    debug!("Web search mode: {:?}", web_search_mode);

    // Create event handler and LLM client
    let llm = super::create_llm_client(args)?.with_mock_config_file(args.mock_config_file.clone());

    // Store the configured LLM client in state so spawned servers can use it
    state.set_llm_client(llm.clone()).await;

    let mut event_handler = EventHandler::new(state.clone(), llm.clone());

    // Create status channel for messages from spawned servers
    let (status_tx, mut status_rx) = mpsc::unbounded_channel::<String>();

    // Spawn a background task to forward status messages in real-time so the
    // test helper can see server startup messages as they happen. Each message
    // goes to stdout by default, but to STDERR while a stdio server is running:
    // that server writes the model's payload to the process's real stdout, and
    // status lines mixed in would corrupt a downstream pipe. The per-message
    // check flips to stderr the moment the stdio server registers.
    let status_state = state.clone();
    let _status_forwarder = tokio::spawn(async move {
        while let Some(first) = status_rx.recv().await {
            let batch = crate::logging::status_drain::drain_queued(
                &mut status_rx,
                Some(first),
                FORWARD_LINES_PER_BATCH,
            );
            let notice = batch.dropped_notice();
            for msg in batch.lines.into_iter().chain(notice) {
                // Skip internal control messages
                if crate::utils::is_status_control_line(&msg) {
                    continue;
                }
                let clean_msg = msg
                    .strip_prefix("[INFO] ")
                    .unwrap_or(&msg)
                    .strip_prefix("[ERROR] ")
                    .unwrap_or(&msg)
                    .strip_prefix("[WARN] ")
                    .unwrap_or(&msg)
                    .strip_prefix("[DEBUG] ")
                    .unwrap_or(&msg);
                emit_status_line(clean_msg, server_owns_stdout(&status_state).await);
            }
        }
    });

    // Yield to allow the forwarder task to start
    tokio::task::yield_now().await;

    // Call handler directly - no need for separate task!
    // The handler will spawn servers directly now
    event_handler
        .handle_interpret_with_actions(prompt, status_tx.clone(), None)
        .await?;

    // Give spawned servers a moment to finish sending their startup messages
    tokio::time::sleep(Duration::from_millis(500)).await;

    // Flush stdout to ensure all messages are visible to test helper
    {
        use std::io::Write;
        std::io::stdout().flush().ok();
    }

    // Server mode whenever any server was started — including alongside clients, which then
    // run for as long as the servers do. `Mode` records only the *first* instance's kind, so a
    // client opened before a server would otherwise leave the servers unwaited-for.
    if state.get_mode().await == Mode::Server || !state.get_all_servers().await.is_empty() {
        // Create a new status channel for the server
        // (the original status_rx was consumed by the forwarder task above)
        let (_new_status_tx, new_status_rx) = mpsc::unbounded_channel::<String>();
        return run_server(&state, llm, new_status_rx, limits).await;
    }

    // Client mode: stay alive while a client is still connected.
    //
    // This used to return here, so the process exited 500ms after the instruction was
    // interpreted. That is fine for a client whose whole exchange happens during
    // interpretation, and wrong for any client that listens: an IGMP client asked to
    // "join a group and log all received data" bound its socket, joined the group, logged
    // that its receive loop was listening, and was killed before a single datagram could
    // arrive. The same applies to every client with a read loop.
    limits.announce_ready(&state).await?;
    run_clients(&state, &llm, &limits, false).await;

    Ok(())
}

/// Block while clients, servers created by tasks, or scheduled work remain live.
/// No instances/tasks still exits immediately; completed tasks do not keep a run alive.
pub(crate) async fn run_clients(
    state: &AppState,
    llm: &OllamaClient,
    limits: &RunLimits,
    to_stderr: bool,
) {
    let shutdown = ctrl_c_flag();
    let mut ticker = tokio::time::interval(Duration::from_secs(1));
    let mut reaper = connection_reaper_interval();
    let (status_tx, mut status_rx) = mpsc::unbounded_channel::<String>();
    let owner = tokio_util::sync::CancellationToken::new();
    let _cancel_on_exit = owner.clone().drop_guard();
    loop {
        while let Ok(message) = status_rx.try_recv() {
            if !message.starts_with("__") {
                emit_status_line(&message, to_stderr);
            }
        }
        if !has_live_background_work(state).await {
            return;
        }
        if *shutdown.lock().await {
            emit_status_line("\nShutting down background work...", to_stderr);
            return;
        }
        if let Some(reason) = limits.reached(state).await {
            emit_status_line(&format!("Stopping: {reason}."), to_stderr);
            return;
        }
        tokio::select! {
            _ = ticker.tick() => {
                crate::cli::execute_due_tasks_owned_public(state, llm, &status_tx, owner.clone()).await;
                crate::llm::feedback::execute_due_feedback(state, llm, &status_tx).await;
            }
            _ = reaper.tick() => state.reap_connections().await,
            Some(message) = status_rx.recv() => {
                if !message.starts_with("__") {
                    emit_status_line(&message, to_stderr);
                }
            }
            _ = tokio::time::sleep(Duration::from_millis(100)) => {}
        }
    }
}

fn connection_reaper_interval() -> tokio::time::Interval {
    let mut reaper = tokio::time::interval(Duration::from_secs(
        crate::state::CONNECTION_REAPER_INTERVAL_SECS,
    ));
    reaper.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    reaper
}

async fn has_live_background_work(state: &AppState) -> bool {
    state.get_all_clients().await.iter().any(|client| {
        matches!(
            client.status,
            crate::state::ClientStatus::Connecting | crate::state::ClientStatus::Connected
        )
    }) || state.get_all_servers().await.iter().any(|server| {
        matches!(
            server.status,
            crate::state::server::ServerStatus::Starting
                | crate::state::server::ServerStatus::Running
        )
    }) || state.get_all_tasks().await.iter().any(|task| {
        matches!(
            task.status,
            crate::state::task::TaskStatus::Scheduled | crate::state::task::TaskStatus::Executing
        )
    })
}

/// Run every started server in non-interactive mode until they have all stopped, Ctrl+C, or a
/// [`RunLimits`] limit.
///
/// Clients started alongside keep running for as long as this does. A server already in
/// `Error` when the loop begins makes the run fail (non-zero exit) rather than serve the rest
/// as if the configuration had loaded.
pub(crate) async fn run_server(
    state: &AppState,
    llm: OllamaClient,
    mut status_rx: mpsc::UnboundedReceiver<String>,
    limits: RunLimits,
) -> Result<()> {
    // Create status channel for server messages
    let (status_tx, mut server_status_rx) = mpsc::unbounded_channel::<String>();

    // Keep NetGet's own status lines OFF stdout while a stdio server is running,
    // so a downstream pipe receives only the model's payload bytes. The server
    // is already spawned by this point, so a single check settles the sink.
    let to_stderr = server_owns_stdout(state).await;

    // Servers were started by the caller; report every one of them.
    let mut servers = state.get_all_servers().await;
    servers.sort_by_key(|s| s.id.as_u32());
    if servers.is_empty() {
        return Err(anyhow::anyhow!(
            "No server configured. Use a command like 'listen on port 8080 via http'"
        ));
    }
    let failed: Vec<String> = servers
        .iter()
        .filter_map(|s| match &s.status {
            crate::state::server::ServerStatus::Error(e) => Some(format!(
                "server #{} ({}): {}",
                s.id.as_u32(),
                s.protocol_name,
                e
            )),
            _ => None,
        })
        .collect();
    if !failed.is_empty() {
        return Err(anyhow::anyhow!(
            "{} server(s) failed to start: {}",
            failed.len(),
            failed.join("; ")
        ));
    }
    for server in &servers {
        let at = server
            .local_addr
            .map(|a| format!(" on {a}"))
            .unwrap_or_default();
        emit_status_line(
            &format!(
                "Server #{} ({}) is running{at}.",
                server.id.as_u32(),
                server.protocol_name
            ),
            to_stderr,
        );
    }
    limits.announce_ready(state).await?;
    emit_status_line("Press Ctrl+C to stop.", to_stderr);
    emit_status_line("Waiting for connections...\n", to_stderr);

    let shutdown = ctrl_c_flag();

    // Set up task execution ticker (execute tasks every 1 second, same as TUI mode)
    use tokio::time::interval;
    let mut task_execution_interval = interval(Duration::from_secs(1));
    let mut reaper = connection_reaper_interval();
    let owner = tokio_util::sync::CancellationToken::new();
    let _cancel_on_exit = owner.clone().drop_guard();

    // Main event loop
    loop {
        tokio::select! {
            // Check for shutdown
            _ = tokio::time::sleep(Duration::from_millis(100)) => {
                if *shutdown.lock().await {
                    emit_status_line("\nShutting down server...", to_stderr);
                    break;
                }
                if let Some(reason) = limits.reached(state).await {
                    emit_status_line(&format!("Stopping: {reason}."), to_stderr);
                    break;
                }
                // Every server stopped (closed by the model, errored, or removed): nothing is
                // left to wait for.
                let live = state
                    .get_all_servers()
                    .await
                    .iter()
                    .filter(|s| {
                        matches!(
                            s.status,
                            crate::state::server::ServerStatus::Starting
                                | crate::state::server::ServerStatus::Running
                        )
                    })
                    .count();
                if live == 0 && !has_live_background_work(state).await {
                    emit_status_line("All servers have stopped.", to_stderr);
                    break;
                }

                // Process status messages from handler (drain remaining)
                while let Ok(msg) = status_rx.try_recv() {
                    if !crate::utils::is_status_control_line(&msg) {
                        emit_status_line(&format!("[STATUS] {msg}"), to_stderr);
                    }
                }

                // Process server status messages
                while let Ok(msg) = server_status_rx.try_recv() {
                    emit_status_line(&format!("[STATUS] {msg}"), to_stderr);
                }
            }

            // Execute due tasks every 1 second, and drain any feedback that has become due
            _ = task_execution_interval.tick() => {
                crate::cli::execute_due_tasks_owned_public(state, &llm, &status_tx, owner.clone()).await;
                crate::llm::feedback::execute_due_feedback(state, &llm, &status_tx).await;
            }
            _ = reaper.tick() => state.reap_connections().await,
        }
    }

    emit_status_line("Server stopped.", to_stderr);
    limits.finish(state, &llm, to_stderr).await
}

enum LoadAction<'a> {
    Common(Box<CommonAction>),
    RestoreSession(&'a serde_json::Value),
}

impl LoadAction<'_> {
    /// Reserve stdout ahead of startup using the parsed action and the startup resolver.
    fn opens_stdout_server(&self) -> bool {
        let Self::Common(action) = self else {
            return false;
        };
        let CommonAction::OpenServer { protocol, .. } = action.as_ref() else {
            return false;
        };
        crate::protocol::server_registry::registry()
            .resolve(protocol)
            .is_ok_and(|server| protocol_owns_stdout(server.protocol_name()))
    }
}

/// Validate the action list before running any of it. Startup checks still run when the
/// corresponding server, client or saved session is started.
fn parse_load_actions(actions: &[serde_json::Value]) -> Result<Vec<LoadAction<'_>>> {
    actions
        .iter()
        .enumerate()
        .map(|(index, value)| {
            let number = index + 1;
            let name = value.get("type").and_then(serde_json::Value::as_str);
            if name == Some("restore_session") {
                let session = value
                    .get("session")
                    .filter(|session| session.is_object())
                    .with_context(|| {
                        format!("action #{number} (restore_session) requires a session object")
                    })?;
                return Ok(LoadAction::RestoreSession(session));
            }

            let action = CommonAction::from_json(value).with_context(|| match name {
                Some(name) => format!("invalid action #{number} ({name:?})"),
                None => format!("invalid action #{number}"),
            })?;
            match action {
                CommonAction::OpenServer { .. }
                | CommonAction::OpenClient { .. }
                | CommonAction::NotifyOperator { .. } => Ok(LoadAction::Common(Box::new(action))),
                _ => anyhow::bail!(
                    "action #{number} ({:?}) is unsupported in an actions list. \
                     Use open_server, open_client, notify_operator or restore_session.",
                    name.unwrap_or("type supplied in action arguments")
                ),
            }
        })
        .collect()
}

/// Run NetGet in non-interactive mode with actions JSON (--load or piped JSON)
pub async fn run_with_actions(
    actions: Vec<serde_json::Value>,
    args: &super::Args,
    settings: Settings,
) -> Result<()> {
    info!("Starting NetGet in non-interactive mode (actions JSON)");
    debug!("Loading {} actions", actions.len());
    let actions = parse_load_actions(&actions)?;
    let to_stderr = actions.iter().any(LoadAction::opens_stdout_server);
    let limits = RunLimits::from_args(args);

    // Create application state
    let base_url = args
        .openai_url
        .clone()
        .or_else(|| args.ollama_url.clone())
        .unwrap_or_else(|| "http://localhost:11434".to_string());
    let state = AppState::new_with_options(args.include_disabled_protocols, base_url);
    state.set_min_stability(args.parse_min_stability()?).await;
    state.capture.set_capture_all_dir(args.capture.clone())?;
    super::observability::apply(args, &state).await?;

    // Configure rate limiter from CLI args
    let rate_limiter_config = args.build_rate_limiter_config();
    state.configure_rate_limiter(rate_limiter_config).await?;

    // The model the operator named. Without this a `--load` run ignored `--model` (and the
    // saved setting) and auto-selected the largest model the endpoint had, so a seeded
    // measurement with `--model llama3.1:8b` silently measured some other model. Not
    // validated here: a run whose handlers never consult the model must not need one.
    if let Some(model) = args.model.clone().or_else(|| settings.model.clone()) {
        state.set_ollama_model(Some(model)).await;
    }

    // Determine scripting mode
    let mode_to_set = if let Some(mode) = args.parse_scripting_mode()? {
        Some(mode)
    } else {
        settings.parse_scripting_mode()
    };

    if let Some(mode) = mode_to_set {
        state.set_selected_scripting_mode(mode).await;
    }

    // Apply event handler mode from CLI if provided
    if let Some(handler_mode) = args.parse_event_handler_mode()? {
        state.set_event_handler_mode(handler_mode).await;
    }

    // Setup web search mode
    let mut web_search_mode = settings.get_web_search_mode();
    if web_search_mode == crate::state::app_state::WebSearchMode::Ask {
        web_search_mode = crate::state::app_state::WebSearchMode::Off;
    }
    state.set_web_search_mode(web_search_mode).await;

    // Create LLM client
    let llm = super::create_llm_client(args)?.with_mock_config_file(args.mock_config_file.clone());

    // Store the configured LLM client in state so spawned servers can use it
    state.set_llm_client(llm.clone()).await;

    // Create status channel
    let (status_tx, mut status_rx) = mpsc::unbounded_channel::<String>();

    // Spawn background task to print status messages in real-time
    let status_printer = tokio::spawn(async move {
        while let Some(first) = status_rx.recv().await {
            let batch = crate::logging::status_drain::drain_queued(
                &mut status_rx,
                Some(first),
                FORWARD_LINES_PER_BATCH,
            );
            let notice = batch.dropped_notice();
            for msg in batch.lines.into_iter().chain(notice) {
                if !crate::utils::is_status_control_line(&msg) {
                    // Print status messages immediately for real-time output
                    emit_status_line(&msg, to_stderr);
                }
            }
        }
    });

    emit_status_line(
        &format!("Loading {} action(s)...\n", actions.len()),
        to_stderr,
    );

    // What failed to start: reported at the end, and the reason the run exits non-zero.
    let mut failures: Vec<String> = Vec::new();

    // Execute each action
    let action_count = actions.len();
    for (i, action) in actions.into_iter().enumerate() {
        use crate::cli::{client_startup, server_startup};

        match action {
            LoadAction::RestoreSession(session) => {
                if let Err(error) =
                    crate::utils::save_load::restore_session(&state, &llm, session).await
                {
                    failures.push(format!("action {} (session): {error:#}", i + 1));
                }
            }
            LoadAction::Common(action) => match *action {
                CommonAction::OpenServer {
                    mac_address,
                    interface,
                    host,
                    port,
                    protocol,
                    send_first,
                    initial_memory,
                    instruction,
                    startup_params,
                    event_handlers,
                    scheduled_tasks,
                    feedback_instructions,
                    history,
                    batching,
                    capture,
                } => {
                    // Execute open_server action
                    match server_startup::start_server_from_action(
                        &state,
                        mac_address,
                        interface.clone(),
                        host,
                        port,
                        &protocol,
                        send_first,
                        initial_memory,
                        instruction.clone(),
                        startup_params,
                        event_handlers,
                        scheduled_tasks,
                        feedback_instructions,
                        crate::protocol::metadata::ConversationOverrides {
                            history,
                            batching,
                            restart_check: None,
                        },
                        crate::capture::CaptureRequest::action(capture),
                        status_tx.clone(),
                    )
                    .await
                    {
                        Ok(server_id) => {
                            let binding_desc = if let Some(iface) = &interface {
                                format!("interface {} ({})", iface, protocol)
                            } else if let Some(p) = port {
                                format!("port {} ({})", p, protocol)
                            } else {
                                format!("({})", protocol)
                            };
                            emit_status_line(
                                &format!(
                                    "[{}] Opened server #{} on {}",
                                    i + 1,
                                    server_id.as_u32(),
                                    binding_desc
                                ),
                                to_stderr,
                            );
                        }
                        Err(e) => {
                            eprintln!("[{}] Failed to open server: {}", i + 1, e);
                            failures.push(format!("action {} ({} server): {}", i + 1, protocol, e));
                        }
                    }
                }
                CommonAction::OpenClient {
                    protocol,
                    remote_addr,
                    instruction,
                    startup_params,
                    initial_memory,
                    event_handlers,
                    scheduled_tasks,
                    feedback_instructions,
                    history,
                    batching,
                    restart_check,
                    capture,
                } => {
                    // Execute open_client action
                    match client_startup::start_client_from_action(
                        &state,
                        &protocol,
                        &remote_addr,
                        instruction.clone(),
                        startup_params,
                        initial_memory,
                        event_handlers,
                        scheduled_tasks,
                        feedback_instructions,
                        crate::protocol::metadata::ConversationOverrides {
                            history,
                            batching,
                            restart_check,
                        },
                        crate::capture::CaptureRequest::action(capture),
                        llm.clone(),
                        None, // status_tx: headless, drain to tracing
                    )
                    .await
                    {
                        Ok(client_id) => {
                            emit_status_line(
                                &format!(
                                    "[{}] Opened client #{} to {} ({})",
                                    i + 1,
                                    client_id.as_u32(),
                                    remote_addr,
                                    protocol
                                ),
                                to_stderr,
                            );
                        }
                        Err(e) => {
                            eprintln!("[{}] Failed to open client: {}", i + 1, e);
                            failures.push(format!("action {} ({} client): {}", i + 1, protocol, e));
                        }
                    }
                }
                CommonAction::NotifyOperator { message } => {
                    emit_status_line(&format!("[{}] {}", i + 1, message), to_stderr);
                }
                _ => unreachable!("parse_load_actions admitted only actions this runner handles"),
            },
        }
    }

    // The printer is NOT awaited. Every server started above holds a clone of `status_tx`
    // for its whole life, so the channel only closes when the last server stops; awaiting it
    // here parked this function forever as soon as one server was loaded — `run_server`, its
    // task ticker and every exit condition below were never reached. The printer keeps
    // forwarding the servers' status lines for the rest of the run, which is what it is for.
    drop(status_tx);
    // Let it print what the loading itself queued before the summary line.
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    drop(status_printer);

    if !failures.is_empty() {
        // A configuration that only half loaded is a failed run: exit non-zero rather than
        // serve what did start as though everything had.
        return Err(anyhow::anyhow!(
            "{} of {} action(s) failed to start: {}",
            failures.len(),
            action_count,
            failures.join("; ")
        ));
    }

    emit_status_line("\nConfiguration loaded successfully.", to_stderr);

    // Any server → serve until they all stop (clients alongside run as long as that does).
    if !state.get_all_servers().await.is_empty() {
        // Create a new status channel for run_server
        let (_status_tx, status_rx) = mpsc::unbounded_channel::<String>();
        return run_server(&state, llm, status_rx, limits).await;
    }

    // Clients and restored global tasks remain live until work finishes or a run limit.
    limits.announce_ready(&state).await?;
    run_clients(&state, &llm, &limits, to_stderr).await;

    Ok(())
}

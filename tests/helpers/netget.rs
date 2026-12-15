// Core NetGet startup and parsing functionality

use super::common::*;
use super::mock_builder::MockLlmBuilder;
use super::mock_config::MockLlmConfig;
use netget::protocol::server_registry;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};
use tokio::time::{sleep, timeout};

/// A spawned `netget` that kills itself and releases its death tie when dropped.
///
/// This exists so that `NetGetInstance` needs no `Drop` of its own, which is what lets
/// `start_netget_server` / `start_netget_client` take one apart with an ordinary destructuring
/// pattern. Rust forbids moving a field out of a type that implements `Drop`, and the way round
/// that used to be `ManuallyDrop` plus one `ptr::read` per field — correct for the fields it
/// named and a **silent leak for every field it did not**, which is every field added afterwards.
/// Putting the teardown in the fields instead makes the compiler enforce exhaustiveness: a new
/// field breaks the destructuring pattern until somebody handles it.
///
/// `Deref`/`DerefMut` to the inner `Child` so every existing `self.child.wait()`,
/// `self.child.id()` and `child.stdout.take()` reads the same as before.
// `pub`, not `pub(crate)`: `NetGetInstance::child` is a public field, and a public field
// whose type is less visible than itself trips the `private_interfaces` lint.
pub struct ManagedChild(Child);

impl std::ops::Deref for ManagedChild {
    type Target = Child;
    fn deref(&self) -> &Child {
        &self.0
    }
}

impl std::ops::DerefMut for ManagedChild {
    fn deref_mut(&mut self) -> &mut Child {
        &mut self.0
    }
}

impl Drop for ManagedChild {
    fn drop(&mut self) {
        // `kill()` is async and cannot be awaited here; `start_kill` is not — it sends the
        // signal synchronously. Explicit rather than relying on `kill_on_drop`, so the death
        // tie is released in the same breath: a tie released *before* the child is signalled
        // leaves nothing watching, and one never released could act on a recycled pid.
        let pid = self.0.id();
        let _ = self.0.start_kill();
        if let Some(pid) = pid {
            super::child_guard::untie_child(pid);
        }
    }
}

/// A background reader task that is aborted when dropped.
///
/// Same reasoning as [`ManagedChild`]: the teardown belongs to the field so the struct holding
/// it does not need a `Drop`. A bare `JoinHandle` detaches on drop rather than aborting, and
/// these tasks are parked on a pipe that may never close cleanly.
// `pub` for the same reason as `ManagedChild`, so the pair stay consistent even though the
// reader-handle fields are only `pub(crate)` today.
pub struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl std::ops::Deref for AbortOnDrop {
    type Target = tokio::task::JoinHandle<()>;
    fn deref(&self) -> &tokio::task::JoinHandle<()> {
        &self.0
    }
}

impl std::ops::DerefMut for AbortOnDrop {
    fn deref_mut(&mut self) -> &mut tokio::task::JoinHandle<()> {
        &mut self.0
    }
}

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Represents a running NetGet process with 0+ servers and 0+ clients
///
/// **Deliberately has no `Drop` impl.** Teardown lives in [`ManagedChild`] and [`AbortOnDrop`]
/// so that `start_netget_server` / `start_netget_client` can destructure this struct by value.
/// Do not add one without reading those two types' docs first: adding it re-breaks the
/// destructuring and the only way back is the `ManuallyDrop` + `ptr::read` that leaked.
pub struct NetGetInstance {
    /// The child process. Killed, and its death tie released, when this struct is dropped.
    pub child: ManagedChild,
    /// Servers that were started
    pub servers: Vec<NetGetServer>,
    /// Clients that were started
    pub clients: Vec<NetGetClient>,
    /// Captured output lines (for verification)
    pub output_lines: std::sync::Arc<tokio::sync::Mutex<Vec<String>>>,
    /// Mock Ollama server (for verification and lifecycle)
    /// IMPORTANT: Must NOT have underscore prefix - field must be kept alive for entire test duration
    #[allow(dead_code)]
    pub mock_ollama_server: Option<super::mock_ollama::MockOllamaServer>,
    /// Temporary mock config file (kept alive for duration of test) - DEPRECATED, use mock_ollama_server
    /// IMPORTANT: Must NOT have underscore prefix - field must be kept alive for entire test duration
    #[allow(dead_code)]
    pub mock_temp_file: Option<tempfile::TempPath>,
    /// Mock configuration (DEPRECATED - kept for backward compat, use mock_ollama_server for verification)
    pub mock_config: Option<MockLlmConfig>,
    /// Abort handles for background reader tasks
    pub(crate) stdout_reader_handle: AbortOnDrop,
    pub(crate) stderr_reader_handle: AbortOnDrop,
}

pub use super::startup_ports::ServerStartup as NetGetServer;

/// Information about a client that was started
#[derive(Clone, Debug)]
#[allow(dead_code)]
pub struct NetGetClient {
    /// Client ID (e.g., "1")
    pub id: String,
    /// Protocol name (e.g., "TCP", "HTTP")
    pub protocol: String,
    /// Remote address being connected to
    pub remote_addr: String,
    /// Local address (after connection succeeds)
    pub local_addr: Option<String>,
}

/// Configuration for starting netget (servers + clients)
///
/// ## Log Capture
///
/// By default, tests capture logs at "debug" level, which includes:
/// - LLM interaction summaries (but not full prompts/responses)
/// - Protocol-level summaries
/// - Connection lifecycle events
///
/// For debugging test failures, use `.with_log_level("trace")`
/// to capture full LLM prompts/responses and protocol wire data.
///
/// All logs (stdout + stderr) are captured to `output_lines` and accessible via:
/// - `get_output()` - Get all captured lines
/// - `output_contains("needle")` - Check if output contains text
/// - `count_in_output("pattern")` - Count occurrences
pub struct NetGetConfig {
    /// The prompt to send to the binary
    pub prompt: String,
    /// Optional model override
    pub model: Option<String>,
    /// Log level (default: "debug")
    ///
    /// Available levels:
    /// - "off" - No logging (fastest, but no debugging info)
    /// - "error" - Only critical errors
    /// - "warn" - Warnings and errors
    /// - "info" - Lifecycle events, warnings, and errors
    /// - "debug" - Default. Includes LLM/protocol summaries (recommended for most tests)
    /// - "trace" - Full detail including LLM prompts/responses and wire data (for debugging)
    pub log_level: String,
    /// Listen address (default: "127.0.0.1")
    pub listen_addr: String,
    /// Disable script generation (default: false)
    pub no_scripts: bool,
    /// Include disabled protocols (default: false)
    pub include_disabled_protocols: bool,
    /// Enable Ollama lock for concurrent test execution (default: true)
    /// Maximum concurrent LLM requests (default: None, uses netget's default of 1)
    pub llm_max_concurrent: Option<usize>,
    /// Mock LLM configuration (for testing without Ollama)
    pub mock_config: Option<MockLlmConfig>,
    /// Force use of real Ollama (overrides env var/flag)
    pub force_ollama: bool,
    /// Force the mock even under `NETGET_USE_OLLAMA` (see [`NetGetConfig::with_forced_mock`])
    pub force_mock: bool,
    /// How long to wait for netget to start its servers/clients (default 120s).
    /// Raise this for real-Ollama tests: a setup conversation can take several
    /// model iterations at a minute or more each.
    pub startup_timeout: Duration,
    /// Extra CLI arguments inserted before the prompt (e.g. `--server tcp
    /// --port 0` for a direct, no-model-call server start).
    pub extra_args: Vec<String>,
}

/// Detect whether tests should drive a real Ollama rather than the mock.
///
/// **Use `NETGET_USE_OLLAMA=1`.** `cargo test … -- --use-ollama` does *not* work:
/// libtest parses everything after `--` itself and rejects the unknown flag with
/// `error: Unrecognized option: 'use-ollama'`, so the process exits before any test
/// runs and the arg scan below is unreachable under the default harness. Several
/// CLAUDE.md files documented that broken form; they now show the env var, which is
/// also what `test-e2e.sh` exports.
///
/// The arg scan is kept only for a custom harness that forwards unknown flags.
fn should_use_ollama() -> bool {
    if real_ollama_requested() {
        return true;
    }

    std::env::args().any(|arg| arg == "--use-ollama")
}

impl NetGetConfig {
    /// Create a new config with the given prompt
    pub fn new(prompt: impl Into<String>) -> Self {
        Self {
            prompt: prompt.into(),
            model: None,
            log_level: "debug".to_string(),
            listen_addr: "127.0.0.1".to_string(),
            no_scripts: false,
            include_disabled_protocols: false,
            llm_max_concurrent: Some(1000), // High concurrency for E2E tests (effectively unlimited)
            mock_config: None,
            force_ollama: false,
            force_mock: false,
            startup_timeout: Duration::from_secs(120),
            extra_args: Vec::new(),
        }
    }

    /// Create a new config with scripts disabled
    #[allow(dead_code)]
    pub fn new_no_scripts(prompt: impl Into<String>) -> Self {
        Self {
            prompt: prompt.into(),
            model: None,
            log_level: "debug".to_string(),
            listen_addr: "127.0.0.1".to_string(),
            no_scripts: true,
            include_disabled_protocols: false,
            llm_max_concurrent: Some(1000), // High concurrency for E2E tests (effectively unlimited)
            mock_config: None,
            force_ollama: false,
            force_mock: false,
            startup_timeout: Duration::from_secs(120),
            extra_args: Vec::new(),
        }
    }

    /// Create a new config with trace logging enabled (for debugging test failures)
    ///
    /// Trace logging includes:
    /// - Full LLM prompts and responses
    /// - Protocol wire data (hex dumps, request/response bodies)
    /// - Detailed state transitions
    ///
    /// Use this when debugging LLM behavior or protocol-level issues.
    #[allow(dead_code)]
    pub fn new_with_trace(prompt: impl Into<String>) -> Self {
        Self {
            prompt: prompt.into(),
            model: None,
            log_level: "trace".to_string(),
            listen_addr: "127.0.0.1".to_string(),
            no_scripts: false,
            include_disabled_protocols: false,
            llm_max_concurrent: None,
            mock_config: None,
            force_ollama: false,
            force_mock: false,
            startup_timeout: Duration::from_secs(120),
            extra_args: Vec::new(),
        }
    }

    /// Set the model to use
    #[allow(dead_code)]
    pub fn with_model(mut self, model: impl Into<String>) -> Self {
        self.model = Some(model.into());
        self
    }

    /// Set the log level
    #[allow(dead_code)]
    pub fn with_log_level(mut self, level: impl Into<String>) -> Self {
        self.log_level = level.into();
        self
    }

    /// Set the listen address
    #[allow(dead_code)]
    pub fn with_listen_addr(mut self, addr: impl Into<String>) -> Self {
        self.listen_addr = addr.into();
        self
    }

    /// Disable script generation
    #[allow(dead_code)]
    pub fn with_no_scripts(mut self, no_scripts: bool) -> Self {
        self.no_scripts = no_scripts;
        self
    }

    /// Include disabled protocols (for testing honeypot-only protocols like IPSec, OpenVPN)
    #[allow(dead_code)]
    pub fn with_include_disabled_protocols(mut self, include_disabled: bool) -> Self {
        self.include_disabled_protocols = include_disabled;
        self
    }

    /// Enable or disable Ollama lock for concurrent testing
    /// Set maximum concurrent LLM requests (for testing concurrent request handling)
    #[allow(dead_code)]
    pub fn with_llm_max_concurrent(mut self, max_concurrent: usize) -> Self {
        self.llm_max_concurrent = Some(max_concurrent);
        self
    }

    /// Configure mock LLM responses (for testing without Ollama)
    ///
    /// # Example
    /// ```ignore
    /// use crate::helpers::mock_config::MockLlmBuilder;
    ///
    /// let config = NetGetConfig::new("Start TCP server on port 0")
    ///     .with_mock(|mock| {
    ///         mock.on_event("tcp_connection_opened")
    ///             .respond_with_actions(json!([
    ///                 {"type": "send_tcp_data", "data": "48656c6c6f"}
    ///             ]))
    ///             .expect_calls(1)
    ///     });
    /// ```
    pub fn with_mock<F>(mut self, builder_fn: F) -> Self
    where
        F: FnOnce(MockLlmBuilder) -> MockLlmBuilder,
    {
        let builder = MockLlmBuilder::new();
        self.mock_config = Some(builder_fn(builder).build());
        self
    }

    /// Set how long to wait for netget startup (default 120s). Real-Ollama
    /// tests should raise this: setup can take several model iterations.
    #[allow(dead_code)]
    pub fn with_startup_timeout(mut self, timeout: Duration) -> Self {
        self.startup_timeout = timeout;
        self
    }

    /// Insert extra CLI arguments before the prompt argument. Use
    /// `["--server", "tcp", "--port", "0"]` to start a server directly with
    /// no initial model call (the prompt then becomes the server's
    /// per-request instruction).
    #[allow(dead_code)]
    pub fn with_extra_args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.extra_args = args.into_iter().map(Into::into).collect();
        self
    }

    /// Force use of real Ollama (overrides env var/flag)
    ///
    /// Use this when a test explicitly requires real Ollama, regardless of
    /// environment variables or command-line flags.
    ///
    /// # Example
    /// ```ignore
    /// let config = NetGetConfig::new("Start TCP server on port 0")
    ///     .with_ollama();
    /// ```
    #[allow(dead_code)]
    pub fn with_ollama(mut self) -> Self {
        self.force_ollama = true;
        self
    }

    /// Always use the configured mock, even when `NETGET_USE_OLLAMA` is set.
    ///
    /// For a test whose assertions are *about* a mocked model's answers — the eval's own
    /// probe checks run in the same binary `run-eval.sh` runs with `NETGET_USE_OLLAMA=1`, and
    /// against a real model they would assert on answers nobody wrote.
    #[allow(dead_code)]
    pub fn with_forced_mock(mut self) -> Self {
        self.force_mock = true;
        self
    }
}

/// Start a NetGet instance with the given configuration
/// Returns instance with 0+ servers and 0+ clients
pub async fn start_netget(config: NetGetConfig) -> E2EResult<NetGetInstance> {
    // Once per test binary, before the first spawn: collect any netget left
    // behind by an earlier run that was killed before it could clean up. Safe to
    // run while other test binaries are mid-run — their children have a live
    // parent, and the predicate requires PPID 1. See `child_guard.rs`.
    super::child_guard::sweep_orphaned_netget_once();

    // Determine mode: force_ollama > env var/flag > default (mock mode)
    let use_ollama = if config.force_ollama {
        true
    } else if config.force_mock {
        false
    } else {
        should_use_ollama()
    };

    let has_mocks = config.mock_config.is_some();

    // Start mock Ollama server (if in mock mode with mocks configured)
    let mock_ollama_server = if use_ollama {
        // Real Ollama mode
        if has_mocks {
            println!("⚠️  Real Ollama forced: Ignoring configured mocks");
        }
        // Check Ollama availability
        if !check_ollama_available().await {
            return Err("Real Ollama required but not available at http://localhost:11434".into());
        }
        if config.force_ollama {
            println!("🤖 Using real Ollama (forced by test config)");
        } else {
            println!("🤖 Using real Ollama (--use-ollama flag)");
        }
        None
    } else {
        // Mock mode (default): Use mock Ollama HTTP server
        if !has_mocks {
            // No mocks explicitly configured - use strict empty mock
            // LLM calls will fail with 500 error
            println!("🔧 Strict mock mode: No mocks configured");
            println!("   → LLM calls will fail if made unexpectedly");
            println!("   → Configure mocks with .with_mock() or use .with_ollama() for real LLM");

            // Create default empty mock config
            let mock_config = MockLlmBuilder::new().build();
            let server = super::mock_ollama::MockOllamaServer::start(mock_config).await?;
            println!("🔧 Mock Ollama server started on {}", server.base_url());
            Some(server)
        } else {
            println!(
                "🔧 Using configured mock LLM responses ({} rules)",
                config.mock_config.as_ref().unwrap().rules.len()
            );

            // Start mock Ollama HTTP server with user-configured mocks
            let mock_config = config.mock_config.clone().unwrap();
            let server = super::mock_ollama::MockOllamaServer::start(mock_config).await?;
            println!("🔧 Mock Ollama server started on {}", server.base_url());
            Some(server)
        }
    };

    // Get the path to the binary
    let binary_path = get_netget_binary_path()?;

    // Replace {AVAILABLE_PORT} with port 0; discover the bound port below.
    let processed_prompt = replace_port_placeholders(&config.prompt).await?;

    // Build command arguments
    let mut cmd = Command::new(binary_path);

    // Add model flag if specified, otherwise use the default
    if let Some(model) = &config.model {
        cmd.arg("--model").arg(model);
    } else {
        // Default model for tests (override per-test with .with_model()).
        // In mock mode the name is inert; in real-Ollama mode it must be pulled.
        cmd.arg("--model").arg("qwen3.8:27b-mlx");
    }

    // Add log level
    cmd.arg("--log-level").arg(&config.log_level);

    // Add listen address
    cmd.arg("--listen-addr").arg(&config.listen_addr);

    // Add --no-scripts flag if enabled
    if config.no_scripts {
        cmd.arg("--no-scripts");
    }

    // Add --include-disabled-protocols flag if enabled
    if config.include_disabled_protocols {
        cmd.arg("--include-disabled-protocols");
    }

    // `--ollama-lock` is deliberately NOT passed. It never locked anything, and passing it from
    // every spawned binary is what made the whole e2e suite look as though it serialised LLM
    // access across processes. `--llm-max-concurrent` is the real bound; this harness sets it.

    // Add --llm-max-concurrent flag if specified (for testing concurrent request handling)
    if let Some(max_concurrent) = config.llm_max_concurrent {
        cmd.arg("--llm-max-concurrent")
            .arg(max_concurrent.to_string());
    }

    // Add --ollama-url if using mock server
    if let Some(ref mock_server) = mock_ollama_server {
        cmd.arg("--ollama-url").arg(mock_server.base_url());
    }

    // Add any extra args (e.g. --server/--port for direct startup)
    for arg in &config.extra_args {
        cmd.arg(arg);
    }

    // Add the prompt as a single argument (for non-interactive mode)
    // The binary will receive this as a single command-line argument
    cmd.arg(&processed_prompt);

    // Configure process
    cmd.stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    // Debug: print the command being executed
    println!("[DEBUG] Executing: {:?}", cmd);

    // Start the process
    let mut child = cmd.spawn()?;

    // Tie the child's life to this process's, at the OS level.
    //
    // `kill_on_drop(true)` above covers the normal and unwinding-panic paths and
    // nothing else: `Drop` does not run when this test binary is `SIGKILL`ed,
    // aborts, or is interrupted mid-run — which is exactly how 78 orphaned
    // netget processes accumulated on one machine in ten hours. See
    // `tests/helpers/child_guard.rs` for the mechanism and its limits.
    if let Some(pid) = child.id() {
        super::child_guard::tie_child(pid);
    }

    // Get both stdout and stderr for reading output
    let stdout = child.stdout.take().ok_or("Failed to get stdout")?;
    let stderr = child.stderr.take().ok_or("Failed to get stderr")?;

    let mut reader = BufReader::new(stdout).lines();

    // Create shared storage for output lines
    let output_lines = std::sync::Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let output_lines_clone = output_lines.clone();

    // IMPORTANT: Start stderr reader BEFORE waiting for startup
    // If netget crashes with an error on stderr during startup, we need to capture it!
    let output_lines_stderr = output_lines.clone();
    let stderr_reader_handle = tokio::spawn(async move {
        let mut stderr_reader = BufReader::new(stderr).lines();
        while let Some(line) = stderr_reader.next_line().await.ok().flatten() {
            println!("[STDERR] {}", line);
            output_lines_stderr.lock().await.push(line);
        }
        println!("[DEBUG] stderr reader task finished");
    });

    // Wait for startup and parse both servers and clients
    //
    // On failure, prepend anything the mock harness noticed about how it
    // answered the startup conversation. A misrouted mock rule otherwise
    // surfaces only as an opaque "No servers or clients started".
    let (servers, clients) = match wait_for_netget_startup_with_capture(
        &mut reader,
        output_lines_clone.clone(),
        config.startup_timeout,
    )
    .await
    {
        Ok(result) => result,
        Err(e) => {
            let mock_report = match mock_ollama_server {
                Some(ref mock) => mock.harness_diagnostics_report().await,
                None => None,
            };
            return Err(match mock_report {
                Some(report) => format!("{}\n\n{}", report, e).into(),
                None => e,
            });
        }
    };

    // IMPORTANT: Continue reading stdout in background to prevent pipe buffer from filling
    // Without this, the server will crash with "Broken pipe" when stdout buffer fills
    let stdout_reader_handle = tokio::spawn(async move {
        while let Some(line) = reader.next_line().await.ok().flatten() {
            println!("[DEBUG] NetGet output: {}", line);
            output_lines_clone.lock().await.push(line);
        }
        println!("[DEBUG] stdout reader task finished");
    });

    Ok(NetGetInstance {
        child: ManagedChild(child),
        servers,
        clients,
        output_lines,
        mock_ollama_server,
        mock_temp_file: None,
        mock_config: config.mock_config.clone(),
        stdout_reader_handle: AbortOnDrop(stdout_reader_handle),
        stderr_reader_handle: AbortOnDrop(stderr_reader_handle),
    })
}

/// Parse canonical startup and bound-address messages by server identity.
fn parse_server_startup(line: &str) -> Option<NetGetServer> {
    let mut server = super::startup_ports::parse_server_startup(line)?;
    // The line carries the caller's spelling, which may be a former name ("H323-Gatekeeper");
    // `resolve` accepts every spelling the start path does.
    server.stack = server_registry::registry()
        .resolve(&server.stack)
        .ok()?
        .protocol_name()
        .to_string();
    Some(server)
}

/// Parse client startup line and extract initial information
fn parse_client_startup(line: &str) -> Option<(String, String, String)> {
    // Look for pattern: "[CLIENT] Starting client #N (PROTOCOL) connecting to ADDR"
    if !line.contains("[CLIENT]") || !line.contains("Starting client") {
        return None;
    }

    let mut client_id = String::new();
    let mut protocol = String::new();
    let mut remote_addr = String::new();

    // Extract client ID from "client #N"
    if let Some(idx_start) = line.find("client #") {
        let after_hash = &line[idx_start + 8..];
        let id_str: String = after_hash
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .collect();
        if !id_str.is_empty() {
            client_id = id_str;
        }
    }

    // Extract protocol from parentheses
    if let Some(start_paren) = line.find('(') {
        if let Some(end_paren) = line.find(')') {
            if start_paren < end_paren {
                protocol = line[start_paren + 1..end_paren].to_string();
            }
        }
    }

    // Extract remote address from "connecting to ADDR"
    if let Some(addr_start) = line.find("connecting to ") {
        remote_addr = line[addr_start + 14..].trim().to_string();
    }

    // The line carries the caller's spelling ("HTTP2", "igmp"); report the registry's name,
    // as the server parser above does.
    if let Some(name) = netget::cli::client_startup::resolve_client_protocol(&protocol) {
        protocol = name;
    }

    if !client_id.is_empty() && !protocol.is_empty() && !remote_addr.is_empty() {
        Some((client_id, protocol, remote_addr))
    } else {
        None
    }
}

/// Parse client connected line to get local address
fn parse_client_connected(line: &str) -> Option<(String, String)> {
    // Look for pattern: "[CLIENT] PROTOCOL client #N connected to ... (local: ADDR:PORT)"
    if !line.contains("[CLIENT]") || !line.contains("connected to") {
        return None;
    }

    let mut client_id = String::new();
    let mut local_addr = String::new();

    // Extract client ID from "client #N"
    if let Some(idx_start) = line.find("client #") {
        let after_hash = &line[idx_start + 8..];
        let id_str: String = after_hash
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .collect();
        if !id_str.is_empty() {
            client_id = id_str;
        }
    }

    // Extract local address from "(local: ADDR)"
    if let Some(local_start) = line.find("(local: ") {
        let after_local = &line[local_start + 8..];
        if let Some(close_paren) = after_local.find(')') {
            local_addr = after_local[..close_paren].to_string();
        }
    }

    if !client_id.is_empty() && !local_addr.is_empty() {
        Some((client_id, local_addr))
    } else {
        None
    }
}

/// Wait for netget startup and extract server and client info
async fn wait_for_netget_startup_with_capture(
    reader: &mut tokio::io::Lines<BufReader<tokio::process::ChildStdout>>,
    output_lines: std::sync::Arc<tokio::sync::Mutex<Vec<String>>>,
    startup_timeout: Duration,
) -> E2EResult<(Vec<NetGetServer>, Vec<NetGetClient>)> {
    let wait_future = async move {
        let mut servers = Vec::new();
        let mut clients: std::collections::HashMap<String, NetGetClient> =
            std::collections::HashMap::new();
        let mut server_confirmations: std::collections::HashSet<String> =
            std::collections::HashSet::new();
        let mut had_any_startup = false;

        while let Some(line) = reader.next_line().await? {
            println!("[DEBUG] NetGet output: {}", line);
            output_lines.lock().await.push(line.clone());

            if let Some(server) = parse_server_startup(&line) {
                super::startup_ports::record_server_startup(&mut servers, server);
                had_any_startup = true;
            }

            // Parse client startup
            if let Some((id, protocol, remote_addr)) = parse_client_startup(&line) {
                println!(
                    "[DEBUG] Parsed client startup: id={}, protocol={}, remote_addr={}",
                    id, protocol, remote_addr
                );
                clients.insert(
                    id.clone(),
                    NetGetClient {
                        id,
                        protocol,
                        remote_addr,
                        local_addr: None,
                    },
                );
                had_any_startup = true;
            }

            // Parse client connected confirmation
            if let Some((id, local_addr)) = parse_client_connected(&line) {
                println!(
                    "[DEBUG] Parsed client connected: id={}, local_addr={}",
                    id, local_addr
                );
                if let Some(client) = clients.get_mut(&id) {
                    client.local_addr = Some(local_addr);
                }
            }

            // Parse server listening/ready confirmation and update port
            if line.contains("listening on") || line.contains("ready on") {
                // Extract port from "listening on ADDR:PORT" or "ready on ADDR:PORT"
                if let Some(addr_start) = line.rfind("on ") {
                    let addr_part = &line[addr_start + 3..];
                    if let Some(colon_pos) = addr_part.rfind(':') {
                        let port_str: String = addr_part[colon_pos + 1..]
                            .chars()
                            .take_while(|c| c.is_ascii_digit())
                            .collect();
                        if let Ok(port) = port_str.parse::<u16>() {
                            println!("[DEBUG] Parsed listening confirmation: port={}", port);
                            server_confirmations.insert(port.to_string());
                        }
                    }
                }
            }

            // Check for "Server is running" or "advertising" as alternative confirmations
            if line.contains("Server is running") || line.contains("advertising") {
                server_confirmations.insert("confirmed".to_string());
            }

            // Check for non-interactive mode completion
            if line.contains("Press Ctrl+C to stop") {
                server_confirmations.insert("non_interactive".to_string());
            }

            // Check for conversation state update (appears after server startup completes)
            if line.contains("Updated conversation state after server changes")
                || line.contains("Updated conversation state after client changes")
            {
                server_confirmations.insert("state_updated".to_string());
            }

            // Heuristic: If we had startup messages and haven't seen a new one in a bit,
            // or if all servers are confirmed, we're likely done starting up
            if had_any_startup {
                // Simple heuristic: if we have startup messages and see confirmation messages,
                // or if the TUI prompt appears, we're probably done
                if line.contains("netget>")
                    || line.contains("Ready")
                    || !server_confirmations.is_empty()
                {
                    // Check if any servers still have port 0 (waiting for actual port assignment)
                    let has_port_zero = servers.iter().any(|s| s.port == 0);

                    if has_port_zero {
                        // Continue reading for up to 2 more seconds to catch "listening on" messages
                        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
                        while tokio::time::Instant::now() < deadline {
                            match tokio::time::timeout(
                                Duration::from_millis(100),
                                reader.next_line(),
                            )
                            .await
                            {
                                Ok(Ok(Some(line))) => {
                                    println!("[DEBUG] NetGet output (extended): {}", line);
                                    output_lines.lock().await.push(line.clone());

                                    if let Some(server) = parse_server_startup(&line) {
                                        super::startup_ports::record_server_startup(
                                            &mut servers,
                                            server,
                                        );
                                    }

                                    // Break early if all port-0 servers are updated
                                    if !servers.iter().any(|s| s.port == 0) {
                                        break;
                                    }
                                }
                                _ => {
                                    // Timeout or error reading, continue waiting
                                }
                            }
                        }
                    } else {
                        // Give a short time to capture any remaining startup messages
                        tokio::time::sleep(Duration::from_millis(200)).await;
                    }
                    break;
                }
            }
        }

        if !had_any_startup {
            let captured_output = output_lines.lock().await;
            let output_str = if captured_output.is_empty() {
                "(no output captured)".to_string()
            } else {
                captured_output.join("\n")
            };
            return Err(format!(
                "No servers or clients started in netget\n\nCaptured output:\n{}",
                output_str
            )
            .into());
        }

        let final_servers = servers;
        let final_clients: Vec<NetGetClient> = clients.into_values().collect();

        println!(
            "[DEBUG] Startup complete. Servers: {}, Clients: {}",
            final_servers.len(),
            final_clients.len()
        );

        Ok((final_servers, final_clients))
    };

    timeout(startup_timeout, wait_future).await.map_err(|_| {
        format!(
            "Timeout waiting for netget startup after {:?}",
            startup_timeout
        )
    })?
}

impl NetGetInstance {
    /// Wait until every mock expectation is satisfied, or `timeout_secs` elapses.
    ///
    /// See `NetGetClient::wait_for_mocks`. Returns quietly on timeout; `verify_mocks`
    /// remains the thing that asserts.
    #[allow(dead_code)]
    pub async fn wait_for_mocks(&self, timeout_secs: u64) {
        if let Some(ref server) = self.mock_ollama_server {
            server.wait_for_expectations(timeout_secs).await;
            return;
        }
        if let Some(ref mock_config) = self.mock_config {
            super::mock_config::wait_for_mock_expectations(mock_config, timeout_secs).await;
        }
    }

    /// Verify all mock expectations were met
    #[allow(dead_code)]
    pub async fn verify_mocks(&self) -> E2EResult<()> {
        // Use mock server verification if available (new approach)
        if let Some(ref mock_server) = self.mock_ollama_server {
            return mock_server.verify_calls().await;
        }

        // Fallback to deprecated mock_config verification (backward compat)
        let Some(ref mock_config) = self.mock_config else {
            // No mocks configured, nothing to verify
            return Ok(());
        };

        // Mark as verified
        mock_config.mark_verified();

        let mut errors = Vec::new();

        for (idx, rule) in mock_config.rules.iter().enumerate() {
            let actual = rule.actual_calls.load(std::sync::atomic::Ordering::SeqCst);

            // Check exact count
            if let Some(expected) = rule.expected_calls {
                if actual != expected {
                    errors.push(format!(
                        "Rule #{} ({}): Expected {} calls, got {}",
                        idx,
                        rule.describe(),
                        expected,
                        actual
                    ));
                }
            }

            // Check minimum
            if let Some(min) = rule.min_calls {
                if actual < min {
                    errors.push(format!(
                        "Rule #{} ({}): Expected at least {} calls, got {}",
                        idx,
                        rule.describe(),
                        min,
                        actual
                    ));
                }
            }

            // Check maximum
            if let Some(max) = rule.max_calls {
                if actual > max {
                    errors.push(format!(
                        "Rule #{} ({}): Expected at most {} calls, got {}",
                        idx,
                        rule.describe(),
                        max,
                        actual
                    ));
                }
            }
        }

        // Harness diagnostics are informational: they explain *why* counts are
        // off, but on their own they do not fail a test that otherwise met its
        // expectations.
        let harness_report = mock_config.harness_diagnostics_report().await;

        if !errors.is_empty() {
            // Print detailed diagnostics
            eprintln!("\n❌ Mock verification failed:");
            for error in &errors {
                eprintln!("  {}", error);
            }
            if let Some(ref report) = harness_report {
                eprintln!();
                eprint!("{}", report);
                errors.push(report.trim_end().to_string());
            }
            eprintln!("\nAll LLM call history:");
            let history = mock_config.call_history.lock().await;
            for (idx, call) in history.iter().enumerate() {
                eprintln!("  Call #{}: {}", idx + 1, call.describe());
            }
            eprintln!();

            return Err(format!("Mock verification failed:\n{}", errors.join("\n")).into());
        }

        println!("✅ All mock expectations verified successfully");
        Ok(())
    }

    /// Wait until ANY of `needles` appears in the output, or the deadline passes.
    ///
    /// Returns quietly on timeout rather than erroring: callers use it immediately before
    /// an `assert!` that already reports the condition and dumps the output, so failing
    /// here would replace a good message with a worse one. Its job is to remove the race,
    /// not to do the asserting.
    ///
    /// This exists because the e2e suites waited with a fixed `sleep` and then asserted --
    /// 1 second was enough when a test ran alone and not when a hundred run together, so
    /// they reported a client as never connecting when it simply had not connected yet.
    #[allow(dead_code)]
    pub async fn wait_for_any(&self, needles: &[&str], timeout_secs: u64) {
        let start = std::time::Instant::now();
        let deadline = Duration::from_secs(timeout_secs);
        loop {
            {
                let lines = self.output_lines.lock().await;
                if lines.iter().any(|l| needles.iter().any(|n| l.contains(n))) {
                    return;
                }
            }
            if start.elapsed() >= deadline {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// Wait for a specific log pattern to appear in the output
    /// Returns when the pattern is found or times out
    #[allow(dead_code)]
    pub async fn wait_for_log(&self, pattern: &str, timeout_secs: u64) -> E2EResult<()> {
        let start = std::time::Instant::now();
        let timeout_duration = Duration::from_secs(timeout_secs);

        loop {
            // Check if pattern exists in current output
            {
                let lines = self.output_lines.lock().await;
                if lines.iter().any(|line| line.contains(pattern)) {
                    println!("[DEBUG] Found log pattern: '{}'", pattern);
                    return Ok(());
                }
            }

            // Check timeout
            if start.elapsed() > timeout_duration {
                let lines = self.output_lines.lock().await;
                return Err(format!(
                    "Timeout waiting for log pattern '{}' after {}s\nCaptured output:\n{}",
                    pattern,
                    timeout_secs,
                    lines.join("\n")
                )
                .into());
            }

            // Sleep briefly before checking again
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// Wait for a log pattern to appear N times
    #[allow(dead_code)]
    pub async fn wait_for_log_count(
        &self,
        pattern: &str,
        min_count: usize,
        timeout_secs: u64,
    ) -> E2EResult<()> {
        let start = std::time::Instant::now();
        let timeout_duration = Duration::from_secs(timeout_secs);

        loop {
            // Count occurrences in current output
            {
                let lines = self.output_lines.lock().await;
                let count = lines.iter().filter(|line| line.contains(pattern)).count();
                if count >= min_count {
                    println!(
                        "[DEBUG] Found log pattern '{}' {} times (needed {})",
                        pattern, count, min_count
                    );
                    return Ok(());
                }
            }

            // Check timeout
            if start.elapsed() > timeout_duration {
                let lines = self.output_lines.lock().await;
                let count = lines.iter().filter(|line| line.contains(pattern)).count();
                return Err(format!(
                    "Timeout waiting for log pattern '{}' to appear {} times (found {} times) after {}s",
                    pattern,
                    min_count,
                    count,
                    timeout_secs
                )
                .into());
            }

            // Sleep briefly before checking again
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// Stop the NetGet instance gracefully
    #[allow(dead_code)]
    pub async fn stop(mut self) -> E2EResult<()> {
        let child_pid = self.child.id();
        // Try to stop gracefully with Ctrl+C
        #[cfg(unix)]
        {
            use nix::sys::signal::{self, Signal};
            use nix::unistd::Pid;

            if let Some(pid) = self.child.id() {
                let _ = signal::kill(Pid::from_raw(pid as i32), Signal::SIGINT);
            }
        }

        // Give it time to shutdown gracefully
        let shutdown = async {
            sleep(Duration::from_millis(500)).await;
            self.child.wait().await
        };

        let result = match tokio::time::timeout(Duration::from_secs(5), shutdown).await {
            Ok(Ok(_)) => Ok(()),
            _ => {
                // Force kill if graceful shutdown failed
                self.child.kill().await?;
                Ok(())
            }
        };

        // The child is gone (waited for, or killed above); release the tie so
        // nothing fires against its pid once it is recycled.
        if let Some(pid) = child_pid {
            super::child_guard::untie_child(pid);
        }

        // Abort background reader tasks to prevent hanging
        // (Do this after killing the child so pipes will close)
        self.stdout_reader_handle.abort();
        self.stderr_reader_handle.abort();

        // Wait briefly for tasks to abort
        let _ = tokio::time::timeout(Duration::from_millis(100), async {
            let _ = (&mut *self.stdout_reader_handle).await;
            let _ = (&mut *self.stderr_reader_handle).await;
        })
        .await;

        result
    }

    /// Check if output contains a specific string
    #[allow(dead_code)]
    pub async fn output_contains(&self, needle: &str) -> bool {
        let lines = self.output_lines.lock().await;
        lines.iter().any(|line| line.contains(needle))
    }

    /// Wait for a log line containing the exact pattern with timeout
    ///
    /// Polls output_lines every 50ms until a line contains the pattern or timeout occurs.
    /// Returns the matching line on success.
    ///
    /// # Example
    /// ```ignore
    /// server.wait_for_pattern("TCP received 5 bytes", Duration::from_secs(5)).await?;
    /// ```
    #[allow(dead_code)]
    pub async fn wait_for_pattern(&self, pattern: &str, timeout: Duration) -> E2EResult<String> {
        let start = std::time::Instant::now();

        loop {
            // Check if pattern appears in output
            {
                let lines = self.output_lines.lock().await;
                if let Some(line) = lines.iter().find(|line| line.contains(pattern)) {
                    return Ok(line.clone());
                }
            }

            // Check timeout
            if start.elapsed() >= timeout {
                return Err(format!(
                    "Timeout waiting for pattern '{}' after {:?}",
                    pattern, timeout
                )
                .into());
            }

            // Wait before next check
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// Wait for a log line matching a regex pattern with timeout
    ///
    /// Polls output_lines every 50ms until a line matches the regex or timeout occurs.
    /// Returns the matching line on success.
    ///
    /// # Example
    /// ```ignore
    /// let regex = regex::Regex::new(r"TCP received \d+ bytes").unwrap();
    /// server.wait_for_regex(&regex, Duration::from_secs(5)).await?;
    /// ```
    #[allow(dead_code)]
    pub async fn wait_for_regex(
        &self,
        regex: &regex::Regex,
        timeout: Duration,
    ) -> E2EResult<String> {
        let start = std::time::Instant::now();

        loop {
            // Check if regex matches any line
            {
                let lines = self.output_lines.lock().await;
                if let Some(line) = lines.iter().find(|line| regex.is_match(line)) {
                    return Ok(line.clone());
                }
            }

            // Check timeout
            if start.elapsed() >= timeout {
                return Err(format!(
                    "Timeout waiting for regex pattern '{}' after {:?}",
                    regex.as_str(),
                    timeout
                )
                .into());
            }

            // Wait before next check
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// Wait for multiple patterns in order with timeout
    ///
    /// Each pattern must appear after the previous one. Returns all matching lines.
    ///
    /// # Example
    /// ```ignore
    /// server.wait_for_patterns(&[
    ///     "TCP client connected",
    ///     "TCP received 5 bytes",
    ///     "Sent response"
    /// ], Duration::from_secs(10)).await?;
    /// ```
    #[allow(dead_code)]
    pub async fn wait_for_patterns(
        &self,
        patterns: &[&str],
        timeout: Duration,
    ) -> E2EResult<Vec<String>> {
        let start = std::time::Instant::now();
        let mut results = Vec::new();
        let mut last_index = 0;

        for pattern in patterns {
            loop {
                // Check if pattern appears after last match
                {
                    let lines = self.output_lines.lock().await;
                    if let Some((idx, line)) = lines
                        .iter()
                        .enumerate()
                        .skip(last_index)
                        .find(|(_, line)| line.contains(pattern))
                    {
                        results.push(line.clone());
                        last_index = idx + 1;
                        break;
                    }
                }

                // Check timeout
                if start.elapsed() >= timeout {
                    return Err(format!(
                        "Timeout waiting for pattern '{}' (matched {} of {} patterns) after {:?}",
                        pattern,
                        results.len(),
                        patterns.len(),
                        timeout
                    )
                    .into());
                }

                // Wait before next check
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }

        Ok(results)
    }

    /// Get all output lines
    #[allow(dead_code)]
    pub async fn get_output(&self) -> Vec<String> {
        self.output_lines.lock().await.clone()
    }
}

/// Check if Ollama is available.
///
/// # Why this is not two seconds, and not a fresh client
///
/// It was both, and it made all 45 `tests/llm_live/` suites flaky against an
/// Ollama that was up and serving the whole time. Three costs land on this one
/// call, and this repository has already documented every one of them:
///
/// - **`reqwest::Client::builder().build()` is a blocking operation.** It loads
///   the platform root store, which on macOS reads the keychain through
///   Security.framework, synchronously and serialised across processes.
///   Building one per call paid it per call; `ollama_http_client` builds one for
///   the whole test binary.
/// - **`localhost` goes through the resolver.** `127.0.0.1` does not, once
///   `client_for_endpoint` is what constructs the client: it installs a resolver
///   override when — and only when — the host parses as an `IpAddr`. On macOS
///   `getaddrinfo` reaches mDNSResponder, one system-wide daemon, measured at
///   8.25 seconds with ~100 processes asking at once.
/// - **Ollama is often mid-answer.** A check that runs right after the previous
///   case's model call catches it swapping models, and swapping a model takes a
///   great deal longer than two seconds.
///
/// Measured: 3.85 seconds against a *healthy* Ollama, and a full timeout while it
/// was between models. So the bound is [`OLLAMA_PROBE_TIMEOUT`], which is long
/// enough to be an answer about availability rather than about load.
async fn check_ollama_available() -> bool {
    let base = ollama_base_url();
    if probe_ollama(&base).await {
        return true;
    }
    // Only when nothing was configured: an Ollama bound to `::1` rather than
    // `127.0.0.1` would otherwise read as absent purely because of the default
    // chosen above for the resolver's sake.
    if std::env::var("OLLAMA_BASE_URL").is_err() {
        return probe_ollama("http://localhost:11434").await;
    }
    false
}

async fn probe_ollama(base_url: &str) -> bool {
    let client = ollama_http_client();
    match tokio::time::timeout(
        OLLAMA_PROBE_TIMEOUT,
        client.get(format!("{}/api/tags", base_url)).send(),
    )
    .await
    {
        Ok(Ok(response)) => response.status().is_success(),
        _ => false,
    }
}

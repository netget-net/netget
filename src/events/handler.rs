//! Event handler - coordinates responses to events using LLM

use anyhow::Result;
use tokio::sync::mpsc;
use tracing::info;

use super::errors::ActionExecutionError;
use super::types::{AppEvent, UserCommand};
use crate::cli::server_startup;
use crate::llm::actions::get_all_tool_actions;
use crate::llm::OllamaClient;
use crate::llm::{execute_actions, CommonAction, Server};
use crate::logging::emit::Log;
use crate::state::app_state::{AppState, Mode};
use crate::ui::App;

/// Each line of `text`, indented eight spaces under its summary heading.
///
/// Plain text: `Log` sanitises every line, so an ANSI dim sequence here would be stripped
/// before it reached the file or the dashboard.
fn indented_lines(text: &str) -> impl Iterator<Item = String> + '_ {
    text.lines().map(|line| format!("        {line}"))
}

/// Log detailed open_server action summary to the status channel
fn log_open_server_summary(
    status_tx: &mpsc::UnboundedSender<String>,
    mac_address: &Option<String>,
    interface: &Option<String>,
    host: &Option<String>,
    port: Option<u16>,
    protocol: &str,
    send_first: bool,
    initial_memory: &Option<String>,
    instruction: &str,
    startup_params: &Option<serde_json::Value>,
    event_handlers: &Option<Vec<serde_json::Value>>,
    scheduled_tasks: &Option<Vec<crate::llm::actions::common::ServerTaskDefinition>>,
    feedback_instructions: &Option<String>,
) {
    let log = Log::to(status_tx);
    log.info("═══ open_server ═══");

    // Basic server configuration
    log.info(format!("  Protocol: {}", protocol));
    if let Some(p) = port {
        log.info(format!("  Port: {}", p));
    }
    if let Some(h) = host {
        log.info(format!("  Host: {}", h));
    }
    if let Some(i) = interface {
        log.info(format!("  Interface: {}", i));
    }
    if let Some(m) = mac_address {
        log.info(format!("  MAC Address: {}", m));
    }
    if send_first {
        log.info("  Send First: yes");
    }

    // Instruction (truncated if long)
    if !instruction.is_empty() {
        let truncated = crate::utils::truncate_for_log(instruction, 100);
        log.info(format!("  Instruction: {}", truncated));
    }

    // Initial memory (truncated if long)
    if let Some(mem) = initial_memory {
        if !mem.is_empty() {
            let truncated = crate::utils::truncate_for_log(mem, 100);
            log.info(format!("  Initial Memory: {}", truncated));
        }
    }

    // Startup params
    if let Some(params) = startup_params {
        if !params.is_null() {
            let shown = crate::utils::redact::redact_sensitive(params);
            let params_str =
                serde_json::to_string_pretty(&shown).unwrap_or_else(|_| shown.to_string());
            log.info("  Startup Params:");
            for line in indented_lines(&params_str) {
                log.info(line);
            }
        }
    }

    // Event handlers summary
    if let Some(handlers) = event_handlers {
        log.info(format!("  Event Handlers: {} configured", handlers.len()));
        for handler in handlers {
            let event_pattern = handler
                .get("event_pattern")
                .and_then(|v| v.as_str())
                .unwrap_or("*");
            let handler_type = handler
                .get("handler")
                .and_then(|h| h.get("type"))
                .and_then(|t| t.as_str())
                .unwrap_or("unknown");

            log.info(format!("    • {} → {}", event_pattern, handler_type));

            // For script handlers, show the script code (indented)
            if handler_type == "script" {
                if let Some(code) = handler
                    .get("handler")
                    .and_then(|h| h.get("code"))
                    .and_then(|c| c.as_str())
                {
                    let truncated = crate::utils::truncate_for_log(code, 200);
                    for line in indented_lines(&truncated) {
                        log.info(line);
                    }
                }
            }

            // For static handlers, show the actions (indented)
            if handler_type == "static" {
                if let Some(actions) = handler.get("handler").and_then(|h| h.get("actions")) {
                    let actions_str = serde_json::to_string_pretty(actions)
                        .unwrap_or_else(|_| actions.to_string());
                    let truncated = crate::utils::truncate_for_log(&actions_str, 300);
                    for line in indented_lines(&truncated) {
                        log.info(line);
                    }
                }
            }
        }
    }

    // Scheduled tasks summary
    if let Some(tasks) = scheduled_tasks {
        log.info(format!("  Scheduled Tasks: {} configured", tasks.len()));
        for task in tasks {
            let timing = if task.recurring {
                task.interval_secs
                    .map(|i| format!("every {}s", i))
                    .unwrap_or_else(|| "recurring".to_string())
            } else {
                task.delay_secs
                    .map(|d| format!("after {}s", d))
                    .unwrap_or_else(|| "one-shot".to_string())
            };
            log.info(format!("    • {} ({})", task.task_id, timing));
            // Task instruction (indented)
            let truncated = crate::utils::truncate_for_log(&task.instruction, 100);
            for line in indented_lines(&truncated) {
                log.info(line);
            }
        }
    }

    // Feedback instructions
    if let Some(fb) = feedback_instructions {
        let truncated = crate::utils::truncate_for_log(fb, 100);
        log.info(format!("  Feedback Instructions: {}", truncated));
    }

    log.info("══════════════════");
}

/// Log detailed open_client action summary to the status channel
fn log_open_client_summary(
    status_tx: &mpsc::UnboundedSender<String>,
    protocol: &str,
    remote_addr: &str,
    instruction: &str,
    startup_params: &Option<serde_json::Value>,
    initial_memory: &Option<String>,
    event_handlers: &Option<Vec<serde_json::Value>>,
    scheduled_tasks: &Option<Vec<crate::llm::actions::common::ServerTaskDefinition>>,
    feedback_instructions: &Option<String>,
) {
    let log = Log::to(status_tx);
    log.info("═══ open_client ═══");

    // Basic client configuration
    log.info(format!("  Protocol: {}", protocol));
    log.info(format!("  Remote: {}", remote_addr));

    // Instruction (truncated if long)
    if !instruction.is_empty() {
        let truncated = crate::utils::truncate_for_log(instruction, 100);
        log.info(format!("  Instruction: {}", truncated));
    }

    // Initial memory (truncated if long)
    if let Some(mem) = initial_memory {
        if !mem.is_empty() {
            let truncated = crate::utils::truncate_for_log(mem, 100);
            log.info(format!("  Initial Memory: {}", truncated));
        }
    }

    // Startup params
    if let Some(params) = startup_params {
        if !params.is_null() {
            let shown = crate::utils::redact::redact_sensitive(params);
            let params_str =
                serde_json::to_string_pretty(&shown).unwrap_or_else(|_| shown.to_string());
            log.info("  Startup Params:");
            for line in indented_lines(&params_str) {
                log.info(line);
            }
        }
    }

    // Event handlers summary (same logic as server)
    if let Some(handlers) = event_handlers {
        log.info(format!("  Event Handlers: {} configured", handlers.len()));
        for handler in handlers {
            let event_pattern = handler
                .get("event_pattern")
                .and_then(|v| v.as_str())
                .unwrap_or("*");
            let handler_type = handler
                .get("handler")
                .and_then(|h| h.get("type"))
                .and_then(|t| t.as_str())
                .unwrap_or("unknown");

            log.info(format!("    • {} → {}", event_pattern, handler_type));

            if handler_type == "script" {
                if let Some(code) = handler
                    .get("handler")
                    .and_then(|h| h.get("code"))
                    .and_then(|c| c.as_str())
                {
                    let truncated = crate::utils::truncate_for_log(code, 200);
                    for line in indented_lines(&truncated) {
                        log.info(line);
                    }
                }
            }

            if handler_type == "static" {
                if let Some(actions) = handler.get("handler").and_then(|h| h.get("actions")) {
                    let actions_str = serde_json::to_string_pretty(actions)
                        .unwrap_or_else(|_| actions.to_string());
                    let truncated = crate::utils::truncate_for_log(&actions_str, 300);
                    for line in indented_lines(&truncated) {
                        log.info(line);
                    }
                }
            }
        }
    }

    // Scheduled tasks summary
    if let Some(tasks) = scheduled_tasks {
        log.info(format!("  Scheduled Tasks: {} configured", tasks.len()));
        for task in tasks {
            let timing = if task.recurring {
                task.interval_secs
                    .map(|i| format!("every {}s", i))
                    .unwrap_or_else(|| "recurring".to_string())
            } else {
                task.delay_secs
                    .map(|d| format!("after {}s", d))
                    .unwrap_or_else(|| "one-shot".to_string())
            };
            log.info(format!("    • {} ({})", task.task_id, timing));
            let truncated = crate::utils::truncate_for_log(&task.instruction, 100);
            for line in indented_lines(&truncated) {
                log.info(line);
            }
        }
    }

    // Feedback instructions
    if let Some(fb) = feedback_instructions {
        let truncated = crate::utils::truncate_for_log(fb, 100);
        log.info(format!("  Feedback Instructions: {}", truncated));
    }

    log.info("══════════════════");
}

/// Event handler that coordinates all event processing
#[derive(Clone)]
pub struct EventHandler {
    /// Application state
    state: AppState,
    /// Ollama client
    llm: OllamaClient,
}

impl EventHandler {
    /// Create a new event handler
    pub fn new(state: AppState, llm: OllamaClient) -> Self {
        Self { state, llm }
    }

    /// List available models from Ollama
    pub async fn list_models(&self) -> Result<Vec<String>> {
        self.llm.list_models().await
    }

    /// Get a clone of the Ollama client
    pub fn get_llm_client(&self) -> OllamaClient {
        self.llm.clone()
    }

    /// Replace the LLM client (used by /backend command to switch backends at runtime)
    pub fn set_llm_client(&mut self, client: OllamaClient) {
        self.llm = client;
    }

    /// Handle an application event
    /// Returns Ok(true) if the application should quit
    pub async fn handle_event(&mut self, event: AppEvent, ui: &mut App) -> Result<bool> {
        match event {
            AppEvent::UserCommand(cmd) => self.handle_user_command(cmd, ui).await,
            AppEvent::Tick => {
                // Periodic updates can go here
                Ok(false)
            }
            AppEvent::Shutdown => {
                info!("Shutdown event received");
                Ok(true)
            }
        }
    }

    /// Handle user commands
    /// Returns Ok(true) if the application should quit
    async fn handle_user_command(&mut self, command: UserCommand, ui: &mut App) -> Result<bool> {
        match command {
            UserCommand::Status => {
                self.handle_status(ui).await?;
                Ok(false)
            }
            UserCommand::ShowModel => {
                self.handle_show_model(ui).await?;
                Ok(false)
            }
            UserCommand::ChangeModel { model } => {
                self.handle_change_model(model, ui).await?;
                Ok(false)
            }
            UserCommand::ShowBackend => {
                self.handle_show_backend(ui).await?;
                Ok(false)
            }
            UserCommand::SetBackend { args } => {
                self.handle_set_backend(args, ui).await?;
                Ok(false)
            }
            UserCommand::ShowLogLevel => {
                ui.add_llm_message(format!("Current log level: {}", ui.log_level.as_str()));
                Ok(false)
            }
            UserCommand::ChangeLogLevel { level } => {
                use crate::ui::app::LogLevel;
                if let Some(log_level) = LogLevel::parse(&level) {
                    ui.set_log_level(log_level);
                } else {
                    ui.add_llm_message(format!(
                        "Invalid log level: {level}. Use: error, warn, info, debug, or trace"
                    ));
                }
                Ok(false)
            }
            UserCommand::TestOutput { count } => {
                // Generate test output lines (used for terminal overflow testing)
                for i in 0..count {
                    ui.add_llm_message(format!("Test line {} of {}", i + 1, count));
                }
                Ok(false)
            }
            UserCommand::TestAsk => {
                // Test web search approval prompt by triggering a search to DuckDuckGo
                use crate::llm::actions::tools::{execute_tool, ToolAction};

                ui.add_llm_message(
                    "[INFO] Testing web search approval with DuckDuckGo...".to_string(),
                );

                // Get web search mode and approval channel
                let web_search_mode = self.state.get_web_search_mode().await;
                let approval_tx = self.state.get_web_approval_channel().await;

                // Create a web search action for DuckDuckGo with a long path to test truncation
                let action = ToolAction::WebSearch {
                    query: "https://duckduckgo.com/?q=test+search+query+with+very+long+parameters&ia=web&category=general&filters=none".to_string(),
                };

                // Execute the tool (this will trigger approval prompt if in ASK mode)
                let result = execute_tool(
                    &action,
                    approval_tx.as_ref(),
                    web_search_mode,
                    Some(&self.state),
                )
                .await;

                // Display the result
                if result.success {
                    ui.add_llm_message("[INFO] Web search completed successfully".to_string());
                    ui.add_llm_message(format!("[DEBUG] Result: {}", result.result));
                } else {
                    ui.add_llm_message(format!("[ERROR] Web search failed: {}", result.result));
                }

                Ok(false)
            }
            UserCommand::SetFooterStatus { message } => {
                // This command is only supported in rolling TUI mode
                if message.is_some() {
                    ui.add_llm_message(
                        "Footer status command is only supported in rolling TUI mode".to_string(),
                    );
                }
                Ok(false)
            }
            UserCommand::StopAll => {
                self.handle_stop_all(ui).await?;
                Ok(false)
            }
            UserCommand::StopById { id } => {
                self.handle_stop_by_id(id, ui).await?;
                Ok(false)
            }
            UserCommand::Save { name, id } => {
                self.handle_save(name, id, ui).await?;
                Ok(false)
            }
            UserCommand::Load { name } => {
                self.handle_load(name, ui).await?;
                Ok(false)
            }
            #[cfg(feature = "sqlite")]
            UserCommand::Sqlite { db_id, query } => {
                self.handle_sqlite(db_id, query, ui).await?;
                Ok(false)
            }
            UserCommand::Quit => {
                self.handle_quit(ui).await?;
                Ok(true) // Signal to quit
            }
            UserCommand::UnknownSlashCommand { command } => {
                ui.add_llm_message(format!("Unknown command: {command}"));
                ui.add_llm_message(
                    "Available commands: /status, /model [name], /log [level], /docs [protocol], /quit".to_string(),
                );
                Ok(false)
            }
            UserCommand::Interpret { input: _ } => {
                ui.add_llm_message(
                    "Internal error: Interpret command should use async path".to_string(),
                );
                Ok(false)
            }
            UserCommand::ShowWebSearch => {
                // This command is only supported in rolling TUI mode
                ui.add_llm_message(
                    "Web search command is only supported in rolling TUI mode".to_string(),
                );
                Ok(false)
            }
            UserCommand::SetWebSearch { mode: _ } => {
                // This command is only supported in rolling TUI mode
                ui.add_llm_message(
                    "Web search command is only supported in rolling TUI mode".to_string(),
                );
                Ok(false)
            }
            UserCommand::ShowEventHandler => {
                // This command is only supported in rolling TUI mode
                ui.add_llm_message(
                    "Event handler command is only supported in rolling TUI mode".to_string(),
                );
                Ok(false)
            }
            UserCommand::SetEventHandler { mode: _ } => {
                // This command is only supported in rolling TUI mode
                ui.add_llm_message(
                    "Event handler command is only supported in rolling TUI mode".to_string(),
                );
                Ok(false)
            }
            UserCommand::ShowDocs { protocol } => {
                self.handle_show_docs(protocol, ui).await?;
                Ok(false)
            }
            UserCommand::ShowEnvironment => {
                self.handle_show_environment(ui).await?;
                Ok(false)
            }
            UserCommand::ShowUsage => {
                // This command is only supported in rolling TUI mode
                ui.add_llm_message(
                    "Usage command is only supported in rolling TUI mode".to_string(),
                );
                Ok(false)
            }
            UserCommand::ShowStability => {
                let min = self.state.get_min_stability().await;
                for line in crate::protocol::stability_report(min) {
                    ui.add_llm_message(line);
                }
                Ok(false)
            }
            UserCommand::ListSimple => {
                // This command is only supported in rolling TUI mode
                ui.add_llm_message(
                    "Simple protocol command is only supported in rolling TUI mode".to_string(),
                );
                Ok(false)
            }
            UserCommand::StartSimple { protocol: _ } => {
                // This command is only supported in rolling TUI mode
                ui.add_llm_message(
                    "Simple protocol command is only supported in rolling TUI mode".to_string(),
                );
                Ok(false)
            }
            UserCommand::Manage | UserCommand::Update { .. } => {
                // These commands are only supported in rolling TUI mode
                ui.add_llm_message(
                    "The /manage and /update commands are only supported in rolling TUI mode"
                        .to_string(),
                );
                Ok(false)
            }
        }
    }

    /// Handle interpret command using NEW action-based system with multi-turn tool support
    /// This method can be spawned in a task without blocking the UI
    pub async fn handle_interpret_with_actions(
        &mut self,
        input: String,
        status_tx: mpsc::UnboundedSender<String>,
        protocol: Option<Box<dyn Server + Send>>,
    ) -> Result<()> {
        use crate::llm::{ConversationHandler, PromptBuilder};

        // Get protocol async actions if available
        let protocol_async_actions = if let Some(ref proto) = protocol {
            proto.get_async_actions(&self.state)
        } else {
            Vec::new()
        };

        // Get model, ensuring one is selected
        let current_model = self.state.get_ollama_model().await;
        let model = match crate::llm::model_selection::ensure_state_model(&self.state).await {
            Ok(m) => m,
            Err(e) => {
                return Err(anyhow::anyhow!("Failed to ensure model is selected: {}", e));
            }
        };

        // If model was auto-selected (wasn't set before), notify via status_tx
        if current_model.is_none() {
            let _ = status_tx.send(format!(
                "⚠  Auto-selected model: {} (no model was configured)",
                model
            ));
        }

        // Create LLM client with status channel for trace logs
        let llm_with_status = self.llm.clone().with_status_tx(status_tx.clone());

        // Get web search mode and approval channel
        let web_search_mode = self.state.get_web_search_mode().await;
        let approval_tx = self.state.get_web_approval_channel().await;

        // Get conversation history from persistent state
        let conversation_history = self.state.get_user_conversation_history().await;

        // Build system prompt (without user input - that's added as a message)
        let system_prompt = PromptBuilder::build_user_input_system_prompt(
            &self.state,
            protocol_async_actions.clone(),
            conversation_history,
        )
        .await;

        // Get available actions for retry correction messages
        let selected_mode = self.state.get_selected_scripting_mode().await;
        let scripting_env = self.state.get_scripting_env().await;
        let mut available_actions =
            crate::llm::actions::common::get_operator_common_actions(selected_mode, &scripting_env);
        available_actions.extend(get_all_tool_actions(web_search_mode));
        available_actions.extend(protocol_async_actions);
        crate::llm::actions::common::restrict_protocol_lists(
            &mut available_actions,
            self.state.get_include_disabled_protocols().await,
            self.state.get_min_stability().await,
        );

        // Narrow to what the prompt actually advertises before this list is used as the native
        // tool schema and as the retry-correction catalogue. The prompt builder applies
        // filter_actions_by_scripting_mode to what it renders; handing the unfiltered list to
        // with_native_tools offered the model script parameters the prose told it do not exist,
        // and validated its reply against a superset of what it was shown.
        let available_actions =
            PromptBuilder::advertised_user_input_actions(&self.state, available_actions).await;

        // Get or create persistent conversation state
        let conversation_state = self.state.get_or_create_user_conversation_state().await;

        // Get rate limiter for user requests
        let rate_limiter = self.state.get_rate_limiter().await;

        let mut conversation = ConversationHandler::new(
            system_prompt,
            std::sync::Arc::new(llm_with_status),
            model,
            rate_limiter,
            crate::llm::RequestSource::User, // User input always waits for rate limits
        )
        .with_native_tools(&available_actions)
        .with_status_tx(status_tx.clone())
        .with_tracking(
            self.state.clone(),
            crate::state::app_state::ConversationSource::User,
            input.clone(),
        )
        .with_conversation_state(conversation_state);

        // Register conversation immediately so it shows in UI
        self.state
            .register_conversation(
                conversation.conversation_id().to_string(),
                crate::state::app_state::ConversationSource::User,
                input.clone(),
            )
            .await;

        // Mark as registered to prevent duplicate registration in generate_with_tools_and_retry
        conversation.mark_registered();

        // Add user input as a separate user message
        conversation.add_user_message(input);

        // Retry loop for execution-time errors (e.g., port conflicts)
        const MAX_EXECUTION_RETRIES: usize = 1;
        let mut execution_attempts = 0;

        loop {
            // Generate actions with tool calling and retry
            let actions = conversation
                .generate_with_tools_and_retry(
                    approval_tx.clone(),
                    web_search_mode,
                    available_actions.clone(),
                )
                .await;

            match actions {
                Ok(action_values) => {
                    let mut should_retry = false;
                    let mut retry_error: Option<crate::events::ActionExecutionError> = None;

                    // Handle server management actions FIRST (they need to be executed before other actions)
                    let mut state_changed = false;
                    for action_value in &action_values {
                        if let Ok(common_action) = CommonAction::from_json(action_value) {
                            // Check if this action will modify state (open_server, close_server, open_client, close_client, etc.)
                            let modifies_state = matches!(
                                common_action,
                                CommonAction::OpenServer { .. }
                                    | CommonAction::CloseServer { .. }
                                    | CommonAction::CloseAllServers
                                    | CommonAction::OpenClient { .. }
                                    | CommonAction::CloseClient { .. }
                                    | CommonAction::CloseAllClients
                                    | CommonAction::CloseConnectionById { .. }
                                    | CommonAction::UpdateServer { .. }
                                    | CommonAction::UpdateClient { .. }
                            );

                            match self
                                .execute_server_management_action(common_action, &status_tx)
                                .await
                            {
                                Ok(_) => {
                                    // Action executed successfully
                                    if modifies_state {
                                        state_changed = true;
                                    }
                                }
                                Err(e)
                                    if e.is_retryable()
                                        && execution_attempts < MAX_EXECUTION_RETRIES =>
                                {
                                    // Retryable error (e.g., port conflict) - prepare to retry
                                    should_retry = true;
                                    retry_error = Some(e);
                                    break; // Stop processing actions, we'll retry
                                }
                                Err(e) => {
                                    // Non-retryable error or max retries exceeded
                                    Log::to(&status_tx)
                                        .error(format!("Error executing action: {e}"));
                                }
                            }
                        }
                    }

                    // Update conversation state if server state changed
                    if state_changed && !should_retry {
                        conversation.update_current_state(&self.state, None).await;
                        // On the status channel too: the e2e harness reads this line from
                        // stdout as the sign that startup finished (tests/helpers/netget.rs).
                        Log::to(&status_tx).debug_to(
                            crate::logging::emit::Sink::Both,
                            "Updated conversation state after server changes",
                        );
                    }

                    // If we should retry, add error to conversation and retry
                    if should_retry {
                        if let Some(error) = retry_error {
                            execution_attempts += 1;
                            Log::to(&status_tx).info(format!(
                                "Execution error (attempt {}/{}), retrying with LLM feedback...",
                                execution_attempts,
                                MAX_EXECUTION_RETRIES + 1
                            ));

                            // Add error correction to conversation
                            let correction = error.build_correction_message();
                            conversation.add_user_message(correction);

                            // Continue loop to retry
                            continue;
                        }
                    }

                    // Then everything the loop above did not run: actions that are not common
                    // actions, and the two common actions it leaves to the executor. The loop
                    // has already run every other common action, and running one again would
                    // land each append_memory twice and print each notify_operator twice.
                    let protocol_ref: Option<&dyn Server> =
                        protocol.as_ref().map(|p| p.as_ref() as &dyn Server);
                    let remaining: Vec<serde_json::Value> = action_values
                        .iter()
                        .filter(|action| {
                            matches!(
                                CommonAction::from_json(action),
                                Err(_)
                                    | Ok(CommonAction::AppendToLog { .. })
                                    | Ok(CommonAction::ProvideFeedback { .. })
                            )
                        })
                        .cloned()
                        .collect();

                    // User input context - no specific server/client (global actions)
                    match execute_actions(remaining, &self.state, protocol_ref, None, None).await {
                        Ok(result) => {
                            // Display messages
                            for msg in result.messages {
                                let _ = status_tx.send(msg);
                            }
                        }
                        Err(e) => {
                            Log::to(&status_tx).error(format!("Failed to execute actions: {e}"));
                        }
                    }

                    // Success - break out of retry loop
                    break;
                }
                Err(e) => {
                    Log::to(&status_tx).error(format!("LLM error: {e}"));
                    // End conversation tracking since generate_with_tools_and_retry didn't complete
                    conversation.end_tracking().await;
                    break; // LLM errors don't retry at this level
                }
            }
        }

        Ok(())
    }

    /// Execute server management actions (open_server, close_server, etc.)
    ///
    /// Public so `tests/` can drive the real `open_server` / `open_client` executor —
    /// including `log_open_server_summary`, which used to panic on a multi-byte
    /// instruction — rather than re-implementing it. See the test-location policy in
    /// `CLAUDE.md`: tests reach internals through `netget::` public APIs.
    pub async fn execute_server_management_action(
        &mut self,
        action: CommonAction,
        status_tx: &mpsc::UnboundedSender<String>,
    ) -> Result<(), crate::events::ActionExecutionError> {
        match action {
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
                // Log detailed summary of the open_server action
                log_open_server_summary(
                    status_tx,
                    &mac_address,
                    &interface,
                    &host,
                    port,
                    &protocol,
                    send_first,
                    &initial_memory,
                    &instruction,
                    &startup_params,
                    &event_handlers,
                    &scheduled_tasks,
                    &feedback_instructions,
                );

                // Save copies for error handling before values are moved
                let mac_address_clone = mac_address.clone();
                let interface_clone = interface.clone();
                let host_clone = host.clone();
                let initial_memory_clone = initial_memory.clone();
                let instruction_clone = instruction.clone();
                let startup_params_clone = startup_params.clone();
                let event_handlers_clone = event_handlers.clone();
                let scheduled_tasks_clone = scheduled_tasks.clone();
                let feedback_instructions_clone = feedback_instructions.clone();

                // Use start_server_from_action which properly handles flexible binding
                // (including interface, mac_address, host for migrated protocols)
                match server_startup::start_server_from_action(
                    &self.state,
                    mac_address,
                    interface,
                    host,
                    port,
                    &protocol,
                    send_first,
                    initial_memory,
                    instruction,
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
                        // Server started successfully
                        Log::to(status_tx).info(format!(
                            "Server #{} started successfully",
                            server_id.as_u32()
                        ));
                    }
                    Err(e) => {
                        // Check error type and provide appropriate retryable error
                        let error_msg = e.to_string();

                        // Check if it's a port binding error (retryable)
                        let is_port_conflict = error_msg.contains("Address already in use")
                            || error_msg.contains("port conflict")
                            || error_msg.contains("bind");

                        // Check if it's a validation error about missing or invalid parameters (retryable)
                        let is_validation_error = error_msg
                            .contains("Invalid event handler configuration")
                            || error_msg.contains("Missing 'instruction' field")
                            || error_msg.contains("instruction is required");

                        if is_port_conflict && port.is_some() {
                            // Port conflict - create retryable error
                            return Err(ActionExecutionError::PortConflict {
                                port: port.unwrap(),
                                protocol: protocol.to_string(),
                                underlying_error: error_msg,
                            });
                        } else if is_validation_error {
                            // Build the original action JSON for reference
                            let original_action = serde_json::json!({
                                "type": "open_server",
                                "mac_address": mac_address_clone,
                                "interface": interface_clone,
                                "host": host_clone,
                                "port": port,
                                "protocol": protocol,
                                "send_first": send_first,
                                "initial_memory": initial_memory_clone,
                                "instruction": instruction_clone,
                                "startup_params": startup_params_clone,
                                "event_handlers": event_handlers_clone,
                                "scheduled_tasks": scheduled_tasks_clone,
                                "feedback_instructions": feedback_instructions_clone,
                            });

                            let parameter_name = event_handler_parameter_name(&error_msg);

                            return Err(ActionExecutionError::InvalidActionParameters {
                                action_type: "open_server".to_string(),
                                parameter_name: parameter_name.to_string(),
                                error_message: error_msg.clone(),
                                original_action,
                            });
                        } else {
                            // Fatal error - propagate as fatal
                            Log::to(status_tx)
                                .error(format!("Failed to start server: {}", error_msg));
                            return Err(ActionExecutionError::Fatal(e));
                        }
                    }
                }

                // NOTE: scheduled_tasks and event_handlers are now handled by start_server_from_action
            }
            CommonAction::CloseServer { server_id } => {
                use crate::state::server::ServerStatus;

                // Close specific server
                let sid = crate::state::ServerId::new(server_id);

                // Mark server as Stopped instead of removing it (reaper will clean up after 30s)
                self.state
                    .update_server_status(sid, ServerStatus::Stopped)
                    .await;
                let _ = status_tx.send(format!("[SERVER] Stopped server #{}", sid.as_u32()));

                // Clean up tasks associated with this server
                self.state.cleanup_server_tasks(sid).await;
                let _ = status_tx.send(format!(
                    "[TASK] Cleaned up tasks for server #{}",
                    sid.as_u32()
                ));

                // Shut down any resident script processes for this server
                crate::scripting::ResidentScriptManager::shutdown_server(sid.as_u32()).await;

                // Check if all servers are stopped/error
                let all_stopped =
                    self.state.get_all_servers().await.iter().all(|s| {
                        matches!(s.status, ServerStatus::Stopped | ServerStatus::Error(_))
                    });

                if all_stopped {
                    self.state.set_mode(Mode::Idle).await;
                }

                let _ = status_tx.send("__UPDATE_UI__".to_string());
            }
            CommonAction::CloseAllServers => {
                use crate::state::server::ServerStatus;

                // Close all servers
                let server_ids = self.state.get_all_server_ids().await;

                for server_id in server_ids {
                    // Mark server as Stopped instead of removing it (reaper will clean up after 30s)
                    self.state
                        .update_server_status(server_id, ServerStatus::Stopped)
                        .await;
                    let _ =
                        status_tx.send(format!("[SERVER] Stopped server #{}", server_id.as_u32()));

                    // Clean up tasks associated with this server
                    self.state.cleanup_server_tasks(server_id).await;
                    let _ = status_tx.send(format!(
                        "[TASK] Cleaned up tasks for server #{}",
                        server_id.as_u32()
                    ));

                    // Shut down any resident script processes for this server
                    crate::scripting::ResidentScriptManager::shutdown_server(server_id.as_u32())
                        .await;
                }

                // Set mode to Idle
                self.state.set_mode(Mode::Idle).await;

                let _ = status_tx.send("__UPDATE_UI__".to_string());
            }
            CommonAction::UpdateInstruction { instruction } => {
                // No instance is in context here, so this can only mean the first server. The
                // operator prompt does not offer update_instruction for that reason (see
                // common::NOT_OFFERED_TO_OPERATOR); update_server names its target. This arm
                // remains for the scheduled-task path, which still offers it.
                if let Some(server_id) = self.state.get_first_server_id().await {
                    self.state
                        .set_instruction(server_id, instruction.clone())
                        .await;
                    Log::to(status_tx).info(format!(
                        "Server #{} instruction: {}",
                        server_id.as_u32(),
                        instruction
                    ));
                } else {
                    Log::to(status_tx).warn("No server to update instruction for");
                }
            }
            CommonAction::ChangeModel { model } => {
                self.state.set_ollama_model(Some(model.clone())).await;
                let _ = status_tx.send(format!("Changed model to: {model}"));

                // Signal main loop to update UI
                let _ = status_tx.send("__UPDATE_UI__".to_string());
            }
            // Memory actions need server_id context
            CommonAction::SetMemory { value } => {
                if let Some(server_id) = self.state.get_first_server_id().await {
                    let bounded = crate::llm::actions::executor::bound_server_memory(value);
                    self.state.set_memory(server_id, bounded).await;
                }
            }
            CommonAction::AppendMemory { value } => {
                if let Some(server_id) = self.state.get_first_server_id().await {
                    let current = self.state.get_memory(server_id).await.unwrap_or_default();
                    let combined =
                        crate::llm::actions::common::append_memory_lines(&current, &value);
                    let bounded = crate::llm::actions::executor::bound_server_memory(combined);
                    self.state.set_memory(server_id, bounded).await;
                }
            }
            CommonAction::SetConnectionMemory { .. }
            | CommonAction::AppendConnectionMemory { .. } => {
                // Not offered here: an operator command arrives on no connection, and the
                // only other place to write the note is a server's shared memory.
                Log::to(status_tx).error(
                    "connection memory can only be written while answering a network \
                     event on a connection; use update_server's memory for a server's shared \
                     memory",
                );
            }
            CommonAction::AppendToLog { .. } => {
                // AppendToLog is handled by the action executor, not here
                // This match arm exists to satisfy exhaustiveness checking
            }
            CommonAction::ScheduleTask {
                task_id,
                recurring,
                delay_secs,
                interval_secs,
                max_executions,
                server_id,
                connection_id,
                client_id,
                instruction,
                context,
                script_runtime,
                script_language,
                script_path,
                script_inline,
                script_handles,
            } => {
                use crate::state::task::{ScheduledTask, TaskScope};

                // A scheduled task always calls the model with its instruction; it runs no
                // script. Refuse script fields by name rather than scheduling a task that
                // silently does something other than what was asked.
                let script_fields: Vec<&str> = [
                    ("script_runtime", script_runtime.is_some()),
                    ("script_language", script_language.is_some()),
                    ("script_path", script_path.is_some()),
                    ("script_inline", script_inline.is_some()),
                    ("script_handles", script_handles.is_some()),
                ]
                .into_iter()
                .filter_map(|(name, present)| present.then_some(name))
                .collect();
                if !script_fields.is_empty() {
                    Log::to(status_tx).error(format!(
                        "schedule_task '{}' not scheduled: a scheduled task runs no \
                         script, it calls the model with its instruction ({} not supported)",
                        task_id,
                        script_fields.join(", ")
                    ));
                    return Ok(());
                }

                // Determine scope: Connection > Server > Client > Global
                let scope = if let Some(conn_id_str) = connection_id {
                    // Connection scope requires server_id
                    if let Some(sid) = server_id {
                        let server_id_obj = crate::state::ServerId::new(sid);
                        match crate::server::connection::ConnectionId::from_string(&conn_id_str) {
                            Some(cid) => {
                                // Validate connection exists on server
                                if let Some(server) = self.state.get_server(server_id_obj).await {
                                    if server.connections.contains_key(&cid) {
                                        TaskScope::Connection(server_id_obj, cid)
                                    } else {
                                        Log::to(status_tx).error(format!(
                                            "Connection {} not found on server #{}",
                                            conn_id_str, sid
                                        ));
                                        return Ok(());
                                    }
                                } else {
                                    Log::to(status_tx).error(format!(
                                        "Server #{} not found for connection-scoped task",
                                        sid
                                    ));
                                    return Ok(());
                                }
                            }
                            None => {
                                Log::to(status_tx).error(format!(
                                    "Invalid connection_id format: {}. Expected 'conn-123' or '123'",
                                    conn_id_str
                                ));
                                return Ok(());
                            }
                        }
                    } else {
                        Log::to(status_tx)
                            .error("connection_id requires server_id to be specified");
                        return Ok(());
                    }
                } else if let Some(sid) = server_id {
                    TaskScope::Server(crate::state::ServerId::new(sid))
                } else if let Some(cid) = client_id {
                    let client_id_obj = crate::state::ClientId::new(cid);
                    // Validate client exists
                    if self.state.get_client(client_id_obj).await.is_none() {
                        Log::to(status_tx)
                            .error(format!("Client #{} not found for client-scoped task", cid));
                        return Ok(());
                    }
                    TaskScope::Client(client_id_obj)
                } else {
                    TaskScope::Global
                };

                // Determine delay: for one-shot use delay_secs, for recurring use delay_secs or interval_secs
                let delay = if recurring {
                    delay_secs.or(interval_secs).unwrap_or(0)
                } else {
                    delay_secs.unwrap_or(0)
                };

                let mut task = if recurring {
                    let interval = interval_secs.unwrap_or(delay);
                    ScheduledTask::new_recurring(
                        crate::state::TaskId::new(0), // Temporary, will be assigned by add_task
                        task_id.clone(),
                        scope,
                        interval,
                        max_executions,
                        instruction,
                        context,
                    )
                } else {
                    ScheduledTask::new_one_shot(
                        crate::state::TaskId::new(0), // Temporary, will be assigned by add_task
                        task_id.clone(),
                        scope,
                        delay,
                        instruction,
                        context,
                    )
                }?;

                task.next_execution = crate::state::task::checked_task_deadline(delay)?;

                let task_id_num = self.state.add_task(task).await;

                if recurring {
                    let interval = interval_secs.unwrap_or(delay);
                    let max_info = if let Some(max) = max_executions {
                        format!(" (max {} executions)", max)
                    } else {
                        String::new()
                    };
                    let _ = status_tx.send(format!(
                        "[TASK] Scheduled recurring task '{}' (ID: {}) to execute every {}s{}",
                        task_id, task_id_num, interval, max_info
                    ));
                } else {
                    let _ = status_tx.send(format!(
                        "[TASK] Scheduled one-shot task '{}' (ID: {}) to execute in {}s",
                        task_id, task_id_num, delay
                    ));
                }
            }
            CommonAction::CancelTask { task_id } => {
                if let Some(task) = self.state.get_task(&task_id).await {
                    self.state.remove_task(task.id).await;
                    let _ = status_tx.send(format!("[TASK] Cancelled task '{}'", task_id));
                } else {
                    Log::to(status_tx).warn(format!("Task '{}' not found", task_id));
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
                let prepared_tasks = crate::state::task::prepare_tasks(
                    scheduled_tasks.as_deref(),
                    crate::state::task::TaskScope::Global,
                )?;

                // Log detailed summary of the open_client action
                log_open_client_summary(
                    status_tx,
                    &protocol,
                    &remote_addr,
                    &instruction,
                    &startup_params,
                    &initial_memory,
                    &event_handlers,
                    &scheduled_tasks,
                    &feedback_instructions,
                );

                use crate::state::client::{ClientInstance, ClientStatus};

                // Save copies for error handling before values are moved
                let event_handlers_clone = event_handlers.clone();
                let feedback_instructions_clone = feedback_instructions.clone();
                let initial_memory_clone = initial_memory.clone();

                // Parse the event-handler configuration *before* the client is registered.
                //
                // Parsing rejects unknown action names, unknown handler types and malformed
                // `{{event.…}}` references — all of them things the model gets wrong — so this
                // is a routinely reachable failure, not a theoretical one. It used to run
                // after `add_client`, which meant every rejection left an orphan client row
                // behind in `Connecting`, exactly the way undeclared startup parameters used
                // to leave an orphan server. Validate first, register nothing on failure.
                let parsed_event_handlers = match event_handlers {
                    Some(handlers_json) => match Self::parse_event_handlers_for(
                        handlers_json,
                        HandlerOwner::Client(&protocol),
                    ) {
                        Ok(config) => Some(config),
                        Err(e) => {
                            // Build the original action JSON for reference
                            let original_action = serde_json::json!({
                                "type": "open_client",
                                "protocol": protocol,
                                "remote_addr": remote_addr,
                                "instruction": instruction,
                                "startup_params": startup_params,
                                "initial_memory": initial_memory_clone,
                                "event_handlers": event_handlers_clone,
                                "scheduled_tasks": scheduled_tasks,
                                "feedback_instructions": feedback_instructions_clone,
                            });

                            let error_msg = e.to_string();

                            // Return error instead of just warning - invalid config should fail
                            Log::to(status_tx).error(format!(
                                "Invalid event handler configuration: {}",
                                error_msg
                            ));
                            return Err(ActionExecutionError::InvalidActionParameters {
                                action_type: "open_client".to_string(),
                                parameter_name: event_handler_parameter_name(&error_msg)
                                    .to_string(),
                                error_message: error_msg,
                                original_action,
                            });
                        }
                    },
                    None => None,
                };

                // Create client instance with temporary ID (add_client will assign real ID)
                let mut client = ClientInstance::new(
                    crate::state::ClientId::new(0),
                    remote_addr.clone(),
                    protocol.clone(),
                    instruction.clone(),
                );

                // Set optional fields
                if let Some(mem) = initial_memory {
                    client.memory = mem;
                }
                client.startup_params = startup_params.clone();
                client.feedback_instructions = feedback_instructions;
                if let Some(protocol_impl) = crate::protocol::CLIENT_REGISTRY.get(&protocol) {
                    let overrides = crate::protocol::metadata::ConversationOverrides {
                        history,
                        batching,
                        restart_check,
                    };
                    let (history_entries, batching) = overrides
                        .resolve(&protocol_impl.metadata(), &protocol)
                        .map_err(|e| ActionExecutionError::InvalidActionParameters {
                            action_type: "open_client".to_string(),
                            parameter_name: if history
                                .is_some_and(|h| h > crate::protocol::metadata::MAX_HISTORY_ENTRIES)
                            {
                                "history".to_string()
                            } else {
                                "batching".to_string()
                            },
                            error_message: e.to_string(),
                            original_action: serde_json::json!({
                                "type": "open_client",
                                "protocol": protocol,
                                "remote_addr": remote_addr,
                                "history": history,
                                "batching": batching,
                            }),
                        })?;
                    client.history_entries = history_entries;
                    client.batching = batching;
                }
                client.restart_check = restart_check.unwrap_or(true);

                // Add client to state (this allocates the real client ID)
                let client_id = self.state.add_client(client).await;

                // Apply the configuration parsed above. Parsing already happened, before
                // `add_client`, so a rejected configuration cannot leave an orphan client.
                if let Some(config) = parsed_event_handlers {
                    self.state
                        .set_client_event_handler_config(client_id, Some(config))
                        .await;
                    Log::to(status_tx).info("Event handler configuration applied to client");
                }

                let _ = status_tx.send(format!(
                    "[CLIENT] Opening {} client #{} to {}...",
                    protocol,
                    client_id.as_u32(),
                    remote_addr
                ));

                // Capture starts before the client connects, so its handshake is in the file.
                if let Err(e) = self
                    .state
                    .capture
                    .begin(
                        crate::capture::CaptureOwner::Client(client_id),
                        &protocol,
                        &crate::capture::CaptureRequest::action(capture),
                    )
                    .await
                {
                    self.state.remove_client(client_id).await;
                    Log::to(status_tx).error(&e);
                    return Err(ActionExecutionError::Fatal(e));
                }

                // Start the client connection
                let llm_client = self.llm.clone();
                let status_tx_clone = status_tx.clone();
                match crate::cli::client_startup::start_client_by_id(
                    &self.state,
                    client_id,
                    &llm_client,
                    &status_tx_clone,
                )
                .await
                {
                    Ok(_) => {
                        // Client started successfully
                        let _ = status_tx.send(format!(
                            "[CLIENT] {} client #{} connected",
                            protocol,
                            client_id.as_u32()
                        ));

                        for mut task in prepared_tasks {
                            task.scope = crate::state::task::TaskScope::Client(client_id);
                            let task_name = task.name.clone();
                            let task_id_num = self.state.add_task(task).await;
                            let _ = status_tx.send(format!(
                                "[TASK] Created task '{}' (ID: {}) for client #{}",
                                task_name,
                                task_id_num,
                                client_id.as_u32()
                            ));
                        }
                    }
                    Err(e) => {
                        // Connection failed
                        self.state
                            .update_client_status(client_id, ClientStatus::Error(e.to_string()))
                            .await;
                        Log::to(status_tx).error(format!(
                            "Failed to connect {} client #{}: {}",
                            protocol,
                            client_id.as_u32(),
                            e
                        ));
                        return Err(e);
                    }
                }

                let _ = status_tx.send("__UPDATE_UI__".to_string());
            }
            CommonAction::CloseClient { client_id } => {
                use crate::state::client::ClientStatus;

                let cid = crate::state::ClientId::new(client_id);

                // Mark client as Disconnected
                self.state
                    .update_client_status(cid, ClientStatus::Disconnected)
                    .await;
                let _ = status_tx.send(format!("[CLIENT] Closed client #{}", cid.as_u32()));

                // Clean up tasks associated with this client
                self.state.cleanup_client_tasks(cid).await;
                let _ = status_tx.send(format!(
                    "[TASK] Cleaned up tasks for client #{}",
                    cid.as_u32()
                ));

                let _ = status_tx.send("__UPDATE_UI__".to_string());
            }
            CommonAction::CloseAllClients => {
                use crate::state::client::ClientStatus;

                let client_ids = self.state.get_all_client_ids().await;

                for client_id in client_ids {
                    // Mark client as Disconnected
                    self.state
                        .update_client_status(client_id, ClientStatus::Disconnected)
                        .await;
                    let _ =
                        status_tx.send(format!("[CLIENT] Closed client #{}", client_id.as_u32()));

                    // Clean up tasks associated with this client
                    self.state.cleanup_client_tasks(client_id).await;
                    let _ = status_tx.send(format!(
                        "[TASK] Cleaned up tasks for client #{}",
                        client_id.as_u32()
                    ));
                }

                let _ = status_tx.send("__UPDATE_UI__".to_string());
            }
            CommonAction::CloseConnectionById { connection_id } => {
                use crate::server::connection::ConnectionId;

                let conn_id = ConnectionId::new(connection_id);
                let all_servers = self.state.get_all_servers().await;

                let mut found = false;
                for server in all_servers {
                    if server.connections.contains_key(&conn_id) {
                        self.state
                            .close_connection_on_server(server.id, conn_id)
                            .await;
                        let _ = status_tx.send(format!(
                            "[CONNECTION] Closed connection {} on server #{}",
                            conn_id,
                            server.id.as_u32()
                        ));
                        found = true;
                        break;
                    }
                }

                if !found {
                    Log::to(status_tx).error(format!(
                        "Connection {} not found on any running server",
                        conn_id
                    ));
                }

                let _ = status_tx.send("__UPDATE_UI__".to_string());
            }
            CommonAction::ReconnectClient { client_id } => {
                let cid = crate::state::ClientId::new(client_id);

                // Reconnect the client
                let llm_client = self.llm.clone();
                let status_tx_clone = status_tx.clone();

                let _ =
                    status_tx.send(format!("[CLIENT] Reconnecting client #{}...", cid.as_u32()));

                match crate::cli::client_startup::start_client_by_id(
                    &self.state,
                    cid,
                    &llm_client,
                    &status_tx_clone,
                )
                .await
                {
                    Ok(_) => {
                        let _ = status_tx
                            .send(format!("[CLIENT] Client #{} reconnected", cid.as_u32()));
                    }
                    Err(e) => {
                        Log::to(status_tx).error(format!(
                            "Failed to reconnect client #{}: {}",
                            cid.as_u32(),
                            e
                        ));
                        return Err(e);
                    }
                }

                let _ = status_tx.send("__UPDATE_UI__".to_string());
            }
            CommonAction::UpdateClientInstruction {
                client_id,
                instruction,
            } => {
                let cid = crate::state::ClientId::new(client_id);

                // Update client instruction
                self.state
                    .set_instruction_for_client(cid, instruction.clone())
                    .await;

                let _ = status_tx.send(format!(
                    "[CLIENT] Updated instruction for client #{}",
                    cid.as_u32()
                ));
                let _ = status_tx.send(format!("[CLIENT] New instruction: {}", instruction));
                let _ = status_tx.send("__UPDATE_UI__".to_string());
            }
            CommonAction::UpdateServer {
                server_id,
                port,
                host,
                interface,
                mac_address,
                send_first,
                instruction,
                initial_memory,
                startup_params,
                event_handlers,
                scheduled_tasks,
                feedback_instructions,
                history,
                batching,
            } => {
                use crate::cli::management::{self, ServerForm};
                let form = ServerForm {
                    protocol: String::new(), // immutable; empty means "unchanged"
                    port,
                    host,
                    interface,
                    mac_address,
                    send_first,
                    instruction,
                    initial_memory,
                    startup_params,
                    event_handlers,
                    scheduled_tasks,
                    feedback_instructions,
                    history,
                    batching,
                    // The model cannot start a capture on a running instance: a path from it
                    // is not the operator's choice of where to write.
                    capture: None,
                    memoize_ttl_secs: None,
                    memoize_across_connections: None,
                    answer_schema: None,
                };
                match management::update_server(
                    &self.state,
                    crate::state::ServerId::new(server_id),
                    form,
                    status_tx.clone(),
                )
                .await
                {
                    Ok(outcome) => {
                        Log::to(status_tx).info(&outcome.summary);
                    }
                    Err(e) => {
                        Log::to(status_tx).error(format!("Failed to update server: {}", e));
                        return Err(crate::events::ActionExecutionError::Fatal(e));
                    }
                }
            }
            CommonAction::UpdateClient {
                client_id,
                remote_addr,
                instruction,
                initial_memory,
                startup_params,
                event_handlers,
                scheduled_tasks,
                feedback_instructions,
                history,
                batching,
            } => {
                use crate::cli::management::{self, ClientForm};
                let form = ClientForm {
                    protocol: String::new(), // immutable; empty means "unchanged"
                    remote_addr,
                    instruction,
                    initial_memory,
                    startup_params,
                    event_handlers,
                    scheduled_tasks,
                    feedback_instructions,
                    history,
                    batching,
                    // The model cannot start a capture on a running instance: a path from it
                    // is not the operator's choice of where to write.
                    capture: None,
                    memoize_ttl_secs: None,
                    memoize_across_connections: None,
                    answer_schema: None,
                    restart_check: None,
                };
                match management::update_client(
                    &self.state,
                    crate::state::ClientId::new(client_id),
                    form,
                    self.llm.clone(),
                    status_tx.clone(),
                )
                .await
                {
                    Ok(outcome) => {
                        Log::to(status_tx).info(&outcome.summary);
                    }
                    Err(e) => {
                        Log::to(status_tx).error(format!("Failed to update client: {}", e));
                        return Err(crate::events::ActionExecutionError::Fatal(e));
                    }
                }
            }

            #[cfg(feature = "sqlite")]
            CommonAction::CreateDatabase {
                name,
                is_memory,
                owner,
                schema_ddl,
            } => {
                use crate::state::DatabaseOwner;

                // The name becomes a filesystem path (`./netget_db_<name>.db`) that
                // `delete_database` later removes, so a model-supplied `../` or absolute
                // path would write and destroy files outside the working directory.
                // Reject, never sanitise: a rewritten name would leave the model referring
                // to a database that does not exist under that name.
                if let Err(e) = crate::state::sqlite::validate_database_name(&name) {
                    Log::to(status_tx).error(&e);
                    return Ok(());
                }

                // Construct path based on is_memory flag
                let db_path = if is_memory {
                    crate::state::sqlite::MEMORY_DATABASE_PATH.to_string()
                } else {
                    match crate::state::sqlite::database_file_path(&name) {
                        Ok(p) => p,
                        Err(e) => {
                            Log::to(status_tx).error(&e);
                            return Ok(());
                        }
                    }
                };

                // Determine owner (default to global)
                let db_owner = if let Some(owner_str) = owner {
                    if owner_str == "global" {
                        DatabaseOwner::Global
                    } else if let Some(id_str) = owner_str.strip_prefix("server-") {
                        if let Ok(id) = id_str.parse::<u32>() {
                            DatabaseOwner::Server(crate::state::ServerId::new(id))
                        } else {
                            Log::to(status_tx)
                                .error(format!("Invalid server ID in owner: {}", owner_str));
                            return Ok(());
                        }
                    } else if let Some(id_str) = owner_str.strip_prefix("client-") {
                        if let Ok(id) = id_str.parse::<u32>() {
                            DatabaseOwner::Client(crate::state::ClientId::new(id))
                        } else {
                            Log::to(status_tx)
                                .error(format!("Invalid client ID in owner: {}", owner_str));
                            return Ok(());
                        }
                    } else {
                        Log::to(status_tx).error(format!("Invalid owner format: {}", owner_str));
                        return Ok(());
                    }
                } else {
                    // Default to first server or global
                    if let Some(sid) = self.state.get_first_server_id().await {
                        DatabaseOwner::Server(sid)
                    } else if let Some(cid) = self.state.get_first_client_id().await {
                        DatabaseOwner::Client(cid)
                    } else {
                        DatabaseOwner::Global
                    }
                };

                // Create database
                match self
                    .state
                    .create_database(
                        name.clone(),
                        db_path.clone(),
                        db_owner.clone(),
                        schema_ddl.as_deref(),
                    )
                    .await
                {
                    Ok(db_id) => {
                        let _ = status_tx.send(format!(
                            "[DB] Created database '{}' ({}) at {} (owner: {})",
                            name, db_id, db_path, db_owner
                        ));

                        // Show schema if provided
                        if let Some(db) = self.state.get_database(db_id).await {
                            if !db.tables.is_empty() {
                                let _ =
                                    status_tx.send(format!("[DB] Schema: {}", db.schema_summary()));
                            }
                        }
                    }
                    Err(e) => {
                        Log::to(status_tx).error(format!("Failed to create database: {}", e));
                    }
                }
            }

            #[cfg(feature = "sqlite")]
            CommonAction::DeleteDatabase { database_id } => {
                let db_id = crate::state::DatabaseId::new(database_id);

                match self.state.delete_database(db_id).await {
                    Ok(_) => {
                        let _ = status_tx.send(format!("[DB] Deleted database {}", db_id));
                    }
                    Err(e) => {
                        Log::to(status_tx).error(format!("Failed to delete database: {}", e));
                    }
                }
            }

            CommonAction::NotifyOperator { message } => {
                let _ = status_tx.send(format!("[CLIENT] {}", message));
            }
            CommonAction::ProvideFeedback { .. } => {
                // ProvideFeedback is handled by the action executor, not here
                // This match arm exists to satisfy exhaustiveness checking
            }
        }

        Ok(())
    }

    /// Parse event handlers from JSON array into EventHandlerConfig
    ///
    /// Static handlers are validated here rather than at the first packet:
    /// * every action name must exist in the action catalog of the protocol(s) that
    ///   declare an event matching the handler's `event_pattern` (see
    ///   [`action_catalog_for_pattern`]) — with no owner, any protocol in the build; every
    ///   start/update path knows the instance's protocol and calls
    ///   [`Self::parse_event_handlers_for`] instead, and
    /// * every `{{event.…}}` reference must be well formed
    ///   ([`EventHandlerType::validate`]).
    ///
    /// Both used to fail silently at dispatch time — the peer got the protocol default,
    /// no error reached the caller, and the access log recorded the action as though it
    /// had run. Reporting them here means `start_server` / `open_server` rejects the
    /// configuration outright.
    pub fn parse_event_handlers(
        handlers_json: Vec<serde_json::Value>,
    ) -> Result<crate::scripting::EventHandlerConfig> {
        Self::parse_event_handlers_inner(handlers_json, None)
    }

    /// [`Self::parse_event_handlers`] for handlers that will be installed on an instance of a
    /// known protocol — every `start_*` / `update_*` path. Static handler actions are held to
    /// that protocol's vocabulary alone (see [`action_catalog_for_pattern`]), so an action only
    /// another protocol can execute is refused, and the rejection lists only this protocol's
    /// actions.
    pub fn parse_event_handlers_for(
        handlers_json: Vec<serde_json::Value>,
        owner: HandlerOwner<'_>,
    ) -> Result<crate::scripting::EventHandlerConfig> {
        Self::parse_event_handlers_inner(handlers_json, Some(owner))
    }

    fn parse_event_handlers_inner(
        handlers_json: Vec<serde_json::Value>,
        owner: Option<HandlerOwner<'_>>,
    ) -> Result<crate::scripting::EventHandlerConfig> {
        use crate::scripting::{EventHandler, EventHandlerConfig, EventHandlerType, EventPattern};

        let mut config = EventHandlerConfig::new();

        for handler_json in handlers_json {
            // A key this parser does not read would be ignored, and an ignored
            // `event_data_contains` (or a misspelt `match`) makes a rule meant for some events
            // answer all of them. Refuse it, as the serde form of `EventHandler` does.
            if let Some(object) = handler_json.as_object() {
                if let Some(unknown) = object.keys().find(|key| {
                    !matches!(
                        key.as_str(),
                        "event_pattern" | "match" | "handler" | "faults"
                    )
                }) {
                    anyhow::bail!(
                        "Unknown key '{}' in an event handler; a handler has `event_pattern`, \
                         an optional `match` (event field paths to the values they must equal), \
                         `handler`, and optional `faults` to inject into its answers",
                        unknown
                    );
                }
            }

            // Parse event_pattern field
            let event_pattern = if let Some(pattern_str) =
                handler_json.get("event_pattern").and_then(|v| v.as_str())
            {
                EventPattern::from(pattern_str)
            } else {
                // Default to wildcard if not specified
                EventPattern::wildcard()
            };

            // Parse handler field
            let handler_type_json = handler_json.get("handler").ok_or_else(|| {
                anyhow::anyhow!("Missing 'handler' field in event handler configuration")
            })?;

            let handler_type_str = handler_type_json
                .get("type")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow::anyhow!("Missing 'type' field in handler configuration"))?;

            let handler_type = match handler_type_str {
                "llm" => {
                    let instruction = handler_type_json
                        .get("instruction")
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| {
                            anyhow::anyhow!("Missing 'instruction' field for llm handler - instruction is required for LLM event handlers")
                        })?;
                    EventHandlerType::llm(instruction)
                }
                "script" => {
                    let language = handler_type_json
                        .get("language")
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| {
                            anyhow::anyhow!("Missing 'language' field for script handler")
                        })?;
                    if crate::llm::event_handler_executor::parse_script_language(language).is_none()
                    {
                        anyhow::bail!(
                            "Unknown script language '{}' for script handler; accepted: {}",
                            language,
                            crate::llm::event_handler_executor::SCRIPT_LANGUAGE_TOKENS
                        );
                    }
                    let code = handler_type_json
                        .get("code")
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| {
                            anyhow::anyhow!("Missing 'code' field for script handler")
                        })?;
                    // Opt-in resident (persistent) mode: keeps one interpreter
                    // alive per scope so in-process state survives across events.
                    let resident = handler_type_json
                        .get("resident")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    if resident {
                        let scope = handler_type_json
                            .get("scope")
                            .and_then(|v| v.as_str())
                            .map(|s| s.to_string());
                        EventHandlerType::script_resident(language, code, scope)
                    } else {
                        EventHandlerType::script(language, code)
                    }
                }
                "static" => {
                    let actions = handler_type_json
                        .get("actions")
                        .and_then(|v| v.as_array())
                        .ok_or_else(|| {
                            anyhow::anyhow!("Missing or invalid 'actions' field for static handler")
                        })?;
                    EventHandlerType::static_response(actions.clone())
                }
                // A human answers each matched event at the dashboard; no answer
                // within the timeout fails closed.
                "manual" => {
                    let timeout_secs = match handler_type_json.get("timeout_secs") {
                        None => crate::scripting::DEFAULT_MANUAL_TIMEOUT_SECS,
                        Some(v) => v.as_u64().filter(|t| *t > 0).ok_or_else(|| {
                            anyhow::anyhow!(
                                "'timeout_secs' for a manual handler must be a positive integer \
                                 number of seconds"
                            )
                        })?,
                    };
                    EventHandlerType::manual(timeout_secs)
                }
                // A real server of the same protocol answers: a recording proxy.
                "upstream" => {
                    if let Some(object) = handler_type_json.as_object() {
                        if let Some(unknown) = object.keys().find(|key| {
                            !matches!(key.as_str(), "type" | "address" | "timeout_secs")
                        }) {
                            anyhow::bail!(
                                "Unknown key '{}' in an upstream handler; it has `address` \
                                 (the real server's host:port) and optional `timeout_secs`",
                                unknown
                            );
                        }
                    }
                    let address = handler_type_json
                        .get("address")
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| {
                            anyhow::anyhow!(
                                "Missing 'address' for upstream handler: the real server's \
                                 host:port, e.g. \"127.0.0.1:6379\""
                            )
                        })?;
                    let timeout_secs = match handler_type_json.get("timeout_secs") {
                        None => crate::llm::upstream::DEFAULT_UPSTREAM_TIMEOUT_SECS,
                        Some(v) => v.as_u64().ok_or_else(|| {
                            anyhow::anyhow!(
                                "'timeout_secs' for an upstream handler must be a positive \
                                 integer number of seconds"
                            )
                        })?,
                    };
                    crate::llm::upstream::validate_upstream(address, timeout_secs)?;
                    validate_upstream_owner(&event_pattern, owner)?;
                    EventHandlerType::upstream(address, timeout_secs)
                }
                _ => anyhow::bail!("Unknown handler type: {}", handler_type_str),
            };

            // Reject a malformed `{{event.…}}` reference now rather than at the first
            // packet. Only the shape is checkable without an event; whether a well-formed
            // reference resolves is decided by `interpolate_actions` at dispatch.
            //
            // The *field name* of a well-formed reference is deliberately NOT checked
            // here, even though a specific `event_pattern` resolves to an event type whose
            // `parameters` list looks like the right oracle. It is not one yet: several
            // protocols emit event data keys they never declare — `http_request` declares
            // `method`/`path`/`query_string`/`query`/`headers` but also emits `body`,
            // `body_bytes` and `body_is_binary` (`src/server/http/mod.rs`) — so rejecting
            // undeclared names would break handlers that work today. This becomes
            // checkable once every protocol's declared `parameters` are known to cover the
            // keys it actually emits.
            handler_type.validate().map_err(|e| {
                anyhow::anyhow!(
                    "Invalid event handler for {}: {}",
                    describe_pattern(&event_pattern),
                    e
                )
            })?;

            // Reject action names the protocol cannot execute.
            if let EventHandlerType::Static { ref actions } = handler_type {
                validate_static_action_names(&event_pattern, actions, owner)?;
            }

            // Optional conditions on the event's data (`{"method": "GET", "path": "/a"}`).
            let data_match = match handler_json.get("match") {
                None | Some(serde_json::Value::Null) => serde_json::Map::new(),
                Some(serde_json::Value::Object(conditions)) => {
                    crate::scripting::event_handler::validate_data_match(conditions).map_err(
                        |e| {
                            anyhow::anyhow!(
                                "Invalid event handler for {}: {}",
                                describe_pattern(&event_pattern),
                                e
                            )
                        },
                    )?;
                    conditions.clone()
                }
                Some(other) => anyhow::bail!(
                    "Invalid event handler for {}: 'match' must be an object from event field \
                     paths to the values they must equal, e.g. {{\"method\": \"GET\", \"path\": \
                     \"/a\"}}; got {}",
                    describe_pattern(&event_pattern),
                    other
                ),
            };

            // Optional faults to inject into the rule's answers. Unknown keys, values out of
            // range and transport faults this protocol cannot honour are refused here, naming
            // the key, rather than accepted and ignored.
            let faults = match handler_json.get("faults") {
                None | Some(serde_json::Value::Null) => None,
                Some(value) => {
                    let faults = crate::faults::FaultSet::parse(value).map_err(|e| {
                        anyhow::anyhow!(
                            "Invalid 'faults' in the event handler for {}: {}",
                            describe_pattern(&event_pattern),
                            e
                        )
                    })?;
                    validate_transport_faults(&event_pattern, &faults, owner)?;
                    Some(faults)
                }
            };

            config.add_handler(
                EventHandler::new(event_pattern, handler_type)
                    .with_match(data_match)
                    .with_faults(faults),
            );
        }

        Ok(config)
    }

    async fn handle_quit(&mut self, ui: &mut App) -> Result<()> {
        ui.add_llm_message("Quitting...".to_string());
        // The main event loop will handle the actual quit
        Ok(())
    }

    async fn handle_stop_all(&mut self, ui: &mut App) -> Result<()> {
        use crate::state::client::ClientStatus;
        use crate::state::server::ServerStatus;

        ui.add_llm_message("Stopping all servers, connections, and clients...".to_string());

        // Stop all servers
        let server_ids: Vec<_> = self.state.get_all_server_ids().await;
        for server_id in server_ids {
            self.state
                .update_server_status(server_id, ServerStatus::Stopped)
                .await;
            self.state.cleanup_server_tasks(server_id).await;
            crate::scripting::ResidentScriptManager::shutdown_server(server_id.as_u32()).await;
            ui.add_llm_message(format!("[SERVER] Stopped server #{}", server_id.as_u32()));
        }

        // Stop all clients
        let client_ids: Vec<_> = self.state.get_all_client_ids().await;
        for client_id in client_ids {
            self.state
                .update_client_status(client_id, ClientStatus::Disconnected)
                .await;
            self.state.cleanup_client_tasks(client_id).await;
            ui.add_llm_message(format!("[CLIENT] Stopped client #{}", client_id.as_u32()));
        }

        ui.add_llm_message("All servers and clients stopped.".to_string());
        Ok(())
    }

    async fn handle_stop_by_id(&mut self, id: u32, ui: &mut App) -> Result<()> {
        use crate::server::connection::ConnectionId;
        use crate::state::client::{ClientId, ClientStatus};
        use crate::state::server::{ServerId, ServerStatus};

        // Try to find what type of entity this ID corresponds to
        let mut found = false;

        // Check if it's a server
        let server_id = ServerId::new(id);
        if self.state.get_server(server_id).await.is_some() {
            self.state
                .update_server_status(server_id, ServerStatus::Stopped)
                .await;
            self.state.cleanup_server_tasks(server_id).await;
            ui.add_llm_message(format!("[SERVER] Stopped server #{}", id));
            found = true;
        }

        // Check if it's a client
        let client_id = ClientId::new(id);
        if self.state.get_client(client_id).await.is_some() {
            self.state
                .update_client_status(client_id, ClientStatus::Disconnected)
                .await;
            self.state.cleanup_client_tasks(client_id).await;
            ui.add_llm_message(format!("[CLIENT] Stopped client #{}", id));
            found = true;
        }

        // Check if it's a connection
        let connection_id = ConnectionId::new(id);
        let all_servers = self.state.get_all_servers().await;
        for server in all_servers {
            if server.connections.contains_key(&connection_id) {
                self.state
                    .close_connection_on_server(server.id, connection_id)
                    .await;
                ui.add_llm_message(format!(
                    "[CONNECTION] Closed connection #{} on server #{}",
                    id,
                    server.id.as_u32()
                ));
                found = true;
                break;
            }
        }

        if !found {
            ui.add_llm_message(format!(
                "No server, client, or connection found with ID #{}",
                id
            ));
        }

        Ok(())
    }

    async fn handle_status(&mut self, ui: &mut App) -> Result<()> {
        let summary = self.state.get_summary().await;
        ui.add_llm_message(format!("Status: {summary}"));

        // Show instruction for first server
        if let Some(server_id) = self.state.get_first_server_id().await {
            if let Some(instruction) = self.state.get_instruction(server_id).await {
                if !instruction.is_empty() {
                    ui.add_llm_message(format!(
                        "Server #{} instruction: {}",
                        server_id.as_u32(),
                        instruction
                    ));
                }
            }
        } else {
            ui.add_llm_message("No servers running".to_string());
        }

        Ok(())
    }

    async fn handle_show_model(&mut self, ui: &mut App) -> Result<()> {
        let current_model = self
            .state
            .get_ollama_model()
            .await
            .unwrap_or_else(|| "None".to_string());

        ui.add_llm_message(format!("Current model: {current_model}"));
        ui.add_llm_message("".to_string());
        ui.add_llm_message("Fetching available models...".to_string());

        // Fetch model list from Ollama
        match self.llm.list_models().await {
            Ok(models) => {
                if models.is_empty() {
                    ui.add_llm_message("No models found. Please pull a model first.".to_string());
                    ui.add_llm_message("Example: ollama pull llama3.2".to_string());
                } else {
                    ui.add_llm_message(format!("Available models ({}):", models.len()));
                    for model in &models {
                        if model == &current_model {
                            ui.add_llm_message(format!("  * {model} (current)"));
                        } else {
                            ui.add_llm_message(format!("    {model}"));
                        }
                    }
                    ui.add_llm_message("".to_string());
                    ui.add_llm_message("To change model, use: /model <name>".to_string());
                }
            }
            Err(e) => {
                ui.add_llm_message(format!("Failed to fetch models: {e}"));
                ui.add_llm_message("Make sure Ollama is running.".to_string());
            }
        }

        Ok(())
    }

    async fn handle_change_model(&mut self, model: String, ui: &mut App) -> Result<()> {
        // Validate model exists
        match self.llm.list_models().await {
            Ok(models) => {
                if models.contains(&model) {
                    self.state.set_ollama_model(Some(model.clone())).await;
                    ui.add_llm_message(format!("✓ Changed model to: {model}"));
                } else {
                    ui.add_llm_message(format!("✗ Model '{model}' not found"));
                    ui.add_llm_message("".to_string());

                    if models.is_empty() {
                        ui.add_llm_message("No models available. Pull a model first:".to_string());
                        ui.add_llm_message("  ollama pull llama3.2".to_string());
                    } else {
                        ui.add_llm_message("Available models:".to_string());
                        for available_model in &models {
                            ui.add_llm_message(format!("  {available_model}"));
                        }
                        ui.add_llm_message("".to_string());
                        ui.add_llm_message("Or pull the model:".to_string());
                        ui.add_llm_message(format!("  ollama pull {model}"));
                    }
                }
            }
            Err(e) => {
                ui.add_llm_message(format!("Failed to validate model: {e}"));
                ui.add_llm_message("Make sure Ollama is running.".to_string());
            }
        }

        Ok(())
    }

    async fn handle_show_backend(&mut self, ui: &mut App) -> Result<()> {
        let backend_type = self.llm.backend_type();
        let backend_url = self.llm.backend_url();
        let current_model = self
            .state
            .get_ollama_model()
            .await
            .unwrap_or_else(|| "None".to_string());

        ui.add_llm_message(format!("LLM Backend: {}", backend_type));
        ui.add_llm_message(format!("  URL: {}", backend_url));
        ui.add_llm_message(format!("  Model: {}", current_model));
        ui.add_llm_message("".to_string());
        ui.add_llm_message("To switch backend:".to_string());
        ui.add_llm_message("  /backend ollama [url]              - Switch to Ollama".to_string());
        ui.add_llm_message(
            "  /backend openai <url> [api-key]    - Switch to OpenAI-compatible".to_string(),
        );
        Ok(())
    }

    #[cfg(not(target_arch = "wasm32"))]
    async fn handle_set_backend(&mut self, args: String, ui: &mut App) -> Result<()> {
        let parts: Vec<&str> = args.splitn(3, ' ').collect();

        match parts.first().map(|s| s.to_lowercase()).as_deref() {
            Some("ollama") => {
                let url = parts.get(1).unwrap_or(&"http://localhost:11434");
                let new_client = crate::llm::OllamaClient::new(url.to_string())
                    .with_answer_schema(self.llm.answer_schema())
                    .with_app_state(self.state.clone());
                self.llm = new_client.clone();
                self.state.set_llm_client(new_client).await;
                ui.add_llm_message(format!("✓ Switched to Ollama backend: {}", url));
                ui.add_llm_message("  Use /model to list and select a model.".to_string());
            }
            Some("openai") => {
                if parts.len() < 2 {
                    ui.add_llm_message("✗ Usage: /backend openai <url> [api-key]".to_string());
                    ui.add_llm_message("  The API key can also be set via NETGET_API_KEY or OPENAI_API_KEY env vars.".to_string());
                    return Ok(());
                }
                let url = parts[1];
                let api_key = if parts.len() >= 3 {
                    parts[2].to_string()
                } else {
                    // Try env vars
                    std::env::var("NETGET_API_KEY")
                        .or_else(|_| std::env::var("OPENAI_API_KEY"))
                        .unwrap_or_default()
                };
                if api_key.is_empty() {
                    ui.add_llm_message("✗ API key required. Provide as third argument or set NETGET_API_KEY/OPENAI_API_KEY env var.".to_string());
                    return Ok(());
                }
                let new_client = crate::llm::OllamaClient::new_openai(url, &api_key)
                    .with_answer_schema(self.llm.answer_schema())
                    .with_app_state(self.state.clone());
                self.llm = new_client.clone();
                self.state.set_llm_client(new_client).await;
                ui.add_llm_message(format!("✓ Switched to OpenAI-compatible backend: {}", url));
                ui.add_llm_message("  Use /model <name> to set the model.".to_string());
            }
            _ => {
                ui.add_llm_message("✗ Unknown backend. Use: /backend ollama [url] or /backend openai <url> [api-key]".to_string());
            }
        }
        Ok(())
    }

    /// The browser build has exactly one backend, the page's LLM bridge, so there is nothing
    /// to switch to.
    #[cfg(target_arch = "wasm32")]
    async fn handle_set_backend(&mut self, _args: String, ui: &mut App) -> Result<()> {
        ui.add_llm_message(
            "✗ The browser build talks to the page's model bridge; pick the model on the page."
                .to_string(),
        );
        Ok(())
    }

    async fn handle_show_docs(&mut self, protocol: Option<String>, ui: &mut App) -> Result<()> {
        use crate::docs;

        if let Some(protocol_name) = protocol {
            // Show detailed docs for specific protocol
            match docs::show_protocol_docs(&protocol_name) {
                Ok(docs_text) => {
                    // Split into lines and add each line to the UI
                    for line in docs_text.lines() {
                        ui.add_llm_message(line.to_string());
                    }
                }
                Err(err_msg) => {
                    ui.add_llm_message(err_msg);
                }
            }
        } else {
            // List all protocols
            let docs_text = docs::list_all_protocols();
            for line in docs_text.lines() {
                ui.add_llm_message(line.to_string());
            }
        }

        Ok(())
    }

    /// Handle show environment command - display environment information
    async fn handle_show_environment(&mut self, ui: &mut App) -> Result<()> {
        use crate::protocol::{registry, CLIENT_REGISTRY};

        ui.add_llm_message("".to_string());
        ui.add_llm_message("=== NetGet Environment ===".to_string());
        ui.add_llm_message("".to_string());

        // System information
        ui.add_llm_message("System Information:".to_string());
        ui.add_llm_message(format!("  OS: {}", std::env::consts::OS));
        ui.add_llm_message(format!("  Architecture: {}", std::env::consts::ARCH));
        ui.add_llm_message(format!(
            "  Rust Version: {}",
            env!("CARGO_PKG_RUST_VERSION", "unknown")
        ));
        ui.add_llm_message(format!("  NetGet Version: {}", env!("CARGO_PKG_VERSION")));
        ui.add_llm_message("".to_string());

        // LLM configuration
        let model = self
            .state
            .get_ollama_model()
            .await
            .unwrap_or_else(|| "None".to_string());
        let web_search_mode = self.state.get_web_search_mode().await;
        let scripting_mode = self.state.get_selected_scripting_mode().await;

        ui.add_llm_message("LLM Configuration:".to_string());
        ui.add_llm_message(format!("  Ollama Model: {}", model));
        ui.add_llm_message(format!("  Web Search: {}", web_search_mode.as_str()));
        ui.add_llm_message(format!("  Scripting: {}", scripting_mode.as_str()));
        ui.add_llm_message("".to_string());

        // Get system capabilities
        let caps = self.state.get_system_capabilities().await;

        // Check server protocols
        let server_excluded = registry().get_excluded_protocols(&caps);
        let server_available = registry().get_available_protocols(&caps);

        // Check client protocols
        let client_excluded = CLIENT_REGISTRY.get_excluded_protocols(&caps);
        let client_available = CLIENT_REGISTRY.get_available_protocols(&caps);

        // System capabilities summary
        ui.add_llm_message("System Capabilities:".to_string());
        ui.add_llm_message(format!(
            "  Root Access: {}",
            if caps.is_root { "Yes" } else { "No" }
        ));
        ui.add_llm_message(format!(
            "  Privileged Ports (<1024): {}",
            if caps.can_bind_privileged_ports {
                "Yes"
            } else {
                "No"
            }
        ));
        ui.add_llm_message(format!(
            "  Raw Socket Access (pcap): {}",
            if caps.has_raw_socket_access {
                "Yes"
            } else {
                "No"
            }
        ));
        ui.add_llm_message("".to_string());

        // Summary
        let total_server_protocols = server_available.len() + server_excluded.len();
        let total_client_protocols = client_available.len() + client_excluded.len();

        ui.add_llm_message(format!(
            "Server Protocols: {} available, {} excluded (total {})",
            server_available.len(),
            server_excluded.len(),
            total_server_protocols
        ));
        ui.add_llm_message(format!(
            "Client Protocols: {} available, {} excluded (total {})",
            client_available.len(),
            client_excluded.len(),
            total_client_protocols
        ));
        ui.add_llm_message("".to_string());

        // Show excluded protocols if any
        if !server_excluded.is_empty() {
            ui.add_llm_message("Excluded Server Protocols:".to_string());
            let mut excluded_names: Vec<_> = server_excluded.keys().cloned().collect();
            excluded_names.sort();

            for protocol_name in excluded_names {
                if let Some(missing_deps) = server_excluded.get(&protocol_name) {
                    ui.add_llm_message(format!("  {}", protocol_name));
                    for dep in missing_deps {
                        ui.add_llm_message(format!("    ✗ {}: {}", dep.name(), dep.description()));
                        ui.add_llm_message(format!("      → {}", dep.installation_hint()));
                    }
                }
            }
            ui.add_llm_message("".to_string());
        }

        if !client_excluded.is_empty() {
            ui.add_llm_message("Excluded Client Protocols:".to_string());
            let mut excluded_names: Vec<_> = client_excluded.keys().cloned().collect();
            excluded_names.sort();

            for protocol_name in excluded_names {
                if let Some(missing_deps) = client_excluded.get(&protocol_name) {
                    ui.add_llm_message(format!("  {}", protocol_name));
                    for dep in missing_deps {
                        ui.add_llm_message(format!("    ✗ {}: {}", dep.name(), dep.description()));
                        ui.add_llm_message(format!("      → {}", dep.installation_hint()));
                    }
                }
            }
            ui.add_llm_message("".to_string());
        }

        if server_excluded.is_empty() && client_excluded.is_empty() {
            ui.add_llm_message("✓ All protocols are available!".to_string());
            ui.add_llm_message("".to_string());
        }

        Ok(())
    }

    async fn handle_save(&mut self, name: String, id: Option<u32>, ui: &mut App) -> Result<()> {
        use crate::state::client::ClientId;
        use crate::state::server::ServerId;
        use crate::utils::save_load;

        let path = if let Some(id_val) = id {
            // Save specific server or client by ID
            // Try server first
            let server_id = ServerId::new(id_val);
            if self.state.get_server(server_id).await.is_some() {
                match save_load::save_server(&self.state, server_id, &name).await {
                    Ok(path) => {
                        ui.add_llm_message(format!(
                            "[SAVE] Saved server #{} to: {}",
                            id_val,
                            path.display()
                        ));
                        path
                    }
                    Err(e) => {
                        ui.add_llm_message(format!(
                            "[ERROR] Failed to save server #{}: {}",
                            id_val, e
                        ));
                        return Ok(());
                    }
                }
            } else {
                // Try client
                let client_id = ClientId::new(id_val);
                if self.state.get_client(client_id).await.is_some() {
                    match save_load::save_client(&self.state, client_id, &name).await {
                        Ok(path) => {
                            ui.add_llm_message(format!(
                                "[SAVE] Saved client #{} to: {}",
                                id_val,
                                path.display()
                            ));
                            path
                        }
                        Err(e) => {
                            ui.add_llm_message(format!(
                                "[ERROR] Failed to save client #{}: {}",
                                id_val, e
                            ));
                            return Ok(());
                        }
                    }
                } else {
                    ui.add_llm_message(format!(
                        "[ERROR] No server or client found with ID #{}",
                        id_val
                    ));
                    return Ok(());
                }
            }
        } else {
            // Save all servers and clients
            match save_load::save_all(&self.state, &name).await {
                Ok(path) => {
                    let servers = self.state.get_all_servers().await;
                    let clients = self.state.get_all_clients().await;
                    ui.add_llm_message(format!(
                        "[SAVE] Saved {} server(s) and {} client(s) to: {}",
                        servers.len(),
                        clients.len(),
                        path.display()
                    ));
                    path
                }
                Err(e) => {
                    ui.add_llm_message(format!("[ERROR] Failed to save configuration: {}", e));
                    return Ok(());
                }
            }
        };

        ui.add_llm_message(format!(
            "[INFO] Use '/load {}' to restore this configuration",
            path.display()
        ));
        Ok(())
    }

    async fn handle_load(&mut self, name: String, ui: &mut App) -> Result<()> {
        use crate::utils::save_load;

        // Load actions from file
        let actions = match save_load::load_actions(&name).await {
            Ok(actions) => actions,
            Err(e) => {
                ui.add_llm_message(format!("[ERROR] Failed to load file '{}': {}", name, e));
                return Ok(());
            }
        };

        if actions.is_empty() {
            ui.add_llm_message(format!("[WARN] File '{}' contains no actions", name));
            return Ok(());
        }

        ui.add_llm_message(format!(
            "[LOAD] Loading {} action(s) from: {}",
            actions.len(),
            save_load::normalize_filename(&name)
        ));

        // Execute each action
        for (i, action) in actions.iter().enumerate() {
            if action.get("type").and_then(serde_json::Value::as_str) == Some("restore_session") {
                match save_load::restore_session(&self.state, &self.llm, &action["session"]).await {
                    Ok(()) => ui.add_llm_message("[LOAD] Restored session relationships".into()),
                    Err(error) => {
                        ui.add_llm_message(format!("[ERROR] Session restoration failed: {error:#}"))
                    }
                }
                continue;
            }

            // Try to parse as common action
            if let Ok(common_action) = crate::llm::actions::common::CommonAction::from_json(action)
            {
                use crate::llm::actions::common::CommonAction;

                match common_action {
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
                        // Create status channel for server startup messages
                        // Messages will be logged via tracing macros in the spawn method
                        let (status_tx, _status_rx) = mpsc::unbounded_channel();

                        // Execute open_server action via server startup
                        match server_startup::start_server_from_action(
                            &self.state,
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
                            status_tx,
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
                                ui.add_llm_message(format!(
                                    "[LOAD] Opened server #{} on {}",
                                    server_id.as_u32(),
                                    binding_desc
                                ));
                            }
                            Err(e) => {
                                ui.add_llm_message(format!(
                                    "[ERROR] Failed to open server (action {}): {}",
                                    i + 1,
                                    e
                                ));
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
                        // Execute open_client action via client startup
                        use crate::cli::client_startup;

                        match client_startup::start_client_from_action(
                            &self.state,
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
                            self.llm.clone(),
                            None, // status_tx: /load path, drain to tracing
                        )
                        .await
                        {
                            Ok(client_id) => {
                                ui.add_llm_message(format!(
                                    "[LOAD] Opened client #{} to {} ({})",
                                    client_id.as_u32(),
                                    remote_addr,
                                    protocol
                                ));
                            }
                            Err(e) => {
                                ui.add_llm_message(format!(
                                    "[ERROR] Failed to open client (action {}): {}",
                                    i + 1,
                                    e
                                ));
                            }
                        }
                    }
                    _ => {
                        ui.add_llm_message(format!(
                            "[WARN] Skipping unsupported action type (action {})",
                            i + 1
                        ));
                    }
                }
            } else {
                ui.add_llm_message(format!("[WARN] Skipping invalid action (action {})", i + 1));
            }
        }

        ui.add_llm_message("[LOAD] Configuration loaded successfully".to_string());
        Ok(())
    }

    #[cfg(feature = "sqlite")]
    async fn handle_sqlite(
        &mut self,
        db_id: Option<u32>,
        query: Option<String>,
        ui: &mut App,
    ) -> Result<()> {
        match (db_id, query) {
            (None, None) => {
                // List all databases
                let databases = self.state.get_all_databases().await;
                if databases.is_empty() {
                    ui.add_llm_message("[DB] No databases".to_string());
                } else {
                    ui.add_llm_message(format!("[DB] {} database(s):", databases.len()));
                    for db in databases {
                        ui.add_llm_message(format!("  {}", db.schema_summary()));
                    }
                }
            }
            (Some(id), None) => {
                // Show schema for specific database
                let db_id_obj = crate::state::DatabaseId::new(id);
                if let Some(db) = self.state.get_database(db_id_obj).await {
                    ui.add_llm_message(format!("[DB] Database {}:", db_id_obj));
                    ui.add_llm_message(db.schema_summary());
                } else {
                    ui.add_llm_message(format!("[ERROR] Database {} not found", db_id_obj));
                }
            }
            (Some(id), Some(sql)) => {
                // Execute query on specific database
                let db_id_obj = crate::state::DatabaseId::new(id);
                match self.state.execute_sql(db_id_obj, &sql).await {
                    Ok(result) => {
                        let formatted = result.format();
                        ui.add_llm_message(format!("[DB] Query result:\n{}", formatted));
                    }
                    Err(e) => {
                        ui.add_llm_message(format!("[ERROR] SQL error: {}", e));
                    }
                }
            }
            (None, Some(sql)) => {
                // Execute query on first database
                let databases = self.state.get_all_databases().await;
                if databases.is_empty() {
                    ui.add_llm_message("[ERROR] No databases available".to_string());
                } else {
                    let db_id = databases[0].id;
                    match self.state.execute_sql(db_id, &sql).await {
                        Ok(result) => {
                            let formatted = result.format();
                            ui.add_llm_message(format!("[DB] Query result:\n{}", formatted));
                        }
                        Err(e) => {
                            ui.add_llm_message(format!("[ERROR] SQL error: {}", e));
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Static event-handler validation
// ---------------------------------------------------------------------------

/// Common action names the executor handles itself, before any protocol is consulted.
///
/// Mirrors the variants of [`crate::llm::CommonAction`]; an action naming one of these is
/// valid for every protocol, so it must never be rejected as unknown.
const COMMON_ACTION_NAMES: &[&str] = &[
    "notify_operator",
    // `notify_operator`'s former name, still accepted (see `common::LEGACY_NOTIFY_OPERATOR`).
    "show_message",
    "open_server",
    "close_server",
    "close_all_servers",
    "open_client",
    "close_client",
    "close_all_clients",
    "close_connection_by_id",
    "reconnect_client",
    "update_client_instruction",
    "update_instruction",
    "change_model",
    "set_memory",
    "append_memory",
    "set_connection_memory",
    "append_connection_memory",
    "append_to_log",
    "schedule_task",
    "cancel_task",
    "provide_feedback",
    #[cfg(feature = "sqlite")]
    "create_database",
    #[cfg(feature = "sqlite")]
    "delete_database",
];

/// The action names every protocol accepts (the [`crate::llm::CommonAction`] variants), for
/// callers outside this module that validate a handler-shaped answer — the MCP
/// `answer_intercept` tool holds an operator's answer to the same rule a static handler is
/// held to here.
pub fn common_action_names() -> &'static [&'static str] {
    COMMON_ACTION_NAMES
}

/// How many valid action names to spell out in an error before summarising the rest.
const MAX_LISTED_ACTIONS: usize = 40;

/// The set of action names a handler for `pattern` is allowed to use, plus a label
/// describing where that set came from.
///
/// The common actions ([`COMMON_ACTION_NAMES`]) are valid everywhere and are not stored
/// here; [`ActionCatalog::allows`] adds them. Keeping them apart is what lets a rejection
/// list the protocol's own vocabulary first instead of burying it among the names every
/// protocol shares.
struct ActionCatalog {
    /// The protocol's own valid action names, sorted
    names: std::collections::BTreeSet<String>,
    /// Human-readable scope, e.g. `TCP` or `TCP, HTTP`
    scope: String,
}

impl ActionCatalog {
    /// Whether nothing was found to validate against (no candidate protocol declares an event
    /// matching the pattern).
    fn is_unknown(&self) -> bool {
        self.scope.is_empty()
    }

    fn allows(&self, name: &str) -> bool {
        self.names.contains(name) || COMMON_ACTION_NAMES.contains(&name)
    }
}

/// Whose `event_handlers` are being parsed: the protocol of the instance they will be
/// installed on.
///
/// A handler runs on exactly one instance, so the vocabulary it may use is that protocol's
/// and no other's. Without an owner the validator can only ask "does *any* protocol raising
/// a matching event accept this name" — which, for the wildcard pattern, is the union of
/// every protocol in the build, and let a redis server start with `send_http_response` as its
/// catch-all and then answer every command `ERR no response produced`.
#[derive(Debug, Clone, Copy)]
pub enum HandlerOwner<'a> {
    /// A server of this protocol (any name the server registry resolves).
    Server(&'a str),
    /// A client of this protocol (any name the client registry resolves).
    Client(&'a str),
}

/// The servers that can record a real server through an `upstream` rule, with the events each
/// forwards (`Server::upstream_event_types`).
pub fn upstream_protocols() -> Vec<(String, Vec<&'static str>)> {
    let mut names: Vec<(String, Vec<&'static str>)> = crate::protocol::server_registry::registry()
        .all_protocols()
        .into_iter()
        .filter(|(_, protocol)| !protocol.upstream_event_types().is_empty())
        .map(|(name, protocol)| {
            (
                name.to_ascii_lowercase(),
                protocol.upstream_event_types().to_vec(),
            )
        })
        .collect();
    names.sort();
    names.dedup();
    names
}

/// Refuse an `upstream` rule anywhere it could not forward: on a client, on a server whose
/// protocol records no real server, or naming an event its protocol does not forward. A `*`
/// rule is accepted where the protocol forwards anything; an event it cannot forward then fails
/// closed at dispatch, naming the event.
fn validate_upstream_owner(
    pattern: &crate::scripting::EventPattern,
    owner: Option<HandlerOwner<'_>>,
) -> Result<()> {
    let supported = || {
        let names: Vec<String> = upstream_protocols()
            .into_iter()
            .map(|(name, events)| format!("{name} ({})", events.join(", ")))
            .collect();
        if names.is_empty() {
            "no server in this build".to_string()
        } else {
            names.join("; ")
        }
    };
    match owner {
        Some(HandlerOwner::Server(protocol_name)) => {
            let protocol = crate::protocol::server_registry::registry()
                .resolve(protocol_name)
                .ok();
            let Some(protocol) = protocol else {
                anyhow::bail!(
                    "Invalid event handler for {}: no server protocol '{}' to forward for",
                    describe_pattern(pattern),
                    protocol_name
                );
            };
            let event_type = match pattern {
                crate::scripting::EventPattern::Specific(id) => Some(id.as_str()),
                crate::scripting::EventPattern::Wildcard => None,
            };
            if crate::llm::upstream::forwards(protocol.as_ref(), event_type) {
                return Ok(());
            }
            let forwards = protocol.upstream_event_types();
            if forwards.is_empty() {
                anyhow::bail!(
                    "Invalid event handler for {}: the {} server cannot record a real server \
                     (an upstream rule needs a protocol that translates the real server's \
                     answers into its actions). Supported: {}.",
                    describe_pattern(pattern),
                    protocol_name.to_ascii_lowercase(),
                    supported()
                )
            }
            anyhow::bail!(
                "Invalid event handler for {}: the {} server forwards only {} to a real server",
                describe_pattern(pattern),
                protocol_name.to_ascii_lowercase(),
                forwards.join(", ")
            )
        }
        Some(HandlerOwner::Client(_)) => anyhow::bail!(
            "Invalid event handler for {}: an upstream rule answers a server's events with a \
             real server's answers; a client has no peer to stand in for. Supported servers: {}.",
            describe_pattern(pattern),
            supported()
        ),
        // No owner: the instance is not known yet; the start/update path checks again.
        None => Ok(()),
    }
}

/// The servers a rule's transport faults can act on: those that declare
/// `.transport_faults()` in their `metadata()`.
pub fn transport_fault_protocols() -> Vec<String> {
    let mut names: Vec<String> = crate::protocol::server_registry::registry()
        .all_protocols()
        .into_iter()
        .filter(|(_, protocol)| protocol.metadata().transport_faults)
        .map(|(name, _)| name.to_ascii_lowercase())
        .collect();
    names.sort();
    names.dedup();
    names
}

/// Refuse a transport fault (`reset`, `truncate_bytes`, `slow_drip`) on anything but a server
/// whose protocol declares it can honour one. The connection's bytes travel on a path shared
/// code sees only where the protocol wrapped its stream for it, so anywhere else the fault
/// would be accepted and do nothing.
fn validate_transport_faults(
    pattern: &crate::scripting::EventPattern,
    faults: &crate::faults::FaultSet,
    owner: Option<HandlerOwner<'_>>,
) -> Result<()> {
    let keys = faults.transport_keys();
    let Some(key) = keys.first() else {
        return Ok(());
    };
    let supported = || {
        let names = transport_fault_protocols();
        if names.is_empty() {
            "no server in this build".to_string()
        } else {
            names.join(", ")
        }
    };
    let everywhere = "delay_ms, delay_ms_range, drop and fail work on every protocol";
    match owner {
        Some(HandlerOwner::Server(protocol_name)) => {
            let protocol = crate::protocol::server_registry::registry()
                .resolve(protocol_name)
                .ok();
            if protocol
                .as_ref()
                .is_some_and(|protocol| protocol.metadata().transport_faults)
            {
                return Ok(());
            }
            let name = protocol_name.to_ascii_lowercase();
            anyhow::bail!(
                "Invalid 'faults' in the event handler for {}: '{}' is a transport fault and \
                 the {} server cannot honour it (its bytes do not pass through the fault \
                 seam). Transport faults ({}) are supported by: {}. {}.",
                describe_pattern(pattern),
                key,
                name,
                crate::faults::TRANSPORT_FAULT_KEYS.join(", "),
                supported(),
                everywhere
            )
        }
        Some(HandlerOwner::Client(protocol_name)) => anyhow::bail!(
            "Invalid 'faults' in the event handler for {}: '{}' is a transport fault, and \
             transport faults ({}) act on a server's connections; the {} client cannot honour \
             one. {}.",
            describe_pattern(pattern),
            key,
            crate::faults::TRANSPORT_FAULT_KEYS.join(", "),
            protocol_name,
            everywhere
        ),
        None => anyhow::bail!(
            "Invalid 'faults' in the event handler for {}: '{}' is a transport fault, which \
             only some servers can honour ({}), and these handlers were parsed without saying \
             which protocol they are for. {}.",
            describe_pattern(pattern),
            key,
            supported(),
            everywhere
        ),
    }
}

/// Render an event pattern for an error message.
fn describe_pattern(pattern: &crate::scripting::EventPattern) -> String {
    use crate::scripting::EventPattern;
    match pattern {
        EventPattern::Specific(id) => format!("event '{}'", id),
        EventPattern::Wildcard => "the wildcard event pattern".to_string(),
    }
}

/// Collect every action name a **server** can execute in response to an event matching
/// `pattern`, or `None` if the protocol declares no event matching it.
///
/// `get_sync_actions()` is the protocol-wide catalog for event responses; each matching
/// event type may additionally advertise its own actions, so both are unioned.
///
/// `get_async_actions()` is deliberately **not** part of it, and this is the asymmetry a
/// future reader will be tempted to "fix": a server has two LLM entry points, so its
/// async/sync split is a real statement about what may answer a network event. TCP's
/// `close_connection` takes a `connection_id` and is a user-driven action against the server;
/// the verb for hanging up on the peer whose event this is, is `close_this_connection`. SSH's
/// `ssh_auth` narrows to `ssh_auth_decision` for the same reason. A handler answering an event
/// is in the sync position, so it is held to the sync vocabulary.
///
/// Clients are the opposite case and go through
/// [`crate::llm::actions::client_trait::client_action_names_for_pattern`] — see the note there.
fn server_actions_for_pattern(
    protocol: &dyn crate::llm::actions::protocol_trait::Protocol,
    pattern: &crate::scripting::EventPattern,
) -> Option<Vec<String>> {
    let event_types = protocol.get_event_types();
    let matching: Vec<_> = event_types
        .iter()
        .filter(|et| pattern.matches(&et.id))
        .collect();
    if matching.is_empty() {
        return None;
    }

    let mut names: Vec<String> = protocol
        .get_sync_actions()
        .into_iter()
        .map(|a| a.name)
        .collect();
    for event_type in matching {
        names.extend(event_type.actions.iter().map(|a| a.name.clone()));
    }
    Some(names)
}

/// Name the `open_server` / `open_client` parameter an event-handler parse error refers to.
///
/// The error surfaces to the model inside `InvalidActionParameters`, whose whole value is
/// telling it *which* field to correct. This mapping was written out inline at both call
/// sites; identical logic in two places drifts, and the two paths must name the same field
/// for the same failure or the model is taught that the two actions differ when they do not.
fn event_handler_parameter_name(error_msg: &str) -> &'static str {
    if error_msg.contains("instruction") {
        "event_handlers[].handler.instruction"
    } else if error_msg.contains("event_handlers") {
        "event_handlers"
    } else {
        "unknown"
    }
}

/// The `AppState` used to enumerate a client's async actions while validating handlers.
///
/// `Protocol::get_async_actions` takes an `&AppState` and `parse_event_handlers` has none —
/// it is an associated function that validates a configuration, called before anything is
/// started. Building one per handler is out of the question: `AppState::new()` shells out to
/// `python3`, `node`, `go` and `perl` to detect the scripting environments and probes the
/// process's raw-socket capabilities, which is why `server_registry::register_protocols` also
/// builds a single shared dummy one. So this is built at most once per process, and only if a
/// static handler is actually validated.
///
/// Passing a state that is not the live one is sound *for enumerating names*: no client reads
/// it (all 100 `get_async_actions` implementations take `_state`), and a client whose
/// vocabulary varied with live state could not be validated ahead of start-up by any means.
fn catalog_state() -> &'static AppState {
    static CATALOG_STATE: std::sync::OnceLock<AppState> = std::sync::OnceLock::new();
    CATALOG_STATE.get_or_init(AppState::new)
}

/// Build the action catalog for a handler's event pattern.
///
/// **With an owner** — every start and update path — the catalog is that one protocol's:
/// a server's sync vocabulary plus the matching events' own actions
/// ([`server_actions_for_pattern`], narrowing), a client's whole vocabulary plus the matching
/// events' ([`crate::llm::actions::client_trait::client_action_names_for_pattern`], union).
/// A wildcard handler on a redis server is therefore held to redis's actions, and an action
/// only HTTP can execute is refused rather than accepted and then failing on every event.
///
/// **Without an owner** ([`EventHandler::parse_event_handlers`], for callers that hold a
/// handler list and no instance — saved configurations, tests), protocols are matched by the
/// events they declare across both registries and the catalog is the union of the matches.
/// That union is the only honest answer when the protocol is unknown, and it is why every
/// instance-creating path passes an owner.
///
/// If the candidate protocol(s) declare no matching event (an event id the protocol never
/// raises), the catalog is empty and validation is skipped rather than rejecting the handler
/// on a guess — such a handler never fires.
fn action_catalog_for_pattern(
    pattern: &crate::scripting::EventPattern,
    owner: Option<HandlerOwner<'_>>,
) -> ActionCatalog {
    let mut names: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let mut scopes: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();

    match owner {
        Some(HandlerOwner::Server(protocol_name)) => {
            if let Ok(protocol) =
                crate::protocol::server_registry::registry().resolve(protocol_name)
            {
                if let Some(actions) = server_actions_for_pattern(protocol.as_ref(), pattern) {
                    scopes.insert(protocol.protocol_name().to_string());
                    names.extend(actions);
                }
            }
        }
        Some(HandlerOwner::Client(protocol_name)) => {
            let protocol = crate::cli::client_startup::resolve_client_protocol(protocol_name)
                .and_then(|name| crate::protocol::client_registry::CLIENT_REGISTRY.get(&name));
            if let Some(protocol) = protocol {
                if let Some(actions) =
                    crate::llm::actions::client_trait::client_action_names_for_pattern(
                        protocol.as_ref(),
                        catalog_state(),
                        pattern,
                    )
                {
                    scopes.insert(protocol.protocol_name().to_string());
                    names.extend(actions);
                }
            }
        }
        None => {
            for (_, protocol) in crate::protocol::server_registry::registry().all_protocols() {
                if let Some(actions) = server_actions_for_pattern(protocol.as_ref(), pattern) {
                    scopes.insert(protocol.protocol_name().to_string());
                    names.extend(actions);
                }
            }

            for protocol in crate::protocol::client_registry::CLIENT_REGISTRY.get_all() {
                if let Some(actions) =
                    crate::llm::actions::client_trait::client_action_names_for_pattern(
                        protocol.as_ref(),
                        catalog_state(),
                        pattern,
                    )
                {
                    scopes.insert(protocol.protocol_name().to_string());
                    names.extend(actions);
                }
            }
        }
    }

    // Common actions are allowed by `ActionCatalog::allows`, not listed as the protocol's.
    names.retain(|name| !COMMON_ACTION_NAMES.contains(&name.as_str()));

    let scope = scopes.into_iter().collect::<Vec<_>>().join(", ");
    ActionCatalog { names, scope }
}

/// Reject static handler actions whose `type` the owning protocol cannot execute.
///
/// Without this a typo'd action name is accepted by `start_server` and only surfaces when
/// the first packet arrives — where it produces no response at all.
fn validate_static_action_names(
    pattern: &crate::scripting::EventPattern,
    actions: &[serde_json::Value],
    owner: Option<HandlerOwner<'_>>,
) -> Result<()> {
    let catalog = action_catalog_for_pattern(pattern, owner);
    if catalog.is_unknown() {
        // No candidate protocol declares an event matching this pattern; nothing to check
        // against.
        return Ok(());
    }

    for action in actions {
        let Some(name) = action.get("type").and_then(|v| v.as_str()) else {
            anyhow::bail!(
                "Static handler action for {} has no \"type\" field: {}",
                describe_pattern(pattern),
                action
            );
        };

        if catalog.allows(name) {
            continue;
        }

        let listed: Vec<&str> = catalog
            .names
            .iter()
            .take(MAX_LISTED_ACTIONS)
            .map(|s| s.as_str())
            .collect();
        let overflow = catalog.names.len().saturating_sub(listed.len());
        let mut valid = if listed.is_empty() {
            "(none of its own)".to_string()
        } else {
            listed.join(", ")
        };
        if overflow > 0 {
            valid.push_str(&format!(", … ({} more)", overflow));
        }

        anyhow::bail!(
            "Unknown action \"{}\" in the static handler for {}. \
             Valid actions for {}: {}; plus the actions every protocol accepts: {}",
            name,
            describe_pattern(pattern),
            catalog.scope,
            valid,
            COMMON_ACTION_NAMES.join(", ")
        );
    }

    Ok(())
}

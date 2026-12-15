//! Event handler executor - executes configured event handlers (script/static/llm)
//!
//! This module checks if an event has a configured handler and executes it accordingly.
//! Supports three handler types:
//! - Script: Execute inline script code
//! - Static: Execute predefined actions
//! - LLM: Delegate to LLM (fallback/default)

use crate::faults::{FaultInjected, FiredFault, Outcome};
use crate::llm::actions::executor::{execute_actions_on_connection, ExecutionResult};
use crate::llm::actions::protocol_trait::Server;
use crate::scripting::EventHandlerType;
use crate::state::app_state::AppState;
use crate::state::ServerId;
use anyhow::{Context as AnyhowContext, Result};
use tracing::{debug, error, warn};

/// Heading under which a `{"type":"llm","instruction":"…"}` handler's instruction is
/// added to the event trigger message.
///
/// It is deliberately distinct from any wording the server-wide instruction uses, so a
/// test (and a human reading `netget.log`) can tell the two apart.
pub const HANDLER_INSTRUCTION_HEADER: &str = "Handler instruction for this event";

/// Result from checking event handlers
pub enum EventHandlerResult {
    /// Handler executed successfully with result
    Handled(ExecutionResult),
    /// No handler configured or handler requested LLM fallback.
    ///
    /// `instruction` is `Some` only for an explicit `{"type":"llm","instruction":"…"}`
    /// handler; the caller must add it to the prompt for this event. It used to be
    /// dropped here behind a `// TODO`, which meant an MCP caller could configure a
    /// per-event instruction, get no error, and silently receive the server-wide
    /// instruction instead.
    FallbackToLlm { instruction: Option<String> },
}

/// Check and execute event handler for the given event
///
/// # Arguments
/// * `state` - Application state
/// * `server_id` - Server ID for context
/// * `connection_id` - Optional connection ID
/// * `event_type_id` - Event type identifier (e.g., "tcp_data_received")
/// * `event_description` - Human-readable event description
/// * `event_data` - Structured event data for scripts
/// * `protocol` - Optional protocol for action execution
///
/// # Returns
/// * `Ok(EventHandlerResult::Handled(...))` - Handler executed successfully
/// * `Ok(EventHandlerResult::FallbackToLlm { instruction: None })` - No handler or fallback requested
/// * `Err(_)` - Handler execution failed critically
pub async fn try_execute_event_handler(
    state: &AppState,
    server_id: ServerId,
    connection_id: Option<crate::server::connection::ConnectionId>,
    event_type_id: &str,
    event_description: &str,
    event_data: Option<serde_json::Value>,
    protocol: Option<&dyn Server>,
) -> Result<EventHandlerResult> {
    try_execute_event_handler_with_faults(
        state,
        server_id,
        connection_id,
        event_type_id,
        event_description,
        event_data,
        protocol,
        None,
    )
    .await
    .map(|(result, _fault)| result)
}

/// [`try_execute_event_handler`], also returning the faults the matched rule injected into
/// this event (`crate::faults`), and logging each to `status_tx` as well as the file.
///
/// The faults are decided here, for every kind of handler:
///
/// * a `fail` returns `Err` carrying [`crate::faults::FaultInjected`], which the caller's
///   fail-closed path answers exactly as it answers a model outage;
/// * a `drop`, or a transport fault that closes the connection before any byte of the answer,
///   returns `Handled` with no actions and the handler is not run;
/// * a delay holds a script's, static rule's or person's answer before it is executed, and an
///   `llm` rule's event before it is handed back for the model;
/// * `truncate_bytes` and `slow_drip` are armed on the connection's fault slot
///   (`crate::faults::transport`) for the bytes the answer writes.
///
/// A `Handled` result carries the fired faults in [`ExecutionResult::fault`] too.
#[allow(clippy::too_many_arguments)]
pub async fn try_execute_event_handler_with_faults(
    state: &AppState,
    server_id: ServerId,
    connection_id: Option<crate::server::connection::ConnectionId>,
    event_type_id: &str,
    event_description: &str,
    event_data: Option<serde_json::Value>,
    protocol: Option<&dyn Server>,
    status_tx: Option<&tokio::sync::mpsc::UnboundedSender<String>>,
) -> Result<(EventHandlerResult, Option<FiredFault>)> {
    if event_data.as_ref().is_some_and(|value| {
        !crate::utils::json_budget::within_budget(
            value,
            crate::scripting::event_handler::MAX_INTERPOLATION_BYTES,
            crate::scripting::event_handler::MAX_INTERPOLATION_NODES,
            crate::scripting::event_handler::MAX_INTERPOLATION_DEPTH,
        )
    }) {
        if let Some(value) = event_data {
            crate::utils::json_budget::drop_iteratively(value);
        }
        anyhow::bail!("event exceeds the shared JSON budget");
    }
    let private = event_data
        .as_ref()
        .is_some_and(crate::utils::redact::contains_credentials);

    // The rule and its faults are decided out here, before the request's tracing is
    // suppressed for a credential-bearing event: a fault line names the rule and the event
    // id, nothing of the payload.
    let config = state.get_event_handler_config(server_id).await;
    let mut fired = config
        .as_ref()
        .and_then(|config| config.find_rule_for(event_type_id, event_data.as_ref()))
        .and_then(|rule| {
            rule.faults
                .as_ref()
                .and_then(|faults| faults.decide(&rule.describe()))
        });
    // A new event on the connection ends whatever the last one armed; a fault that shapes
    // this event's answer is armed for the bytes written from here on.
    let shaping = fired
        .as_ref()
        .and_then(|fault| fault.transport)
        .filter(|transport| !transport.closes_before_answer());
    let wants_transport = fired.as_ref().is_some_and(|f| f.transport.is_some());
    let reachable = match connection_id {
        Some(connection_id) => {
            state.faults.begin_event(server_id, connection_id, shaping);
            wants_transport && state.faults.reaches(server_id, connection_id)
        }
        None => false,
    };
    if let Some(fault) = fired.as_mut() {
        fault.transport_applied = fault.transport.is_none() || reachable;
        let subject = match connection_id {
            Some(connection_id) => format!(
                "'{event_type_id}' (server #{}, connection {connection_id})",
                server_id.as_u32()
            ),
            None => format!("'{event_type_id}' (server #{})", server_id.as_u32()),
        };
        for line in fault.log_lines(&subject) {
            crate::logging::emit::Log::new(status_tx).info(line);
        }
    }

    let run = try_execute_event_handler_inner(
        state,
        server_id,
        connection_id,
        event_type_id,
        event_description,
        event_data,
        protocol,
        private,
        config,
        fired.clone(),
    );
    let result = if private {
        use tracing::instrument::WithSubscriber;
        run.with_subscriber(tracing::subscriber::NoSubscriber::default())
            .await
            .map_err(|e| match FaultInjected::find(&e) {
                // An injected failure carries nothing of the event; its category is what the
                // protocol's fail-closed path reads.
                Some(injected) => anyhow::Error::new(injected.clone()),
                None => anyhow::anyhow!("credential-bearing handler failed; diagnostics hidden"),
            })
    } else {
        run.await
    }?;
    Ok((result, fired))
}

/// The `language` values a script handler accepts, as the prompt and errors state them.
pub const SCRIPT_LANGUAGE_TOKENS: &str =
    "python (or python3, py), javascript (or js, node, nodejs), go (or golang), perl";

/// A script handler's `language`, or `None` when it names no language NetGet can run.
///
/// The one place the token is read, so that what the prompt advertises, what
/// `parse_event_handlers` accepts and what the executor runs cannot drift apart. The common
/// aliases are accepted because the model reads the prompt's runtime list ("Node.js
/// v20.0.0") and writes what it saw.
pub fn parse_script_language(language: &str) -> Option<crate::scripting::ScriptLanguage> {
    use crate::scripting::ScriptLanguage;
    match language.trim().to_ascii_lowercase().as_str() {
        "python" | "python3" | "py" => Some(ScriptLanguage::Python),
        "javascript" | "js" | "node" | "nodejs" | "node.js" => Some(ScriptLanguage::JavaScript),
        "go" | "golang" => Some(ScriptLanguage::Go),
        "perl" => Some(ScriptLanguage::Perl),
        _ => None,
    }
}

/// The languages a script handler may name on this machine, for the prompt: the token to
/// write, then the installed version, e.g. `` `python` (Python 3.11.0) ``. `only` narrows the
/// list to the operator's chosen language. A language that is not installed is left out,
/// because a handler naming it would fall back to the model at every event.
pub fn describe_script_languages(
    env: &crate::scripting::ScriptingEnvironment,
    only: Option<crate::scripting::ScriptLanguage>,
) -> String {
    use crate::scripting::ScriptLanguage;
    let installed = [
        (ScriptLanguage::Python, "python", env.python.as_deref(), ""),
        (
            ScriptLanguage::JavaScript,
            "javascript",
            env.javascript.as_deref(),
            "Node.js ",
        ),
        (ScriptLanguage::Go, "go", env.go.as_deref(), ""),
        (ScriptLanguage::Perl, "perl", env.perl.as_deref(), ""),
    ];
    let parts: Vec<String> = installed
        .iter()
        .filter(|(lang, ..)| only.is_none_or(|o| o == *lang))
        .filter_map(|(_, token, version, prefix)| {
            version.map(|v| format!("`{token}` ({prefix}{v})"))
        })
        .collect();
    if parts.is_empty() {
        "none installed on this machine".to_string()
    } else {
        parts.join(", ")
    }
}

#[allow(clippy::too_many_arguments)]
async fn try_execute_event_handler_inner(
    state: &AppState,
    server_id: ServerId,
    connection_id: Option<crate::server::connection::ConnectionId>,
    event_type_id: &str,
    event_description: &str,
    event_data: Option<serde_json::Value>,
    protocol: Option<&dyn Server>,
    private_payloads: bool,
    event_handler_config: Option<crate::scripting::EventHandlerConfig>,
    fired: Option<FiredFault>,
) -> Result<EventHandlerResult> {
    let Some(config) = event_handler_config else {
        // No event handler configuration - use LLM
        return Ok(EventHandlerResult::FallbackToLlm { instruction: None });
    };

    // Find the first rule that answers this event (pattern and any `match` conditions).
    let Some(handler_type) = config.find_handler_for(event_type_id, event_data.as_ref()) else {
        // No matching handler - use LLM
        debug!("No handler matches event '{}', using LLM", event_type_id);
        return Ok(EventHandlerResult::FallbackToLlm { instruction: None });
    };

    // A fault that decides the event by itself: nothing answers it, so the handler is not
    // run — no script is spawned, nobody is asked, no model call is made.
    if let Some(fault) = fired.as_ref().filter(|fault| fault.replaces_answer()) {
        if let Some(delay) = fault.delay {
            tokio::time::sleep(delay).await;
        }
        if let Some(Outcome::Fail(category)) = fault.outcome {
            return Err(anyhow::Error::new(FaultInjected {
                category,
                fired: fault.clone(),
            }));
        }
        if fault.closes_connection_first() {
            if let (Some(connection_id), Some(transport)) = (connection_id, fault.transport) {
                state
                    .faults
                    .close_now(server_id, connection_id, transport.reset);
            }
        }
        let mut result = ExecutionResult::new();
        result.fault = Some(fault.clone());
        return Ok(EventHandlerResult::Handled(result));
    }
    // How long the answer is held before it is executed.
    let hold = fired.as_ref().and_then(|fault| fault.delay);

    let mut outcome = match handler_type {
        EventHandlerType::Llm { instruction } => {
            // LLM handler explicitly configured with instruction: hand it back to the
            // caller, which adds it to this event's prompt.
            debug!(
                "LLM handler configured for event '{}' with instruction: {}",
                event_type_id, instruction
            );
            Ok(EventHandlerResult::FallbackToLlm {
                instruction: Some(instruction.to_string()),
            })
        }

        EventHandlerType::Script {
            language,
            code,
            resident,
            scope,
        } => {
            // Execute script handler
            execute_script_handler(
                state,
                server_id,
                connection_id,
                event_type_id,
                event_description,
                event_data,
                language,
                code,
                *resident,
                scope.as_deref(),
                protocol,
                private_payloads,
                hold,
            )
            .await
        }

        EventHandlerType::Static { actions } => {
            // Execute static handler (may interpolate {{event.field}} from event_data)
            execute_static_handler(
                state,
                server_id,
                connection_id,
                event_type_id,
                event_description,
                actions,
                event_data.as_ref(),
                protocol,
                hold,
            )
            .await
        }

        EventHandlerType::Manual { timeout_secs } => {
            let actions = await_manual_answer(
                state,
                crate::state::intercepts::InterceptOwner::Server(server_id),
                connection_id.map(|c| c.as_u32()),
                event_type_id,
                event_description,
                event_data.clone(),
                *timeout_secs,
            )
            .await?;
            // The operator's actions run exactly as a static handler's would —
            // same interpolation, same executor — so "manual" is a static
            // response composed at answer time rather than configured up front.
            execute_static_handler(
                state,
                server_id,
                connection_id,
                event_type_id,
                event_description,
                &actions,
                event_data.as_ref(),
                protocol,
                hold,
            )
            .await
        }

        // A real server answers; its answer is executed as given and recorded as its own.
        EventHandlerType::Upstream {
            address,
            timeout_secs,
        } => crate::llm::upstream::answer_from_upstream(
            state,
            server_id,
            connection_id,
            event_type_id,
            &crate::llm::upstream::UpstreamTarget::new(address.clone(), *timeout_secs),
            event_data.as_ref(),
            protocol,
            hold,
        )
        .await
        .map(EventHandlerResult::Handled),
    }?;

    match &mut outcome {
        // The handler's actions were held before they were executed; say so on the result.
        EventHandlerResult::Handled(result) => {
            result.fault = fired;
            if let Some(kind) = rule_kind(handler_type) {
                state.metrics.rule_hit(
                    crate::state::AccessLogOwner::Server(server_id.as_u32()),
                    kind,
                );
            }
        }
        // The model answers this one (an `llm` rule, or a script that could not): the event
        // is held here, so the answer reaches the peer no sooner than the delay.
        EventHandlerResult::FallbackToLlm { .. } => hold_answer(hold).await,
    }
    Ok(outcome)
}

/// The metrics key for a rule that answered an event itself (`None` for an `llm` rule, which
/// hands the event to the model).
fn rule_kind(handler: &EventHandlerType) -> Option<&'static str> {
    use crate::state::metrics::rule_kind;
    match handler {
        EventHandlerType::Script { .. } => Some(rule_kind::SCRIPT),
        EventHandlerType::Static { .. } => Some(rule_kind::STATIC),
        EventHandlerType::Manual { .. } => Some(rule_kind::MANUAL),
        EventHandlerType::Upstream { .. } => Some(rule_kind::UPSTREAM),
        EventHandlerType::Llm { .. } => None,
    }
}

/// Hold an answer for an injected delay before it is executed.
async fn hold_answer(hold: Option<std::time::Duration>) {
    if let Some(delay) = hold {
        tokio::time::sleep(delay).await;
    }
}

/// Park an event for the operator and wait for their actions.
///
/// Shared by the server and client dispatchers. On timeout, dismissal, or a
/// dead channel this returns `Err`, which the caller propagates — landing on
/// the same fail-closed path as an LLM failure, so the peer gets a category
/// error (`crate::utils::wire_failure`), never silence and never an invented
/// success.
async fn await_manual_answer(
    state: &AppState,
    owner: crate::state::intercepts::InterceptOwner,
    connection_id: Option<u32>,
    event_type_id: &str,
    event_description: &str,
    event_data: Option<serde_json::Value>,
    timeout_secs: u64,
) -> Result<Vec<serde_json::Value>> {
    let (id, reply_rx) = state
        .park_intercept(
            owner,
            connection_id,
            event_type_id,
            event_description,
            event_data,
            timeout_secs,
        )
        .await;
    tracing::info!(
        "manual handler: event '{}' parked as intercept #{} — waiting up to {}s for an \
         operator answer at the dashboard",
        event_type_id,
        id,
        timeout_secs
    );

    match tokio::time::timeout(std::time::Duration::from_secs(timeout_secs), reply_rx).await {
        Ok(Ok(actions)) => {
            debug!(
                "manual handler: intercept #{} answered with {} action(s)",
                id,
                actions.len()
            );
            Ok(actions)
        }
        Ok(Err(_)) => {
            // Sender dropped: its connection or instance ended and `AppState` withdrew it, or
            // the operator refused it. Fail closed, now, saying which.
            if let Some(why) = state.intercept_target_ended(owner, connection_id).await {
                anyhow::bail!(
                    "manual handler: request #{id} for event '{event_type_id}' was withdrawn \
                     unanswered: its {why}"
                )
            }
            anyhow::bail!(
                "manual handler: the operator dismissed request #{id} for event '{event_type_id}'"
            )
        }
        Err(_) => {
            state.remove_intercept(id).await;
            warn!(
                "manual handler: intercept #{} for event '{}' got no operator answer within \
                 {}s — failing closed",
                id, event_type_id, timeout_secs
            );
            anyhow::bail!(
                "manual handler: no operator answer within {timeout_secs}s for event \
                 '{event_type_id}'"
            )
        }
    }
}

/// Result from checking a **client's** event handlers.
///
/// Unlike the server variant, `Handled` carries the raw action JSON rather than
/// an `ExecutionResult`: for servers, handler actions are executed centrally
/// via `execute_actions` + the `Server` trait, but a client's protocol actions
/// can only be executed by its own connection loop, which owns the socket. The
/// caller (`client::llm_budget::call_llm_for_client`) returns these actions to
/// the loop exactly as it returns LLM-produced ones, so the loop cannot tell —
/// and need not care — which source answered.
pub enum ClientEventHandlerResult {
    /// Handler produced actions for the client's loop to execute.
    Handled { actions: Vec<serde_json::Value> },
    /// No handler configured or handler requested LLM fallback. `instruction`
    /// is `Some` only for an explicit `{"type":"llm","instruction":"…"}`
    /// handler; the caller must add it to the prompt for this event.
    FallbackToLlm { instruction: Option<String> },
}

/// Check and execute the configured event handler for a **client** event.
///
/// The client mirror of [`try_execute_event_handler`]. Reads the client's own
/// `event_handler_config` (stored since forever, dispatched from nowhere until
/// now), matches first-match-wins, and:
/// - `Static` — interpolates `{{event.field}}` references and returns the
///   rendered actions. An unresolvable reference is a hard `Err`, same as the
///   server path.
/// - `Script` — runs the script with a client-shaped `ScriptInput` (`client`
///   set, `server` absent) and returns its actions. A script failure falls
///   back to the LLM, same as the server path.
/// - `Llm { instruction }` — falls back with the per-event instruction.
pub async fn try_execute_client_event_handler(
    state: &AppState,
    client_id: crate::state::ClientId,
    event_type_id: &str,
    event_description: &str,
    event_data: Option<serde_json::Value>,
) -> Result<ClientEventHandlerResult> {
    try_execute_client_event_handler_with_privacy(
        state,
        client_id,
        event_type_id,
        event_description,
        event_data,
        false,
    )
    .await
}

/// The shared client dispatcher with a request-local credential logging policy.
pub async fn try_execute_client_event_handler_with_privacy(
    state: &AppState,
    client_id: crate::state::ClientId,
    event_type_id: &str,
    event_description: &str,
    event_data: Option<serde_json::Value>,
    private_payloads: bool,
) -> Result<ClientEventHandlerResult> {
    try_execute_client_event_handler_with_faults(
        state,
        client_id,
        event_type_id,
        event_description,
        event_data,
        private_payloads,
        None,
    )
    .await
    .map(|(result, _fault)| result)
}

/// The client dispatcher, also returning the faults the matched rule injected into this event
/// (`crate::faults`) and logging each to `status_tx` as well as the file.
///
/// A client has the protocol-independent faults: a delay holds the handler's actions (or the
/// event, for an `llm` rule) before they are handed to the client's loop, a `drop` returns no
/// actions without running the handler, and a `fail` returns `Err` carrying
/// [`crate::faults::FaultInjected`] — what the client's loop does when its model fails.
/// Transport faults act on a server's connections and are refused for a client when its rules
/// are parsed.
#[allow(clippy::too_many_arguments)]
pub async fn try_execute_client_event_handler_with_faults(
    state: &AppState,
    client_id: crate::state::ClientId,
    event_type_id: &str,
    event_description: &str,
    event_data: Option<serde_json::Value>,
    private_payloads: bool,
    status_tx: Option<&tokio::sync::mpsc::UnboundedSender<String>>,
) -> Result<(ClientEventHandlerResult, Option<FiredFault>)> {
    if event_data.as_ref().is_some_and(|value| {
        !crate::utils::json_budget::within_budget(
            value,
            crate::scripting::event_handler::MAX_INTERPOLATION_BYTES,
            crate::scripting::event_handler::MAX_INTERPOLATION_NODES,
            crate::scripting::event_handler::MAX_INTERPOLATION_DEPTH,
        )
    }) {
        if let Some(value) = event_data {
            crate::utils::json_budget::drop_iteratively(value);
        }
        anyhow::bail!("event exceeds the shared JSON budget");
    }
    let private_payloads = private_payloads
        || event_data
            .as_ref()
            .is_some_and(crate::utils::redact::contains_credentials);

    // Decided before the request's tracing is suppressed; see the server dispatcher.
    let config = state.get_client_event_handler_config(client_id).await;
    let mut fired = config
        .as_ref()
        .and_then(|config| config.find_rule_for(event_type_id, event_data.as_ref()))
        .and_then(|rule| {
            rule.faults
                .as_ref()
                .and_then(|faults| faults.decide(&rule.describe()))
        });
    if let Some(fault) = fired.as_mut() {
        // No client has a transport fault seam; one configured past the parser cannot act.
        fault.transport_applied = fault.transport.is_none();
        let subject = format!("'{event_type_id}' (client #{})", client_id.as_u32());
        for line in fault.log_lines(&subject) {
            crate::logging::emit::Log::new(status_tx).info(line);
        }
    }

    let run = try_execute_client_event_handler_inner(
        state,
        client_id,
        event_type_id,
        event_description,
        event_data,
        private_payloads,
        config,
        fired.clone(),
    );
    let result = if private_payloads {
        use tracing::instrument::WithSubscriber;
        run.with_subscriber(tracing::subscriber::NoSubscriber::default())
            .await
            .map_err(crate::utils::redact::hide_error_details)
    } else {
        run.await
    }?;
    Ok((result, fired))
}

#[allow(clippy::too_many_arguments)]
async fn try_execute_client_event_handler_inner(
    state: &AppState,
    client_id: crate::state::ClientId,
    event_type_id: &str,
    event_description: &str,
    event_data: Option<serde_json::Value>,
    private_payloads: bool,
    config: Option<crate::scripting::EventHandlerConfig>,
    fired: Option<FiredFault>,
) -> Result<ClientEventHandlerResult> {
    let Some(config) = config else {
        return Ok(ClientEventHandlerResult::FallbackToLlm { instruction: None });
    };

    let Some(handler_type) = config.find_handler_for(event_type_id, event_data.as_ref()) else {
        debug!(
            "No client handler matches event '{}', using LLM",
            event_type_id
        );
        return Ok(ClientEventHandlerResult::FallbackToLlm { instruction: None });
    };

    // A fault that decides the event by itself: the handler is not run.
    if let Some(fault) = fired.as_ref().filter(|fault| fault.outcome.is_some()) {
        hold_answer(fault.delay).await;
        return match fault.outcome {
            Some(Outcome::Fail(category)) => Err(anyhow::Error::new(FaultInjected {
                category,
                fired: fault.clone(),
            })),
            _ => Ok(ClientEventHandlerResult::Handled {
                actions: Vec::new(),
            }),
        };
    }

    let outcome = dispatch_client_handler(
        state,
        client_id,
        event_type_id,
        event_description,
        event_data,
        private_payloads,
        handler_type,
    )
    .await?;
    if matches!(outcome, ClientEventHandlerResult::Handled { .. }) {
        if let Some(kind) = rule_kind(handler_type) {
            state.metrics.rule_hit(
                crate::state::AccessLogOwner::Client(client_id.as_u32()),
                kind,
            );
        }
    }
    // The client's own loop executes what is returned, so holding the return holds the answer.
    hold_answer(fired.as_ref().and_then(|fault| fault.delay)).await;
    Ok(outcome)
}

#[allow(clippy::too_many_arguments)]
async fn dispatch_client_handler(
    state: &AppState,
    client_id: crate::state::ClientId,
    event_type_id: &str,
    event_description: &str,
    event_data: Option<serde_json::Value>,
    private_payloads: bool,
    handler_type: &EventHandlerType,
) -> Result<ClientEventHandlerResult> {
    match handler_type {
        EventHandlerType::Llm { instruction } => Ok(ClientEventHandlerResult::FallbackToLlm {
            instruction: Some(instruction.to_string()),
        }),

        EventHandlerType::Static { actions } => {
            debug!(
                "Static client handler executing for event '{}' ({} actions)",
                event_type_id,
                actions.len()
            );
            let actions =
                crate::scripting::event_handler::interpolate_actions(actions, event_data.as_ref())
                    .with_context(|| {
                        format!(
                            "Static handler for client event '{}' could not be rendered",
                            event_type_id
                        )
                    })?;
            Ok(ClientEventHandlerResult::Handled { actions })
        }

        EventHandlerType::Script {
            language,
            code,
            resident,
            scope,
        } => {
            execute_client_script_handler(
                state,
                client_id,
                event_type_id,
                event_description,
                event_data,
                language,
                code,
                *resident,
                scope.as_deref(),
                private_payloads,
            )
            .await
        }

        EventHandlerType::Manual { timeout_secs } => {
            let actions = await_manual_answer(
                state,
                crate::state::intercepts::InterceptOwner::Client(client_id),
                None,
                event_type_id,
                event_description,
                event_data.clone(),
                *timeout_secs,
            )
            .await?;
            // Interpolate exactly as a static handler would, then hand the
            // actions to the client's own loop — only it owns the socket.
            let actions =
                crate::scripting::event_handler::interpolate_actions(&actions, event_data.as_ref())
                    .with_context(|| {
                        format!(
                            "Manual answer for client event '{}' could not be rendered",
                            event_type_id
                        )
                    })?;
            Ok(ClientEventHandlerResult::Handled { actions })
        }

        // Refused when a client's rules are parsed; one built some other way fails closed.
        EventHandlerType::Upstream { .. } => anyhow::bail!(
            "an upstream rule answers server events only; client event '{event_type_id}' has \
             no real server to stand in for"
        ),
    }
}

/// Execute a script handler in client context, returning its actions for the
/// client's loop.
#[allow(clippy::too_many_arguments)]
async fn execute_client_script_handler(
    state: &AppState,
    client_id: crate::state::ClientId,
    event_type_id: &str,
    event_description: &str,
    event_data: Option<serde_json::Value>,
    language: &str,
    code: &str,
    resident: bool,
    scope: Option<&str>,
    private_payloads: bool,
) -> Result<ClientEventHandlerResult> {
    let Some(client) = state.get_client(client_id).await else {
        warn!(
            "Client #{} not found for script execution",
            client_id.as_u32()
        );
        return Ok(ClientEventHandlerResult::FallbackToLlm { instruction: None });
    };

    let event_json =
        event_data.unwrap_or_else(|| serde_json::json!({"description": event_description}));

    let script_input = crate::scripting::types::ScriptInput {
        event_type_id: event_type_id.to_string(),
        server: None,
        client: Some(crate::scripting::types::ClientContext {
            id: client.id.as_u32(),
            remote_addr: client.remote_addr.clone(),
            protocol: client.protocol_name.clone(),
            memory: client.memory.clone(),
            instruction: client.instruction.clone(),
        }),
        connection: None,
        event: event_json,
    };

    // `parse_event_handlers` refuses an unknown language when the handler is configured,
    // so this arm is reached only by a config built some other way.
    let Some(script_language) = parse_script_language(language) else {
        warn!(
            "Unknown script language '{}' (accepted: {}), falling back to LLM",
            language, SCRIPT_LANGUAGE_TOKENS
        );
        return Ok(ClientEventHandlerResult::FallbackToLlm { instruction: None });
    };

    let scripting_env = state.get_scripting_env().await;
    if !scripting_env.is_available(script_language) {
        warn!(
            "Script language {} not available, falling back to LLM",
            script_language.as_str()
        );
        return Ok(ClientEventHandlerResult::FallbackToLlm { instruction: None });
    }

    let script_config = crate::scripting::types::ScriptConfig {
        language: script_language,
        source: crate::scripting::types::ScriptSource::Inline(code.to_string()),
        handles_contexts: vec![event_type_id.to_string()],
    };

    let use_resident =
        resident && crate::scripting::resident::resident_language_supported(script_language);
    if resident && !use_resident {
        warn!(
            "Resident mode requested for '{}' but that language runs per-event only; \
             falling back to per-event execution",
            script_language.as_str()
        );
    }

    let script_result = if private_payloads {
        use tracing::instrument::WithSubscriber;
        let run = async {
            if use_resident {
                crate::scripting::ResidentScriptManager::dispatch_private(
                    &script_config,
                    &script_input,
                    crate::scripting::ResidentScope::parse(scope),
                )
                .await
            } else {
                crate::scripting::executor::execute_script_async(&script_config, &script_input)
                    .await
            }
        };
        run.with_subscriber(tracing::subscriber::NoSubscriber::default())
            .await
            .map_err(|_| anyhow::anyhow!("credential-bearing script failed; diagnostics hidden"))
    } else if use_resident {
        crate::scripting::ResidentScriptManager::dispatch(
            &script_config,
            &script_input,
            crate::scripting::ResidentScope::parse(scope),
        )
        .await
    } else {
        crate::scripting::executor::execute_script_async(&script_config, &script_input).await
    };

    match script_result {
        Ok(response) => {
            debug!(
                "Script handled client event '{}' ({} actions)",
                event_type_id,
                response.actions.len()
            );
            Ok(ClientEventHandlerResult::Handled {
                actions: response.actions,
            })
        }
        Err(e) => {
            warn!("Client script execution failed: {}, falling back to LLM", e);
            Ok(ClientEventHandlerResult::FallbackToLlm { instruction: None })
        }
    }
}

/// Execute a script handler
#[allow(clippy::too_many_arguments)]
async fn execute_script_handler(
    state: &AppState,
    server_id: ServerId,
    connection_id: Option<crate::server::connection::ConnectionId>,
    event_type_id: &str,
    event_description: &str,
    event_data: Option<serde_json::Value>,
    language: &str,
    code: &str,
    resident: bool,
    scope: Option<&str>,
    protocol: Option<&dyn Server>,
    private_payloads: bool,
    hold: Option<std::time::Duration>,
) -> Result<EventHandlerResult> {
    // Get server info to build script input
    let server_info = state.get_server(server_id).await;

    let Some(server) = server_info else {
        warn!(
            "Server #{} not found for script execution",
            server_id.as_u32()
        );
        return Ok(EventHandlerResult::FallbackToLlm { instruction: None });
    };

    // Build connection context if available
    let connection_context = if let Some(conn_id) = connection_id {
        server.connections.get(&conn_id).map(|conn_state| {
            crate::scripting::types::ConnectionContext {
                id: conn_id.to_string(),
                remote_addr: conn_state.remote_addr.to_string(),
                bytes_received: conn_state.bytes_received,
                bytes_sent: conn_state.bytes_sent,
            }
        })
    } else {
        None
    };

    // Build structured input for script
    let event_json =
        event_data.unwrap_or_else(|| serde_json::json!({"description": event_description}));

    let script_input = crate::scripting::types::ScriptInput {
        event_type_id: event_type_id.to_string(),
        client: None,
        server: Some(crate::scripting::types::ServerContext {
            id: server.id.as_u32(),
            port: server.port,
            stack: crate::protocol::server_registry::registry()
                .stack_name_by_protocol(&server.protocol_name)
                .unwrap_or("UNKNOWN")
                .to_string(),
            memory: server.memory.clone(),
            instruction: server.instruction.clone(),
        }),
        connection: connection_context,
        event: event_json,
    };

    // Parse language
    // `parse_event_handlers` refuses an unknown language when the handler is configured,
    // so this arm is reached only by a config built some other way.
    let Some(script_language) = parse_script_language(language) else {
        warn!(
            "Unknown script language '{}' (accepted: {}), falling back to LLM",
            language, SCRIPT_LANGUAGE_TOKENS
        );
        return Ok(EventHandlerResult::FallbackToLlm { instruction: None });
    };

    // Check if language is available
    let scripting_env = state.get_scripting_env().await;
    if !scripting_env.is_available(script_language) {
        warn!(
            "Script language {} not available, falling back to LLM",
            script_language.as_str()
        );
        return Ok(EventHandlerResult::FallbackToLlm { instruction: None });
    }

    // Build ScriptConfig for execution
    let script_config = crate::scripting::types::ScriptConfig {
        language: script_language,
        source: crate::scripting::types::ScriptSource::Inline(code.to_string()),
        handles_contexts: vec![event_type_id.to_string()],
    };

    // Choose resident (persistent) or per-event execution.
    //
    // Resident mode is opt-in and keeps one interpreter process alive per scope
    // so in-process state survives between events. A resident handler for a
    // language that has no persistent form (Go) transparently falls back to the
    // per-event path so the request is still handled.
    let use_resident =
        resident && crate::scripting::resident::resident_language_supported(script_language);
    if resident && !use_resident {
        warn!(
            "Resident mode requested for '{}' but that language runs per-event only; \
             falling back to per-event execution",
            script_language.as_str()
        );
    }

    let script_result = if private_payloads {
        use tracing::instrument::WithSubscriber;
        let run = async {
            if use_resident {
                crate::scripting::ResidentScriptManager::dispatch_private(
                    &script_config,
                    &script_input,
                    crate::scripting::ResidentScope::parse(scope),
                )
                .await
            } else {
                crate::scripting::executor::execute_script_async(&script_config, &script_input)
                    .await
            }
        };
        run.with_subscriber(tracing::subscriber::NoSubscriber::default())
            .await
            .map_err(|_| anyhow::anyhow!("credential-bearing script failed; diagnostics hidden"))
    } else if use_resident {
        let resident_scope = crate::scripting::ResidentScope::parse(scope);
        crate::scripting::ResidentScriptManager::dispatch(
            &script_config,
            &script_input,
            resident_scope,
        )
        .await
    } else {
        crate::scripting::executor::execute_script_async(&script_config, &script_input).await
    };

    // Execute the script
    match script_result {
        Ok(response) => {
            debug!(
                "Script handled event '{}' ({} actions)",
                event_type_id,
                response.actions.len()
            );

            // Register SCRIPT conversation for tracking
            let truncated_desc = if private_payloads {
                "SCRIPT credential-bearing event".to_string()
            } else {
                format!(
                    "SCRIPT \"{}\"",
                    crate::utils::truncate_for_log(event_description, 27)
                )
            };
            let conv_id = format!(
                "script-{}-{:x}",
                crate::utils::clock::SystemTime::now()
                    .duration_since(crate::utils::clock::UNIX_EPOCH)
                    .unwrap()
                    .as_millis(),
                rand::random::<u32>()
            );
            state
                .register_conversation(
                    conv_id.clone(),
                    crate::state::app_state::ConversationSource::Network {
                        server_id,
                        connection_id,
                    },
                    truncated_desc,
                )
                .await;

            // Execute the script's actions with server context, after any injected delay
            hold_answer(hold).await;
            let result = execute_actions_on_connection(
                response.actions,
                state,
                protocol,
                Some(server_id),
                None,
                connection_id,
            )
            .await
            .context("Failed to execute script actions")?;

            // End conversation tracking
            state.end_conversation(&conv_id).await;

            Ok(EventHandlerResult::Handled(result))
        }
        Err(e) => {
            warn!("Script execution failed: {}, falling back to LLM", e);
            Ok(EventHandlerResult::FallbackToLlm { instruction: None })
        }
    }
}

/// Execute a static handler
///
/// Before dispatch, every `{{event.field}}` reference in the configured actions is
/// replaced with the matching value from `event_data`. A whole-string reference keeps the
/// referenced value's JSON type, which is what makes static mode usable for protocols that
/// must echo a correlation id (DNS `query_id`, DHCP `xid`, SNMP `request-id`, STUN
/// transaction id). See `crate::scripting::event_handler` for the full syntax.
///
/// Actions with no references are passed through untouched. An unresolvable reference is a
/// hard error rather than a silent `null`, so a typo'd field name cannot look like it works.
#[allow(clippy::too_many_arguments)]
async fn execute_static_handler(
    state: &AppState,
    server_id: ServerId,
    connection_id: Option<crate::server::connection::ConnectionId>,
    event_type_id: &str,
    event_description: &str,
    actions: &[serde_json::Value],
    event_data: Option<&serde_json::Value>,
    protocol: Option<&dyn Server>,
    hold: Option<std::time::Duration>,
) -> Result<EventHandlerResult> {
    debug!(
        "Static handler executing for event '{}' ({} actions)",
        event_type_id,
        actions.len()
    );

    // Substitute {{event.…}} references from the triggering event
    let actions = match crate::scripting::event_handler::interpolate_actions(actions, event_data) {
        Ok(actions) => actions,
        Err(e) => {
            error!(
                "Static handler for event '{}' has an unresolvable reference: {}",
                event_type_id, e
            );
            return Err(e).with_context(|| {
                format!(
                    "Static handler for event '{}' could not be rendered",
                    event_type_id
                )
            });
        }
    };

    // Execute the static actions with server context, and the connection for its own memory,
    // after any injected delay
    hold_answer(hold).await;
    let result = execute_actions_on_connection(
        actions,
        state,
        protocol,
        Some(server_id),
        None,
        connection_id,
    )
    .await
    .context("Failed to execute static actions")?;

    // Log as STATIC interaction (no conversation tracking needed for static responses)
    debug!("Static handler completed: {}", event_description);

    Ok(EventHandlerResult::Handled(result))
}

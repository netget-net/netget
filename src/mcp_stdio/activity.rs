//! What `client_status` / `server_status` say about an instance's behaviour: the event
//! handlers it runs, how many events it has handled and who answered them, and its most
//! recent access-log entries.
//!
//! All of it is read from state other tools already expose — the handler table
//! (`update_client` / `update_server` set it) and the access log (`list_access_logs`,
//! `get_access_log`) — so status and the log cannot disagree about what happened.

use crate::scripting::{EventHandlerConfig, EventHandlerType};
use crate::state::app_state::{AccessLogEntry, AccessLogOwner, AppState};

use super::tools::{summarize_request, summarize_response};

/// How many recent events a status shows.
pub const RECENT_EVENTS_IN_STATUS: usize = 5;

/// Wall-clock now, in Unix milliseconds (the access log's clock).
pub fn now_unix_ms() -> u64 {
    crate::utils::clock::SystemTime::now()
        .duration_since(crate::utils::clock::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// One access-log entry as a list line: id, age, owner (when `with_owner`), event type,
/// request summary, the actions it was answered with, and what answered it.
pub fn access_log_line(entry: &AccessLogEntry, now_ms: u64, with_owner: bool) -> String {
    let age = now_ms.saturating_sub(entry.unix_ms) / 1000;
    let owner = if with_owner {
        let who = match (entry.server_id, entry.client_id) {
            (Some(id), _) => format!("server #{id}"),
            (None, Some(id)) => format!("client #{id}"),
            (None, None) => "unknown".to_string(),
        };
        format!(" {} ({}) —", who, entry.protocol)
    } else {
        String::new()
    };
    format!(
        "- **#{}** [{}s ago]{} {} — {} → {}{}{}\n",
        entry.id,
        age,
        owner,
        entry.event_type,
        summarize_request(&entry.request),
        summarize_response(&entry.response),
        entry
            .answered_by
            .as_deref()
            .map(|by| format!(" (answered by {by})"))
            .unwrap_or_default(),
        entry
            .fault
            .as_ref()
            .map(|fault| format!(" ⚡ fault injected: {}", describe_fault(fault)))
            .unwrap_or_default(),
    )
}

/// An access-log entry's `fault` on one line: `delay 3000ms, fail (overloaded)`.
pub fn describe_fault(fault: &serde_json::Value) -> String {
    let fired: Vec<String> = fault
        .get("fired")
        .and_then(|kinds| kinds.as_array())
        .map(|kinds| {
            kinds
                .iter()
                .filter_map(|kind| kind.as_str())
                .map(|kind| match kind {
                    "delay" => match fault.get("delay_ms").and_then(|ms| ms.as_u64()) {
                        Some(ms) => format!("delay {ms}ms"),
                        None => "delay".to_string(),
                    },
                    "fail" => match fault.get("fail").and_then(|category| category.as_str()) {
                        Some(category) => format!("fail ({category})"),
                        None => "fail".to_string(),
                    },
                    "truncate" => match fault.get("truncate_bytes").and_then(|n| n.as_u64()) {
                        Some(n) => format!("truncate after {n} bytes"),
                        None => "truncate".to_string(),
                    },
                    "slow_drip" => match fault.get("slow_drip").and_then(|rate| rate.as_u64()) {
                        Some(rate) => format!("slow drip {rate} B/s"),
                        None => "slow drip".to_string(),
                    },
                    "not_applied" => "transport fault not applied (no connection)".to_string(),
                    other => other.to_string(),
                })
                .collect()
        })
        .unwrap_or_default();
    if fired.is_empty() {
        fault.to_string()
    } else {
        fired.join(", ")
    }
}

/// One handler as an operator reads it: `pattern → kind: detail`.
fn describe_handler_type(handler: &EventHandlerType) -> String {
    match handler {
        EventHandlerType::Llm { instruction } => {
            if instruction.trim().is_empty() {
                "model".to_string()
            } else {
                format!(
                    "model: \"{}\"",
                    crate::utils::truncate_with_suffix(instruction.trim(), 80, "…")
                )
            }
        }
        EventHandlerType::Script {
            language, resident, ..
        } => format!(
            "script ({language}{})",
            if *resident { ", resident" } else { "" }
        ),
        EventHandlerType::Static { actions } => {
            let names: Vec<&str> = actions
                .iter()
                .filter_map(|a| a.get("type").and_then(|t| t.as_str()))
                .collect();
            if names.is_empty() {
                "static: answer with nothing".to_string()
            } else {
                format!("static: {}", names.join(", "))
            }
        }
        EventHandlerType::Manual { timeout_secs } => {
            format!("manual (you answer via answer_intercept; fails closed after {timeout_secs}s)")
        }
        EventHandlerType::Upstream {
            address,
            timeout_secs,
        } => format!(
            "upstream: the real server at {address} answers (recorded as \"upstream\"; fails \
             closed after {timeout_secs}s)"
        ),
    }
}

/// The `### Event handlers` section: each rule in match order, first match wins.
pub fn handlers_section(config: Option<&EventHandlerConfig>) -> String {
    let handlers = config.map(|c| c.handlers.as_slice()).unwrap_or_default();
    if handlers.is_empty() {
        return "- **Event handlers**: none — every event goes to the model\n".to_string();
    }
    let mut out = String::from("\n### Event handlers (first match wins)\n\n");
    for (index, handler) in handlers.iter().enumerate() {
        out.push_str(&format!(
            "{}. `{}` → {}{}\n",
            index + 1,
            handler.describe(),
            describe_handler_type(&handler.handler),
            match &handler.faults {
                Some(faults) => format!(" — injects faults: {}", faults.summary()),
                None => String::new(),
            }
        ));
    }
    if !handlers
        .iter()
        .any(|h| matches!(h.event_pattern, crate::scripting::EventPattern::Wildcard))
    {
        out.push_str("Events no rule matches go to the model.\n");
    }
    out
}

/// The `### Metrics` lines for one instance (`crate::state::metrics`): connections, model
/// calls and their latency, rule hits by kind, failed events by the category the peer was
/// told, and answer latency. `get_metrics` has the same counters as Prometheus text.
pub fn metrics_section(m: &crate::state::metrics::InstanceMetrics) -> String {
    use crate::state::metrics::{failure_category, human_secs, Latency};
    let latency = |l: &Latency| match (l.mean_secs(), l.quantile_bound_secs(0.95)) {
        (Some(mean), Some(p95)) => format!(
            "avg {} · p95 ≤ {} · max {} over {}",
            human_secs(mean),
            human_secs(p95),
            human_secs(l.max_secs),
            l.count
        ),
        _ => "none yet".to_string(),
    };
    let mut out = String::from("\n### Metrics\n\n");
    out.push_str(&format!("- **Connections accepted**: {}\n", m.connections));
    out.push_str(&format!(
        "- **Model calls made**: {} ({} failed); time per call: {}\n",
        m.model_calls,
        m.model_call_failures,
        latency(&m.model_latency)
    ));
    let hits: Vec<String> = m
        .rule_hits
        .iter()
        .map(|(k, n)| format!("{k} {n}"))
        .collect();
    out.push_str(&format!(
        "- **Answered by rules**: {}\n",
        if hits.is_empty() {
            "none".to_string()
        } else {
            hits.join(", ")
        }
    ));
    out.push_str(&format!(
        "- **Failed events by what the peer was told**: {} {}, {} {}\n",
        failure_category::OVERLOADED,
        m.failures.get(failure_category::OVERLOADED).unwrap_or(&0),
        failure_category::UNAVAILABLE,
        m.failures.get(failure_category::UNAVAILABLE).unwrap_or(&0),
    ));
    out.push_str(&format!(
        "- **Time to answer an event**: {}\n",
        latency(&m.event_latency)
    ));
    out
}

/// The `### Activity` and `### Recent events` sections for one instance.
///
/// `llm_calls` is a client's `(used, limit)` model-call budget, where it has one.
pub async fn activity_section(
    state: &AppState,
    owner: AccessLogOwner,
    llm_calls: Option<(u32, u32)>,
) -> String {
    let activity = state.access_activity(owner).await;
    let recent = state
        .list_access_logs_for(Some(owner), Some(RECENT_EVENTS_IN_STATUS))
        .await;
    let now_ms = now_unix_ms();
    let (kind, id) = match owner {
        AccessLogOwner::Server(id) => ("server", id),
        AccessLogOwner::Client(id) => ("client", id),
    };

    let mut out = String::from("\n### Activity\n\n");
    let failed_key = crate::state::app_state::FAILED_EVENT_KEY;
    let breakdown: Vec<String> = activity
        .answered_by
        .iter()
        .filter(|(by, _)| by.as_str() != failed_key)
        .map(|(by, n)| format!("{by} {n}"))
        .collect();
    let failed = activity.answered_by.get(failed_key).copied().unwrap_or(0);
    let mut parts = Vec::new();
    if !breakdown.is_empty() {
        parts.push(format!("answered by: {}", breakdown.join(", ")));
    }
    if failed > 0 {
        parts.push(format!(
            "{failed} failed with no answer — each recent event below says why"
        ));
    }
    out.push_str(&format!(
        "- **Events handled**: {}{}\n",
        activity.events,
        if parts.is_empty() {
            String::new()
        } else {
            format!(" ({})", parts.join("; "))
        }
    ));
    out.push_str(&format!(
        "- **Actions answered with**: {}{}\n",
        activity.actions,
        if matches!(owner, AccessLogOwner::Client(_)) {
            " (as produced; the client's own loop executes them)"
        } else {
            ""
        }
    ));
    out.push_str(&format!(
        "- **Actions sent by hand**: {}\n",
        activity.injected
    ));
    if let Some(last) = activity.last_unix_ms {
        out.push_str(&format!(
            "- **Last event**: {}s ago\n",
            now_ms.saturating_sub(last) / 1000
        ));
    }
    if let Some((used, limit)) = llm_calls {
        if limit == 0 {
            out.push_str(&format!("- **Model calls**: {used} (no limit)\n"));
        } else {
            out.push_str(&format!("- **Model calls**: {used} of {limit}\n"));
        }
    }
    out.push_str(&metrics_section(&state.metrics.get(owner)));

    if recent.is_empty() {
        out.push_str(
            "\nNo events recorded yet. An event is recorded once it has been answered, or once \
             answering it has failed.\n",
        );
        return out;
    }
    out.push_str(&format!(
        "\n### Recent events (newest first)\n\n\
         More with `list_access_logs {{\"{kind}_id\": {id}}}`; one in full with \
         `get_access_log {{\"id\": …}}`.\n\n"
    ));
    for entry in &recent {
        out.push_str(&access_log_line(entry, now_ms, false));
    }
    out
}

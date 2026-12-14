//! Recording a real server: the `upstream` handler.
//!
//! A rule `{"event_pattern": "*", "handler": {"type": "upstream", "address": "127.0.0.1:6379"}}`
//! makes a NetGet server a recording proxy in front of a real server of the same protocol. Each
//! matched event is handed to the protocol's own [`Server::forward_to_upstream`], which puts the
//! request on the wire to `address` and translates the real server's answer into the protocol's
//! own actions — `send_http_response {status, headers, body}`, `redis_bulk_string {value}` —
//! exactly the JSON the model or a static rule would have produced. Those actions are executed
//! like any rule's, so the peer gets the real server's answer, and the access log records them
//! with `answered_by: "upstream"`. `export_rules` (`crate::llm::rule_export`) reads those entries
//! as it reads the model's, so the recording becomes static rules that replay the real server
//! with no model and no upstream.
//!
//! Nothing here knows a protocol. A protocol takes part by listing the events it can forward
//! ([`Server::upstream_event_types`]) and implementing the translation; every other protocol
//! refuses an upstream rule when its rules are parsed.
//!
//! **Fail closed.** An upstream that cannot be reached, does not answer within the timeout, or
//! answers with something the protocol's actions cannot carry exactly is an error: the event
//! takes the protocol's fail-closed path (the category goes on the wire, the error goes in the
//! log with `decision=fail_closed_upstream`), and nothing is recorded as an answer. A recording
//! therefore never holds an approximation a replay would then repeat as fact.

use std::time::Duration;

use crate::llm::actions::executor::{execute_actions_on_connection, ExecutionResult};
use crate::llm::actions::protocol_trait::Server;
use crate::state::app_state::AppState;
use crate::state::ServerId;

/// How long an upstream gets to answer one event when the rule names no `timeout_secs`.
pub const DEFAULT_UPSTREAM_TIMEOUT_SECS: u64 = 10;

/// The longest `timeout_secs` an upstream rule may ask for.
pub const MAX_UPSTREAM_TIMEOUT_SECS: u64 = 300;

/// The longest `address` an upstream rule may carry.
pub const MAX_UPSTREAM_ADDRESS_BYTES: usize = 512;

/// Where an upstream rule sends its events, and how long it waits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpstreamTarget {
    /// `host:port`, or for a protocol carried on HTTP a base URL (`http://host:port`,
    /// `https://host:port`). Each protocol reads it its own way.
    pub address: String,
    /// The whole exchange — connect, request, answer — must finish inside this.
    pub timeout: Duration,
}

impl UpstreamTarget {
    pub fn new(address: impl Into<String>, timeout_secs: u64) -> Self {
        Self {
            address: address.into(),
            timeout: Duration::from_secs(timeout_secs),
        }
    }

    /// `address` without any `scheme://` and trailing `/`: what a socket connects to.
    pub fn host_port(&self) -> &str {
        let rest = self
            .address
            .split_once("://")
            .map(|(_, rest)| rest)
            .unwrap_or(&self.address);
        rest.trim_end_matches('/')
    }
}

/// Check an upstream rule's settings without contacting anything: a non-empty `host:port` (or a
/// `scheme://host:port` URL), no whitespace, a port, a timeout in range.
pub fn validate_upstream(address: &str, timeout_secs: u64) -> anyhow::Result<()> {
    if address.is_empty() || address.len() > MAX_UPSTREAM_ADDRESS_BYTES {
        anyhow::bail!(
            "an upstream handler needs an 'address' of at most {MAX_UPSTREAM_ADDRESS_BYTES} \
             bytes: the real server's host:port, e.g. \"127.0.0.1:6379\""
        );
    }
    if address.chars().any(char::is_whitespace) || crate::utils::sanitize::has_controls(address) {
        anyhow::bail!("an upstream 'address' may not contain whitespace");
    }
    let target = UpstreamTarget::new(address, timeout_secs);
    let host_port = target.host_port();
    let port = host_port
        .rsplit_once(':')
        .map(|(host, port)| (host, port))
        .filter(|(host, _)| !host.is_empty())
        .and_then(|(_, port)| port.parse::<u16>().ok())
        .filter(|port| *port != 0);
    if port.is_none() || host_port.contains('/') {
        anyhow::bail!(
            "upstream address '{address}' is not host:port (e.g. \"127.0.0.1:6379\", \
             \"[::1]:8080\", or \"http://127.0.0.1:8080\" for a protocol carried on HTTP)"
        );
    }
    if timeout_secs == 0 || timeout_secs > MAX_UPSTREAM_TIMEOUT_SECS {
        anyhow::bail!(
            "an upstream handler's 'timeout_secs' must be 1 to {MAX_UPSTREAM_TIMEOUT_SECS}"
        );
    }
    Ok(())
}

/// Whether `protocol`'s server can forward `event_type` (or, for `None`, any event at all).
pub fn forwards(protocol: &dyn Server, event_type: Option<&str>) -> bool {
    let types = protocol.upstream_event_types();
    match event_type {
        Some(event_type) => types.contains(&event_type),
        None => !types.is_empty(),
    }
}

/// Answer one event from the real server: forward it, execute the translated answer on the
/// connection, and mark the result as the upstream's.
///
/// An error is the fail-closed outcome; the caller's protocol answers with its category. The
/// log line carries `decision=fail_closed_upstream` and the reason, the error chain goes to the
/// file only.
#[allow(clippy::too_many_arguments)]
pub async fn answer_from_upstream(
    state: &AppState,
    server_id: ServerId,
    connection_id: Option<crate::server::connection::ConnectionId>,
    event_type_id: &str,
    target: &UpstreamTarget,
    event_data: Option<&serde_json::Value>,
    protocol: Option<&dyn Server>,
    hold: Option<Duration>,
) -> anyhow::Result<ExecutionResult> {
    let log = crate::logging::emit::Log::new(None);
    let Some(protocol) = protocol else {
        anyhow::bail!("an upstream rule needs the server's protocol, and none was given");
    };
    if !forwards(protocol, Some(event_type_id)) {
        log.warn(format!(
            "upstream rule on server #{}: '{}' decision=fail_closed_upstream: the {} server \
             cannot forward this event (it forwards: {})",
            server_id.as_u32(),
            event_type_id,
            protocol.protocol_name(),
            protocol.upstream_event_types().join(", ")
        ));
        anyhow::bail!(
            "the {} server cannot forward '{event_type_id}' to a real server",
            protocol.protocol_name()
        );
    }
    let empty = serde_json::Value::Object(Default::default());
    let event = event_data.unwrap_or(&empty);
    let forwarded = tokio::time::timeout(
        target.timeout,
        protocol.forward_to_upstream(target, event_type_id, event),
    )
    .await;
    let actions = match forwarded {
        Ok(Ok(actions)) => actions,
        Ok(Err(e)) => {
            log.warn(format!(
                "upstream {} for '{}' on server #{} decision=fail_closed_upstream: {}",
                target.address,
                event_type_id,
                server_id.as_u32(),
                crate::utils::truncate_for_log(&format!("{e}"), 300)
            ));
            log.debug(format!("upstream error chain: {e:#}"));
            return Err(e.context(format!("upstream {} did not answer usably", target.address)));
        }
        Err(_) => {
            log.warn(format!(
                "upstream {} for '{}' on server #{} decision=fail_closed_upstream: no answer \
                 within {}s",
                target.address,
                event_type_id,
                server_id.as_u32(),
                target.timeout.as_secs()
            ));
            anyhow::bail!(
                "upstream {} did not answer within {}s",
                target.address,
                target.timeout.as_secs()
            );
        }
    };
    if let Some(delay) = hold {
        tokio::time::sleep(delay).await;
    }
    // Executed exactly as given: the real server's text is data, never a `{{event.…}}`
    // template, so it is not interpolated the way a static rule's actions are.
    let mut result = execute_actions_on_connection(
        actions,
        state,
        Some(protocol),
        Some(server_id),
        None,
        connection_id,
    )
    .await?;
    result.answered_by = Some(crate::state::app_state::answered_by::UPSTREAM);
    Ok(result)
}

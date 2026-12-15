//! NetGet's own counters per instance: connections, model calls, rule hits, failures by the
//! category the peer was told, and how long answers took.
//!
//! The access log's running totals ([`crate::state::app_state::AccessActivity`]: events and
//! who answered them) already count every handled event; this registry holds what that log
//! cannot see — a connection that never raised an event, a model call and how long it took,
//! which kind of rule answered, which [`crate::utils::WireFailure`] category a failed event
//! put on the wire. MCP (`server_status`, `client_status`, `get_metrics`), the dashboard card
//! and the Prometheus endpoint (`--metrics-port`) all read [`MetricsRegistry::snapshot`], and
//! [`render_prometheus`] is the one text rendering.
//!
//! **Its own lock, never `AppState`'s.** Every handled event updates it, so it takes a short
//! `std::sync::Mutex` held only for a counter increment — the same reason the access-log ring
//! and the per-connection byte counters live outside `inner`. No protocol touches it: the
//! hooks are in shared code (`AppState::add_connection_to_server`, `action_helper::call_llm*`,
//! `event_handler_executor`), so no protocol stores anything.

use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;
use std::time::Duration;

use crate::state::app_state::AccessLogOwner;

/// Upper bounds of the latency histogram buckets, in seconds. The last bucket is `+Inf`.
pub const LATENCY_BUCKETS_SECS: &[f64] = &[
    0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0,
];

/// A latency distribution: Prometheus-style buckets plus the exact sum and maximum.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Latency {
    /// Observations per bucket of [`LATENCY_BUCKETS_SECS`] (not cumulative), with one more
    /// slot at the end for observations above the last bound.
    pub buckets: Vec<u64>,
    pub count: u64,
    pub sum_secs: f64,
    pub max_secs: f64,
}

impl Latency {
    pub fn observe(&mut self, elapsed: Duration) {
        let secs = elapsed.as_secs_f64();
        if self.buckets.len() != LATENCY_BUCKETS_SECS.len() + 1 {
            self.buckets = vec![0; LATENCY_BUCKETS_SECS.len() + 1];
        }
        let slot = LATENCY_BUCKETS_SECS
            .iter()
            .position(|bound| secs <= *bound)
            .unwrap_or(LATENCY_BUCKETS_SECS.len());
        self.buckets[slot] += 1;
        self.count += 1;
        self.sum_secs += secs;
        if secs > self.max_secs {
            self.max_secs = secs;
        }
    }

    /// Mean in seconds, `None` before the first observation.
    pub fn mean_secs(&self) -> Option<f64> {
        (self.count > 0).then(|| self.sum_secs / self.count as f64)
    }

    /// The upper bound of the bucket the `q`-quantile falls in (`None` before the first
    /// observation; the maximum when it falls above the last bound).
    pub fn quantile_bound_secs(&self, q: f64) -> Option<f64> {
        if self.count == 0 {
            return None;
        }
        let target = ((self.count as f64) * q).ceil().max(1.0) as u64;
        let mut seen = 0;
        for (slot, n) in self.buckets.iter().enumerate() {
            seen += n;
            if seen >= target {
                // Never above the largest observation: a bucket bound of 60s says less than
                // "the slowest took 2s".
                return Some(
                    LATENCY_BUCKETS_SECS
                        .get(slot)
                        .map(|bound| bound.min(self.max_secs))
                        .unwrap_or(self.max_secs),
                );
            }
        }
        Some(self.max_secs)
    }

    /// Cumulative counts per bound, `+Inf` last, as Prometheus wants them.
    pub fn cumulative(&self) -> Vec<(String, u64)> {
        let mut out = Vec::with_capacity(LATENCY_BUCKETS_SECS.len() + 1);
        let mut running = 0;
        for (slot, bound) in LATENCY_BUCKETS_SECS.iter().enumerate() {
            running += self.buckets.get(slot).copied().unwrap_or(0);
            out.push((format!("{bound}"), running));
        }
        out.push(("+Inf".to_string(), self.count));
        out
    }
}

/// The values [`InstanceMetrics::rule_hits`] is keyed by.
pub mod rule_kind {
    pub const SCRIPT: &str = "script";
    pub const STATIC: &str = "static";
    pub const MANUAL: &str = "manual";
    pub const UPSTREAM: &str = "upstream";
}

/// The values [`InstanceMetrics::failures`] is keyed by: the [`crate::utils::WireFailure`]
/// category the peer was answered with.
pub mod failure_category {
    pub const OVERLOADED: &str = "overloaded";
    pub const UNAVAILABLE: &str = "unavailable";

    /// The key for a [`crate::utils::WireFailure`].
    pub fn of(failure: crate::utils::WireFailure) -> &'static str {
        if failure.is_overloaded() {
            OVERLOADED
        } else {
            UNAVAILABLE
        }
    }
}

/// One instance's counters, for its whole life (dropped with the instance).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct InstanceMetrics {
    /// Connections a server accepted (registered with `add_connection_to_server`).
    pub connections: u64,
    /// Model calls made to answer events (a batch is one call; retries inside one call are
    /// not counted separately).
    pub model_calls: u64,
    /// Model calls that ended in an error rather than an answer.
    pub model_call_failures: u64,
    /// How long those calls took, answered or not.
    pub model_latency: Latency,
    /// Events an `event_handlers` rule answered, per kind ([`rule_kind`]).
    pub rule_hits: BTreeMap<String, u64>,
    /// Events whose handling failed outright, per the category the peer was told
    /// ([`failure_category`]). Injected `fail` faults are not failures and are not counted.
    pub failures: BTreeMap<String, u64>,
    /// From the event's arrival at the shared path to its answer or failure, whoever
    /// answered. One observation per event (each event of a batch counts the whole call).
    pub event_latency: Latency,
}

/// Every instance's [`InstanceMetrics`], behind one short lock.
#[derive(Debug, Default)]
pub struct MetricsRegistry {
    instances: Mutex<HashMap<AccessLogOwner, InstanceMetrics>>,
}

impl MetricsRegistry {
    fn with<R>(&self, owner: AccessLogOwner, f: impl FnOnce(&mut InstanceMetrics) -> R) -> R {
        let mut map = self
            .instances
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        f(map.entry(owner).or_default())
    }

    pub fn connection_opened(&self, owner: AccessLogOwner) {
        self.with(owner, |m| m.connections += 1);
    }

    pub fn model_call(&self, owner: AccessLogOwner, elapsed: Duration, ok: bool) {
        self.with(owner, |m| {
            m.model_calls += 1;
            if !ok {
                m.model_call_failures += 1;
            }
            m.model_latency.observe(elapsed);
        });
    }

    pub fn rule_hit(&self, owner: AccessLogOwner, kind: &str) {
        self.with(owner, |m| {
            *m.rule_hits.entry(kind.to_string()).or_default() += 1;
        });
    }

    /// `events` events finished after `elapsed`; `failure` is the category they failed with,
    /// if they did.
    pub fn events_finished(
        &self,
        owner: AccessLogOwner,
        events: usize,
        elapsed: Duration,
        failure: Option<&str>,
    ) {
        self.with(owner, |m| {
            for _ in 0..events {
                m.event_latency.observe(elapsed);
            }
            if let Some(category) = failure {
                *m.failures.entry(category.to_string()).or_default() += events as u64;
            }
        });
    }

    /// One instance's counters (zeroes if nothing yet).
    pub fn get(&self, owner: AccessLogOwner) -> InstanceMetrics {
        self.instances
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(&owner)
            .cloned()
            .unwrap_or_default()
    }

    /// Forget an instance (it stopped).
    pub fn forget(&self, owner: AccessLogOwner) {
        self.instances
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&owner);
    }
}

/// What one instance looks like to a reader of metrics: its identity, the access log's
/// running totals and the registry's counters.
#[derive(Debug, Clone)]
pub struct InstanceSnapshot {
    pub owner: AccessLogOwner,
    pub protocol: String,
    /// Connections open now (servers) or whether connected (clients, 0/1).
    pub live_connections: u64,
    pub bytes_received: u64,
    pub bytes_sent: u64,
    pub activity: crate::state::app_state::AccessActivity,
    pub metrics: InstanceMetrics,
}

/// Every live instance's snapshot, servers first, each kind in id order. `only` narrows it to
/// one instance.
pub async fn snapshot(
    state: &crate::state::AppState,
    only: Option<AccessLogOwner>,
) -> Vec<InstanceSnapshot> {
    let mut out = Vec::new();
    let mut servers = state.get_all_servers().await;
    servers.sort_by_key(|s| s.id.as_u32());
    for server in servers {
        let owner = AccessLogOwner::Server(server.id.as_u32());
        if only.is_some_and(|o| o != owner) {
            continue;
        }
        let (rx, tx) = server.connections.values().fold((0, 0), |(rx, tx), c| {
            (rx + c.bytes_received, tx + c.bytes_sent)
        });
        let live = server
            .connections
            .values()
            .filter(|c| c.status == crate::state::server::ConnectionStatus::Active)
            .count() as u64;
        out.push(InstanceSnapshot {
            owner,
            protocol: server.protocol_name.clone(),
            live_connections: live,
            bytes_received: rx,
            bytes_sent: tx,
            activity: state.access_activity(owner).await,
            metrics: state.metrics.get(owner),
        });
    }
    let mut clients = state.get_all_clients().await;
    clients.sort_by_key(|c| c.id.as_u32());
    for client in clients {
        let owner = AccessLogOwner::Client(client.id.as_u32());
        if only.is_some_and(|o| o != owner) {
            continue;
        }
        let (rx, tx) = client
            .connection
            .as_ref()
            .map(|c| (c.bytes_received, c.bytes_sent))
            .unwrap_or((0, 0));
        out.push(InstanceSnapshot {
            owner,
            protocol: client.protocol_name.clone(),
            live_connections: u64::from(
                client.status == crate::state::client::ClientStatus::Connected,
            ),
            bytes_received: rx,
            bytes_sent: tx,
            activity: state.access_activity(owner).await,
            metrics: state.metrics.get(owner),
        });
    }
    out
}

/// A Prometheus label value: backslash, double quote and newline escaped as the text format
/// requires, and every other control character and escape sequence dropped
/// (`utils::sanitize::strip_controls`, after the newline has become `\n`).
fn label_value(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for c in raw.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            c => out.push(c),
        }
    }
    crate::utils::sanitize::strip_controls(&out)
}

/// The Prometheus text exposition (format 0.0.4) of these snapshots, plus the process-wide
/// counters `dropped_access_log_lines` reports.
pub fn render_prometheus(snapshots: &[InstanceSnapshot], dropped_access_log_lines: u64) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    let labels = |s: &InstanceSnapshot| {
        let (kind, id) = match s.owner {
            AccessLogOwner::Server(id) => ("server", id),
            AccessLogOwner::Client(id) => ("client", id),
        };
        format!(
            "kind=\"{kind}\",id=\"{id}\",protocol=\"{}\"",
            label_value(&s.protocol)
        )
    };
    let mut family = |name: &str, kind: &str, help: &str, rows: Vec<String>| {
        let _ = writeln!(out, "# HELP {name} {help}");
        let _ = writeln!(out, "# TYPE {name} {kind}");
        for row in rows {
            let _ = writeln!(out, "{row}");
        }
    };
    let simple = |name: &str, value: &dyn Fn(&InstanceSnapshot) -> u64| -> Vec<String> {
        snapshots
            .iter()
            .map(|s| format!("{name}{{{}}} {}", labels(s), value(s)))
            .collect()
    };

    family(
        "netget_connections_total",
        "counter",
        "Connections a server accepted.",
        simple("netget_connections_total", &|s| s.metrics.connections),
    );
    family(
        "netget_live_connections",
        "gauge",
        "Connections open now (a client counts 1 while connected).",
        simple("netget_live_connections", &|s| s.live_connections),
    );
    family(
        "netget_received_bytes",
        "gauge",
        "Bytes received on the connections the instance still lists.",
        simple("netget_received_bytes", &|s| s.bytes_received),
    );
    family(
        "netget_sent_bytes",
        "gauge",
        "Bytes sent on the connections the instance still lists.",
        simple("netget_sent_bytes", &|s| s.bytes_sent),
    );
    let mut events = Vec::new();
    for s in snapshots {
        for (by, n) in &s.activity.answered_by {
            events.push(format!(
                "netget_events_total{{{},answered_by=\"{}\"}} {n}",
                labels(s),
                label_value(by)
            ));
        }
    }
    family(
        "netget_events_total",
        "counter",
        "Network events handled, by what answered them (model, cache, rule, fault, failed, unrecorded).",
        events,
    );
    let mut hits = Vec::new();
    for s in snapshots {
        for (kind, n) in &s.metrics.rule_hits {
            hits.push(format!(
                "netget_rule_hits_total{{{},handler=\"{}\"}} {n}",
                labels(s),
                label_value(kind)
            ));
        }
    }
    family(
        "netget_rule_hits_total",
        "counter",
        "Events an event_handlers rule answered, by handler kind (script, static, manual, upstream).",
        hits,
    );
    family(
        "netget_model_calls_total",
        "counter",
        "Model calls made to answer events.",
        simple("netget_model_calls_total", &|s| s.metrics.model_calls),
    );
    family(
        "netget_model_call_failures_total",
        "counter",
        "Model calls that ended in an error.",
        simple("netget_model_call_failures_total", &|s| {
            s.metrics.model_call_failures
        }),
    );
    let mut failures = Vec::new();
    for s in snapshots {
        for category in [failure_category::OVERLOADED, failure_category::UNAVAILABLE] {
            failures.push(format!(
                "netget_failed_events_total{{{},category=\"{category}\"}} {}",
                labels(s),
                s.metrics.failures.get(category).copied().unwrap_or(0)
            ));
        }
    }
    family(
        "netget_failed_events_total",
        "counter",
        "Events whose handling failed, by the category the peer was told (overloaded, unavailable).",
        failures,
    );
    for (name, help, pick) in [
        (
            "netget_event_duration_seconds",
            "From an event reaching the shared handling path to its answer or failure.",
            (|s: &InstanceSnapshot| &s.metrics.event_latency) as fn(&InstanceSnapshot) -> &Latency,
        ),
        (
            "netget_model_call_duration_seconds",
            "How long each model call took.",
            |s: &InstanceSnapshot| &s.metrics.model_latency,
        ),
    ] {
        let mut rows = Vec::new();
        for s in snapshots {
            let latency = pick(s);
            for (le, n) in latency.cumulative() {
                rows.push(format!("{name}_bucket{{{},le=\"{le}\"}} {n}", labels(s)));
            }
            rows.push(format!("{name}_sum{{{}}} {}", labels(s), latency.sum_secs));
            rows.push(format!("{name}_count{{{}}} {}", labels(s), latency.count));
        }
        family(name, "histogram", help, rows);
    }
    family(
        "netget_access_log_file_dropped_lines_total",
        "counter",
        "Access-log lines not written to --access-log-file because its writer fell behind.",
        vec![format!(
            "netget_access_log_file_dropped_lines_total {dropped_access_log_lines}"
        )],
    );
    out
}

/// `12ms`, `1.4s` — a duration for a one-line summary.
pub fn human_secs(secs: f64) -> String {
    if secs < 1.0 {
        format!("{:.0}ms", secs * 1000.0)
    } else {
        format!("{secs:.1}s")
    }
}

/// One line saying what the counters hold, for the dashboard card and the MCP status; `None`
/// while there is nothing to say.
pub fn summary_line(metrics: &InstanceMetrics) -> Option<String> {
    let mut parts = Vec::new();
    if metrics.connections > 0 {
        parts.push(format!("{} conn", metrics.connections));
    }
    if metrics.model_calls > 0 {
        let failed = if metrics.model_call_failures > 0 {
            format!(" ({} failed)", metrics.model_call_failures)
        } else {
            String::new()
        };
        parts.push(format!("model {}{failed}", metrics.model_calls));
    }
    for (kind, n) in &metrics.rule_hits {
        parts.push(format!("{kind} {n}"));
    }
    let failed: Vec<String> = metrics
        .failures
        .iter()
        .filter(|(_, n)| **n > 0)
        .map(|(category, n)| format!("{category} {n}"))
        .collect();
    if !failed.is_empty() {
        parts.push(format!("failed: {}", failed.join(", ")));
    }
    if let (Some(mean), Some(p95)) = (
        metrics.event_latency.mean_secs(),
        metrics.event_latency.quantile_bound_secs(0.95),
    ) {
        parts.push(format!(
            "answer avg {} · p95 ≤{} · max {}",
            human_secs(mean),
            human_secs(p95),
            human_secs(metrics.event_latency.max_secs)
        ));
    }
    (!parts.is_empty()).then(|| parts.join(" · "))
}

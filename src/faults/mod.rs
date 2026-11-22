//! Fault injection on event-handler rules: make an instance misbehave on purpose.
//!
//! A rule in `event_handlers` may carry `"faults"`, and the faults apply whoever answers the
//! event — a static rule, a script, a person (`manual`) or the model through an `llm` rule:
//!
//! ```json
//! { "event_pattern": "http_request",
//!   "handler": { "type": "llm", "instruction": "Serve the catalogue." },
//!   "faults":  { "delay_ms": 3000, "probability": 0.1, "seed": 7 } }
//! ```
//!
//! `faults` is one block or an array of up to [`MAX_FAULT_BLOCKS`] blocks. Each block has
//! **what to do** and **when to do it**.
//!
//! # What a block does
//!
//! Protocol-independent, applied at the shared dispatchers
//! (`crate::llm::event_handler_executor`), so every server and every client has them:
//!
//! | key | effect |
//! |---|---|
//! | `delay_ms` | hold the answer this long before it is executed |
//! | `delay_ms_range` | `[low, high]`: hold it for a uniformly drawn time in the range |
//! | `drop` | answer with **nothing**: zero actions, as if the handler returned none; the handler is not run |
//! | `fail` | take the protocol's own **fail-closed** path, the one a model outage takes; the handler is not run |
//!
//! `drop` and `fail` are different things. `fail` is an outage: the dispatch returns an error
//! and the protocol answers its real error (HTTP `503`, DNS `SERVFAIL`, a RADIUS reject). `drop`
//! is a decision to say nothing: the dispatch succeeds with no actions, and the protocol does
//! whatever it does for a handler that answered with nothing (a TCP or Telnet peer hears
//! nothing; HTTP, which owes every request a response, sends its `default_response` or `500`).
//! `fail` is `true` or `"overloaded"` for the retryable category (`503` + `Retry-After`, RESP
//! `LOADING`) and `"unavailable"` for the permanent one (`500`), matching
//! [`crate::utils::WireFailure`].
//!
//! Transport faults need the socket, and only servers whose stream passes through
//! [`crate::capture::tcp::CapturedStream`] with a fault slot attached can honour them. A
//! protocol says so with `.transport_faults()` in its `metadata()`; on any other protocol, and
//! on every client, a rule carrying one is refused when the rule is parsed.
//!
//! | key | effect |
//! |---|---|
//! | `truncate_bytes` | write only this many bytes of the reply, then close the connection |
//! | `reset` | close with a TCP RST instead of a FIN. Alone, the connection is reset instead of answered |
//! | `slow_drip` | write the reply at this many bytes per second |
//!
//! A transport fault covers the connection from the event that fired it until the next event
//! on the same connection is dispatched — for a request/response protocol, the reply. Under
//! TLS the bytes counted are the ciphertext on the wire.
//!
//! # When a block fires
//!
//! Every block of a rule sees every event the rule matches, counted from 1. All of a block's
//! conditions must hold:
//!
//! | key | fires |
//! |---|---|
//! | `every_nth` | on matches n, 2n, 3n, … |
//! | `after_n` | from match n+1 on |
//! | `first_n` | on matches 1 to n |
//! | `probability` | with this probability (0 to 1), drawn from the block's own generator |
//! | `seed` | seeds that generator, so the same run of events fires the same faults |
//!
//! `{"after_n": 2, "first_n": 3}` is "the 3rd match only". The generator is a SplitMix64 per
//! block; without `seed` it starts from a random value. Counters and generators belong to the
//! parsed rule table: replacing an instance's rules starts them again.
//!
//! When several blocks fire for one event their delays add up, and the first block with a
//! `drop`/`fail` and the first with a transport fault decide those.
//!
//! # Where it shows
//!
//! Each fired fault is logged with `decision=fault_<kind>` (`delay`, `drop`, `fail`, `reset`,
//! `truncate`, `slow_drip`; `fault_not_applied` when a transport fault met an event with no
//! connection to act on), and the event's access-log entry carries it in `fault`. An event
//! `drop` or `fail` decided is recorded as answered by `fault`.

pub mod transport;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Map, Value};

/// The most blocks one rule's `faults` may hold.
pub const MAX_FAULT_BLOCKS: usize = 8;

/// The longest delay one block may ask for: ten minutes.
pub const MAX_DELAY_MS: u64 = 600_000;

/// The fastest `slow_drip` accepted, in bytes per second. Above this it is not a drip.
pub const MAX_SLOW_DRIP_BYTES_PER_SEC: u64 = 1_000_000;

/// Every key a fault block may carry.
pub const FAULT_KEYS: &[&str] = &[
    "delay_ms",
    "delay_ms_range",
    "drop",
    "fail",
    "reset",
    "truncate_bytes",
    "slow_drip",
    "probability",
    "seed",
    "every_nth",
    "after_n",
    "first_n",
];

/// The keys that need the connection's socket.
pub const TRANSPORT_FAULT_KEYS: &[&str] = &["reset", "truncate_bytes", "slow_drip"];

/// How long a fired block holds the answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Delay {
    Fixed(u64),
    /// Uniform over `low..=high` milliseconds.
    Range(u64, u64),
}

/// Which fail-closed category `fail` takes; see [`crate::utils::WireFailure`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailCategory {
    /// Retryable: HTTP `503` + `Retry-After`, RESP `LOADING`, gRPC `UNAVAILABLE`.
    Overloaded,
    /// Not retryable: HTTP `500`, RESP `ERR`, gRPC `INTERNAL`.
    Unavailable,
}

impl FailCategory {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Overloaded => "overloaded",
            Self::Unavailable => "unavailable",
        }
    }
}

/// What a fired block does instead of letting the handler answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Zero actions; the handler is not run.
    Drop,
    /// The protocol's fail-closed path; the handler is not run.
    Fail(FailCategory),
}

/// What a fired block does to the connection the answer is written on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TransportFault {
    /// Close with a RST instead of a FIN.
    pub reset: bool,
    /// Write only this many bytes, then close.
    pub truncate_bytes: Option<u64>,
    /// Write at this many bytes per second.
    pub slow_drip: Option<u64>,
}

impl TransportFault {
    /// Whether the connection is closed before any byte of the answer: `reset` with no
    /// `truncate_bytes`, or `truncate_bytes: 0`. The handler is then not run.
    pub fn closes_before_answer(&self) -> bool {
        match self.truncate_bytes {
            Some(0) => true,
            Some(_) => false,
            None => self.reset,
        }
    }
}

/// One validated fault block.
#[derive(Debug, Clone, PartialEq)]
pub struct FaultBlock {
    pub delay: Option<Delay>,
    pub outcome: Option<Outcome>,
    pub transport: Option<TransportFault>,
    pub probability: Option<f64>,
    pub seed: Option<u64>,
    pub every_nth: Option<u64>,
    pub after_n: Option<u64>,
    pub first_n: Option<u64>,
}

impl FaultBlock {
    /// Whether the schedule lets this block fire on the rule's `n`th match (from 1).
    fn scheduled(&self, n: u64) -> bool {
        self.every_nth.is_none_or(|k| n % k == 0)
            && self.after_n.is_none_or(|after| n > after)
            && self.first_n.is_none_or(|first| n <= first)
    }

    fn summary(&self) -> String {
        let mut parts: Vec<String> = Vec::new();
        match self.delay {
            Some(Delay::Fixed(ms)) => parts.push(format!("delay {ms}ms")),
            Some(Delay::Range(low, high)) => parts.push(format!("delay {low}-{high}ms")),
            None => {}
        }
        match self.outcome {
            Some(Outcome::Drop) => parts.push("drop".to_string()),
            Some(Outcome::Fail(FailCategory::Overloaded)) => parts.push("fail".to_string()),
            Some(Outcome::Fail(FailCategory::Unavailable)) => {
                parts.push("fail unavailable".to_string())
            }
            None => {}
        }
        if let Some(transport) = &self.transport {
            if let Some(n) = transport.truncate_bytes {
                parts.push(format!("truncate {n}B"));
            }
            if transport.reset {
                parts.push("reset".to_string());
            }
            if let Some(rate) = transport.slow_drip {
                parts.push(format!("drip {rate}B/s"));
            }
        }
        if let Some(p) = self.probability {
            parts.push(format!("p={p}"));
        }
        if let Some(k) = self.every_nth {
            parts.push(format!("every {k}"));
        }
        if let Some(n) = self.after_n {
            parts.push(format!("after {n}"));
        }
        if let Some(n) = self.first_n {
            parts.push(format!("first {n}"));
        }
        parts.join(" ")
    }
}

/// SplitMix64: one `u64` of state, the generator Java's `SplittableRandom` uses. Small,
/// deterministic and good enough to decide whether a fault fires.
#[derive(Debug, Clone)]
struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Uniform in `[0, 1)`.
    fn next_f64(&mut self) -> f64 {
        (self.next_u64() >> 11) as f64 / (1u64 << 53) as f64
    }
}

#[derive(Debug)]
struct Runtime {
    /// Events the rule has matched so far.
    matched: u64,
    /// One generator per block.
    rngs: Vec<SplitMix64>,
}

/// A rule's validated `faults`, with the counters and generators that decide when they fire.
///
/// Cloning shares the counters: the rule table is cloned for every event it routes, and each
/// clone must advance the same schedule. A table parsed again starts its own.
#[derive(Debug, Clone)]
pub struct FaultSet {
    blocks: Vec<FaultBlock>,
    /// The JSON the set was parsed from, which is what it serialises as.
    source: Value,
    runtime: Arc<Mutex<Runtime>>,
}

impl serde::Serialize for FaultSet {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.source.serialize(serializer)
    }
}

impl<'de> serde::Deserialize<'de> for FaultSet {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = Value::deserialize(deserializer)?;
        FaultSet::parse(&value).map_err(serde::de::Error::custom)
    }
}

impl FaultSet {
    /// Validate a rule's `faults` value: one block, or an array of 1 to [`MAX_FAULT_BLOCKS`].
    /// The error names the key that is wrong.
    pub fn parse(value: &Value) -> Result<Self, String> {
        let blocks: Vec<FaultBlock> = match value {
            Value::Object(block) => vec![parse_block(block)?],
            Value::Array(items) => {
                if items.is_empty() || items.len() > MAX_FAULT_BLOCKS {
                    return Err(format!(
                        "'faults' holds {} blocks; give one block or an array of 1 to {}",
                        items.len(),
                        MAX_FAULT_BLOCKS
                    ));
                }
                let mut blocks = Vec::with_capacity(items.len());
                for (index, item) in items.iter().enumerate() {
                    let Value::Object(block) = item else {
                        return Err(format!(
                            "'faults' block {} is not an object; got {}",
                            index + 1,
                            item
                        ));
                    };
                    blocks
                        .push(parse_block(block).map_err(|e| format!("block {}: {e}", index + 1))?);
                }
                blocks
            }
            other => {
                return Err(format!(
                    "'faults' must be an object such as {{\"delay_ms\": 500}}, or an array of \
                     them; got {other}"
                ))
            }
        };
        let rngs = blocks
            .iter()
            .map(|block| SplitMix64(block.seed.unwrap_or_else(rand::random::<u64>)))
            .collect();
        Ok(Self {
            blocks,
            source: value.clone(),
            runtime: Arc::new(Mutex::new(Runtime { matched: 0, rngs })),
        })
    }

    pub fn blocks(&self) -> &[FaultBlock] {
        &self.blocks
    }

    /// The transport fault keys this set uses, in [`TRANSPORT_FAULT_KEYS`] order.
    pub fn transport_keys(&self) -> Vec<&'static str> {
        let mut keys = Vec::new();
        let any = |f: fn(&TransportFault) -> bool| {
            self.blocks
                .iter()
                .filter_map(|block| block.transport.as_ref())
                .any(f)
        };
        if any(|t| t.reset) {
            keys.push("reset");
        }
        if any(|t| t.truncate_bytes.is_some()) {
            keys.push("truncate_bytes");
        }
        if any(|t| t.slow_drip.is_some()) {
            keys.push("slow_drip");
        }
        keys
    }

    /// What the rule's faults are, as a rule row shows them: `delay 3000ms p=0.1`.
    pub fn summary(&self) -> String {
        self.blocks
            .iter()
            .map(FaultBlock::summary)
            .collect::<Vec<_>>()
            .join("; ")
    }

    /// Count one more event the rule matched and say which faults fire for it, if any.
    ///
    /// Every block is evaluated on every call, so a block's schedule and its generator never
    /// depend on what the other blocks did.
    pub fn decide(&self, rule: &str) -> Option<FiredFault> {
        let mut runtime = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
        runtime.matched += 1;
        let matched = runtime.matched;
        let mut fired = FiredFault {
            delay: None,
            outcome: None,
            transport: None,
            transport_applied: true,
            rule: rule.to_string(),
            matched,
        };
        let mut any = false;
        for (index, block) in self.blocks.iter().enumerate() {
            if !block.scheduled(matched) {
                continue;
            }
            let rng = &mut runtime.rngs[index];
            if let Some(probability) = block.probability {
                if rng.next_f64() >= probability {
                    continue;
                }
            }
            any = true;
            let delay_ms = match block.delay {
                Some(Delay::Fixed(ms)) => Some(ms),
                Some(Delay::Range(low, high)) => Some(low + rng.next_u64() % (high - low + 1)),
                None => None,
            };
            if let Some(ms) = delay_ms {
                fired.delay = Some(fired.delay.unwrap_or_default() + Duration::from_millis(ms));
            }
            if fired.outcome.is_none() {
                fired.outcome = block.outcome;
            }
            if fired.transport.is_none() {
                fired.transport = block.transport;
            }
        }
        any.then_some(fired)
    }
}

/// The faults that fired for one event.
#[derive(Debug, Clone, PartialEq)]
pub struct FiredFault {
    /// How long the answer is held before it is executed.
    pub delay: Option<Duration>,
    pub outcome: Option<Outcome>,
    pub transport: Option<TransportFault>,
    /// `false` when a transport fault fired for an event with no connection to act on.
    pub transport_applied: bool,
    /// The rule it belongs to, as [`crate::scripting::EventHandler::describe`] gives it.
    pub rule: String,
    /// Which of the rule's matches this was, from 1.
    pub matched: u64,
}

impl FiredFault {
    /// The kinds that fired, as the `decision=fault_<kind>` tags name them.
    pub fn kinds(&self) -> Vec<&'static str> {
        let mut kinds = Vec::new();
        if self.delay.is_some() {
            kinds.push("delay");
        }
        match self.outcome {
            Some(Outcome::Drop) => kinds.push("drop"),
            Some(Outcome::Fail(_)) => kinds.push("fail"),
            None => {}
        }
        if let Some(transport) = &self.transport {
            if !self.transport_applied {
                kinds.push("not_applied");
            } else {
                if transport.truncate_bytes.is_some() {
                    kinds.push("truncate");
                }
                if transport.reset {
                    kinds.push("reset");
                }
                if transport.slow_drip.is_some() {
                    kinds.push("slow_drip");
                }
            }
        }
        kinds
    }

    /// Whether the fault decided the event by itself, so no handler and no model answered it:
    /// `drop`, `fail`, or a connection closed before any byte of the answer.
    pub fn replaces_answer(&self) -> bool {
        self.outcome.is_some() || self.closes_connection_first()
    }

    /// Whether an applied transport fault closes the connection instead of answering.
    pub fn closes_connection_first(&self) -> bool {
        self.transport_applied
            && self
                .transport
                .as_ref()
                .is_some_and(TransportFault::closes_before_answer)
    }

    /// The access-log form: which kinds fired, with their numbers.
    pub fn to_json(&self) -> Value {
        let mut out = Map::new();
        out.insert("fired".to_string(), json!(self.kinds()));
        out.insert("rule".to_string(), json!(self.rule));
        out.insert("match_count".to_string(), json!(self.matched));
        if let Some(delay) = self.delay {
            out.insert("delay_ms".to_string(), json!(delay.as_millis() as u64));
        }
        if let Some(Outcome::Fail(category)) = self.outcome {
            out.insert("fail".to_string(), json!(category.as_str()));
        }
        if let Some(transport) = &self.transport {
            if let Some(n) = transport.truncate_bytes {
                out.insert("truncate_bytes".to_string(), json!(n));
            }
            if transport.reset {
                out.insert("reset".to_string(), json!(true));
            }
            if let Some(rate) = transport.slow_drip {
                out.insert("slow_drip".to_string(), json!(rate));
            }
            if !self.transport_applied {
                out.insert(
                    "not_applied".to_string(),
                    json!("the event arrived on no connection a transport fault can act on"),
                );
            }
        }
        Value::Object(out)
    }

    /// One log line per fired kind, each ending in its `decision=fault_<kind>` tag.
    pub fn log_lines(&self, subject: &str) -> Vec<String> {
        let mut lines = Vec::new();
        let head = format!(
            "Fault injected on {subject} (rule `{}`, match {})",
            self.rule, self.matched
        );
        if let Some(delay) = self.delay {
            lines.push(format!(
                "{head}: answer held {}ms decision=fault_delay",
                delay.as_millis()
            ));
        }
        match self.outcome {
            Some(Outcome::Drop) => lines.push(format!(
                "{head}: answered with nothing, handler not run decision=fault_drop"
            )),
            Some(Outcome::Fail(category)) => lines.push(format!(
                "{head}: failing closed as {} decision=fault_fail",
                category.as_str()
            )),
            None => {}
        }
        if let Some(transport) = &self.transport {
            if !self.transport_applied {
                lines.push(format!(
                    "{head}: a transport fault fired but the event arrived on no connection it \
                     can act on, so the answer goes out untouched decision=fault_not_applied"
                ));
            } else {
                if let Some(n) = transport.truncate_bytes {
                    lines.push(format!(
                        "{head}: connection closed after {n} byte(s) of the answer \
                         decision=fault_truncate"
                    ));
                }
                if transport.reset {
                    lines.push(format!(
                        "{head}: connection closed with a TCP RST decision=fault_reset"
                    ));
                }
                if let Some(rate) = transport.slow_drip {
                    lines.push(format!(
                        "{head}: answer written at {rate} byte(s) per second \
                         decision=fault_slow_drip"
                    ));
                }
            }
        }
        lines
    }
}

/// The error a `fail` fault returns from the dispatch, so the protocol takes its fail-closed
/// path. It carries nothing of the event.
#[derive(Debug, Clone, PartialEq)]
pub struct FaultInjected {
    pub category: FailCategory,
    pub fired: FiredFault,
}

impl std::fmt::Display for FaultInjected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "injected fault: the rule `{}` fails this event closed ({})",
            self.fired.rule,
            self.category.as_str()
        )
    }
}

impl std::error::Error for FaultInjected {}

impl FaultInjected {
    /// The injected failure in `err`'s chain, if that is what it is.
    pub fn find(err: &anyhow::Error) -> Option<&FaultInjected> {
        err.downcast_ref::<FaultInjected>()
    }
}

fn allowed_keys() -> String {
    FAULT_KEYS.join(", ")
}

fn whole_number(
    block: &Map<String, Value>,
    key: &str,
    min: u64,
    max: u64,
) -> Result<Option<u64>, String> {
    let Some(value) = block.get(key) else {
        return Ok(None);
    };
    match value.as_u64() {
        Some(n) if n >= min && n <= max => Ok(Some(n)),
        _ => Err(format!(
            "'{key}' must be a whole number from {min} to {max}; got {value}"
        )),
    }
}

fn flag(block: &Map<String, Value>, key: &str) -> Result<bool, String> {
    match block.get(key) {
        None => Ok(false),
        Some(Value::Bool(on)) => Ok(*on),
        Some(other) => Err(format!("'{key}' must be true or false; got {other}")),
    }
}

fn parse_block(block: &Map<String, Value>) -> Result<FaultBlock, String> {
    if let Some(unknown) = block.keys().find(|key| !FAULT_KEYS.contains(&key.as_str())) {
        return Err(format!(
            "unknown fault key '{unknown}'; a fault block has {}",
            allowed_keys()
        ));
    }

    let delay = match (
        whole_number(block, "delay_ms", 0, MAX_DELAY_MS)?,
        block.get("delay_ms_range"),
    ) {
        (Some(_), Some(_)) => {
            return Err(
                "'delay_ms' and 'delay_ms_range' are two ways to say one thing; give one"
                    .to_string(),
            )
        }
        (Some(ms), None) => Some(Delay::Fixed(ms)),
        (None, Some(range)) => {
            let bounds: Option<(u64, u64)> =
                range.as_array().and_then(|pair| match pair.as_slice() {
                    [low, high] => Some((low.as_u64()?, high.as_u64()?)),
                    _ => None,
                });
            match bounds {
                Some((low, high)) if low <= high && high <= MAX_DELAY_MS => {
                    Some(Delay::Range(low, high))
                }
                _ => {
                    return Err(format!(
                        "'delay_ms_range' must be [low, high] in whole milliseconds with \
                         low <= high <= {MAX_DELAY_MS}; got {range}"
                    ))
                }
            }
        }
        (None, None) => None,
    };

    let drop = flag(block, "drop")?;
    let fail = match block.get("fail") {
        None | Some(Value::Bool(false)) => None,
        Some(Value::Bool(true)) => Some(FailCategory::Overloaded),
        Some(Value::String(category)) if category == "overloaded" => Some(FailCategory::Overloaded),
        Some(Value::String(category)) if category == "unavailable" => {
            Some(FailCategory::Unavailable)
        }
        Some(other) => {
            return Err(format!(
                "'fail' must be true, \"overloaded\" or \"unavailable\"; got {other}"
            ))
        }
    };
    let outcome = match (drop, fail) {
        (true, Some(_)) => {
            return Err(
                "'drop' and 'fail' cannot both be set: drop answers with nothing, fail takes \
                 the protocol's fail-closed path"
                    .to_string(),
            )
        }
        (true, None) => Some(Outcome::Drop),
        (false, Some(category)) => Some(Outcome::Fail(category)),
        (false, None) => None,
    };

    let reset = flag(block, "reset")?;
    let truncate_bytes = whole_number(block, "truncate_bytes", 0, u64::MAX)?;
    let slow_drip = whole_number(block, "slow_drip", 1, MAX_SLOW_DRIP_BYTES_PER_SEC)?;
    let transport =
        (reset || truncate_bytes.is_some() || slow_drip.is_some()).then_some(TransportFault {
            reset,
            truncate_bytes,
            slow_drip,
        });
    if let Some(transport) = &transport {
        let key = TRANSPORT_FAULT_KEYS
            .iter()
            .find(|key| block.get(**key).is_some_and(|v| *v != Value::Bool(false)))
            .copied()
            .unwrap_or("reset");
        if let Some(outcome) = outcome {
            let other = match outcome {
                Outcome::Drop => "drop",
                Outcome::Fail(_) => "fail",
            };
            return Err(format!(
                "'{key}' cannot be combined with '{other}': a transport fault shapes the \
                 handler's answer and '{other}' replaces it; use two blocks or two rules"
            ));
        }
        if transport.closes_before_answer() && transport.slow_drip.is_some() {
            return Err(
                "'slow_drip' has nothing to slow here: the connection is closed before any \
                 byte of the answer ('reset' without 'truncate_bytes', or 'truncate_bytes': 0)"
                    .to_string(),
            );
        }
    }

    let probability = match block.get("probability") {
        None => None,
        Some(value) => match value.as_f64() {
            Some(p) if (0.0..=1.0).contains(&p) => Some(p),
            _ => {
                return Err(format!(
                    "'probability' must be a number from 0 to 1; got {value}"
                ))
            }
        },
    };
    let seed = match block.get("seed") {
        None => None,
        Some(value) => Some(value.as_u64().ok_or_else(|| {
            format!(
                "'seed' must be a whole number from 0 to {}; got {value}",
                u64::MAX
            )
        })?),
    };
    if seed.is_some() && probability.is_none() && !matches!(delay, Some(Delay::Range(..))) {
        return Err(
            "'seed' has nothing to seed: the block has neither 'probability' nor \
             'delay_ms_range'"
                .to_string(),
        );
    }

    let every_nth = whole_number(block, "every_nth", 1, u64::MAX)?;
    let after_n = whole_number(block, "after_n", 0, u64::MAX)?;
    let first_n = whole_number(block, "first_n", 1, u64::MAX)?;
    if let (Some(after), Some(first)) = (after_n, first_n) {
        if first <= after {
            return Err(format!(
                "'after_n' {after} with 'first_n' {first} never fires: after_n skips the first \
                 {after} matches and first_n stops after match {first}"
            ));
        }
    }

    if delay.is_none() && outcome.is_none() && transport.is_none() {
        return Err(format!(
            "the block injects nothing: give at least one of delay_ms, delay_ms_range, drop, \
             fail, reset, truncate_bytes, slow_drip (it has only: {})",
            if block.is_empty() {
                "nothing".to_string()
            } else {
                block.keys().cloned().collect::<Vec<_>>().join(", ")
            }
        ));
    }

    Ok(FaultBlock {
        delay,
        outcome,
        transport,
        probability,
        seed,
        every_nth,
        after_n,
        first_n,
    })
}

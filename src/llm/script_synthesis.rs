//! Turning an instruction into a script: the model writes a script handler from what a server
//! did under its natural-language instruction, and NetGet checks the script before it may
//! answer anything.
//!
//! 1. The server's recorded model answers are read from its access log (`answered_by: "model"`
//!    or `"cache"`), less the ones no rule could replay either (`rule_export::skip_reason`:
//!    empty, failed, credential-bearing, batched, or doing more than reply). Each distinct
//!    (event, answer) pair is a sample; at most [`MAX_VALIDATION_SAMPLES`], the newest.
//! 2. The model is shown the instruction, the script contract, the protocol's actions for the
//!    recorded events, and up to [`MAX_PROMPT_SAMPLES`] samples, and asked for one script.
//! 3. NetGet runs the script on **every** sample — the ones the model saw and the ones it did
//!    not — through the same executor a script handler uses, and compares the actions it
//!    prints with the recorded answer, exactly. The agreement rate is reported, split into seen
//!    and unseen samples, so a lookup table of the examples is told apart from a script that
//!    generalised.
//! 4. A script that disagrees with any sample is sent back once per remaining attempt with the
//!    disagreements; the last attempt's result stands.
//!
//! **Fail closed.** Only a script that agrees with every sample is installable: it is then
//! offered as one `script` rule per recorded event type, placed after the instance's own
//! deterministic rules and before any `llm` rule and the fallback. A script that disagrees is
//! never installed and never written to a file; the report says how far it got.
//!
//! What the agreement does not prove: that the script answers events nothing recorded the way
//! the model would have. Unseen samples are the only evidence of that, and only as much of it
//! as the recording holds. Validation runs each sample without a connection (`connection` is
//! absent from the script's input) and with the server's memory as it is now.

use std::collections::HashSet;
use std::time::Duration;

use serde::Serialize;
use serde_json::{json, Value};

use crate::llm::answer_reuse::canonical_json;
use crate::llm::rule_export::Skipped;
use crate::scripting::types::{ScriptConfig, ScriptInput, ScriptSource, ServerContext};
use crate::scripting::{EventHandlerType, EventPattern, ScriptLanguage};
use crate::state::app_state::{answered_by, AppState};
use crate::state::{AccessLogOwner, ServerId};

/// Words every synthesis prompt starts with (and a mock can match on).
pub const PROMPT_HEADING: &str = "Write a NetGet script handler";
/// Attempts when the caller names none: the first script and one repair.
pub const DEFAULT_ATTEMPTS: u8 = 2;
/// The most attempts one synthesis may make (each is one model call).
pub const MAX_ATTEMPTS: u8 = 4;
/// The most samples one script is checked against.
pub const MAX_VALIDATION_SAMPLES: usize = 200;
/// The most samples shown to the model.
pub const MAX_PROMPT_SAMPLES: usize = 24;
/// The most bytes of samples shown to the model.
pub const MAX_PROMPT_SAMPLE_BYTES: usize = 24 * 1024;
/// The most disagreements described in a repair prompt and in the report.
pub const MAX_REPORTED_DISAGREEMENTS: usize = 5;
/// How long the script may take on one sample.
pub const SAMPLE_TIMEOUT: Duration = Duration::from_secs(10);
/// How many samples are run at once.
const VALIDATION_CONCURRENCY: usize = 8;

/// The languages a synthesised script may be written in.
pub fn parse_language(language: Option<&str>) -> anyhow::Result<ScriptLanguage> {
    match language.map(str::trim).filter(|l| !l.is_empty()) {
        None => Ok(ScriptLanguage::Python),
        Some(text) => match crate::llm::event_handler_executor::parse_script_language(text) {
            Some(lang @ (ScriptLanguage::Python | ScriptLanguage::JavaScript)) => Ok(lang),
            _ => anyhow::bail!(
                "a synthesised script is written in python or javascript, not '{text}'"
            ),
        },
    }
}

/// The number of attempts, defaulted and bounded.
pub fn parse_attempts(attempts: Option<u64>) -> anyhow::Result<u8> {
    match attempts {
        None => Ok(DEFAULT_ATTEMPTS),
        Some(n) if (1..=MAX_ATTEMPTS as u64).contains(&n) => Ok(n as u8),
        Some(n) => anyhow::bail!("attempts must be 1 to {MAX_ATTEMPTS}, not {n}"),
    }
}

/// One recorded exchange the script must reproduce.
#[derive(Debug, Clone)]
struct Sample {
    event_type: String,
    request: Value,
    response: Vec<Value>,
    /// Whether the model was shown it.
    shown: bool,
}

/// A sample the script answered differently, or could not answer.
#[derive(Debug, Clone, Serialize)]
pub struct Disagreement {
    pub event_type: String,
    pub request: Value,
    pub expected: Vec<Value>,
    /// What the script printed, when it printed something parseable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub got: Option<Vec<Value>>,
    /// Why it printed nothing usable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Whether the model was shown this sample.
    pub shown: bool,
}

/// How one attempt's script fared.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Agreement {
    /// Samples the script reproduced exactly.
    pub agreed: usize,
    /// Samples it was run on.
    pub validated: usize,
    /// Of those, the ones the model was not shown, and how many of them agreed.
    pub unseen: usize,
    pub agreed_unseen: usize,
}

impl Agreement {
    /// `agreed / validated` (0 when nothing was validated).
    pub fn rate(&self) -> f64 {
        if self.validated == 0 {
            0.0
        } else {
            self.agreed as f64 / self.validated as f64
        }
    }

    pub fn complete(&self) -> bool {
        self.validated > 0 && self.agreed == self.validated
    }
}

/// One attempt: the model's script (if it wrote one) and its agreement.
#[derive(Debug, Clone, Serialize)]
pub struct Attempt {
    pub agreement: Agreement,
    /// Why the attempt produced no script to check (no code block, a rule the server refuses).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// What a synthesis found.
#[derive(Debug, Clone, Serialize)]
pub struct SynthesisReport {
    /// `"server #3"`.
    pub instance: String,
    pub server_id: u32,
    pub protocol: String,
    pub language: String,
    /// Model-authored answers read from the access log.
    pub recorded_answers: usize,
    /// Distinct samples the script was checked against, and how many the model saw.
    pub samples: usize,
    pub shown: usize,
    /// Recorded answers left out, and why.
    pub skipped: Vec<Skipped>,
    pub attempts: Vec<Attempt>,
    /// The last attempt's agreement.
    pub agreement: Agreement,
    /// Every sample agreed: the only case in which the script may be installed.
    pub installable: bool,
    /// The last attempt's script.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub script: Option<String>,
    /// The table to apply — empty unless `installable`.
    pub event_handlers: Vec<Value>,
    /// The last attempt's first disagreements.
    pub disagreements: Vec<Disagreement>,
}

/// Synthesise a script for a server from its recorded model answers, checking every attempt.
/// Nothing is applied; see [`apply_synthesis`].
pub async fn synthesize_script(
    state: &AppState,
    llm_client: &crate::llm::OllamaClient,
    server_id: u32,
    language: ScriptLanguage,
    attempts: u8,
) -> anyhow::Result<SynthesisReport> {
    let server = state
        .get_server(ServerId::new(server_id))
        .await
        .ok_or_else(|| anyhow::anyhow!("Server #{server_id} not found"))?;
    let protocol = crate::protocol::server_registry::registry()
        .resolve(&server.protocol_name)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    if !state.get_scripting_env().await.is_available(language) {
        anyhow::bail!(
            "{} is not installed on this machine, so a {} script could not be checked",
            language.as_str(),
            language.as_str()
        );
    }

    let mut entries = state
        .list_access_logs_for(Some(AccessLogOwner::Server(server_id)), None)
        .await;
    entries.reverse();
    let (recorded_answers, skipped, mut samples) = collect_samples(&entries);
    if samples.is_empty() {
        anyhow::bail!(
            "server #{server_id} has no recorded model answers a script could reproduce \
             ({recorded_answers} model answer(s) recorded{}); let it answer some traffic under \
             its instruction first",
            if skipped.is_empty() {
                String::new()
            } else {
                format!(
                    ", {} left out: {}",
                    skipped.iter().map(|s| s.entries).sum::<usize>(),
                    skipped
                        .iter()
                        .map(|s| s.reason.as_str())
                        .collect::<Vec<_>>()
                        .join("; ")
                )
            }
        );
    }
    let shown = choose_shown(&mut samples);

    let event_types: Vec<String> = {
        let mut seen = Vec::new();
        for sample in &samples {
            if !seen.contains(&sample.event_type) {
                seen.push(sample.event_type.clone());
            }
        }
        seen
    };
    let prompt = build_prompt(
        protocol.as_ref(),
        &server.instruction,
        language,
        &event_types,
        &samples,
    );
    let model = crate::llm::model_selection::ensure_state_model(state).await?;
    let context = ServerContext {
        id: server_id,
        port: server.port,
        stack: protocol.stack_name().to_string(),
        memory: server.memory.clone(),
        instruction: server.instruction.clone(),
    };

    let mut report = SynthesisReport {
        instance: format!("server #{server_id}"),
        server_id,
        protocol: protocol.protocol_name().to_string(),
        language: language.as_str().to_string(),
        recorded_answers,
        samples: samples.len(),
        shown,
        skipped,
        attempts: Vec::new(),
        agreement: Agreement::default(),
        installable: false,
        script: None,
        event_handlers: Vec::new(),
        disagreements: Vec::new(),
    };

    let mut current_prompt = prompt.clone();
    for _ in 0..attempts {
        let answer = llm_client.generate(&model, &current_prompt).await?;
        let Some(code) = extract_code(&answer.text) else {
            report.attempts.push(Attempt {
                agreement: Agreement::default(),
                error: Some("the model's answer held no script".to_string()),
            });
            current_prompt = format!(
                "{prompt}\n\nYour previous answer held no script. Reply with the whole script \
                 in one fenced code block."
            );
            continue;
        };
        let rules = script_rules(&event_types, language, &code);
        if let Err(e) = crate::events::handler::EventHandler::parse_event_handlers_for(
            rules.clone(),
            crate::events::handler::HandlerOwner::Server(&server.protocol_name),
        ) {
            report.script = Some(code.clone());
            report.attempts.push(Attempt {
                agreement: Agreement::default(),
                error: Some(format!("the script is not a valid handler: {e}")),
            });
            current_prompt = repair_prompt(&prompt, language, &code, &format!("{e}"), &[], 0);
            continue;
        }
        let (agreement, disagreements) = validate(&samples, &context, language, &code).await;
        report.script = Some(code.clone());
        report.agreement = agreement.clone();
        report.disagreements = disagreements
            .iter()
            .take(MAX_REPORTED_DISAGREEMENTS)
            .cloned()
            .collect();
        report.attempts.push(Attempt {
            agreement: agreement.clone(),
            error: None,
        });
        if agreement.complete() {
            report.installable = true;
            report.event_handlers = installed_table(server.event_handler_config.as_ref(), rules)?;
            break;
        }
        current_prompt = repair_prompt(
            &prompt,
            language,
            &code,
            "",
            &disagreements,
            agreement.validated,
        );
    }
    Ok(report)
}

/// The recorded answers a script must reproduce: model-authored, replayable, deduplicated,
/// newest kept. Returns (model answers read, skipped, samples).
fn collect_samples(
    entries: &[crate::state::app_state::AccessLogEntry],
) -> (usize, Vec<Skipped>, Vec<Sample>) {
    let mut recorded = 0;
    let mut skipped: std::collections::BTreeMap<(String, String), usize> = Default::default();
    let mut seen: HashSet<String> = HashSet::new();
    let mut samples: Vec<Sample> = Vec::new();
    for entry in entries {
        let by = entry.answered_by.as_deref();
        if by != Some(answered_by::MODEL) && by != Some(answered_by::CACHE) {
            continue;
        }
        recorded += 1;
        if let Some(reason) = crate::llm::rule_export::skip_reason(entry) {
            *skipped
                .entry((entry.event_type.clone(), reason.to_string()))
                .or_default() += 1;
            continue;
        }
        let key = canonical_json(&json!([entry.event_type, entry.request, entry.response]));
        if !seen.insert(key) {
            continue;
        }
        samples.push(Sample {
            event_type: entry.event_type.clone(),
            request: entry.request.clone(),
            response: entry.response.clone(),
            shown: false,
        });
    }
    if samples.len() > MAX_VALIDATION_SAMPLES {
        samples.drain(..samples.len() - MAX_VALIDATION_SAMPLES);
    }
    let skipped = skipped
        .into_iter()
        .map(|((event_type, reason), entries)| Skipped {
            event_type,
            entries,
            reason,
        })
        .collect();
    (recorded, skipped, samples)
}

/// Mark the samples the model is shown: in order, every distinct answer first, then the rest,
/// within [`MAX_PROMPT_SAMPLES`] and [`MAX_PROMPT_SAMPLE_BYTES`]. Returns how many.
fn choose_shown(samples: &mut [Sample]) -> usize {
    let mut bytes = 0;
    let mut count = 0;
    let mut answers: HashSet<String> = HashSet::new();
    for pass in 0..2 {
        for sample in samples.iter_mut() {
            if sample.shown || count >= MAX_PROMPT_SAMPLES {
                continue;
            }
            let answer = canonical_json(&json!([sample.event_type, sample.response]));
            if pass == 0 && answers.contains(&answer) {
                continue;
            }
            let size = sample_text(sample).len();
            if bytes + size > MAX_PROMPT_SAMPLE_BYTES {
                continue;
            }
            answers.insert(answer);
            sample.shown = true;
            bytes += size;
            count += 1;
        }
    }
    count
}

fn sample_text(sample: &Sample) -> String {
    format!(
        "event_type_id: {}\nrequest: {}\nanswer: {}\n",
        sample.event_type,
        serde_json::to_string(&sample.request).unwrap_or_default(),
        serde_json::to_string(&sample.response).unwrap_or_default()
    )
}

fn contract(language: ScriptLanguage) -> &'static str {
    match language {
        ScriptLanguage::JavaScript => {
            "The script runs once per event under `node -e`. A variable `input` already holds \
             the parsed event object: {\"event_type_id\": \"...\", \"event\": {...the request \
             fields...}, \"server\": {\"instruction\": \"...\", \"memory\": \"...\", \"port\": N}}. \
             Do not read stdin yourself. Print exactly one line, \
             `console.log(JSON.stringify({actions: [...]}))`, and nothing else on stdout \
             (diagnostics go to console.error). Use only Node's built-in modules."
        }
        _ => {
            "The script runs once per event as `python3 -c <script>`. It reads one JSON object \
             from stdin: {\"event_type_id\": \"...\", \"event\": {...the request fields...}, \
             \"server\": {\"instruction\": \"...\", \"memory\": \"...\", \"port\": N}}. It must \
             print exactly one JSON object to stdout, `{\"actions\": [...]}`, with \
             `print(json.dumps(...))`, and nothing else on stdout (diagnostics go to stderr). \
             Use only the standard library."
        }
    }
}

fn fence(language: ScriptLanguage) -> &'static str {
    match language {
        ScriptLanguage::JavaScript => "javascript",
        _ => "python",
    }
}

fn build_prompt(
    protocol: &dyn crate::llm::actions::protocol_trait::Server,
    instruction: &str,
    language: ScriptLanguage,
    event_types: &[String],
    samples: &[Sample],
) -> String {
    let mut actions: Vec<crate::llm::actions::ActionDefinition> = Vec::new();
    for event_type in protocol.get_event_types() {
        if !event_types.contains(&event_type.id) {
            continue;
        }
        for action in event_type.actions {
            if !actions.iter().any(|a| a.name == action.name) {
                actions.push(action);
            }
        }
    }
    if actions.is_empty() {
        actions = protocol.get_sync_actions();
    }
    let mut out = format!(
        "{PROMPT_HEADING}.\n\nA NetGet {} server has been answering network events under this \
         instruction:\n---\n{}\n---\n\nBelow are requests it received and the actions it \
         answered each one with. Write ONE {} script that implements the instruction, so that \
         it gives exactly these answers to these requests (same actions, same fields, same \
         values) and answers requests not listed here the way the instruction says. Implement \
         the logic the instruction describes rather than looking the examples up: the script \
         is also checked against requests you are not shown.\n\nHow the script runs:\n{}\n\n\
         The actions it may answer with:\n",
        protocol.protocol_name(),
        instruction.trim(),
        fence(language),
        contract(language)
    );
    for action in &actions {
        let params: Vec<String> = action
            .parameters
            .iter()
            .map(|p| {
                format!(
                    "{} ({}{})",
                    p.name,
                    p.type_hint,
                    if p.required { ", required" } else { "" }
                )
            })
            .collect();
        out.push_str(&format!(
            "- {}: {} Parameters: {}. Example: {}\n",
            action.name,
            crate::utils::truncate_for_log(&action.description, 400),
            if params.is_empty() {
                "none".to_string()
            } else {
                params.join(", ")
            },
            action.example
        ));
    }
    out.push_str("\nRecorded exchanges (the answer is the \"actions\" array to print):\n");
    for (index, sample) in samples.iter().filter(|s| s.shown).enumerate() {
        out.push_str(&format!("\n#{}\n{}", index + 1, sample_text(sample)));
    }
    out.push_str(&format!(
        "\nReply with the whole script and nothing else, in one fenced code block \
         (```{}).\n",
        fence(language)
    ));
    out
}

fn repair_prompt(
    prompt: &str,
    language: ScriptLanguage,
    code: &str,
    error: &str,
    disagreements: &[Disagreement],
    validated: usize,
) -> String {
    let mut out = format!(
        "{prompt}\n---\nYour previous script:\n```{}\n{}\n```\n",
        fence(language),
        code
    );
    if !error.is_empty() {
        out.push_str(&format!("It was refused: {error}\n"));
    } else {
        out.push_str(&format!(
            "It gave a different answer to {} of {} recorded requests. The first ones:\n",
            disagreements.len(),
            validated
        ));
        for d in disagreements.iter().take(MAX_REPORTED_DISAGREEMENTS) {
            out.push_str(&format!(
                "- event_type_id {} request {}\n  expected: {}\n  {}\n",
                d.event_type,
                crate::utils::truncate_for_log(&d.request.to_string(), 1500),
                crate::utils::truncate_for_log(&Value::Array(d.expected.clone()).to_string(), 1500),
                match (&d.got, &d.error) {
                    (Some(got), _) => format!(
                        "your script printed: {}",
                        crate::utils::truncate_for_log(
                            &Value::Array(got.clone()).to_string(),
                            1500
                        )
                    ),
                    (None, Some(error)) => format!(
                        "your script failed: {}",
                        crate::utils::truncate_for_log(error, 600)
                    ),
                    (None, None) => "your script printed nothing usable".to_string(),
                }
            ));
        }
    }
    out.push_str(&format!(
        "Write the corrected script, the whole of it, in one fenced code block (```{}).\n",
        fence(language)
    ));
    out
}

/// The script in the model's answer: the first fenced block, or the whole answer when it has
/// none. `None` when that is empty.
pub fn extract_code(answer: &str) -> Option<String> {
    let code = match answer.find("```") {
        Some(start) => {
            let after = &answer[start + 3..];
            // The info string ends the opening fence's line.
            let body = after.split_once('\n').map(|(_, b)| b).unwrap_or("");
            match body.find("```") {
                Some(end) => &body[..end],
                None => body,
            }
        }
        None => answer,
    };
    let code = code.trim_end().trim_start_matches('\n');
    (!code.trim().is_empty()).then(|| code.to_string())
}

/// One `script` rule per recorded event type, all running `code`.
fn script_rules(event_types: &[String], language: ScriptLanguage, code: &str) -> Vec<Value> {
    event_types
        .iter()
        .map(|event_type| {
            json!({
                "event_pattern": event_type,
                "handler": {"type": "script", "language": language.as_str(), "code": code},
            })
        })
        .collect()
}

/// Run the script on every sample and compare.
async fn validate(
    samples: &[Sample],
    context: &ServerContext,
    language: ScriptLanguage,
    code: &str,
) -> (Agreement, Vec<Disagreement>) {
    use futures::stream::{self, StreamExt};

    // Owned inputs first: a stream of futures borrowing `samples` is not `Send` for every
    // lifetime the MCP tool's future needs.
    let jobs: Vec<(usize, ScriptConfig, ScriptInput)> = samples
        .iter()
        .enumerate()
        .map(|(index, sample)| {
            let config = ScriptConfig {
                language,
                source: ScriptSource::Inline(code.to_string()),
                handles_contexts: vec![sample.event_type.clone()],
            };
            let input = ScriptInput {
                event_type_id: sample.event_type.clone(),
                server: Some(context.clone()),
                client: None,
                connection: None,
                event: sample.request.clone(),
            };
            (index, config, input)
        })
        .collect();
    let outcomes: Vec<(usize, Result<Vec<Value>, String>)> =
        stream::iter(jobs.into_iter().map(run_sample))
            .buffer_unordered(VALIDATION_CONCURRENCY)
            .collect()
            .await;
    let mut outcomes = outcomes;
    outcomes.sort_by_key(|(index, _)| *index);

    let mut agreement = Agreement::default();
    let mut disagreements = Vec::new();
    for (index, outcome) in outcomes {
        let sample = &samples[index];
        agreement.validated += 1;
        if !sample.shown {
            agreement.unseen += 1;
        }
        let agrees = matches!(&outcome, Ok(actions) if *actions == sample.response);
        if agrees {
            agreement.agreed += 1;
            if !sample.shown {
                agreement.agreed_unseen += 1;
            }
            continue;
        }
        let (got, error) = match outcome {
            Ok(actions) => (Some(actions), None),
            Err(e) => (None, Some(e)),
        };
        disagreements.push(Disagreement {
            event_type: sample.event_type.clone(),
            request: sample.request.clone(),
            expected: sample.response.clone(),
            got,
            error,
            shown: sample.shown,
        });
    }
    (agreement, disagreements)
}

/// Run the script on one sample: its actions, or why it produced none.
async fn run_sample(
    (index, config, input): (usize, ScriptConfig, ScriptInput),
) -> (usize, Result<Vec<Value>, String>) {
    let result = crate::scripting::executor::execute_script_with_timeout_async(
        &config,
        &input,
        SAMPLE_TIMEOUT,
    )
    .await
    .map(|response| response.actions)
    .map_err(|e| crate::utils::truncate_for_log(&format!("{e:#}"), 600));
    (index, result)
}

/// The instance's table with the script rules in: its deterministic rules (static, script,
/// manual, upstream — none of which ever reached the model) first, then the script rules,
/// then its `llm` rules and its fallback.
fn installed_table(
    existing: Option<&crate::scripting::EventHandlerConfig>,
    script_rules: Vec<Value>,
) -> anyhow::Result<Vec<Value>> {
    let mut first = Vec::new();
    let mut last = Vec::new();
    for handler in existing.map(|c| c.handlers.as_slice()).unwrap_or_default() {
        let value = serde_json::to_value(handler)?;
        let fallback =
            matches!(handler.event_pattern, EventPattern::Wildcard) && handler.data_match.is_none();
        if fallback || matches!(handler.handler, EventHandlerType::Llm { .. }) {
            last.push(value);
        } else {
            first.push(value);
        }
    }
    first.extend(script_rules);
    first.extend(last);
    Ok(first)
}

/// Install a report's script on its server, in place (connections preserved). Refused unless
/// every sample agreed.
pub async fn apply_synthesis(
    state: &AppState,
    report: &SynthesisReport,
) -> anyhow::Result<crate::cli::management::UpdateOutcome> {
    if !report.installable {
        anyhow::bail!(
            "the script agreed with {} of {} recorded answers; only a script that agrees with \
             all of them is installed",
            report.agreement.agreed,
            report.agreement.validated
        );
    }
    let (status_tx, _status_rx) = tokio::sync::mpsc::unbounded_channel();
    crate::cli::management::update_server(
        state,
        ServerId::new(report.server_id),
        crate::cli::management::ServerForm {
            event_handlers: Some(report.event_handlers.clone()),
            ..Default::default()
        },
        status_tx,
    )
    .await
}

/// A plain-text account of a synthesis, for the MCP tool and the command line.
pub fn describe_synthesis(report: &SynthesisReport) -> String {
    let a = &report.agreement;
    let mut out = format!(
        "{} ({}): {} model answer(s) recorded; a {} script was checked against {} distinct \
         exchange(s), {} of them shown to the model.\n",
        report.instance,
        report.protocol,
        report.recorded_answers,
        report.language,
        report.samples,
        report.shown
    );
    for (index, attempt) in report.attempts.iter().enumerate() {
        match &attempt.error {
            Some(error) => out.push_str(&format!("  attempt {}: {}\n", index + 1, error)),
            None => out.push_str(&format!(
                "  attempt {}: agreed with {} of {} ({:.0}%); unseen {} of {}\n",
                index + 1,
                attempt.agreement.agreed,
                attempt.agreement.validated,
                attempt.agreement.rate() * 100.0,
                attempt.agreement.agreed_unseen,
                attempt.agreement.unseen
            )),
        }
    }
    out.push_str(&format!(
        "Agreement: {} of {} ({:.0}%).\n",
        a.agreed,
        a.validated,
        a.rate() * 100.0
    ));
    if report.installable {
        out.push_str(
            "Verdict: the script reproduces every recorded answer; it may be installed.\n",
        );
    } else {
        out.push_str(
            "Verdict: NOT installed — the script disagrees with the recording (fail closed).\n",
        );
        for d in &report.disagreements {
            out.push_str(&format!(
                "  - {} {}{}: expected {}; {}\n",
                d.event_type,
                crate::utils::truncate_for_log(&d.request.to_string(), 200),
                if d.shown { "" } else { " (unseen)" },
                crate::utils::truncate_for_log(&Value::Array(d.expected.clone()).to_string(), 200),
                match (&d.got, &d.error) {
                    (Some(got), _) => format!(
                        "got {}",
                        crate::utils::truncate_for_log(&Value::Array(got.clone()).to_string(), 200)
                    ),
                    (None, Some(e)) =>
                        format!("failed: {}", crate::utils::truncate_for_log(e, 200)),
                    (None, None) => "nothing usable".to_string(),
                }
            ));
        }
    }
    for s in &report.skipped {
        out.push_str(&format!(
            "  left out: {}: {} answer(s): {}\n",
            s.event_type, s.entries, s.reason
        ));
    }
    out
}

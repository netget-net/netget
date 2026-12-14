//! The JSON Schema of one answer: the envelope NetGet parses, narrowed to the actions offered.
//!
//! A network event's prompt lists the actions the model may answer with, and the request used
//! to say nothing more to the backend than the prompt did. A small model then answers with an
//! action that was not offered, a number where a string was declared, JSON carrying comments,
//! or an action named by a bare string. Each of those costs a correction round-trip or the
//! event.
//!
//! [`answer_schema`] turns the offered set into a schema for the whole answer, which the
//! transport hands to a backend that decodes under one: Ollama's `format`, an
//! OpenAI-compatible endpoint's `response_format: {"type": "json_schema"}`
//! (`OllamaClient::generate_offering_with_event`). The outer shape is the envelope
//! [`crate::llm::actions::ActionResponse`] reads, `{"actions": [...]}`, with `tools` beside it
//! when the offer includes tools. Each offered action is one branch: `type` is a constant, and
//! the action's *leading* required parameters — the required ones its example shows before
//! anything optional — are typed from their `type_hint` and required. Every other field is
//! left to the model (below).
//!
//! # Why only the leading required parameters are typed
//!
//! A grammar built from a JSON Schema fixes the order of an object's properties: the required
//! ones first, then the optional ones, each group in the schema's order (llama.cpp's
//! converter, which Ollama uses), and a declared property the model has passed over cannot be
//! written later. A model does not write fields in a fixed order. Measured with llama3.1:8b on
//! Ollama 0.40.17 (`eval-results/2026-11-21-schema-constrained/`), with every parameter
//! declared in the example's order: answering a whois query, the model wrote `registrant`
//! after `registrar`, which skipped `registrant_organization`; it then wrote it anyway as an
//! invented key (`"registrant_organization': ":"`), which the allowance for undeclared
//! properties admits, in 3 of 10 draws — a well-formed answer with its fields garbled, which
//! no check after the model can see. Told to serve a JSON body, with `body` declared ahead of
//! `status`, 9 of 10 answers put the body inside such a key.
//!
//! The leading required parameters are written first whatever the schema says, in the
//! example's order, so typing them costs nothing; after them, any key in any order with any
//! value, as without a schema. What the schema then guarantees is what the measurements show
//! small models getting wrong: an action that was not offered, an action named by a bare
//! string, JSON with comments or prose around it, a wrong envelope — and the type of the
//! fields every answer of that action must start with. Over the same replays, typing every
//! parameter bought nothing this does not: no reply under either was malformed.
//!
//! # Permissive where the declaration is loose
//!
//! A schema that refuses an answer the executor would run is worse than no schema, so:
//!
//! - a type hint this module does not recognise (`"any"`, free text) leaves the value
//!   unconstrained, and a union (`"string | number"`, `"integer or string"`) admits each member;
//! - every branch allows properties beyond the declared ones;
//! - where an action's own `example` disagrees with its declaration — a parameter declared
//!   `number` whose example is `"0x10"`, a required parameter the example leaves out — the
//!   example wins: the value is left unconstrained, and a required parameter the example does
//!   not show ends the typed prefix. The example is what the model is shown and what
//!   `tests/executable_examples_test.rs` proves the executor accepts.
//!   [`declaration_disagreements`] lists those places.
//!
//! `tests/answer_schema_registry_test.rs` holds it to that over both registries: every
//! action's example and every event's example answer validates against the schema built for
//! the offer it appears in. `type` is the first property of every branch, so the model names
//! the action before it writes a field; that relies on `serde_json`'s `preserve_order`
//! feature, which every native build has (`bson` and `schemars` both turn it on), and the
//! registry test asserts it on the serialised text.
//!
//! # What it reuses
//!
//! The action description is [`crate::llm::bridge::offered_action`], the one the browser
//! bridge and the agent queue already send their hosts (name, parameters with `type`,
//! `required` and `choices`, the example, the tool flag). The schema is derived from that
//! value and from nothing else, so the three cannot describe an action differently.

use serde_json::{json, Map, Value};

use crate::llm::actions::ActionDefinition;

/// Whether network-event answers are schema-constrained when nothing says otherwise
/// (`--llm-answer-schema`, an instance's `answer_schema`).
///
/// Off, on the measurement (llama3.1:8b, `eval-results/2026-11-21-schema-constrained/`): over
/// the full eval's cases that measure the model it passed 466 of 500 runs on and 471 off. It
/// removes every malformed answer — which the lenient parser and the correction round-trip
/// already recover from almost always — and lost about as many runs on content.
pub const DEFAULT_ENABLED: bool = false;

/// The largest schema, in serialised bytes, that is sent. A larger offer is answered without
/// one, as every answer was before this module existed.
///
/// What it bounds is the grammar a backend compiles before the first token. Measured on
/// Ollama 0.40.17 with llama3.1:8b (`eval-results/2026-11-21-schema-constrained/`): up to
/// 149 KB (512 offered actions) a schema adds under 0.1 s to a call, 299 KB adds 0.3 s,
/// 599 KB adds 0.6 s, and 1.2 MB is refused with HTTP 500 (`llama-server response stream
/// event exceeded 8 MB limit`), an error that says nothing about the schema. The largest
/// offer in the registry is far below this (`tests/answer_schema_registry_test.rs` prints
/// the distribution and fails if one reaches it).
pub const MAX_SCHEMA_BYTES: usize = 128 * 1024;

/// How many actions an answer holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AnswerShape {
    /// Any number, none included: `{"actions": []}` is the answer "nothing now".
    #[default]
    Actions,
    /// Exactly one: a question with a closed set of answers (the client restart check).
    OneAction,
}

/// What a declared `type_hint` admits.
#[derive(Debug, Clone, PartialEq)]
enum Kind {
    /// Nothing is promised, so nothing is refused.
    Any,
    Null,
    String,
    Number,
    Integer,
    Boolean,
    Object,
    Array(Box<Kind>),
    /// A closed set of strings (`Parameter::with_choices`).
    Choices(Vec<String>),
    /// A union: any member.
    OneOf(Vec<Kind>),
}

impl Kind {
    /// Read one unquoted segment of a type hint.
    fn of_segment(segment: &str) -> Kind {
        let s = segment.trim().to_ascii_lowercase();
        match s.as_str() {
            "string" | "str" | "text" => Kind::String,
            "number" | "float" | "double" => Kind::Number,
            "integer" | "int" => Kind::Integer,
            "boolean" | "bool" => Kind::Boolean,
            "object" | "map" | "dict" => Kind::Object,
            "array" | "list" => Kind::Array(Box::new(Kind::Any)),
            "null" => Kind::Null,
            other => match other.strip_prefix("array of ") {
                Some(items) => {
                    let item = match items.trim().trim_end_matches('s') {
                        "string" => Kind::String,
                        "number" => Kind::Number,
                        "integer" => Kind::Integer,
                        "boolean" => Kind::Boolean,
                        "object" => Kind::Object,
                        _ => Kind::Any,
                    };
                    Kind::Array(Box::new(item))
                }
                None => Kind::Any,
            },
        }
    }

    /// Read a whole type hint: one type, or a union written with `|` or ` or `.
    fn of_hint(type_hint: &str) -> Kind {
        let normalised = type_hint.replace(" or ", "|");
        let segments: Vec<&str> = normalised.split('|').map(str::trim).collect();
        if segments.len() == 1 {
            return Kind::of_segment(segments[0]);
        }
        let members: Vec<Kind> = segments.into_iter().map(Kind::of_segment).collect();
        if members.contains(&Kind::Any) {
            // One member nobody can name makes the whole union unknown.
            Kind::Any
        } else {
            Kind::OneOf(members)
        }
    }

    fn accepts(&self, value: &Value) -> bool {
        match self {
            Kind::Any => true,
            Kind::Null => value.is_null(),
            Kind::String => value.is_string(),
            Kind::Number => value.is_number(),
            Kind::Integer => {
                value.is_i64() || value.is_u64() || value.as_f64().is_some_and(|f| f.fract() == 0.0)
            }
            Kind::Boolean => value.is_boolean(),
            Kind::Object => value.is_object(),
            Kind::Array(item) => value
                .as_array()
                .is_some_and(|items| items.iter().all(|i| item.accepts(i))),
            Kind::Choices(choices) => value
                .as_str()
                .is_some_and(|s| choices.iter().any(|c| c == s)),
            Kind::OneOf(members) => members.iter().any(|m| m.accepts(value)),
        }
    }

    /// The JSON Schema `type` keyword of a kind that is one, for a union's compact form.
    fn primitive_name(&self) -> Option<&'static str> {
        match self {
            Kind::Null => Some("null"),
            Kind::String => Some("string"),
            Kind::Number => Some("number"),
            Kind::Integer => Some("integer"),
            Kind::Boolean => Some("boolean"),
            Kind::Object => Some("object"),
            Kind::Array(item) if **item == Kind::Any => Some("array"),
            _ => None,
        }
    }

    fn to_schema(&self) -> Value {
        match self {
            Kind::Any => json!({}),
            Kind::Array(item) if **item != Kind::Any => {
                json!({"type": "array", "items": item.to_schema()})
            }
            Kind::Choices(choices) => json!({"type": "string", "enum": choices}),
            Kind::OneOf(members) => {
                let names: Option<Vec<&str>> = members.iter().map(Kind::primitive_name).collect();
                match names {
                    Some(names) => json!({"type": names}),
                    None => json!({
                        "anyOf": members.iter().map(Kind::to_schema).collect::<Vec<_>>()
                    }),
                }
            }
            primitive => json!({"type": primitive.primitive_name().unwrap_or("object")}),
        }
    }
}

/// One parameter of an offered action, read from its bridge description.
struct DeclaredParameter<'a> {
    name: &'a str,
    type_hint: &'a str,
    required: bool,
    kind: Kind,
}

/// The parameters of a bridge description, each once, without one named `type` (which is the
/// action's name in an answer and cannot also be a field of it).
fn declared_parameters(description: &Value) -> Vec<DeclaredParameter<'_>> {
    let mut out: Vec<DeclaredParameter<'_>> = Vec::new();
    let Some(parameters) = description.get("parameters").and_then(Value::as_array) else {
        return out;
    };
    for parameter in parameters {
        let Some(name) = parameter.get("name").and_then(Value::as_str) else {
            continue;
        };
        if name == "type" || out.iter().any(|p| p.name == name) {
            continue;
        }
        let type_hint = parameter.get("type").and_then(Value::as_str).unwrap_or("");
        let kind = match parameter.get("choices").and_then(Value::as_array) {
            Some(choices) => Kind::Choices(
                choices
                    .iter()
                    .filter_map(|c| c.as_str().map(str::to_string))
                    .collect(),
            ),
            None => Kind::of_hint(type_hint),
        };
        out.push(DeclaredParameter {
            name,
            type_hint,
            required: parameter
                .get("required")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            kind,
        });
    }
    out
}

/// The action's own example, when it is an example of this action.
fn own_example<'a>(description: &'a Value, name: &str) -> Option<&'a Map<String, Value>> {
    let example = description.get("example")?.as_object()?;
    (example.get("type").and_then(Value::as_str) == Some(name)).then_some(example)
}

/// The schema branch of one offered action, from its bridge description
/// ([`crate::llm::bridge::offered_action`]): `type` as a constant, then the action's leading
/// required parameters — taken in its example's order while each is required and shown —
/// typed and required. Nothing else is declared; see the module documentation for why.
fn action_branch(description: &Value) -> Option<Value> {
    let name = description.get("name").and_then(Value::as_str)?;
    let example = own_example(description, name);

    let mut parameters = declared_parameters(description);
    if let Some(example) = example {
        // Stable: the shown ones by their place in the example, the rest after them as declared.
        parameters.sort_by_key(|p| {
            example
                .keys()
                .position(|key| key == p.name)
                .unwrap_or(usize::MAX)
        });
    }

    let mut properties = Map::new();
    properties.insert("type".to_string(), json!({ "const": name }));
    let mut required = vec![Value::String("type".to_string())];
    for parameter in parameters {
        let shown = example.and_then(|e| e.get(parameter.name));
        if !parameter.required || (example.is_some() && shown.is_none()) {
            break;
        }
        let kind = match shown {
            // The example is what the executor is known to accept.
            Some(value) if !parameter.kind.accepts(value) => Kind::Any,
            _ => parameter.kind,
        };
        properties.insert(parameter.name.to_string(), kind.to_schema());
        required.push(Value::String(parameter.name.to_string()));
    }
    Some(json!({
        "type": "object",
        "properties": properties,
        "required": required,
        "additionalProperties": true,
    }))
}

/// The places where `action`'s declaration and its own example disagree, so the schema follows
/// the example: a parameter whose example value is not of its declared type, and a required
/// parameter the example leaves out. Empty for an action whose declaration its example obeys.
pub fn declaration_disagreements(action: &ActionDefinition) -> Vec<String> {
    let description = crate::llm::bridge::offered_action(action);
    let Some(example) = own_example(&description, &action.name) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for parameter in declared_parameters(&description) {
        match example.get(parameter.name) {
            Some(value) if !parameter.kind.accepts(value) => out.push(format!(
                "{}.{}: declared `{}`, example gives {}",
                action.name, parameter.name, parameter.type_hint, value
            )),
            None if parameter.required => out.push(format!(
                "{}.{}: declared required, absent from the example",
                action.name, parameter.name
            )),
            _ => {}
        }
    }
    out
}

/// An array of items, each one of `branches`.
fn array_of(branches: Vec<Value>, shape: AnswerShape) -> Value {
    let mut array = Map::new();
    array.insert("type".to_string(), json!("array"));
    match branches.len() {
        0 => {
            array.insert("maxItems".to_string(), json!(0));
            return Value::Object(array);
        }
        1 => {
            array.insert(
                "items".to_string(),
                branches.into_iter().next().unwrap_or_default(),
            );
        }
        _ => {
            array.insert("items".to_string(), json!({ "anyOf": branches }));
        }
    }
    if shape == AnswerShape::OneAction {
        array.insert("minItems".to_string(), json!(1));
        array.insert("maxItems".to_string(), json!(1));
    }
    Value::Object(array)
}

/// The schema of an answer to a prompt offering `offered`, whatever its size. `None` when
/// nothing is offered (there is nothing to narrow an answer to).
pub fn unbounded_answer_schema(offered: &[ActionDefinition], shape: AnswerShape) -> Option<Value> {
    let mut seen: Vec<&str> = Vec::new();
    let mut actions = Vec::new();
    let mut tools = Vec::new();
    for action in offered {
        if seen.contains(&action.name.as_str()) {
            continue;
        }
        seen.push(action.name.as_str());
        let description = crate::llm::bridge::offered_action(action);
        let Some(branch) = action_branch(&description) else {
            continue;
        };
        if description.get("tool").and_then(Value::as_bool) == Some(true) {
            tools.push(branch);
        } else {
            actions.push(branch);
        }
    }
    if actions.is_empty() && tools.is_empty() {
        return None;
    }

    let mut properties = Map::new();
    if !tools.is_empty() {
        properties.insert("tools".to_string(), array_of(tools, AnswerShape::Actions));
    }
    properties.insert("actions".to_string(), array_of(actions, shape));
    Some(json!({
        "type": "object",
        "properties": properties,
        "required": ["actions"],
    }))
}

/// The schema sent with a prompt offering `offered`: [`unbounded_answer_schema`], or `None`
/// when that is larger than [`MAX_SCHEMA_BYTES`].
pub fn answer_schema(offered: &[ActionDefinition], shape: AnswerShape) -> Option<Value> {
    let schema = unbounded_answer_schema(offered, shape)?;
    let bytes = serde_json::to_vec(&schema)
        .map(|v| v.len())
        .unwrap_or(usize::MAX);
    if bytes > MAX_SCHEMA_BYTES {
        tracing::debug!(
            "Answer schema for {} offered action(s) is {} bytes, over the {} sent; this answer \
             is not schema-constrained",
            offered.len(),
            bytes,
            MAX_SCHEMA_BYTES
        );
        return None;
    }
    Some(schema)
}

/// The JSON Schema a parameter declared with `type_hint` contributes, for tests and
/// documentation of the mapping. A quoted alternation (`"utf8" | "hex"`) is a closed set.
pub fn parameter_schema(type_hint: &str) -> Value {
    let parameter = crate::llm::actions::Parameter {
        name: String::new(),
        type_hint: type_hint.to_string(),
        description: String::new(),
        required: false,
    };
    match parameter.choices() {
        Some(choices) => Kind::Choices(choices).to_schema(),
        None => Kind::of_hint(type_hint).to_schema(),
    }
}

/// Endpoints (with the model asked for) that refused a schema, so it is not offered to them
/// again in this process.
static REFUSED: std::sync::LazyLock<std::sync::Mutex<std::collections::HashSet<String>>> =
    std::sync::LazyLock::new(Default::default);

fn refusal_key(endpoint: &str, model: &str) -> String {
    format!("{}\u{1f}{}", endpoint.trim_end_matches('/'), model)
}

/// Whether `endpoint` has refused a schema for `model` in this process.
pub fn endpoint_refused(endpoint: &str, model: &str) -> bool {
    REFUSED
        .lock()
        .map(|set| set.contains(&refusal_key(endpoint, model)))
        .unwrap_or(false)
}

/// Remember that `endpoint` refused a schema for `model`. True the first time, which is when
/// the caller says so out loud.
pub fn remember_refusal(endpoint: &str, model: &str) -> bool {
    REFUSED
        .lock()
        .map(|mut set| set.insert(refusal_key(endpoint, model)))
        .unwrap_or(false)
}

/// Whether an error answer to a request that carried a schema may be about the schema: a
/// client-error status that says the request itself was not understood, or a server error
/// whose text names the format. The caller then repeats the request without the schema, and
/// only a success there counts as a refusal of the schema.
pub fn status_may_refuse_schema(status: u16, detail: &str) -> bool {
    match status {
        400 | 415 | 422 | 501 => true,
        500..=599 => text_names_the_schema(detail),
        _ => false,
    }
}

/// Whether a backend's error text is about the output format it was asked for.
pub fn text_names_the_schema(detail: &str) -> bool {
    let lower = detail.to_ascii_lowercase();
    ["format", "schema", "grammar", "structured output"]
        .iter()
        .any(|word| lower.contains(word))
}

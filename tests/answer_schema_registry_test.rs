//! The answer schema never forbids an answer the protocol itself documents.
//!
//! `netget::llm::answer_schema` turns the actions an event offers into a JSON Schema the
//! model's backend decodes under. A schema that is wrong in the strict direction is worse than
//! none: the model is then *unable* to write the answer the executor wants. So for every
//! event of every server and client protocol, with the offer built the way the runtime builds
//! it, this walks:
//!
//! - every offered action's own `example` (which `tests/executable_examples_test.rs` proves
//!   its executor accepts), and
//! - the event's example answer and every alternative example (which
//!   `tests/event_example_actions_test.rs` proves name only offered actions),
//!
//! and validates each, wrapped in the `{"actions": [...]}` envelope, against the schema for
//! that offer — with an independent validator (the `jsonschema` crate), not with the code
//! that built the schema.
//!
//! It also holds the two properties a backend's grammar depends on: `type` is the first
//! property of every branch, and the schema stays inside its size bound for every offer in
//! the tree.
//!
//! Like every registry walk, it is as wide as the build: run it with the system-library
//! features to cover the protocols they gate.
//!
//! Run with:
//!   ./cargo-isolated.sh test --no-default-features --features mcp-stdio,mcp-http,sqlite \
//!     --test ratchets -- answer_schema_registry_test:: --nocapture

use jsonschema::JSONSchema;
use netget::llm::actions::client_trait::client_llm_action_set;
use netget::llm::actions::common::{
    append_memory_action, network_event_common_actions_for, notify_operator_action,
    set_memory_action,
};
use netget::llm::actions::protocol_trait::Protocol;
use netget::llm::actions::{ActionDefinition, Parameter};
use netget::llm::answer_schema::{
    answer_schema, declaration_disagreements, parameter_schema, status_may_refuse_schema,
    unbounded_answer_schema, AnswerShape, MAX_SCHEMA_BYTES,
};
use netget::protocol::docs::{example_fallback_actions, fresh_state, Role};
use netget::protocol::server_registry::registry;
use netget::protocol::{EventType, CLIENT_REGISTRY};
use serde_json::{json, Value};

/// Actions whose declaration and own example disagree (a parameter's example value is not of
/// its declared type, or a required parameter is absent from the example), over both
/// registries, each counted once per action. The schema follows the example there, so each
/// one is a field the schema leaves untyped or cannot require. May only go down: fix the
/// declaration or the example and lower this to the count the failure message prints.
const DECLARATION_DISAGREEMENTS_BASELINE: usize = 3;

fn action(name: &str, parameters: Vec<(&str, &str, bool)>, example: Value) -> ActionDefinition {
    ActionDefinition {
        name: name.to_string(),
        description: format!("{name} for the test"),
        parameters: parameters
            .into_iter()
            .map(|(name, type_hint, required)| Parameter {
                name: name.to_string(),
                type_hint: type_hint.to_string(),
                description: String::new(),
                required,
            })
            .collect(),
        example,
        log_template: None,
    }
}

fn compile(schema: &Value) -> JSONSchema {
    JSONSchema::compile(schema).unwrap_or_else(|e| panic!("schema does not compile: {e}\n{schema}"))
}

/// The actions the model is offered for a server event, as `call_llm` builds them.
fn server_offer<P: Protocol + ?Sized>(p: &P, event: &EventType) -> Vec<ActionDefinition> {
    let protocol_actions = if event.has_no_usable_actions() {
        p.get_sync_actions()
    } else {
        event.actions.clone()
    };
    let mut offered = if event.decision_only && !protocol_actions.is_empty() {
        Vec::new()
    } else {
        network_event_common_actions_for(!protocol_actions.is_empty(), !p.metadata().connectionless)
    };
    offered.extend(protocol_actions);
    offered
}

/// The actions the model is offered for a client event, as `call_llm_for_client` builds them.
fn client_offer(
    p: &dyn netget::llm::actions::client_trait::Client,
    event: &EventType,
) -> Vec<ActionDefinition> {
    let mut offered = client_llm_action_set(p, fresh_state(), None);
    for action in &event.actions {
        if !offered.iter().any(|a| a.name == action.name) {
            offered.push(action.clone());
        }
    }
    offered.push(set_memory_action());
    offered.push(append_memory_action());
    offered.push(notify_operator_action());
    offered
}

/// An example answer as the envelope the model writes under the schema, read the way
/// `ActionResponse::from_str` reads a reply: a single action object (one with a `type`,
/// whatever other fields it has — OpenFlow's flow_mod carries an `actions` list of its own), an
/// array of them, `{}` for nothing, or an envelope already. An item named after a tool goes
/// under `tools`, where the parser moves it: the CouchDB client's `list_databases` action has
/// the SQLite tool's name, so it is run as that tool and never reaches the client.
fn as_envelope(example: &Value) -> Value {
    let items: Vec<Value> = match example {
        Value::Array(items) => items.clone(),
        Value::Object(map) if map.contains_key("type") => vec![example.clone()],
        Value::Object(map) if map.is_empty() => Vec::new(),
        Value::Object(map) if map.contains_key("actions") || map.contains_key("tools") => {
            let mut items: Vec<Value> = Vec::new();
            for key in ["tools", "actions"] {
                if let Some(Value::Array(list)) = map.get(key) {
                    items.extend(list.iter().cloned());
                }
            }
            items
        }
        other => vec![other.clone()],
    };
    let (tools, actions): (Vec<Value>, Vec<Value>) = items.into_iter().partition(|item| {
        item.get("type")
            .and_then(Value::as_str)
            .is_some_and(netget::llm::actions::tools::is_tool_name)
    });
    if tools.is_empty() {
        json!({ "actions": actions })
    } else {
        json!({ "tools": tools, "actions": actions })
    }
}

#[derive(Default)]
struct Walk {
    events: usize,
    examples: usize,
    offenders: Vec<String>,
    order: Vec<String>,
    /// (bytes, branches, label) per offer.
    sizes: Vec<(usize, usize, String)>,
    disagreements: std::collections::BTreeSet<String>,
}

impl Walk {
    fn check<P: Protocol + ?Sized>(
        &mut self,
        label: &str,
        p: &P,
        event: &EventType,
        role: Role,
        offered: &[ActionDefinition],
    ) {
        self.events += 1;
        let label = format!("{label} / {}", event.id);
        let Some(schema) = unbounded_answer_schema(offered, AnswerShape::Actions) else {
            self.offenders
                .push(format!("{label}: no schema for {} actions", offered.len()));
            return;
        };
        let text = serde_json::to_string(&schema).expect("a schema serialises");
        let branches = match schema.pointer("/properties/actions/items/anyOf") {
            Some(Value::Array(branches)) => branches.clone(),
            _ => schema
                .pointer("/properties/actions/items")
                .cloned()
                .into_iter()
                .collect(),
        };
        self.sizes.push((text.len(), branches.len(), label.clone()));
        for branch in &branches {
            let first = branch
                .get("properties")
                .and_then(Value::as_object)
                .and_then(|p| p.keys().next().cloned());
            if first.as_deref() != Some("type") {
                self.order
                    .push(format!("{label}: a branch starts with {first:?}"));
            }
        }
        let validator = compile(&schema);

        for action in offered {
            for line in declaration_disagreements(action) {
                self.disagreements.insert(line);
            }
            if action.example.get("type").and_then(Value::as_str) != Some(action.name.as_str()) {
                continue;
            }
            self.examples += 1;
            let answer = as_envelope(&action.example);
            if !validator.is_valid(&answer) {
                self.offenders.push(format!(
                    "{label}: the schema refuses `{}`'s own example {}",
                    action.name, action.example
                ));
            }
        }

        let fallback = example_fallback_actions(p, fresh_state(), event, role);
        let mut examples = vec![event.effective_response_example_from(&fallback)];
        examples.extend(event.alternative_examples.iter().cloned());
        for example in examples {
            self.examples += 1;
            let answer = as_envelope(&example);
            let result = validator.validate(&answer);
            if let Err(errors) = result {
                let why: Vec<String> = errors.take(2).map(|e| e.to_string()).collect();
                self.offenders.push(format!(
                    "{label}: the schema refuses the event's example answer {example} ({})",
                    truncate(&why.join("; "), 300)
                ));
            }
        }
    }
}

fn truncate(text: &str, max: usize) -> String {
    text.chars().take(max).collect()
}

fn walk_both_registries() -> Walk {
    let mut walk = Walk::default();
    let mut servers = registry().all_protocols();
    servers.sort_by(|a, b| a.0.cmp(&b.0));
    for (name, p) in &servers {
        for event in p.get_event_types() {
            let offered = server_offer(p.as_ref(), &event);
            walk.check(
                &format!("server {name}"),
                p.as_ref(),
                &event,
                Role::Server,
                &offered,
            );
        }
    }
    let mut clients = CLIENT_REGISTRY.get_all();
    clients.sort_by(|a, b| a.protocol_name().cmp(b.protocol_name()));
    for p in &clients {
        for event in p.get_event_types() {
            let offered = client_offer(p.as_ref(), &event);
            walk.check(
                &format!("client {}", p.protocol_name()),
                p.as_ref(),
                &event,
                Role::Client,
                &offered,
            );
        }
    }
    walk
}

#[test]
fn every_documented_answer_validates_against_the_schema_of_its_offer() {
    let mut walk = walk_both_registries();
    assert!(
        walk.events > 500 && walk.examples > 2000,
        "only {} events and {} examples inspected — the walk proves nothing",
        walk.events,
        walk.examples
    );

    walk.sizes.sort();
    let bytes: Vec<usize> = walk.sizes.iter().map(|s| s.0).collect();
    let at = |q: f64| bytes[((bytes.len() - 1) as f64 * q) as usize];
    let over: Vec<&(usize, usize, String)> = walk
        .sizes
        .iter()
        .filter(|s| s.0 > MAX_SCHEMA_BYTES)
        .collect();
    println!(
        "answer schemas: {} offers, {} examples; bytes min {} median {} p90 {} p99 {} max {}; \
         {} over the {}-byte bound",
        walk.events,
        walk.examples,
        bytes[0],
        at(0.5),
        at(0.9),
        at(0.99),
        bytes[bytes.len() - 1],
        over.len(),
        MAX_SCHEMA_BYTES
    );
    println!("largest offers (bytes, branches):");
    for (bytes, branches, label) in walk.sizes.iter().rev().take(15) {
        println!("  {bytes:>7} {branches:>4}  {label}");
    }
    println!(
        "declarations their own example disagrees with: {}",
        walk.disagreements.len()
    );
    for line in &walk.disagreements {
        println!("  {line}");
    }

    // For the size measurement in eval-results/2026-11-21-schema-constrained/: the schemas
    // at chosen quantiles, as files.
    if let Ok(dir) = std::env::var("NETGET_ANSWER_SCHEMA_DUMP_DIR") {
        dump_quantiles(&dir);
    }

    assert!(
        walk.offenders.is_empty(),
        "{} documented answer(s) are refused by the schema built for their own offer:\n  {}",
        walk.offenders.len(),
        walk.offenders.join("\n  ")
    );
    assert!(
        walk.order.is_empty(),
        "`type` must be the first property of every branch, so a grammar makes the model name \
         the action before it writes a field (is serde_json's preserve_order off?):\n  {}",
        walk.order.join("\n  ")
    );
    assert!(
        over.is_empty(),
        "{} offer(s) build a schema over the {}-byte bound and are answered without one: {:?}",
        over.len(),
        MAX_SCHEMA_BYTES,
        over.iter().take(10).collect::<Vec<_>>()
    );
    assert!(
        walk.disagreements.len() <= DECLARATION_DISAGREEMENTS_BASELINE,
        "{} action declaration(s) disagree with their own example, above the baseline of {}. \
         Fix the type hint, the `required` flag or the example of the action you added:\n  {}",
        walk.disagreements.len(),
        DECLARATION_DISAGREEMENTS_BASELINE,
        walk.disagreements
            .iter()
            .cloned()
            .collect::<Vec<_>>()
            .join("\n  ")
    );
}

/// Write the schema of the offers at a few size quantiles, largest included, to `dir`.
fn dump_quantiles(dir: &str) {
    let mut all: Vec<(usize, String, Value)> = Vec::new();
    for (name, p) in registry().all_protocols() {
        for event in p.get_event_types() {
            let offered = server_offer(p.as_ref(), &event);
            if let Some(schema) = unbounded_answer_schema(&offered, AnswerShape::Actions) {
                let len = serde_json::to_string(&schema).map(|s| s.len()).unwrap_or(0);
                all.push((len, format!("server-{name}-{}", event.id), schema));
            }
        }
    }
    for p in CLIENT_REGISTRY.get_all() {
        for event in p.get_event_types() {
            let offered = client_offer(p.as_ref(), &event);
            if let Some(schema) = unbounded_answer_schema(&offered, AnswerShape::Actions) {
                let len = serde_json::to_string(&schema).map(|s| s.len()).unwrap_or(0);
                all.push((
                    len,
                    format!("client-{}-{}", p.protocol_name(), event.id),
                    schema,
                ));
            }
        }
    }
    all.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
    std::fs::create_dir_all(dir).expect("dump directory");
    for q in [0.0, 0.25, 0.5, 0.75, 0.9, 0.99, 1.0] {
        let (len, label, schema) = &all[((all.len() - 1) as f64 * q) as usize];
        let safe: String = label
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let path = format!("{dir}/q{:03}-{len}-{safe}.json", (q * 100.0) as u32);
        std::fs::write(&path, serde_json::to_string(schema).expect("serialises"))
            .expect("write schema");
    }
}

// ---------------------------------------------------------------------------
// The shape, on a hand-written offer
// ---------------------------------------------------------------------------

fn small_offer() -> Vec<ActionDefinition> {
    vec![
        action(
            "send_line",
            vec![
                ("text", "string", true),
                ("encoding", "\"utf8\" | \"hex\"", true),
                ("repeat", "integer", false),
            ],
            json!({"type": "send_line", "text": "hi", "encoding": "utf8"}),
        ),
        action(
            "close_connection",
            vec![],
            json!({"type": "close_connection"}),
        ),
    ]
}

#[test]
fn the_schema_is_the_envelope_with_a_branch_per_offered_action() {
    let schema = answer_schema(&small_offer(), AnswerShape::Actions).expect("a schema");
    assert_eq!(
        schema,
        json!({
            "type": "object",
            "properties": {
                "actions": {
                    "type": "array",
                    "items": {"anyOf": [
                        {
                            "type": "object",
                            "properties": {
                                "type": {"const": "send_line"},
                                "text": {"type": "string"},
                                "encoding": {"type": "string", "enum": ["utf8", "hex"]},
                            },
                            "required": ["type", "text", "encoding"],
                            "additionalProperties": true,
                        },
                        {
                            "type": "object",
                            "properties": {"type": {"const": "close_connection"}},
                            "required": ["type"],
                            "additionalProperties": true,
                        },
                    ]},
                },
            },
            "required": ["actions"],
        })
    );
    // The order a grammar emits: the action's name before any field of it.
    let text = serde_json::to_string(&schema).unwrap();
    assert!(
        text.contains(r#""properties":{"type":{"const":"send_line"},"text""#),
        "{text}"
    );
}

#[test]
fn the_schema_refuses_what_small_models_get_wrong_and_nothing_an_executor_would_run() {
    let validator = compile(&answer_schema(&small_offer(), AnswerShape::Actions).unwrap());
    let accepted = [
        json!({"actions": []}),
        json!({"actions": [{"type": "send_line", "text": "hi", "encoding": "hex"}]}),
        // After the leading required fields, anything: an optional field of any value, a
        // field the declaration does not list (executors read some), in any order.
        json!({"actions": [{"type": "send_line", "text": "hi", "encoding": "utf8", "repeat": 2}]}),
        json!({"actions": [{"type": "send_line", "text": "hi", "encoding": "utf8",
            "delay_ms": 5, "repeat": "twice"}]}),
        json!({"actions": [{"type": "send_line", "text": "a", "encoding": "utf8"},
            {"type": "close_connection"}]}),
    ];
    for answer in &accepted {
        assert!(validator.is_valid(answer), "must be accepted: {answer}");
    }
    let refused = [
        // An action that was not offered.
        json!({"actions": [{"type": "send_text", "text": "hi", "encoding": "utf8"}]}),
        // A bare action name.
        json!({"actions": ["close_connection"]}),
        // A wrong type on a leading required field.
        json!({"actions": [{"type": "send_line", "text": 5, "encoding": "utf8"}]}),
        // A value outside a closed set.
        json!({"actions": [{"type": "send_line", "text": "hi", "encoding": "base64"}]}),
        // A leading required field left out.
        json!({"actions": [{"type": "send_line", "text": "hi"}]}),
        // No envelope.
        json!({"type": "close_connection"}),
        json!([{"type": "close_connection"}]),
    ];
    for answer in &refused {
        assert!(!validator.is_valid(answer), "must be refused: {answer}");
    }
}

#[test]
fn a_type_hint_becomes_its_json_type_and_an_unknown_one_constrains_nothing() {
    for (hint, expected) in [
        ("string", json!({"type": "string"})),
        ("number", json!({"type": "number"})),
        ("integer", json!({"type": "integer"})),
        ("boolean", json!({"type": "boolean"})),
        ("bool", json!({"type": "boolean"})),
        ("object", json!({"type": "object"})),
        ("array", json!({"type": "array"})),
        (
            "array of strings",
            json!({"type": "array", "items": {"type": "string"}}),
        ),
        (
            "array of objects",
            json!({"type": "array", "items": {"type": "object"}}),
        ),
        ("array of widgets", json!({"type": "array"})),
        ("string | number", json!({"type": ["string", "number"]})),
        (
            "string|number|null",
            json!({"type": ["string", "number", "null"]}),
        ),
        ("integer or string", json!({"type": ["integer", "string"]})),
        ("object|null", json!({"type": ["object", "null"]})),
        (
            "\"utf8\" | \"hex\"",
            json!({"type": "string", "enum": ["utf8", "hex"]}),
        ),
        // Nothing this module can name: nothing is refused.
        ("any", json!({})),
        ("", json!({})),
        ("hex string or number", json!({})),
        ("ipv4 address", json!({})),
    ] {
        assert_eq!(parameter_schema(hint), expected, "type hint {hint:?}");
    }
}

#[test]
fn where_an_example_disagrees_with_its_declaration_the_example_wins() {
    // `port` is declared a number and shown as a string; `mode` is required and not shown.
    let loose = action(
        "open_port",
        vec![("port", "number", true), ("mode", "string", true)],
        json!({"type": "open_port", "port": "0x1F90"}),
    );
    let disagreements = declaration_disagreements(&loose);
    assert_eq!(disagreements.len(), 2, "{disagreements:?}");
    let schema = answer_schema(std::slice::from_ref(&loose), AnswerShape::Actions).unwrap();
    assert_eq!(
        schema.pointer("/properties/actions/items"),
        Some(&json!({
            "type": "object",
            "properties": {"type": {"const": "open_port"}, "port": {}},
            "required": ["type", "port"],
            "additionalProperties": true,
        })),
        "port is required but untyped; the unshown `mode` ends the typed prefix"
    );
    let validator = compile(&schema);
    assert!(validator.is_valid(&json!({"actions": [loose.example.clone()]})));
    assert!(declaration_disagreements(&small_offer()[0]).is_empty());
}

#[test]
fn only_the_required_fields_the_example_leads_with_are_declared_in_its_order() {
    // Declared body, status, headers; shown status, headers, body. The model writes what the
    // example shows in the example's order, so `status` leads; the optional `headers` ends
    // the prefix, and `body` — required, but after it — is left free with the rest. Declared,
    // a grammar would put it ahead of `headers` or after it, and either way the model, wanting
    // the example's order, could not write one of them where it wanted to.
    let respond = action(
        "send_response",
        vec![
            ("body", "string", true),
            ("status", "integer", true),
            ("headers", "object", false),
            ("trailer", "string", false),
        ],
        json!({"type": "send_response", "status": 200, "headers": {}, "body": "hi"}),
    );
    let schema = answer_schema(std::slice::from_ref(&respond), AnswerShape::Actions).unwrap();
    let branch = schema.pointer("/properties/actions/items").unwrap();
    let order: Vec<&String> = branch["properties"].as_object().unwrap().keys().collect();
    assert_eq!(order, ["type", "status"]);
    assert_eq!(branch["required"], json!(["type", "status"]));
    let validator = compile(&schema);
    for answer in [
        json!({"actions": [{"type": "send_response", "status": 200, "body": "x", "headers": {}}]}),
        json!({"actions": [{"type": "send_response", "status": 200, "headers": {}, "body": "x"}]}),
    ] {
        assert!(validator.is_valid(&answer), "either order: {answer}");
    }

    // With every required parameter shown first, all of them are declared, in that order.
    let ordered = action(
        "send_reply",
        vec![
            ("text", "string", true),
            ("code", "integer", true),
            ("note", "string", false),
        ],
        json!({"type": "send_reply", "code": 200, "text": "ok"}),
    );
    let schema = answer_schema(std::slice::from_ref(&ordered), AnswerShape::Actions).unwrap();
    assert_eq!(
        schema.pointer("/properties/actions/items/required"),
        Some(&json!(["type", "code", "text"]))
    );
    assert!(
        serde_json::to_string(&schema).unwrap().contains(
            r#""properties":{"type":{"const":"send_reply"},"code":{"type":"integer"},"text""#
        ),
        "the serialised text carries the example's order: {schema}"
    );
}

#[test]
fn a_parameter_named_type_and_a_repeated_action_do_not_reach_the_schema() {
    let dns = action(
        "send_record",
        vec![("type", "string", true), ("name", "string", true)],
        json!({"type": "send_record", "name": "example.com"}),
    );
    let schema = answer_schema(&[dns.clone(), dns], AnswerShape::Actions).unwrap();
    assert_eq!(
        schema.pointer("/properties/actions/items"),
        Some(&json!({
            "type": "object",
            "properties": {"type": {"const": "send_record"}, "name": {"type": "string"}},
            "required": ["type", "name"],
            "additionalProperties": true,
        })),
        "one branch, whose `type` is the action's name and nothing else"
    );
}

#[test]
fn a_question_with_a_closed_set_of_answers_takes_exactly_one() {
    let schema = answer_schema(&small_offer(), AnswerShape::OneAction).unwrap();
    assert_eq!(
        schema.pointer("/properties/actions/minItems"),
        Some(&json!(1))
    );
    assert_eq!(
        schema.pointer("/properties/actions/maxItems"),
        Some(&json!(1))
    );
    let validator = compile(&schema);
    assert!(validator.is_valid(&json!({"actions": [{"type": "close_connection"}]})));
    assert!(!validator.is_valid(&json!({"actions": []})));
    assert!(!validator.is_valid(
        &json!({"actions": [{"type": "close_connection"}, {"type": "close_connection"}]})
    ));
}

#[test]
fn tools_go_under_tools_and_come_before_the_actions() {
    let mut offered = small_offer();
    offered.push(action(
        "read_file",
        vec![("path", "string", true)],
        json!({"type": "read_file", "path": "notes.txt"}),
    ));
    assert!(offered[2].is_tool(), "read_file is a tool");
    let schema = answer_schema(&offered, AnswerShape::Actions).unwrap();
    let keys: Vec<&String> = schema["properties"].as_object().unwrap().keys().collect();
    assert_eq!(keys, ["tools", "actions"]);
    assert_eq!(
        schema.pointer("/properties/tools/items/properties/type"),
        Some(&json!({"const": "read_file"}))
    );
    let validator = compile(&schema);
    assert!(
        validator.is_valid(&json!({"tools": [{"type": "read_file", "path": "a"}], "actions": []}))
    );
    assert!(!validator.is_valid(&json!({"actions": [{"type": "read_file", "path": "a"}]})));
}

#[test]
fn nothing_offered_and_an_offer_too_large_to_compile_are_answered_without_a_schema() {
    assert!(answer_schema(&[], AnswerShape::Actions).is_none());

    let huge: Vec<ActionDefinition> = (0..4000)
        .map(|i| {
            action(
                &format!("action_number_{i}"),
                vec![("value", "string", true)],
                json!({"type": format!("action_number_{i}"), "value": "x"}),
            )
        })
        .collect();
    let unbounded = unbounded_answer_schema(&huge, AnswerShape::Actions).expect("a schema");
    assert!(serde_json::to_string(&unbounded).unwrap().len() > MAX_SCHEMA_BYTES);
    assert!(
        answer_schema(&huge, AnswerShape::Actions).is_none(),
        "over the bound, no schema is sent"
    );
}

#[test]
fn only_an_error_that_can_be_about_the_schema_is_retried_without_it() {
    // What an Ollama older than 0.5, and 0.40 for a schema it cannot convert, answer.
    assert!(status_may_refuse_schema(
        400,
        "json: cannot unmarshal object into Go struct field GenerateRequest.format of type string"
    ));
    assert!(status_may_refuse_schema(400, "anything at all"));
    assert!(status_may_refuse_schema(422, ""));
    assert!(status_may_refuse_schema(501, ""));
    assert!(status_may_refuse_schema(
        500,
        "invalid format: \"yaml\"; expected \"json\" or a valid JSON Schema object"
    ));
    // A server error that says nothing about the format is the server's own trouble.
    assert!(!status_may_refuse_schema(
        500,
        "llama runner process has terminated"
    ));
    assert!(!status_may_refuse_schema(503, "server busy"));
    assert!(!status_may_refuse_schema(401, "invalid api key"));
    assert!(!status_may_refuse_schema(404, "model not found"));
    assert!(!status_may_refuse_schema(429, "slow down"));
}

//! From a debug adapter's responses and events to the flat fields of this client's events.
//!
//! Everything an adapter sent is cut to a bound before it reaches an event: the entries of a
//! list ([`EVENT_ITEMS`], with `total` saying how many there were) and the length of a text.

use crate::utils::truncate_str;
use serde_json::{json, Map, Value};

/// Entries of a list (frames, variables, breakpoints) an event carries.
pub const EVENT_ITEMS: usize = 100;
/// The most of one text (a value, an output, an error) an event carries.
pub const EVENT_TEXT_BYTES: usize = 4096;
/// The most of one short string (a name, a path, a reason) an event carries.
pub const EVENT_NAME_BYTES: usize = 512;

fn short(v: &Value) -> &str {
    truncate_str(v.as_str().unwrap_or(""), EVENT_NAME_BYTES)
}

fn long(v: &Value) -> &str {
    truncate_str(v.as_str().unwrap_or(""), EVENT_TEXT_BYTES)
}

fn whole(v: &Value) -> i64 {
    v.as_i64().unwrap_or(0)
}

/// Put a list under `key`, cut to [`EVENT_ITEMS`], with `total` saying how many there were.
fn listed(
    fields: &mut Map<String, Value>,
    key: &str,
    source: &Value,
    each: impl Fn(&Value) -> Value,
) {
    let entries = source.as_array().map_or(&[][..], Vec::as_slice);
    fields.insert("total".into(), json!(entries.len()));
    fields.insert(
        key.into(),
        Value::Array(entries.iter().take(EVENT_ITEMS).map(each).collect()),
    );
}

/// The result fields of a `dap_response` for a successful `command` (DAP's own name for it).
pub fn result_fields(command: &str, body: &Value) -> Map<String, Value> {
    let mut fields = Map::new();
    match command {
        "setBreakpoints" => listed(&mut fields, "breakpoints", &body["breakpoints"], |b| {
            json!({
                "id": whole(&b["id"]),
                "line": whole(&b["line"]),
                "verified": b["verified"].as_bool().unwrap_or(false),
                "message": short(&b["message"]),
            })
        }),
        "threads" => listed(
            &mut fields,
            "threads",
            &body["threads"],
            |t| json!({"id": whole(&t["id"]), "name": short(&t["name"])}),
        ),
        "stackTrace" => {
            listed(&mut fields, "frames", &body["stackFrames"], |f| {
                json!({
                    "id": whole(&f["id"]),
                    "name": short(&f["name"]),
                    "source_path": short(&f["source"]["path"]),
                    "line": whole(&f["line"]),
                    "column": whole(&f["column"]),
                })
            });
            if let Some(total) = body["totalFrames"].as_i64() {
                fields.insert("total".into(), json!(total));
            }
        }
        "scopes" => listed(&mut fields, "scopes", &body["scopes"], |s| {
            json!({
                "name": short(&s["name"]),
                "variables_reference": whole(&s["variablesReference"]),
                "expensive": s["expensive"].as_bool().unwrap_or(false),
            })
        }),
        "variables" => listed(&mut fields, "variables", &body["variables"], |v| {
            json!({
                "name": short(&v["name"]),
                "value": long(&v["value"]),
                "type": short(&v["type"]),
                "variables_reference": whole(&v["variablesReference"]),
            })
        }),
        "evaluate" => {
            fields.insert("result".into(), json!(long(&body["result"])));
            fields.insert("value_type".into(), json!(short(&body["type"])));
            fields.insert(
                "variables_reference".into(),
                json!(whole(&body["variablesReference"])),
            );
        }
        _ => {}
    }
    fields
}

/// The fields of a `dap_stopped` event from a `stopped` event's body.
pub fn stopped_fields(body: &Value) -> Value {
    let ids: Vec<i64> = body["hitBreakpointIds"]
        .as_array()
        .into_iter()
        .flatten()
        .take(EVENT_ITEMS)
        .filter_map(Value::as_i64)
        .collect();
    json!({
        "reason": short(&body["reason"]),
        "thread_id": whole(&body["threadId"]),
        "description": short(&body["description"]),
        "text": long(&body["text"]),
        "all_threads_stopped": body["allThreadsStopped"].as_bool().unwrap_or(false),
        "hit_breakpoint_ids": ids,
    })
}

/// The capabilities an adapter reported, as the names of the ones it has
/// (`supportsConfigurationDoneRequest` becomes `configuration_done_request`).
pub fn features(capabilities: &Value) -> Vec<String> {
    let mut out: Vec<String> = capabilities
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(_, value)| value.as_bool() == Some(true))
        .filter_map(|(key, _)| key.strip_prefix("supports"))
        .take(EVENT_ITEMS)
        .map(|name| {
            let mut snake = String::new();
            for c in name.chars().take(64) {
                if c.is_ascii_uppercase() && !snake.is_empty() {
                    snake.push('_');
                }
                snake.push(c.to_ascii_lowercase());
            }
            snake
        })
        .collect();
    out.sort();
    out
}

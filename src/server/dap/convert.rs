//! From the handler's flat, structured actions to DAP response bodies and events.
//!
//! The handler invents the program — its threads, frames, scopes and variables — in
//! snake_case fields; this module checks what it was given and writes the protocol's shapes,
//! so an action the protocol cannot send is refused before anything is written.

use anyhow::{bail, ensure, Context, Result};
use serde_json::{json, Map, Value};

/// Entries in any one list a handler supplies.
pub const MAX_ITEMS: usize = 1000;
/// The longest single text a handler supplies (a value, a result, a piece of output).
pub const MAX_TEXT_BYTES: usize = 256 * 1024;
/// The longest short string (a name, a path, a reason).
pub const MAX_NAME_BYTES: usize = 2048;

/// One breakpoint the client asked for, with the id Rust gave it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Breakpoint {
    pub id: i64,
    pub line: i64,
}

/// A whole number DAP can carry as an id, a line or a count. A float with no fraction is
/// taken as the integer it is, since models write `3.0`.
pub fn int(v: &Value) -> Option<i64> {
    let n = match v.as_i64() {
        Some(n) => n,
        None => {
            let f = v.as_f64()?;
            if f.fract() != 0.0 || f.abs() > f64::from(i32::MAX) {
                return None;
            }
            f as i64
        }
    };
    (i64::from(i32::MIN)..=i64::from(i32::MAX))
        .contains(&n)
        .then_some(n)
}

fn number(entry: &Value, key: &str) -> Result<Option<i64>> {
    match entry.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => {
            Ok(Some(int(v).with_context(|| {
                format!("{key} must be a whole number")
            })?))
        }
    }
}

fn id(entry: &Value, key: &str) -> Result<i64> {
    let n = number(entry, key)?.with_context(|| format!("{key} is required"))?;
    ensure!(n >= 0, "{key} must not be negative");
    Ok(n)
}

fn text<'v>(entry: &'v Value, key: &str, max: usize) -> Result<Option<&'v str>> {
    match entry.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => {
            ensure!(s.len() <= max, "{key} is longer than {max} bytes");
            Ok(Some(s))
        }
        Some(_) => bail!("{key} must be a string"),
    }
}

fn required<'v>(entry: &'v Value, key: &str, max: usize) -> Result<&'v str> {
    text(entry, key, max)?.with_context(|| format!("{key} is required"))
}

/// A value shown to the user. DAP carries every value as a string; a number or a boolean is
/// written the way it reads, since a handler naturally answers `"value": 42`.
fn shown(entry: &Value, key: &str) -> Result<String> {
    let value = match entry.get(key) {
        Some(Value::String(s)) => s.clone(),
        Some(v @ (Value::Number(_) | Value::Bool(_))) => v.to_string(),
        Some(Value::Null) => "null".to_string(),
        None => bail!("{key} is required"),
        Some(_) => bail!("{key} must be a string, a number or a boolean"),
    };
    ensure!(
        value.len() <= MAX_TEXT_BYTES,
        "{key} is longer than {MAX_TEXT_BYTES} bytes"
    );
    Ok(value)
}

fn flag(entry: &Value, key: &str) -> Result<Option<bool>> {
    match entry.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => bail!("{key} must be true or false"),
    }
}

fn list<'v>(action: &'v Value, key: &str) -> Result<&'v Vec<Value>> {
    let items = action
        .get(key)
        .and_then(Value::as_array)
        .with_context(|| format!("{key} must be an array"))?;
    ensure!(
        items.len() <= MAX_ITEMS,
        "{key} has more than {MAX_ITEMS} entries"
    );
    for item in items {
        ensure!(item.is_object(), "each entry of {key} must be an object");
    }
    Ok(items)
}

/// The body of a `threads` response.
pub fn threads(action: &Value) -> Result<Value> {
    let mut out = Vec::new();
    for entry in list(action, "threads")? {
        out.push(json!({
            "id": id(entry, "id")?,
            "name": required(entry, "name", MAX_NAME_BYTES)?,
        }));
    }
    Ok(json!({"threads": out}))
}

/// The body of a `stackTrace` response. A frame with no `column` is at `first_column`, the
/// client's first column.
pub fn stack_trace(action: &Value, first_column: i64) -> Result<Value> {
    let mut out = Vec::new();
    for entry in list(action, "frames")? {
        let mut frame = json!({
            "id": id(entry, "id")?,
            "name": required(entry, "name", MAX_NAME_BYTES)?,
            "line": number(entry, "line")?.unwrap_or(0),
            "column": number(entry, "column")?.unwrap_or(first_column),
        });
        if let Some(path) = text(entry, "source_path", MAX_NAME_BYTES)? {
            let name = match text(entry, "source_name", MAX_NAME_BYTES)? {
                Some(name) => name,
                None => path.rsplit(['/', '\\']).next().unwrap_or(path),
            };
            frame["source"] = json!({"path": path, "name": name});
        }
        out.push(frame);
    }
    let total = match number(action, "total_frames")? {
        Some(total) => {
            ensure!(
                total >= out.len() as i64,
                "total_frames is less than the frames given"
            );
            total
        }
        None => out.len() as i64,
    };
    Ok(json!({"stackFrames": out, "totalFrames": total}))
}

/// The body of a `scopes` response.
pub fn scopes(action: &Value) -> Result<Value> {
    let mut out = Vec::new();
    for entry in list(action, "scopes")? {
        out.push(json!({
            "name": required(entry, "name", MAX_NAME_BYTES)?,
            "variablesReference": id(entry, "variables_reference")?,
            "expensive": flag(entry, "expensive")?.unwrap_or(false),
        }));
    }
    Ok(json!({"scopes": out}))
}

/// The body of a `variables` response.
pub fn variables(action: &Value) -> Result<Value> {
    let mut out = Vec::new();
    for entry in list(action, "variables")? {
        let mut variable = json!({
            "name": required(entry, "name", MAX_NAME_BYTES)?,
            "value": shown(entry, "value")?,
            // Zero says the variable has no children to ask for.
            "variablesReference": number(entry, "variables_reference")?.unwrap_or(0),
        });
        ensure!(
            variable["variablesReference"].as_i64() >= Some(0),
            "variables_reference must not be negative"
        );
        if let Some(kind) = text(entry, "type", MAX_NAME_BYTES)? {
            variable["type"] = json!(kind);
        }
        out.push(variable);
    }
    Ok(json!({"variables": out}))
}

/// The body of an `evaluate` response.
pub fn evaluate(action: &Value) -> Result<Value> {
    let mut body = json!({
        "result": shown(action, "result")?,
        "variablesReference": number(action, "variables_reference")?.unwrap_or(0),
    });
    ensure!(
        body["variablesReference"].as_i64() >= Some(0),
        "variables_reference must not be negative"
    );
    if let Some(kind) = text(action, "value_type", MAX_NAME_BYTES)? {
        body["type"] = json!(kind);
    }
    Ok(body)
}

/// The body of a `setBreakpoints` response: one entry per breakpoint the client asked for,
/// in its order, as the protocol requires. The handler's entries are matched to them by
/// line; a breakpoint it did not mention is reported unverified. With no action
/// (`dap_ok`) every breakpoint is verified where it was asked for. Each names `path`, the
/// source it was set in.
pub fn breakpoints(action: Option<&Value>, requested: &[Breakpoint], path: &str) -> Result<Value> {
    let answered = match action {
        Some(action) => Some(list(action, "breakpoints")?),
        None => None,
    };
    let mut out = Vec::new();
    for wanted in requested {
        let mut entry = json!({"id": wanted.id, "line": wanted.line, "verified": true, "source": {"path": path}});
        if let Some(answered) = answered {
            let mut found = None;
            for candidate in answered {
                if number(candidate, "line")? == Some(wanted.line) {
                    found = Some(candidate);
                    break;
                }
            }
            match found {
                Some(found) => {
                    entry["verified"] = json!(flag(found, "verified")?.unwrap_or(true));
                    if let Some(message) = text(found, "message", MAX_NAME_BYTES)? {
                        entry["message"] = json!(message);
                    }
                }
                None => {
                    entry["verified"] = json!(false);
                    entry["message"] = json!("not bound");
                }
            }
        }
        out.push(entry);
    }
    // An entry that names no line the client asked about is an answer to nothing.
    if let Some(answered) = answered {
        for candidate in answered {
            let line = number(candidate, "line")?.context("each breakpoint needs its line")?;
            ensure!(
                requested.iter().any(|wanted| wanted.line == line),
                "line {line} is not one of the breakpoints that were asked for"
            );
        }
    }
    Ok(json!({"breakpoints": out}))
}

/// The message of a `dap_error`.
pub fn error(action: &Value) -> Result<String> {
    let message = required(action, "message", MAX_NAME_BYTES)?;
    ensure!(!message.is_empty(), "message must not be empty");
    Ok(message.to_string())
}

/// The actions that become events, by name.
pub const EVENT_ACTIONS: [&str; 6] = [
    "dap_initialized",
    "dap_stopped",
    "dap_continued",
    "dap_output",
    "dap_terminated",
    "dap_exited",
];

/// The DAP event an event action becomes: its name and body.
pub fn event(name: &str, action: &Value) -> Result<(&'static str, Value)> {
    match name {
        "dap_initialized" => Ok(("initialized", Value::Null)),
        "dap_terminated" => Ok(("terminated", Value::Null)),
        "dap_stopped" => {
            let reason = required(action, "reason", 64)?;
            ensure!(!reason.is_empty(), "reason must not be empty");
            let mut body = Map::new();
            body.insert("reason".into(), json!(reason));
            body.insert(
                "threadId".into(),
                json!(number(action, "thread_id")?.unwrap_or(1)),
            );
            body.insert(
                "allThreadsStopped".into(),
                json!(flag(action, "all_threads_stopped")?.unwrap_or(true)),
            );
            if let Some(description) = text(action, "description", MAX_NAME_BYTES)? {
                body.insert("description".into(), json!(description));
            }
            if let Some(text) = text(action, "text", MAX_NAME_BYTES)? {
                body.insert("text".into(), json!(text));
            }
            match action.get("hit_breakpoint_ids") {
                None | Some(Value::Null) => {}
                Some(Value::Array(ids)) if ids.len() <= MAX_ITEMS => {
                    let ids = ids
                        .iter()
                        .map(|v| int(v).context("hit_breakpoint_ids must be whole numbers"))
                        .collect::<Result<Vec<_>>>()?;
                    body.insert("hitBreakpointIds".into(), json!(ids));
                }
                Some(_) => bail!("hit_breakpoint_ids must be an array of breakpoint ids"),
            }
            Ok(("stopped", Value::Object(body)))
        }
        "dap_continued" => Ok((
            "continued",
            json!({
                "threadId": number(action, "thread_id")?.unwrap_or(1),
                "allThreadsContinued": flag(action, "all_threads_continued")?.unwrap_or(true),
            }),
        )),
        "dap_output" => {
            let category = match text(action, "category", 32)? {
                None => "console",
                Some(c @ ("console" | "important" | "stdout" | "stderr")) => c,
                Some(_) => bail!("category must be console, important, stdout or stderr"),
            };
            Ok((
                "output",
                json!({"category": category, "output": required(action, "output", MAX_TEXT_BYTES)?}),
            ))
        }
        "dap_exited" => Ok((
            "exited",
            json!({"exitCode": number(action, "exit_code")?.context("exit_code is required")?}),
        )),
        _ => bail!("not an event action"),
    }
}

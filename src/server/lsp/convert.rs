//! From the handler's flat, structured actions to LSP's result and notification JSON.
//!
//! The handler never writes LSP structures: it names a line and a character, a kind by its
//! name, a list of edits. Every function here checks what it was given and builds the wire
//! shape, so an action the protocol cannot send is refused before anything is written.

use super::actions::FEATURES;
use super::documents::{column_of, utf16_len, Document};
use super::wire::{code, range};
use anyhow::{bail, ensure, Context, Result};
use serde_json::{json, Map, Value};

/// Entries in any one list a handler supplies.
pub const MAX_ITEMS: usize = 1000;
/// The longest single text a handler supplies (a hover, a replacement, a message).
pub const MAX_TEXT_BYTES: usize = 2 * 1024 * 1024;
/// How deep document symbols may nest.
pub const MAX_SYMBOL_DEPTH: usize = 8;
/// The longest short string (a label, a name, a kind, a URI).
pub const MAX_NAME_BYTES: usize = 2048;

/// What an answer is about: the request's document, which is where a location or an edit
/// with no `uri` of its own points and where line lengths come from.
pub struct Target<'a> {
    pub uri: Option<&'a str>,
    pub document: Option<&'a Document>,
    /// Checking an action's shape outside any request: what only a request could supply (a
    /// default URI, the document's extent) is assumed.
    validating: bool,
}

impl<'a> Target<'a> {
    pub fn new(uri: Option<&'a str>, document: Option<&'a Document>) -> Self {
        Self {
            uri,
            document,
            validating: false,
        }
    }

    pub fn validating() -> Self {
        Self {
            uri: None,
            document: None,
            validating: true,
        }
    }

    fn uri_for(&self, entry: &Value) -> Result<String> {
        match text(entry, "uri", MAX_NAME_BYTES)? {
            Some(uri) => Ok(uri.to_string()),
            None => match self.uri {
                Some(uri) => Ok(uri.to_string()),
                None if self.validating => Ok(String::new()),
                None => bail!(
                    "uri is required here: there is no request whose document it could default to"
                ),
            },
        }
    }
}

/// A non-negative whole number that fits LSP's `uinteger`. A float with no fraction is taken
/// as the integer it is, since models write `3.0`.
fn uint(v: &Value) -> Option<u32> {
    let n = match v.as_u64() {
        Some(n) => n,
        None => {
            let f = v.as_f64()?;
            if f < 0.0 || f.fract() != 0.0 || f > f64::from(i32::MAX) {
                return None;
            }
            f as u64
        }
    };
    u32::try_from(n).ok().filter(|n| *n <= i32::MAX as u32)
}

fn number(entry: &Value, key: &str) -> Result<Option<u32>> {
    match entry.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => Ok(Some(uint(v).with_context(|| {
            format!("{key} must be a whole number from 0 to 2147483647")
        })?)),
    }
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
    Ok(items)
}

/// The range an entry names. `line` is required; `character` defaults to 0. With no end
/// given the range is empty at its start — or, with `to_line_end`, runs to the end of the
/// line when the document is held.
fn span(entry: &Value, target: &Target, to_line_end: bool) -> Result<(u32, u32, u32, u32)> {
    ensure!(entry.is_object(), "each entry must be an object");
    let line = number(entry, "line")?.context("line is required")?;
    let character = number(entry, "character")?.unwrap_or(0);
    let end_line = number(entry, "end_line")?;
    let end_character = number(entry, "end_character")?;
    let (end_line, end_character) = match (end_line, end_character) {
        (None, None) => {
            let line_end = target
                .document
                .filter(|_| to_line_end)
                .and_then(|d| d.line(line))
                .map(utf16_len);
            (line, line_end.map_or(character, |end| end.max(character)))
        }
        (None, Some(end_character)) => (line, end_character),
        (Some(end_line), None) if end_line == line => (line, character),
        (Some(end_line), None) => (end_line, 0),
        (Some(end_line), Some(end_character)) => (end_line, end_character),
    };
    ensure!(
        (end_line, end_character) >= (line, character),
        "a range ends before it starts"
    );
    Ok((line, character, end_line, end_character))
}

fn normalized(name: &str) -> String {
    name.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// A kind given as LSP's number or by name. A name the table does not have is `fallback`:
/// models invent kinds, and a completion labelled "builtin" is still a completion.
fn kind(entry: &Value, table: &[&str], fallback: Option<u32>) -> Result<Option<u32>> {
    match entry.get("kind") {
        None | Some(Value::Null) => Ok(fallback),
        Some(Value::String(name)) => {
            let wanted = normalized(name);
            Ok(table
                .iter()
                .position(|k| normalized(k) == wanted)
                .map(|i| i as u32 + 1)
                .or(fallback))
        }
        Some(v) => match uint(v) {
            Some(n) if n >= 1 && n as usize <= table.len() => Ok(Some(n)),
            Some(_) => Ok(fallback),
            None => bail!("kind must be a name or a number"),
        },
    }
}

/// `CompletionItemKind`, in the specification's order starting at 1.
const COMPLETION_KINDS: [&str; 25] = [
    "text",
    "method",
    "function",
    "constructor",
    "field",
    "variable",
    "class",
    "interface",
    "module",
    "property",
    "unit",
    "value",
    "enum",
    "keyword",
    "snippet",
    "color",
    "file",
    "reference",
    "folder",
    "enum_member",
    "constant",
    "struct",
    "event",
    "operator",
    "type_parameter",
];

/// `SymbolKind`, in the specification's order starting at 1.
const SYMBOL_KINDS: [&str; 26] = [
    "file",
    "module",
    "namespace",
    "package",
    "class",
    "method",
    "property",
    "field",
    "constructor",
    "enum",
    "interface",
    "function",
    "variable",
    "constant",
    "string",
    "number",
    "boolean",
    "array",
    "object",
    "key",
    "null",
    "enum_member",
    "struct",
    "event",
    "operator",
    "type_parameter",
];
const SYMBOL_KIND_VARIABLE: u32 = 13;

pub fn hover(action: &Value) -> Result<Value> {
    let contents = required(action, "contents", MAX_TEXT_BYTES)?;
    let kind = match text(action, "format", 32)? {
        None | Some("markdown") => "markdown",
        Some("plaintext") => "plaintext",
        Some(_) => bail!("format must be markdown or plaintext"),
    };
    Ok(json!({"contents": {"kind": kind, "value": contents}}))
}

pub fn completion(action: &Value) -> Result<Value> {
    let mut items = Vec::new();
    for entry in list(action, "items")? {
        if let Value::String(label) = entry {
            ensure!(
                !label.is_empty() && label.len() <= MAX_NAME_BYTES,
                "a completion label must be 1 to {MAX_NAME_BYTES} bytes"
            );
            items.push(json!({"label": label}));
            continue;
        }
        ensure!(
            entry.is_object(),
            "each completion item must be an object or a label string"
        );
        let label = required(entry, "label", MAX_NAME_BYTES)?;
        ensure!(!label.is_empty(), "a completion label must not be empty");
        let mut item = Map::new();
        item.insert("label".into(), json!(label));
        if let Some(kind) = kind(entry, &COMPLETION_KINDS, None)? {
            item.insert("kind".into(), json!(kind));
        }
        if let Some(detail) = text(entry, "detail", MAX_NAME_BYTES)? {
            item.insert("detail".into(), json!(detail));
        }
        if let Some(documentation) = text(entry, "documentation", MAX_TEXT_BYTES)? {
            item.insert(
                "documentation".into(),
                json!({"kind": "markdown", "value": documentation}),
            );
        }
        if let Some(insert) = text(entry, "insert_text", MAX_TEXT_BYTES)? {
            item.insert("insertText".into(), json!(insert));
        }
        items.push(Value::Object(item));
    }
    Ok(json!({
        "isIncomplete": flag(action, "is_incomplete")?.unwrap_or(false),
        "items": items,
    }))
}

pub fn locations(action: &Value, target: &Target) -> Result<Value> {
    let mut out = Vec::new();
    for entry in list(action, "locations")? {
        let (line, character, end_line, end_character) = span(entry, target, false)?;
        out.push(json!({
            "uri": target.uri_for(entry)?,
            "range": range(line, character, end_line, end_character),
        }));
    }
    Ok(Value::Array(out))
}

fn symbol(entry: &Value, target: &Target, depth: usize, budget: &mut usize) -> Result<Value> {
    ensure!(
        depth <= MAX_SYMBOL_DEPTH,
        "symbols nest deeper than {MAX_SYMBOL_DEPTH}"
    );
    ensure!(*budget > 0, "more than {MAX_ITEMS} symbols");
    *budget -= 1;
    let (line, character, end_line, end_character) = span(entry, target, true)?;
    let name = required(entry, "name", MAX_NAME_BYTES)?;
    ensure!(!name.is_empty(), "a symbol's name must not be empty");
    // The selection must lie inside the symbol's range: the name where the line shows it,
    // otherwise the empty range at the symbol's start.
    let selection = target
        .document
        .and_then(|d| d.line(line))
        .and_then(|text| column_of(text, name, character))
        .map(|start| (start, start + utf16_len(name)))
        .filter(|(_, end)| end_line > line || *end <= end_character)
        .unwrap_or((character, character));
    let mut out = json!({
        "name": name,
        "kind": kind(entry, &SYMBOL_KINDS, Some(SYMBOL_KIND_VARIABLE))?,
        "range": range(line, character, end_line, end_character),
        "selectionRange": range(line, selection.0, line, selection.1),
    });
    if let Some(detail) = text(entry, "detail", MAX_NAME_BYTES)? {
        out["detail"] = json!(detail);
    }
    match entry.get("children") {
        None | Some(Value::Null) => {}
        Some(Value::Array(children)) => {
            let children = children
                .iter()
                .map(|child| symbol(child, target, depth + 1, budget))
                .collect::<Result<Vec<_>>>()?;
            out["children"] = Value::Array(children);
        }
        Some(_) => bail!("children must be an array"),
    }
    Ok(out)
}

pub fn symbols(action: &Value, target: &Target) -> Result<Value> {
    let mut budget = MAX_ITEMS;
    let out = list(action, "symbols")?
        .iter()
        .map(|entry| symbol(entry, target, 1, &mut budget))
        .collect::<Result<Vec<_>>>()?;
    Ok(Value::Array(out))
}

fn text_edit(entry: &Value, target: &Target) -> Result<Value> {
    let (line, character, end_line, end_character) = span(entry, target, false)?;
    Ok(json!({
        "range": range(line, character, end_line, end_character),
        "newText": required(entry, "new_text", MAX_TEXT_BYTES)?,
    }))
}

/// A `WorkspaceEdit` from edits that each name (or default to) a document.
fn workspace_edit(entries: &[Value], target: &Target) -> Result<Value> {
    let mut changes = Map::new();
    for entry in entries {
        let edit = text_edit(entry, target)?;
        let uri = target.uri_for(entry)?;
        match changes.entry(uri).or_insert_with(|| json!([])) {
            Value::Array(edits) => edits.push(edit),
            _ => unreachable!("every entry of changes is an array"),
        }
    }
    Ok(json!({"changes": changes}))
}

pub fn formatting(action: &Value, target: &Target) -> Result<Value> {
    let whole = text(action, "new_text", MAX_TEXT_BYTES)?;
    let edits = action.get("edits").filter(|v| !v.is_null());
    match (whole, edits) {
        (Some(_), Some(_)) => bail!("give new_text or edits, not both"),
        (None, None) => bail!("give new_text (the whole formatted document) or edits"),
        (None, Some(_)) => Ok(Value::Array(
            list(action, "edits")?
                .iter()
                .map(|entry| text_edit(entry, target))
                .collect::<Result<Vec<_>>>()?,
        )),
        (Some(whole), None) => {
            let (end_line, end_character) = match target.document {
                Some(document) => document.end_position(),
                None if target.validating => (0, 0),
                None => bail!("new_text needs the document's extent, and its text is not held; give edits instead"),
            };
            Ok(json!([{"range": range(0, 0, end_line, end_character), "newText": whole}]))
        }
    }
}

const CODE_ACTION_KINDS: [&str; 7] = [
    "quickfix",
    "refactor",
    "refactor.extract",
    "refactor.inline",
    "refactor.rewrite",
    "source",
    "source.organizeImports",
];

pub fn code_actions(action: &Value, target: &Target) -> Result<Value> {
    let mut out = Vec::new();
    for entry in list(action, "actions")? {
        ensure!(entry.is_object(), "each code action must be an object");
        let title = required(entry, "title", MAX_NAME_BYTES)?;
        ensure!(!title.is_empty(), "a code action's title must not be empty");
        let mut item = Map::new();
        item.insert("title".into(), json!(title));
        if let Some(kind) = text(entry, "kind", 64)? {
            ensure!(
                CODE_ACTION_KINDS.contains(&kind),
                "a code action's kind must be one of {}",
                CODE_ACTION_KINDS.join(", ")
            );
            item.insert("kind".into(), json!(kind));
        }
        if let Some(preferred) = flag(entry, "is_preferred")? {
            item.insert("isPreferred".into(), json!(preferred));
        }
        if entry.get("edits").is_some_and(|v| !v.is_null()) {
            item.insert(
                "edit".into(),
                workspace_edit(list(entry, "edits")?, target)?,
            );
        }
        out.push(Value::Object(item));
    }
    Ok(Value::Array(out))
}

pub fn rename(action: &Value, target: &Target) -> Result<Value> {
    workspace_edit(list(action, "edits")?, target)
}

/// The JSON-RPC code and message of an `lsp_error`.
pub fn error(action: &Value) -> Result<(i64, String)> {
    let message = required(action, "message", MAX_NAME_BYTES)?;
    let code = match text(action, "code", 32)? {
        None | Some("request_failed") => code::REQUEST_FAILED,
        Some("invalid_params") => code::INVALID_PARAMS,
        Some("content_modified") => code::CONTENT_MODIFIED,
        Some("server_cancelled") => code::SERVER_CANCELLED,
        Some("internal_error") => code::INTERNAL_ERROR,
        Some(_) => bail!("code must be request_failed, invalid_params, content_modified, server_cancelled or internal_error"),
    };
    Ok((code, message.to_string()))
}

/// The URI and `Diagnostic` array of an `lsp_publish_diagnostics`. `source` is what a
/// diagnostic that names none is attributed to.
pub fn diagnostics(action: &Value, target: &Target, source: &str) -> Result<(String, Value)> {
    let uri = target.uri_for(action)?;
    // Line lengths come from the request's document, which another document's lines do not
    // share.
    let own = Target {
        uri: target.uri,
        document: target.document.filter(|_| target.uri == Some(uri.as_str())),
        validating: target.validating,
    };
    let mut out = Vec::new();
    for entry in list(action, "diagnostics")? {
        let (line, character, end_line, end_character) = span(entry, &own, true)?;
        let severity = match text(entry, "severity", 32)? {
            None | Some("error") => 1,
            Some("warning") => 2,
            Some("information" | "info") => 3,
            Some("hint") => 4,
            Some(_) => bail!("severity must be error, warning, information or hint"),
        };
        let mut item = json!({
            "range": range(line, character, end_line, end_character),
            "severity": severity,
            "message": required(entry, "message", MAX_TEXT_BYTES)?,
        });
        match entry.get("code") {
            None | Some(Value::Null) => {}
            Some(code @ Value::String(s)) if s.len() <= MAX_NAME_BYTES => {
                item["code"] = code.clone()
            }
            Some(code) if code.is_i64() || code.is_u64() => item["code"] = code.clone(),
            Some(_) => bail!("a diagnostic's code must be a short string or an integer"),
        }
        let source = text(entry, "source", MAX_NAME_BYTES)?.unwrap_or(source);
        if !source.is_empty() {
            item["source"] = json!(source);
        }
        out.push(item);
    }
    Ok((uri, Value::Array(out)))
}

/// The params of `window/showMessage`.
pub fn show_message(action: &Value) -> Result<Value> {
    let level = match text(action, "level", 32)? {
        Some("error") => 1,
        Some("warning") => 2,
        None | Some("info") => 3,
        Some("log") => 4,
        Some(_) => bail!("level must be error, warning, info or log"),
    };
    Ok(json!({"type": level, "message": required(action, "message", MAX_TEXT_BYTES)?}))
}

/// What an `lsp_initialize_result` (or the startup parameters) says about a session.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Initialize {
    pub features: Option<Vec<String>>,
    pub server_name: Option<String>,
    pub server_version: Option<String>,
    pub completion_trigger_characters: Option<Vec<String>>,
}

/// A list of feature names, each one of [`FEATURES`], without repeats.
pub fn feature_list(values: &[Value]) -> Result<Vec<String>> {
    let mut out: Vec<String> = Vec::new();
    for value in values {
        let name = value.as_str().context("each feature must be a string")?;
        ensure!(
            FEATURES.contains(&name),
            "unknown feature '{}': choose from {}",
            crate::utils::sanitize::token(name, 40),
            FEATURES.join(", ")
        );
        if !out.iter().any(|f| f == name) {
            out.push(name.to_string());
        }
    }
    Ok(out)
}

/// A list of completion trigger characters.
pub fn trigger_list(values: &[Value]) -> Result<Vec<String>> {
    ensure!(
        values.len() <= 32,
        "more than 32 completion trigger characters"
    );
    values
        .iter()
        .map(|value| {
            let s = value
                .as_str()
                .context("each trigger character must be a string")?;
            ensure!(
                s.chars().count() == 1,
                "each trigger character must be one character"
            );
            Ok(s.to_string())
        })
        .collect()
}

fn optional_list<'v>(action: &'v Value, key: &str) -> Result<Option<&'v Vec<Value>>> {
    match action.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(values)) => Ok(Some(values)),
        Some(_) => bail!("{key} must be an array"),
    }
}

pub fn initialize(action: &Value) -> Result<Initialize> {
    let features = match optional_list(action, "features")? {
        Some(values) => Some(feature_list(values)?),
        None => None,
    };
    let triggers = match optional_list(action, "completion_trigger_characters")? {
        Some(values) => Some(trigger_list(values)?),
        None => None,
    };
    Ok(Initialize {
        features,
        server_name: text(action, "server_name", 128)?.map(str::to_string),
        server_version: text(action, "server_version", 128)?.map(str::to_string),
        completion_trigger_characters: triggers,
    })
}

/// `ServerCapabilities` for a set of features.
pub fn capabilities(features: &[String], triggers: &[String]) -> Value {
    let has = |name: &str| features.iter().any(|f| f == name);
    let mut out = json!({
        "positionEncoding": "utf-16",
        // Incremental sync, so a keystroke costs the editor its own bytes and not the file's.
        "textDocumentSync": {"openClose": true, "change": 2},
    });
    for (feature, capability) in [
        ("hover", "hoverProvider"),
        ("definition", "definitionProvider"),
        ("references", "referencesProvider"),
        ("document_symbol", "documentSymbolProvider"),
        ("formatting", "documentFormattingProvider"),
        ("code_action", "codeActionProvider"),
        ("rename", "renameProvider"),
    ] {
        if has(feature) {
            out[capability] = json!(true);
        }
    }
    if has("completion") {
        out["completionProvider"] = if triggers.is_empty() {
            json!({})
        } else {
            json!({"triggerCharacters": triggers})
        };
    }
    out
}

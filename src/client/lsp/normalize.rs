//! From a language server's results and notifications to the flat fields of this client's
//! events: a line and a character instead of a nested range, a kind by name instead of a
//! number, one list of edits instead of the two shapes a `WorkspaceEdit` comes in.
//!
//! Everything a server sent is cut to a bound before it reaches an event — the entries of a
//! list ([`EVENT_ITEMS`], with `total` saying how many there were) and the length of a text.

use crate::server::lsp::actions::Kind;
use crate::server::lsp::wire::range_corners;
use crate::utils::truncate_str;
use serde_json::{json, Map, Value};

/// Entries of a result list an event carries.
pub const EVENT_ITEMS: usize = 50;
/// The most of one text (a hover, a replacement, a message) an event carries.
pub const EVENT_TEXT_BYTES: usize = 4096;
/// The most of one short string (a label, a name, a URI) an event carries.
pub const EVENT_NAME_BYTES: usize = 512;
/// How deep a document-symbol tree is followed.
pub const MAX_SYMBOL_DEPTH: usize = 8;

fn short(v: &Value) -> &str {
    truncate_str(v.as_str().unwrap_or(""), EVENT_NAME_BYTES)
}

fn long(v: &Value) -> &str {
    truncate_str(v.as_str().unwrap_or(""), EVENT_TEXT_BYTES)
}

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

fn kind_name(v: &Value, table: &[&'static str]) -> &'static str {
    v.as_u64()
        .and_then(|n| table.get((n as usize).checked_sub(1)?))
        .copied()
        .unwrap_or("")
}

fn severity_name(v: &Value) -> &'static str {
    match v.as_u64() {
        Some(2) => "warning",
        Some(3) => "information",
        Some(4) => "hint",
        _ => "error",
    }
}

/// `{line, character, end_line, end_character}` of an LSP range; zeros when it is not one.
fn span(range: &Value) -> Map<String, Value> {
    let (line, character, end_line, end_character) = range_corners(range).unwrap_or_default();
    let mut out = Map::new();
    out.insert("line".into(), json!(line));
    out.insert("character".into(), json!(character));
    out.insert("end_line".into(), json!(end_line));
    out.insert("end_character".into(), json!(end_character));
    out
}

/// Hover text: `MarkupContent`, a `MarkedString`, or a list of them, as one string.
fn hover_text(contents: &Value) -> String {
    match contents {
        Value::String(s) => s.clone(),
        Value::Object(o) => o
            .get("value")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        Value::Array(parts) => parts
            .iter()
            .take(EVENT_ITEMS)
            .map(hover_text)
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join("\n\n"),
        _ => String::new(),
    }
}

/// `Location`, `Location[]` or `LocationLink[]` as flat locations.
fn locations(result: &Value) -> Vec<Value> {
    let entries: Vec<&Value> = match result {
        Value::Array(entries) => entries.iter().collect(),
        Value::Object(_) => vec![result],
        _ => Vec::new(),
    };
    entries
        .into_iter()
        .map(|entry| {
            let (uri, range) = match entry.get("targetUri") {
                Some(uri) => (uri, &entry["targetSelectionRange"]),
                None => (&entry["uri"], &entry["range"]),
            };
            let mut out = span(range);
            out.insert("uri".into(), json!(short(uri)));
            Value::Object(out)
        })
        .collect()
}

/// `DocumentSymbol[]` (a tree) or `SymbolInformation[]` (flat) as one flat list, each symbol
/// naming its container.
fn symbols(result: &Value) -> Vec<Value> {
    let mut out = Vec::new();
    let mut pending: Vec<(&Value, &str, usize)> = result
        .as_array()
        .map(|entries| entries.iter().rev().map(|e| (e, "", 1)).collect())
        .unwrap_or_default();
    while let Some((entry, container, depth)) = pending.pop() {
        // Counting past the bound is what `total` is for; the walk itself stays bounded.
        if out.len() >= 20 * EVENT_ITEMS {
            break;
        }
        let range = match entry.get("location") {
            Some(location) => &location["range"],
            None => &entry["range"],
        };
        let mut symbol = span(range);
        symbol.insert("name".into(), json!(short(&entry["name"])));
        symbol.insert(
            "kind".into(),
            json!(kind_name(&entry["kind"], &SYMBOL_KINDS)),
        );
        let container = match entry["containerName"].as_str() {
            Some(named) => named,
            None => container,
        };
        symbol.insert(
            "container".into(),
            json!(truncate_str(container, EVENT_NAME_BYTES)),
        );
        out.push(Value::Object(symbol));
        if depth < MAX_SYMBOL_DEPTH {
            if let Some(children) = entry["children"].as_array() {
                let name = entry["name"].as_str().unwrap_or("");
                pending.extend(children.iter().rev().map(|c| (c, name, depth + 1)));
            }
        }
    }
    out
}

fn text_edit(edit: &Value, uri: Option<&Value>) -> Value {
    let mut out = span(&edit["range"]);
    if let Some(uri) = uri {
        out.insert("uri".into(), json!(short(uri)));
    }
    out.insert("new_text".into(), json!(long(&edit["newText"])));
    Value::Object(out)
}

/// A `WorkspaceEdit` — `changes`, `documentChanges`, or both — as one list of edits that each
/// name their document. File operations (create, rename, delete) are not edits and are left
/// out.
fn workspace_edits(edit: &Value) -> Vec<Value> {
    let mut out = Vec::new();
    if let Some(changes) = edit["documentChanges"].as_array() {
        for change in changes {
            for edit in change["edits"].as_array().into_iter().flatten() {
                out.push(text_edit(edit, Some(&change["textDocument"]["uri"])));
            }
        }
    } else if let Some(changes) = edit["changes"].as_object() {
        for (uri, edits) in changes {
            let uri = json!(uri);
            for edit in edits.as_array().into_iter().flatten() {
                out.push(text_edit(edit, Some(&uri)));
            }
        }
    }
    out
}

/// Put a list under `key`, cut to [`EVENT_ITEMS`], with `total` saying how many there were.
fn listed(fields: &mut Map<String, Value>, key: &str, mut entries: Vec<Value>) {
    fields.insert("total".into(), json!(entries.len()));
    entries.truncate(EVENT_ITEMS);
    fields.insert(key.into(), Value::Array(entries));
}

/// The result fields of an `lsp_response` for a successful `kind` request.
pub fn result_fields(kind: Kind, result: &Value) -> Map<String, Value> {
    let mut fields = Map::new();
    fields.insert("found".into(), json!(!result.is_null()));
    match kind {
        Kind::Hover => {
            let text = hover_text(&result["contents"]);
            fields.insert("found".into(), json!(!text.is_empty()));
            fields.insert(
                "contents".into(),
                json!(truncate_str(&text, EVENT_TEXT_BYTES)),
            );
        }
        Kind::Completion => {
            // A bare array is a complete list.
            let (items, incomplete) = match result {
                Value::Array(items) => (items.as_slice(), false),
                _ => (
                    result["items"].as_array().map_or(&[][..], Vec::as_slice),
                    result["isIncomplete"].as_bool().unwrap_or(false),
                ),
            };
            let total = items.len();
            let items: Vec<Value> = items
                .iter()
                .take(EVENT_ITEMS)
                .map(|item| {
                    json!({
                        "label": short(&item["label"]),
                        "kind": kind_name(&item["kind"], &COMPLETION_KINDS),
                        "detail": short(&item["detail"]),
                        "insert_text": short(&item["insertText"]),
                    })
                })
                .collect();
            fields.insert("total".into(), json!(total));
            fields.insert("items".into(), Value::Array(items));
            fields.insert("is_incomplete".into(), json!(incomplete));
        }
        Kind::Definition | Kind::References => listed(&mut fields, "locations", locations(result)),
        Kind::DocumentSymbol => listed(&mut fields, "symbols", symbols(result)),
        Kind::Formatting => {
            let edits = result
                .as_array()
                .into_iter()
                .flatten()
                .take(20 * EVENT_ITEMS)
                .map(|edit| text_edit(edit, None))
                .collect();
            listed(&mut fields, "edits", edits);
        }
        Kind::CodeAction => {
            let actions = result
                .as_array()
                .into_iter()
                .flatten()
                .take(20 * EVENT_ITEMS)
                .map(|action| {
                    let mut edits = workspace_edits(&action["edit"]);
                    edits.truncate(EVENT_ITEMS);
                    json!({
                        "title": short(&action["title"]),
                        // A bare Command has a string here, a CodeAction a kind.
                        "kind": short(&action["kind"]),
                        "edits": edits,
                    })
                })
                .collect();
            listed(&mut fields, "code_actions", actions);
        }
        Kind::Rename => listed(&mut fields, "edits", workspace_edits(result)),
    }
    fields
}

/// The fields of an `lsp_diagnostics` event from `textDocument/publishDiagnostics` params.
pub fn diagnostics_fields(params: &Value) -> Map<String, Value> {
    let entries: Vec<Value> = params["diagnostics"]
        .as_array()
        .into_iter()
        .flatten()
        .take(20 * EVENT_ITEMS)
        .map(|diagnostic| {
            let mut out = span(&diagnostic["range"]);
            out.insert(
                "severity".into(),
                json!(severity_name(&diagnostic["severity"])),
            );
            out.insert("message".into(), json!(long(&diagnostic["message"])));
            let code = match &diagnostic["code"] {
                Value::String(s) => truncate_str(s, 128).to_string(),
                Value::Number(n) => n.to_string(),
                _ => String::new(),
            };
            out.insert("code".into(), json!(code));
            out.insert("source".into(), json!(short(&diagnostic["source"])));
            Value::Object(out)
        })
        .collect();
    let mut fields = Map::new();
    fields.insert("uri".into(), json!(short(&params["uri"])));
    fields.insert(
        "version".into(),
        json!(params["version"].as_i64().unwrap_or(0)),
    );
    listed(&mut fields, "diagnostics", entries);
    fields
}

/// The fields of an `lsp_server_message` event from `window/showMessage` params.
pub fn message_fields(params: &Value) -> Map<String, Value> {
    let level = match params["type"].as_u64() {
        Some(1) => "error",
        Some(2) => "warning",
        Some(4) => "log",
        _ => "info",
    };
    let mut fields = Map::new();
    fields.insert("level".into(), json!(level));
    fields.insert("message".into(), json!(long(&params["message"])));
    fields
}

/// The features a server's capabilities advertise, by the names the `request` field uses.
pub fn features(capabilities: &Value) -> Vec<&'static str> {
    let has = |key: &str| {
        capabilities
            .get(key)
            .is_some_and(|v| !v.is_null() && v.as_bool() != Some(false))
    };
    [
        ("hover", "hoverProvider"),
        ("completion", "completionProvider"),
        ("definition", "definitionProvider"),
        ("references", "referencesProvider"),
        ("document_symbol", "documentSymbolProvider"),
        ("formatting", "documentFormattingProvider"),
        ("code_action", "codeActionProvider"),
        ("rename", "renameProvider"),
    ]
    .into_iter()
    .filter(|(_, capability)| has(capability))
    .map(|(feature, _)| feature)
    .collect()
}

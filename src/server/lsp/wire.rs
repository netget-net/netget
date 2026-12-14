//! JSON-RPC 2.0 as the Language Server Protocol uses it, shared by the server and the client.
//!
//! Framing is `crate::utils::content_length`. Here a body becomes a [`Message`] and the four
//! message shapes are written. Ids are echoed as received (a string or a number); a batch
//! array, which LSP does not use, is an invalid request.

use crate::utils::content_length;
use serde_json::{json, Value};

/// The largest message body either role reads. A whole document arrives in one `didOpen`,
/// so this is the document bound plus room for JSON escaping.
pub const MAX_MESSAGE_BYTES: usize = 2 * 1024 * 1024;
/// The longest method name accepted.
pub const MAX_METHOD_CHARS: usize = 128;

/// JSON-RPC and LSP error codes.
pub mod code {
    pub const PARSE_ERROR: i64 = -32700;
    pub const INVALID_REQUEST: i64 = -32600;
    pub const METHOD_NOT_FOUND: i64 = -32601;
    pub const INVALID_PARAMS: i64 = -32602;
    pub const INTERNAL_ERROR: i64 = -32603;
    pub const SERVER_NOT_INITIALIZED: i64 = -32002;
    pub const REQUEST_FAILED: i64 = -32803;
    pub const SERVER_CANCELLED: i64 = -32802;
    pub const CONTENT_MODIFIED: i64 = -32801;
    pub const REQUEST_CANCELLED: i64 = -32800;
}

/// One decoded message.
#[derive(Debug, Clone, PartialEq)]
pub enum Message {
    Request {
        id: Value,
        method: String,
        params: Value,
    },
    Notification {
        method: String,
        params: Value,
    },
    Response {
        id: Value,
        result: Result<Value, RpcError>,
    },
}

/// The `error` member of a response.
#[derive(Debug, Clone, PartialEq)]
pub struct RpcError {
    pub code: i64,
    pub message: String,
}

/// A body that is not a message.
#[derive(Debug, Clone, PartialEq)]
pub enum Malformed {
    /// Not JSON (or JSON nested past serde_json's 128 levels).
    Parse,
    /// JSON, but not a request, notification or response. Carries the id when one could be
    /// read, so the error can still be matched to its request.
    Invalid(Value),
}

fn is_id(v: &Value) -> bool {
    v.is_string() || v.is_number()
}

/// Decode one message body.
pub fn parse(body: &[u8]) -> Result<Message, Malformed> {
    let value: Value = serde_json::from_slice(body).map_err(|_| Malformed::Parse)?;
    let Value::Object(mut object) = value else {
        return Err(Malformed::Invalid(Value::Null));
    };
    let id = object.remove("id");
    let recovered = id.clone().filter(is_id).unwrap_or(Value::Null);
    if object.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Err(Malformed::Invalid(recovered));
    }
    match object.remove("method") {
        Some(Value::String(method))
            if !method.is_empty() && method.chars().count() <= MAX_METHOD_CHARS =>
        {
            let params = object.remove("params").unwrap_or(Value::Null);
            match id {
                None => Ok(Message::Notification { method, params }),
                Some(id) if is_id(&id) => Ok(Message::Request { id, method, params }),
                Some(_) => Err(Malformed::Invalid(Value::Null)),
            }
        }
        Some(_) => Err(Malformed::Invalid(recovered)),
        None => {
            let id = id.ok_or(Malformed::Invalid(Value::Null))?;
            match (object.remove("result"), object.remove("error")) {
                (Some(result), None) => Ok(Message::Response {
                    id,
                    result: Ok(result),
                }),
                (None, Some(error)) => Ok(Message::Response {
                    id,
                    result: Err(RpcError {
                        code: error["code"].as_i64().unwrap_or(0),
                        message: error["message"].as_str().unwrap_or_default().to_string(),
                    }),
                }),
                _ => Err(Malformed::Invalid(recovered)),
            }
        }
    }
}

/// A framed success response.
pub fn response(id: &Value, result: Value) -> Vec<u8> {
    content_length::encode_json(&json!({"jsonrpc": "2.0", "id": id, "result": result}))
}

/// A framed error response.
pub fn error(id: &Value, code: i64, message: &str, data: Option<Value>) -> Vec<u8> {
    let mut error = json!({"code": code, "message": message});
    if let Some(data) = data {
        error["data"] = data;
    }
    content_length::encode_json(&json!({"jsonrpc": "2.0", "id": id, "error": error}))
}

/// A framed request.
pub fn request(id: u64, method: &str, params: Value) -> Vec<u8> {
    content_length::encode_json(
        &json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}),
    )
}

/// A framed notification.
pub fn notification(method: &str, params: Value) -> Vec<u8> {
    content_length::encode_json(&json!({"jsonrpc": "2.0", "method": method, "params": params}))
}

/// An LSP `Range`.
pub fn range(line: u32, character: u32, end_line: u32, end_character: u32) -> Value {
    json!({
        "start": {"line": line, "character": character},
        "end": {"line": end_line, "character": end_character},
    })
}

/// The `(line, character)` of an LSP `Position`, when it is one.
pub fn position(v: &Value) -> Option<(u32, u32)> {
    Some((
        u32::try_from(v.get("line")?.as_u64()?).ok()?,
        u32::try_from(v.get("character")?.as_u64()?).ok()?,
    ))
}

/// The four corners of an LSP `Range`, when it is one.
pub fn range_corners(v: &Value) -> Option<(u32, u32, u32, u32)> {
    let (line, character) = position(v.get("start")?)?;
    let (end_line, end_character) = position(v.get("end")?)?;
    Some((line, character, end_line, end_character))
}

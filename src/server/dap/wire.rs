//! The Debug Adapter Protocol's three message shapes, shared by the adapter and the client.
//!
//! Framing is `crate::utils::content_length`. Every message carries a `seq` its sender
//! numbers; a response names the request it answers by `request_seq` and repeats its
//! `command`. [`Sequence`] does the numbering, so nothing above this module writes a `seq`.

use crate::utils::content_length;
use serde_json::{json, Value};

/// The largest message body either role reads. DAP's large messages are a stack, a list of
/// variables or a piece of program output, none of which approaches this.
pub const MAX_MESSAGE_BYTES: usize = 1024 * 1024;
/// The longest command or event name accepted.
pub const MAX_NAME_CHARS: usize = 64;

/// One decoded message.
#[derive(Debug, Clone, PartialEq)]
pub enum Message {
    Request {
        seq: i64,
        command: String,
        arguments: Value,
    },
    Response {
        request_seq: i64,
        success: bool,
        command: String,
        /// The short error form, empty on success.
        message: String,
        body: Value,
    },
    Event {
        event: String,
        body: Value,
    },
}

/// A body that is not a DAP message. DAP has no reply for one: there is no request to name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Malformed;

fn name(v: Option<&Value>) -> Result<String, Malformed> {
    match v.and_then(Value::as_str) {
        Some(s) if !s.is_empty() && s.chars().count() <= MAX_NAME_CHARS => Ok(s.to_string()),
        _ => Err(Malformed),
    }
}

/// Decode one message body.
pub fn parse(body: &[u8]) -> Result<Message, Malformed> {
    let value: Value = serde_json::from_slice(body).map_err(|_| Malformed)?;
    let Value::Object(mut object) = value else {
        return Err(Malformed);
    };
    match object.get("type").and_then(Value::as_str) {
        Some("request") => Ok(Message::Request {
            seq: object.get("seq").and_then(Value::as_i64).ok_or(Malformed)?,
            command: name(object.get("command"))?,
            arguments: object.remove("arguments").unwrap_or(Value::Null),
        }),
        Some("response") => Ok(Message::Response {
            request_seq: object
                .get("request_seq")
                .and_then(Value::as_i64)
                .ok_or(Malformed)?,
            success: object
                .get("success")
                .and_then(Value::as_bool)
                .ok_or(Malformed)?,
            command: name(object.get("command"))?,
            message: object
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
            body: object.remove("body").unwrap_or(Value::Null),
        }),
        Some("event") => Ok(Message::Event {
            event: name(object.get("event"))?,
            body: object.remove("body").unwrap_or(Value::Null),
        }),
        _ => Err(Malformed),
    }
}

/// Numbers one side's outgoing messages, from 1.
#[derive(Debug, Default)]
pub struct Sequence(i64);

impl Sequence {
    fn next(&mut self) -> i64 {
        self.0 += 1;
        self.0
    }

    /// A framed request; returns its `seq`, which the response will name.
    pub fn request(&mut self, command: &str, arguments: Value) -> (i64, Vec<u8>) {
        let seq = self.next();
        let mut message = json!({"seq": seq, "type": "request", "command": command});
        if !arguments.is_null() {
            message["arguments"] = arguments;
        }
        (seq, content_length::encode_json(&message))
    }

    /// A framed success response to request `request_seq`.
    pub fn response(&mut self, request_seq: i64, command: &str, body: Value) -> Vec<u8> {
        let mut message = json!({
            "seq": self.next(),
            "type": "response",
            "request_seq": request_seq,
            "success": true,
            "command": command,
        });
        if !body.is_null() {
            message["body"] = body;
        }
        content_length::encode_json(&message)
    }

    /// A framed failure response. `short` is the machine-readable form (`cancelled`,
    /// `notStopped`, …), `text` what a person is shown.
    pub fn failure(
        &mut self,
        request_seq: i64,
        command: &str,
        id: i64,
        short: &str,
        text: &str,
    ) -> Vec<u8> {
        content_length::encode_json(&json!({
            "seq": self.next(),
            "type": "response",
            "request_seq": request_seq,
            "success": false,
            "command": command,
            "message": short,
            "body": {"error": {"id": id, "format": text, "showUser": true}},
        }))
    }

    /// A framed event.
    pub fn event(&mut self, event: &str, body: Value) -> Vec<u8> {
        let mut message = json!({"seq": self.next(), "type": "event", "event": event});
        if !body.is_null() {
            message["body"] = body;
        }
        content_length::encode_json(&message)
    }
}

/// The ids of the errors NetGet's adapter answers with (`body.error.id`).
pub mod error_id {
    /// The handler refused the request (`dap_error`).
    pub const REFUSED: i64 = 1001;
    /// The handler could not answer.
    pub const UNAVAILABLE: i64 = 1002;
    /// The backend is saturated; a retry may succeed.
    pub const OVERLOADED: i64 = 1003;
    /// A command this adapter does not implement.
    pub const UNSUPPORTED: i64 = 1004;
    /// A request before `initialize`, or a second `initialize`.
    pub const SEQUENCE: i64 = 1005;
    /// Arguments that are missing or not what the command takes.
    pub const ARGUMENTS: i64 = 1006;
}

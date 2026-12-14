//! MPD's line protocol, shared by the server and the client: the request tokenizer and
//! quoting, the response grammar (`key: value` lines, `binary: N` chunks, `list_OK`, `OK`,
//! `ACK [code@index] {command} message`) and the bounded line reader both sides use.
use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::time::Duration;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt};

/// Deadline for one write, and for each read inside a response the peer has begun.
pub const IO_TIMEOUT: Duration = Duration::from_secs(30);
/// The longest request line, newline included. MPD's own client buffer is 4 KiB.
pub const MAX_LINE: usize = 4096;
/// Arguments one command may carry.
pub const MAX_ARGS: usize = 64;
/// Commands one `command_list_begin` … `command_list_end` block may hold.
pub const MAX_COMMAND_LIST: usize = 256;
/// The longest response line the client accepts, newline included.
pub const MAX_RESPONSE_LINE: usize = 64 * 1024;
/// Everything one response may carry, on either side.
pub const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
/// `key: value` lines one response may carry.
pub const MAX_FIELDS: usize = 65536;
/// One `binary:` chunk. MPD's own `binarylimit` default is 8192; 1 MiB is its upper bound.
pub const MAX_BINARY: usize = 1024 * 1024;
/// The protocol version announced in the greeting when none is configured.
pub const DEFAULT_VERSION: &str = "0.24.0";

/// MPD's `ACK` error numbers (`src/protocol/Ack.hxx`), by the name a handler gives them.
pub const ACK_CODES: [(&str, u32); 12] = [
    ("not_list", 1),
    ("arg", 2),
    ("password", 3),
    ("permission", 4),
    ("unknown", 5),
    ("no_exist", 50),
    ("playlist_max", 51),
    ("system", 52),
    ("playlist_load", 53),
    ("update_already", 54),
    ("player_sync", 55),
    ("exist", 56),
];

/// The number for an `ACK` code given by name or number.
pub fn ack_code(value: &Value) -> Result<u32> {
    match value {
        Value::Null => Ok(5),
        Value::Number(n) => {
            let n = n.as_u64().context("an ACK code is a positive number")?;
            ensure!(
                ACK_CODES.iter().any(|(_, c)| u64::from(*c) == n),
                "unknown ACK code {n}"
            );
            Ok(n as u32)
        }
        Value::String(s) => ACK_CODES
            .iter()
            .find(|(name, _)| name == s)
            .map(|(_, c)| *c)
            .with_context(|| format!("unknown ACK code {s}")),
        _ => bail!("code is an ACK name or number"),
    }
}

/// One request: the command word and its arguments, unquoted.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Request {
    pub command: String,
    pub args: Vec<String>,
}

/// Split a request line as MPD's tokenizer does: a lower-case command word, then arguments
/// that are either bare words or `"…"` strings with `\"` and `\\` escapes.
pub fn parse_request(line: &str) -> Result<Request> {
    let mut chars = line.trim_end_matches(['\r', '\n']).chars().peekable();
    let mut command = String::new();
    while let Some(c) = chars.peek().copied() {
        if c.is_ascii_whitespace() {
            break;
        }
        ensure!(
            c.is_ascii_alphanumeric() || c == '_',
            "a command name is letters, digits and underscores"
        );
        command.push(c);
        chars.next();
    }
    ensure!(!command.is_empty(), "No command given");
    let mut args = Vec::new();
    loop {
        while chars.peek().is_some_and(|c| c.is_ascii_whitespace()) {
            chars.next();
        }
        let Some(first) = chars.next() else { break };
        let mut arg = String::new();
        if first == '"' {
            loop {
                match chars.next() {
                    Some('"') => break,
                    Some('\\') => arg.push(chars.next().context("Missing closing '\"'")?),
                    Some(c) => arg.push(c),
                    None => bail!("Missing closing '\"'"),
                }
            }
            ensure!(
                chars.peek().is_none_or(|c| c.is_ascii_whitespace()),
                "Space expected after closing '\"'"
            );
        } else {
            arg.push(first);
            while let Some(c) = chars.peek().copied() {
                if c.is_ascii_whitespace() {
                    break;
                }
                ensure!(c != '"', "Invalid unquoted character");
                arg.push(c);
                chars.next();
            }
        }
        args.push(arg);
        ensure!(args.len() <= MAX_ARGS, "Too many arguments");
    }
    Ok(Request {
        command: command.to_ascii_lowercase(),
        args,
    })
}

/// An argument as the client writes it: always quoted, `"` and `\` escaped.
pub fn quote(arg: &str) -> String {
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    for c in arg.chars() {
        if c == '"' || c == '\\' {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('"');
    out
}

/// A request line as the client sends it.
pub fn encode_request(request: &Request) -> Result<String> {
    ensure!(
        !request.command.is_empty()
            && request
                .command
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_'),
        "command must be letters, digits and underscores"
    );
    ensure!(
        request.args.len() <= MAX_ARGS,
        "at most {MAX_ARGS} arguments"
    );
    let mut line = request.command.clone();
    for arg in &request.args {
        ensure!(
            !arg.contains(['\n', '\r', '\0']),
            "an argument cannot hold a line break or NUL"
        );
        line.push(' ');
        line.push_str(&quote(arg));
    }
    line.push('\n');
    ensure!(line.len() <= MAX_LINE, "request exceeds {MAX_LINE} bytes");
    Ok(line)
}

/// One line, its newline removed. `Ok(None)` at a clean end of stream; an error for a line
/// longer than `limit`, a stream that ends mid-line, or `deadline` passing first.
pub async fn read_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    limit: usize,
    deadline: Duration,
) -> Result<Option<Vec<u8>>> {
    let mut line = Vec::new();
    let read = tokio::time::timeout(
        deadline,
        (&mut *reader)
            .take(limit as u64 + 1)
            .read_until(b'\n', &mut line),
    )
    .await
    .context("MPD read deadline")??;
    if read == 0 {
        return Ok(None);
    }
    ensure!(line.len() <= limit, "line exceeds {limit} bytes");
    ensure!(line.ends_with(b"\n"), "stream ended inside a line");
    line.pop();
    if line.ends_with(b"\r") {
        line.pop();
    }
    Ok(Some(line))
}

/// A parsed `ACK [code@index] {command} message` line.
pub fn parse_ack(line: &str) -> Option<Value> {
    let rest = line.strip_prefix("ACK [")?;
    let (code, rest) = rest.split_once('@')?;
    let (index, rest) = rest.split_once("] {")?;
    let (command, message) = rest.split_once('}')?;
    let code: u32 = code.parse().ok()?;
    let name = ACK_CODES.iter().find(|(_, c)| *c == code).map(|(n, _)| *n);
    Some(json!({
        "code": code,
        "code_name": name,
        "list_index": index.parse::<u64>().ok()?,
        "command": crate::utils::sanitize::line_field(command),
        "message": crate::utils::sanitize::line_field(message.trim_start()),
    }))
}

/// What one command's response carried, as the client reports it.
#[derive(Debug, Default, Serialize)]
pub struct Response {
    /// The `key: value` lines in order; a key may repeat.
    pub fields: Vec<Value>,
    /// Bytes of `binary:` chunks, hex encoded.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub binary_hex: Option<String>,
    /// The `ACK` line, when the server refused.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<Value>,
}

/// Read one response: fields until `OK`, `list_OK` or `ACK`. Returns the response and
/// whether it ended with `list_OK` (more of a command list follows).
pub async fn read_response<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    first: Duration,
) -> Result<(Response, bool)> {
    let mut response = Response::default();
    let mut total = 0usize;
    let mut binary = Vec::new();
    let mut deadline = first;
    loop {
        let line = read_line(reader, MAX_RESPONSE_LINE, deadline)
            .await?
            .context("the MPD server closed the connection mid-response")?;
        deadline = IO_TIMEOUT;
        total += line.len() + 1;
        ensure!(
            total <= MAX_RESPONSE_BYTES,
            "response exceeds {MAX_RESPONSE_BYTES} bytes"
        );
        let text = String::from_utf8_lossy(&line);
        if text == "OK" || text == "list_OK" {
            if !binary.is_empty() {
                response.binary_hex = Some(hex::encode(&binary));
            }
            return Ok((response, text == "list_OK"));
        }
        if text.starts_with("ACK ") {
            response.error = Some(parse_ack(&text).context("malformed ACK line")?);
            return Ok((response, false));
        }
        let (key, value) = text
            .split_once(": ")
            .with_context(|| "malformed response line")?;
        if key == "binary" {
            let size: usize = value.parse().context("binary size is not a number")?;
            ensure!(
                size <= MAX_BINARY && binary.len() + size <= MAX_BINARY,
                "binary chunk exceeds {MAX_BINARY} bytes"
            );
            let mut chunk = vec![0; size + 1];
            tokio::time::timeout(IO_TIMEOUT, reader.read_exact(&mut chunk))
                .await
                .context("MPD read deadline")??;
            ensure!(
                chunk.pop() == Some(b'\n'),
                "binary chunk not ended by a newline"
            );
            total += size + 1;
            binary.extend_from_slice(&chunk);
            continue;
        }
        ensure!(
            response.fields.len() < MAX_FIELDS,
            "response exceeds {MAX_FIELDS} fields"
        );
        response.fields.push(json!({
            "key": crate::utils::sanitize::line_field(key),
            "value": crate::utils::sanitize::line_field(value),
        }));
    }
}

/// The greeting `OK MPD <version>`, as the client reads it.
pub fn parse_greeting(line: &[u8]) -> Result<String> {
    let text = std::str::from_utf8(line).context("greeting is not text")?;
    let version = text
        .strip_prefix("OK MPD ")
        .context("not an MPD greeting")?;
    ensure!(
        !version.is_empty()
            && version.len() <= 32
            && version.bytes().all(|b| b.is_ascii_digit() || b == b'.'),
        "malformed MPD version"
    );
    Ok(version.to_string())
}

//! AppSocket (JetDirect raw port) and PJL framing, shared by the server and the client: the
//! Universal Exit Language sequence, PJL command lines and their options, the printer's
//! form-feed-terminated replies, and every bound.
use serde_json::{json, Map, Value};
use std::time::Duration;

/// Universal Exit Language: leaves whatever printer language is active and returns to PJL.
pub const UEL: &[u8] = b"\x1b%-12345X";
/// A PJL reply from the printer ends with a form feed.
pub const FF: u8 = 0x0c;
/// Longest PJL command line, without its line ending. A longer line ends the connection.
pub const MAX_PJL_LINE: usize = 1024;
/// Bytes one connection may send, PJL lines included, unless `max_job_bytes` says otherwise.
pub const DEFAULT_MAX_JOB_BYTES: u64 = 16 * 1024 * 1024;
/// The largest `max_job_bytes` accepted.
pub const MAX_JOB_BYTES_LIMIT: u64 = 1024 * 1024 * 1024;
/// Handler calls (queries answered and jobs reported) one connection may cause.
pub const MAX_EVENTS_PER_CONNECTION: usize = 256;
/// Bytes of a job's document kept to show the handler as text.
pub const MAX_PREVIEW: usize = 4096;
/// PJL commands and SET/DEFAULT settings recorded per job for the handler.
pub const MAX_RECORDED_COMMANDS: usize = 64;
/// Lines one model-supplied INFO reply may carry, and characters per line.
pub const MAX_REPLY_LINES: usize = 64;
pub const MAX_REPLY_LINE: usize = 256;
/// One printer message the client buffers before its form feed arrives.
pub const MAX_MESSAGE_BYTES: usize = 64 * 1024;
/// Deadline for connecting and for each write.
pub const IO_TIMEOUT: Duration = Duration::from_secs(30);

/// One `@PJL` command line: the command word in upper case and what follows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Command {
    pub name: String,
    pub rest: String,
}

/// Parse a PJL command line (without its line ending). `None` when it is not a PJL line.
/// A bare `@PJL` is the command with an empty name.
pub fn parse_line(line: &[u8]) -> Option<Command> {
    let body = line.strip_prefix(b"@PJL")?;
    if body.first().is_some_and(|b| !b.is_ascii_whitespace()) {
        return None;
    }
    let text = String::from_utf8_lossy(body);
    let text = text.trim();
    let (name, rest) = match text.split_once(char::is_whitespace) {
        Some((name, rest)) => (name, rest.trim()),
        None => (text, ""),
    };
    Some(Command {
        name: name.to_ascii_uppercase(),
        rest: rest.to_string(),
    })
}

/// `KEY = VALUE` options of a PJL command, keys in upper case. A word with no `=` is an option
/// with an empty value; a quoted value runs to its closing quote.
pub fn options(rest: &str) -> Vec<(String, String)> {
    let chars: Vec<char> = rest.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < chars.len() && out.len() < MAX_RECORDED_COMMANDS {
        while i < chars.len() && chars[i].is_whitespace() {
            i += 1;
        }
        if i >= chars.len() {
            break;
        }
        let start = i;
        while i < chars.len() && !chars[i].is_whitespace() && chars[i] != '=' {
            i += 1;
        }
        let key: String = chars[start..i]
            .iter()
            .collect::<String>()
            .to_ascii_uppercase();
        let mut j = i;
        while j < chars.len() && chars[j].is_whitespace() {
            j += 1;
        }
        let mut value = String::new();
        if j < chars.len() && chars[j] == '=' {
            j += 1;
            while j < chars.len() && chars[j].is_whitespace() {
                j += 1;
            }
            if j < chars.len() && chars[j] == '"' {
                j += 1;
                while j < chars.len() && chars[j] != '"' {
                    value.push(chars[j]);
                    j += 1;
                }
                j += 1;
            } else {
                while j < chars.len() && !chars[j].is_whitespace() {
                    value.push(chars[j]);
                    j += 1;
                }
            }
            i = j;
        }
        if !key.is_empty() {
            out.push((key, value));
        }
    }
    out
}

/// The value of one option, when the command carries it.
pub fn option(rest: &str, key: &str) -> Option<String> {
    options(rest)
        .into_iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v)
}

/// A printer reply: the `@PJL` header line, each line, and the closing form feed.
pub fn reply(header: &str, lines: &[String]) -> Vec<u8> {
    let mut out = format!("@PJL {header}\r\n");
    for line in lines {
        out.push_str(line);
        out.push_str("\r\n");
    }
    let mut bytes = out.into_bytes();
    bytes.push(FF);
    bytes
}

/// Text from the peer, safe to repeat on one reply line and to show the handler.
pub fn peer_text(text: &str) -> String {
    crate::utils::sanitize::token(text, MAX_PJL_LINE)
}

/// A line the handler supplied: printable, one line, bounded. Refused rather than rewritten,
/// so the wire never disagrees with what the handler decided.
pub fn handler_line(line: &str) -> anyhow::Result<()> {
    anyhow::ensure!(
        !crate::utils::sanitize::has_controls(line),
        "a reply line may not hold control characters"
    );
    anyhow::ensure!(
        line.chars().count() <= MAX_REPLY_LINE,
        "a reply line is at most {MAX_REPLY_LINE} characters"
    );
    Ok(())
}

/// The printer language a document starts with, judged from its first bytes.
pub fn sniff_language(data: &[u8]) -> &'static str {
    let data = data
        .iter()
        .position(|b| !b.is_ascii_whitespace() && *b != 0x04)
        .map_or(&data[data.len()..], |start| &data[start..]);
    if data.starts_with(b"%!") {
        "POSTSCRIPT"
    } else if data.starts_with(b"%PDF") {
        "PDF"
    } else if data.starts_with(b"\x1bE") || data.starts_with(b"\x1b&") || data.starts_with(b"\x1b*")
    {
        "PCL"
    } else if data.is_empty() {
        "NONE"
    } else {
        "UNKNOWN"
    }
}

/// A printer message the client received (the bytes before its form feed) as event fields:
/// the command it answers, its lines, and the `KEY=VALUE` lines as fields.
pub fn parse_message(bytes: &[u8]) -> Value {
    let mut text = String::from_utf8_lossy(bytes).into_owned();
    // The printer may wrap its answer in a UEL or precede it with a stray end-of-file mark.
    text = text.replace(std::str::from_utf8(UEL).unwrap_or_default(), "");
    let mut command = String::new();
    let mut lines = Vec::new();
    let mut fields = Map::new();
    for raw in text.split('\n') {
        let line = crate::utils::sanitize::token(raw, MAX_REPLY_LINE);
        if line.is_empty() {
            continue;
        }
        if command.is_empty() && lines.is_empty() {
            if let Some(rest) = line.strip_prefix("@PJL") {
                command = rest.trim().to_string();
                continue;
            }
        }
        if lines.len() >= MAX_REPLY_LINES {
            break;
        }
        if let Some((key, value)) = line.split_once('=') {
            let key = key.trim();
            if !key.is_empty() && !key.contains(' ') && fields.len() < MAX_REPLY_LINES {
                fields.insert(
                    key.to_string(),
                    json!(value.trim().trim_matches('"').to_string()),
                );
            }
        }
        lines.push(line);
    }
    json!({"command": command, "lines": lines, "fields": fields})
}

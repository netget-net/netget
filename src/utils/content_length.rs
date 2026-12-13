//! `Content-Length:` framed messages: the base protocol the Language Server Protocol and the
//! Debug Adapter Protocol share.
//!
//! A message is a header block of `Name: value\r\n` lines ended by an empty line, then exactly
//! `Content-Length` bytes of body. Every length here is bounded before anything is read for
//! it:
//!
//! * the header block may be [`MAX_HEADER_BYTES`] long — a peer that never sends the empty
//!   line is refused there, not buffered;
//! * the body length is the reader's `max_body`, checked against the *declared* number, so a
//!   header announcing 4 GiB is refused from its thirty bytes and nothing is allocated for it;
//! * one read takes at most [`READ_CHUNK`] bytes and no read happens while a complete message
//!   is already buffered, so the buffer never holds more than one header block, one body and
//!   one read;
//! * a message must be complete within [`MESSAGE_TIMEOUT`] of its first byte.
//!
//! [`FrameReader::next`] is cancel-safe: everything read so far lives in the reader, so it can
//! sit in a `tokio::select!` arm beside other work.

use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt};
// tokio's clock rather than `utils::clock`: it is the one `tokio::time::timeout` runs on, on
// every target, so the deadline and the timer that enforces it cannot disagree.
use tokio::time::Instant;

/// The longest header block (every header line and the empty line that ends them).
pub const MAX_HEADER_BYTES: usize = 4096;
/// The most one read takes from the socket.
pub const READ_CHUNK: usize = 16 * 1024;
/// How long a message may take from its first byte to its last.
pub const MESSAGE_TIMEOUT: Duration = Duration::from_secs(30);
/// How long one write to the peer may take.
pub const WRITE_TIMEOUT: Duration = Duration::from_secs(30);

/// Why no further message can be read from a stream.
#[derive(Debug)]
pub enum FrameError {
    /// The header block passed [`MAX_HEADER_BYTES`] without ending.
    HeaderTooLarge,
    /// The header declared a body longer than the reader accepts.
    BodyTooLarge { declared: u64, max: usize },
    /// The header block is not `Name: value` lines with exactly one `Content-Length`.
    BadHeader(&'static str),
    /// The peer closed the stream part-way through a message.
    Truncated,
    /// A message did not complete within [`MESSAGE_TIMEOUT`] of its first byte.
    Slow,
    /// No message began within the idle time the caller allowed.
    Idle,
    /// The read failed.
    Io(std::io::Error),
}

impl std::fmt::Display for FrameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::HeaderTooLarge => write!(f, "header block longer than {MAX_HEADER_BYTES} bytes"),
            Self::BodyTooLarge { declared, max } => {
                write!(f, "Content-Length {declared} exceeds the {max} byte limit")
            }
            Self::BadHeader(why) => write!(f, "malformed header block: {why}"),
            Self::Truncated => write!(f, "stream closed part-way through a message"),
            Self::Slow => write!(
                f,
                "message not complete within {}s of its first byte",
                MESSAGE_TIMEOUT.as_secs()
            ),
            Self::Idle => write!(f, "no message within the idle time"),
            Self::Io(e) => write!(f, "read failed: {e}"),
        }
    }
}

impl std::error::Error for FrameError {}

/// Reads `Content-Length:` framed bodies from a stream.
pub struct FrameReader<R> {
    reader: R,
    buffer: Vec<u8>,
    max_body: usize,
    /// When the first byte of the message now being read arrived.
    started: Option<Instant>,
}

impl<R: AsyncRead + Unpin> FrameReader<R> {
    /// A reader that accepts bodies of at most `max_body` bytes.
    pub fn new(reader: R, max_body: usize) -> Self {
        Self {
            reader,
            buffer: Vec::new(),
            max_body,
            started: None,
        }
    }

    /// The next message body, or `None` when the peer closed the stream between messages.
    ///
    /// `idle` bounds the wait for a message to begin (`None`: wait for as long as it takes);
    /// once one has begun, [`MESSAGE_TIMEOUT`] bounds it instead. After an error the stream
    /// cannot be read further: the position of the next message is unknown.
    pub async fn next(&mut self, idle: Option<Duration>) -> Result<Option<Vec<u8>>, FrameError> {
        loop {
            if let Some(body) = self.take_message()? {
                // Bytes left over belong to the next message, which began no later than now.
                self.started = (!self.buffer.is_empty()).then(Instant::now);
                return Ok(Some(body));
            }
            let wait = match (self.started, idle) {
                (Some(started), _) => Some(
                    MESSAGE_TIMEOUT
                        .checked_sub(started.elapsed())
                        .ok_or(FrameError::Slow)?,
                ),
                (None, idle) => idle,
            };
            self.buffer.reserve(READ_CHUNK);
            let mut limited = (&mut self.reader).take(READ_CHUNK as u64);
            let read = limited.read_buf(&mut self.buffer);
            let read = match wait {
                Some(wait) => match tokio::time::timeout(wait, read).await {
                    Ok(read) => read,
                    Err(_) if self.started.is_some() => return Err(FrameError::Slow),
                    Err(_) => return Err(FrameError::Idle),
                },
                None => read.await,
            };
            match read {
                Ok(0) if self.buffer.is_empty() => return Ok(None),
                Ok(0) => return Err(FrameError::Truncated),
                Ok(_) => {
                    self.started.get_or_insert_with(Instant::now);
                }
                Err(e) => return Err(FrameError::Io(e)),
            }
        }
    }

    /// Take one complete message off the front of the buffer, if one is there.
    fn take_message(&mut self) -> Result<Option<Vec<u8>>, FrameError> {
        let window = &self.buffer[..self.buffer.len().min(MAX_HEADER_BYTES)];
        let Some(end) = window.windows(4).position(|w| w == b"\r\n\r\n") else {
            if self.buffer.len() >= MAX_HEADER_BYTES {
                return Err(FrameError::HeaderTooLarge);
            }
            return Ok(None);
        };
        let declared = content_length(&self.buffer[..end])?;
        if declared > self.max_body as u64 {
            return Err(FrameError::BodyTooLarge {
                declared,
                max: self.max_body,
            });
        }
        let start = end + 4;
        let total = start + declared as usize;
        if self.buffer.len() < total {
            return Ok(None);
        }
        let body = self.buffer[start..total].to_vec();
        self.buffer.drain(..total);
        Ok(Some(body))
    }
}

/// The `Content-Length` of a header block (its lines, without the empty line that ends them).
///
/// Header names are case-insensitive. `Content-Type` and any other header are accepted and
/// ignored; a missing, repeated or non-decimal `Content-Length` is refused.
fn content_length(block: &[u8]) -> Result<u64, FrameError> {
    let block = std::str::from_utf8(block).map_err(|_| FrameError::BadHeader("not UTF-8"))?;
    let mut length = None;
    for line in block.split("\r\n") {
        let (name, value) = line
            .split_once(':')
            .ok_or(FrameError::BadHeader("a line without a colon"))?;
        if !name.trim().eq_ignore_ascii_case("content-length") {
            continue;
        }
        let value = value.trim();
        // `u64::from_str` would also take a leading `+`.
        if value.is_empty() || value.len() > 19 || !value.bytes().all(|b| b.is_ascii_digit()) {
            return Err(FrameError::BadHeader(
                "Content-Length is not a decimal number",
            ));
        }
        let value = value
            .parse()
            .map_err(|_| FrameError::BadHeader("Content-Length is not a decimal number"))?;
        if length.replace(value).is_some() {
            return Err(FrameError::BadHeader("Content-Length given twice"));
        }
    }
    length.ok_or(FrameError::BadHeader("no Content-Length"))
}

/// Frame `body` for the wire.
pub fn encode(body: &[u8]) -> Vec<u8> {
    let mut out = format!("Content-Length: {}\r\n\r\n", body.len()).into_bytes();
    out.extend_from_slice(body);
    out
}

/// Frame a JSON value for the wire.
pub fn encode_json(value: &serde_json::Value) -> Vec<u8> {
    encode(value.to_string().as_bytes())
}

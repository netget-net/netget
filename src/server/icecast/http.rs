//! The HTTP/ICE request and response heads Icecast speaks, and ICY in-stream metadata, shared
//! by the server and the client.
use anyhow::{bail, ensure, Context, Result};
use base64::Engine;
use std::time::Duration;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt};

/// The largest request or response head, blank line included.
pub const MAX_HEAD: usize = 16 * 1024;
/// Header lines one head may carry.
pub const MAX_HEADERS: usize = 64;
/// Audio bytes between two metadata blocks, as `icy-metaint` announces.
pub const METAINT: usize = 16000;
/// The largest metadata block: one length byte counts 16-byte units.
pub const MAX_METADATA: usize = 255 * 16;
/// Deadline for a head once its first byte has arrived, and for each write.
pub const IO_TIMEOUT: Duration = Duration::from_secs(30);
/// What the `Server:` header and status page call this server.
pub const SERVER_ID: &str = "Icecast 2.4.4 (netget)";

/// A parsed request or response head.
#[derive(Debug, Clone, Default)]
pub struct Head {
    /// Method, target and version for a request; version, status and reason for a response.
    pub first: [String; 3],
    pub headers: Vec<(String, String)>,
}

impl Head {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// `user:password` from a Basic `Authorization` header.
    pub fn basic_auth(&self) -> Option<(String, String)> {
        let value = self.header("authorization")?;
        let (scheme, token) = value.split_once(' ')?;
        if !scheme.eq_ignore_ascii_case("basic") {
            return None;
        }
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(token.trim())
            .ok()?;
        let text = String::from_utf8(decoded).ok()?;
        let (user, password) = text.split_once(':')?;
        Some((user.to_string(), password.to_string()))
    }
}

/// Read a head up to its blank line. `Ok(None)` when the stream ends before any byte.
/// `first` bounds the wait for the first byte; the rest must follow within [`IO_TIMEOUT`].
pub async fn read_head<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    first: Duration,
) -> Result<Option<Head>> {
    let mut lines: Vec<String> = Vec::new();
    let mut total = 0usize;
    let mut deadline = first;
    loop {
        let mut line = Vec::new();
        let remaining = (MAX_HEAD - total) as u64 + 1;
        let read = tokio::time::timeout(
            deadline,
            (&mut *reader).take(remaining).read_until(b'\n', &mut line),
        )
        .await
        .context("head read deadline")??;
        deadline = IO_TIMEOUT;
        if read == 0 {
            ensure!(lines.is_empty() && total == 0, "stream ended inside a head");
            return Ok(None);
        }
        total += read;
        ensure!(total <= MAX_HEAD, "head exceeds {MAX_HEAD} bytes");
        ensure!(line.ends_with(b"\n"), "stream ended inside a head");
        while matches!(line.last(), Some(b'\n' | b'\r')) {
            line.pop();
        }
        let text = String::from_utf8(line).context("head is not UTF-8")?;
        if text.is_empty() {
            if lines.is_empty() {
                // Tolerate blank lines before a request, as HTTP does.
                continue;
            }
            break;
        }
        lines.push(text);
    }
    // Counted once the head is read whole (MAX_HEAD bounds it meanwhile), so a refusal never
    // leaves unread bytes behind to turn the close into a reset.
    ensure!(
        lines.len() <= MAX_HEADERS + 1,
        "head exceeds {MAX_HEADERS} header lines"
    );
    let mut parts = lines[0].splitn(3, ' ');
    let first = [
        parts.next().unwrap_or_default().to_string(),
        parts.next().unwrap_or_default().to_string(),
        parts.next().unwrap_or_default().to_string(),
    ];
    ensure!(
        !first[0].is_empty() && !first[1].is_empty(),
        "malformed first line"
    );
    let mut headers = Vec::new();
    for line in &lines[1..] {
        let (name, value) = line.split_once(':').context("malformed header line")?;
        ensure!(
            !name.is_empty() && name.bytes().all(|b| b.is_ascii_graphic()),
            "malformed header name"
        );
        headers.push((name.to_string(), value.trim().to_string()));
    }
    Ok(Some(Head { first, headers }))
}

/// One metadata block: the length byte and `StreamTitle='…';` padded to 16 bytes.
/// An empty title is the single zero byte that means "no change".
pub fn metadata_block(title: &str) -> Vec<u8> {
    if title.is_empty() {
        return vec![0];
    }
    // A quote would end the value early; ICY has no escape for it.
    let title = title.replace('\'', "`");
    let mut text = format!("StreamTitle='{title}';").into_bytes();
    text.truncate(MAX_METADATA);
    let units = text.len().div_ceil(16);
    let mut block = vec![units as u8];
    block.extend_from_slice(&text);
    block.resize(1 + units * 16, 0);
    block
}

/// The title in a metadata block's text (without its length byte).
pub fn parse_metadata(text: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(text);
    let text = text.trim_end_matches('\0');
    let start = text.find("StreamTitle='")? + "StreamTitle='".len();
    let end = text[start..]
        .find("';")
        .map(|e| start + e)
        .unwrap_or(text.len());
    Some(crate::utils::sanitize::line_field(&text[start..end]))
}

/// Interleaves metadata blocks into audio every [`METAINT`] bytes.
pub struct IcyWriter {
    /// Audio bytes since the last block.
    since: usize,
    /// The title last sent, so an unchanged title costs one zero byte.
    sent: Option<String>,
}

impl Default for IcyWriter {
    fn default() -> Self {
        Self::new()
    }
}

impl IcyWriter {
    pub fn new() -> Self {
        Self {
            since: 0,
            sent: None,
        }
    }

    /// `audio` framed with whatever metadata blocks fall inside it.
    pub fn frame(&mut self, mut audio: &[u8], title: &str) -> Vec<u8> {
        let mut out = Vec::with_capacity(audio.len() + 32);
        while !audio.is_empty() {
            let take = (METAINT - self.since).min(audio.len());
            out.extend_from_slice(&audio[..take]);
            audio = &audio[take..];
            self.since += take;
            if self.since == METAINT {
                self.since = 0;
                if self.sent.as_deref() == Some(title) {
                    out.push(0);
                } else {
                    out.extend_from_slice(&metadata_block(title));
                    self.sent = Some(title.to_string());
                }
            }
        }
        out
    }
}

/// Undoes [`IcyWriter`]: splits a received stream into audio and titles.
pub struct IcyReader {
    metaint: Option<usize>,
    since: usize,
    /// The metadata block being read: its length and the bytes so far.
    block: Option<(usize, Vec<u8>)>,
}

impl IcyReader {
    pub fn new(metaint: Option<usize>) -> Result<Self> {
        if let Some(m) = metaint {
            ensure!(
                (1..=1 << 20).contains(&m),
                "icy-metaint {m} is out of range"
            );
        }
        Ok(Self {
            metaint,
            since: 0,
            block: None,
        })
    }

    /// Feed received bytes; returns the audio byte count and any titles completed.
    pub fn feed(&mut self, data: &[u8]) -> (usize, Vec<String>) {
        let mut audio = 0;
        let titles = self.feed_with(data, |bytes| audio += bytes.len());
        (audio, titles)
    }

    /// Feed received bytes, handing each run of audio bytes (metadata removed) to `on_audio`;
    /// returns any titles completed.
    pub fn feed_with(&mut self, mut data: &[u8], mut on_audio: impl FnMut(&[u8])) -> Vec<String> {
        let Some(metaint) = self.metaint else {
            on_audio(data);
            return Vec::new();
        };
        let mut titles = Vec::new();
        while !data.is_empty() {
            if let Some((length, bytes)) = &mut self.block {
                let take = (*length - bytes.len()).min(data.len());
                bytes.extend_from_slice(&data[..take]);
                data = &data[take..];
                if bytes.len() == *length {
                    if let Some(title) = parse_metadata(bytes) {
                        titles.push(title);
                    }
                    self.block = None;
                }
            } else if self.since == metaint {
                let length = data[0] as usize * 16;
                data = &data[1..];
                self.since = 0;
                if length > 0 {
                    self.block = Some((length, Vec::with_capacity(length)));
                }
            } else {
                let take = (metaint - self.since).min(data.len());
                on_audio(&data[..take]);
                self.since += take;
                data = &data[take..];
            }
        }
        titles
    }
}

/// Collects an Ogg stream's header pages: the pages at its start whose granule position is
/// zero (the codec headers of Opus, Vorbis, FLAC and Speex). At most [`MAX_OGG_HEADERS`]
/// bytes are kept; a stream whose headers do not fit gets none.
#[derive(Default)]
pub struct OggHeaders {
    buf: Vec<u8>,
    given_up: bool,
}

/// The largest run of Ogg header pages kept for new listeners.
pub const MAX_OGG_HEADERS: usize = 64 * 1024;

impl OggHeaders {
    /// Feed stream bytes; returns the header pages once the first audio page begins.
    pub fn feed(&mut self, data: &[u8]) -> Option<Vec<u8>> {
        if self.given_up {
            return None;
        }
        // The header pages, and the fixed header of the page after them (its granule
        // position says the headers are over).
        let room = (MAX_OGG_HEADERS + 27).saturating_sub(self.buf.len());
        self.buf.extend_from_slice(&data[..data.len().min(room)]);
        let mut at = 0;
        loop {
            let Some(page) = self.buf.get(at..) else {
                break;
            };
            if page.len() < 27 {
                break;
            }
            if &page[..4] != b"OggS" {
                self.given_up = true;
                return None;
            }
            let granule = u64::from_le_bytes(page[6..14].try_into().unwrap_or_default());
            if at > MAX_OGG_HEADERS {
                self.given_up = true;
                return None;
            }
            if granule != 0 && granule != u64::MAX {
                let headers = self.buf[..at].to_vec();
                self.given_up = true;
                return (!headers.is_empty()).then_some(headers);
            }
            let segments = page[26] as usize;
            let Some(lacing) = page.get(27..27 + segments) else {
                break;
            };
            at += 27 + segments + lacing.iter().map(|&l| l as usize).sum::<usize>();
        }
        if self.buf.len() >= MAX_OGG_HEADERS + 27 {
            self.given_up = true;
        }
        None
    }
}

/// Percent-decode a query value (`+` is a space).
pub fn decode_component(value: &str) -> Result<String> {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                let hex = bytes
                    .get(i + 1..i + 3)
                    .context("truncated percent escape")?;
                out.push(
                    u8::from_str_radix(std::str::from_utf8(hex)?, 16)
                        .context("bad percent escape")?,
                );
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).context("query value is not UTF-8")
}

/// The decoded `name=value` pairs of a target's query.
pub fn query(target: &str) -> Result<Vec<(String, String)>> {
    let Some((_, query)) = target.split_once('?') else {
        return Ok(Vec::new());
    };
    query
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|pair| {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            Ok((decode_component(name)?, decode_component(value)?))
        })
        .collect()
}

/// Percent-encode a query value.
pub fn encode_component(value: &str) -> String {
    let mut out = String::new();
    for b in value.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// A mount point: `/` then letters, digits and `._-/`, at most 128 bytes.
pub fn check_mount(mount: &str) -> Result<()> {
    ensure!(
        mount.starts_with('/')
            && mount.len() > 1
            && mount.len() <= 128
            && !mount.contains("..")
            && mount[1..]
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/')),
        "a mount is / followed by letters, digits, '.', '_', '-' or '/'"
    );
    Ok(())
}

/// The bytes a handler's `data` names, in its `encoding`.
pub fn data_bytes(data: &str, encoding: Option<&str>, limit: usize) -> Result<Vec<u8>> {
    let bytes = match encoding.unwrap_or("utf8") {
        "utf8" => data.as_bytes().to_vec(),
        "hex" => hex::decode(data).ok().context("data is not hex")?,
        other => bail!("encoding must be utf8 or hex, not {other}"),
    };
    ensure!(bytes.len() <= limit, "data exceeds {limit} bytes");
    Ok(bytes)
}

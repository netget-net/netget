//! CASTV2 framing: a four-byte big-endian length, then a protobuf `CastMessage`
//! (`cast_channel.proto`). Hand-written: the message is seven flat fields, so the decoder
//! never recurses and needs no generated code.
//!
//! ```text
//! message CastMessage {
//!   required ProtocolVersion protocol_version = 1;  // CASTV2_1_0 = 0
//!   required string source_id = 2;
//!   required string destination_id = 3;
//!   required string namespace = 4;
//!   required PayloadType payload_type = 5;          // STRING = 0, BINARY = 1
//!   optional string payload_utf8 = 6;
//!   optional bytes payload_binary = 7;
//! }
//! ```
use anyhow::{bail, ensure, Context, Result};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt};

/// The largest message body, as Chromium's `cast_channel` (`kMaxMessageSize`) accepts.
pub const MAX_MESSAGE: usize = 64 * 1024;
/// Deadline for the rest of a frame once its first byte has arrived, and for each write.
pub const IO_TIMEOUT: Duration = Duration::from_secs(30);
/// Longest source or destination id and namespace accepted.
pub const MAX_ID: usize = 128;

pub const NS_CONNECTION: &str = "urn:x-cast:com.google.cast.tp.connection";
pub const NS_HEARTBEAT: &str = "urn:x-cast:com.google.cast.tp.heartbeat";
pub const NS_DEVICE_AUTH: &str = "urn:x-cast:com.google.cast.tp.deviceauth";
pub const NS_RECEIVER: &str = "urn:x-cast:com.google.cast.receiver";
pub const NS_MEDIA: &str = "urn:x-cast:com.google.cast.media";
/// The platform receiver every sender talks to first.
pub const PLATFORM: &str = "receiver-0";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Payload {
    Text(String),
    Binary(Vec<u8>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CastMessage {
    pub source_id: String,
    pub destination_id: String,
    pub namespace: String,
    pub payload: Payload,
}

impl CastMessage {
    pub fn text(source: &str, destination: &str, namespace: &str, payload: String) -> Self {
        Self {
            source_id: source.into(),
            destination_id: destination.into(),
            namespace: namespace.into(),
            payload: Payload::Text(payload),
        }
    }
}

fn put_varint(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push((v as u8) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

fn put_bytes(out: &mut Vec<u8>, field: u8, bytes: &[u8]) {
    out.push(field << 3 | 2);
    put_varint(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

/// The protobuf body of `message`, without the length prefix.
pub fn encode(message: &CastMessage) -> Vec<u8> {
    let mut out = vec![0x08, 0x00];
    put_bytes(&mut out, 2, message.source_id.as_bytes());
    put_bytes(&mut out, 3, message.destination_id.as_bytes());
    put_bytes(&mut out, 4, message.namespace.as_bytes());
    match &message.payload {
        Payload::Text(text) => {
            out.extend_from_slice(&[0x28, 0x00]);
            put_bytes(&mut out, 6, text.as_bytes());
        }
        Payload::Binary(bytes) => {
            out.extend_from_slice(&[0x28, 0x01]);
            put_bytes(&mut out, 7, bytes);
        }
    }
    out
}

/// `message` as a frame: the length prefix and the body. Refuses a body over [`MAX_MESSAGE`].
pub fn frame(message: &CastMessage) -> Result<Vec<u8>> {
    let body = encode(message);
    ensure!(
        body.len() <= MAX_MESSAGE,
        "a Cast message is at most {MAX_MESSAGE} bytes, this one {}",
        body.len()
    );
    let mut out = (body.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(&body);
    Ok(out)
}

fn varint(input: &[u8], at: &mut usize) -> Result<u64> {
    let mut value = 0u64;
    for shift in 0..10 {
        let byte = *input.get(*at).context("truncated varint")?;
        *at += 1;
        value |= u64::from(byte & 0x7f) << (7 * shift);
        if byte & 0x80 == 0 {
            return Ok(value);
        }
    }
    bail!("varint longer than ten bytes")
}

fn id(bytes: &[u8], name: &str) -> Result<String> {
    ensure!(bytes.len() <= MAX_ID, "{name} longer than {MAX_ID} bytes");
    let text = std::str::from_utf8(bytes).with_context(|| format!("{name} is not UTF-8"))?;
    ensure!(
        !crate::utils::sanitize::has_controls(text),
        "{name} has control characters"
    );
    Ok(text.to_string())
}

/// Decode one message body. Unknown fields are skipped; groups and a missing namespace or
/// payload are refused.
pub fn decode(input: &[u8]) -> Result<CastMessage> {
    ensure!(
        input.len() <= MAX_MESSAGE,
        "message exceeds {MAX_MESSAGE} bytes"
    );
    let (mut source, mut destination, mut namespace) = (None, None, None);
    let (mut kind, mut text, mut binary) = (0u64, None, None);
    let mut at = 0;
    while at < input.len() {
        let key = varint(input, &mut at)?;
        let (field, wire) = (key >> 3, key & 7);
        match wire {
            0 => {
                let v = varint(input, &mut at)?;
                match field {
                    1 => ensure!(v == 0, "protocol version {v} is not CASTV2_1_0"),
                    5 => kind = v,
                    _ => {}
                }
            }
            1 | 5 => {
                let width = if wire == 1 { 8 } else { 4 };
                ensure!(input.len() - at >= width, "truncated fixed field");
                at += width;
            }
            2 => {
                let len = varint(input, &mut at)?;
                ensure!(
                    len <= (input.len() - at) as u64,
                    "field {field} declares {len} bytes, {} remain",
                    input.len() - at
                );
                let bytes = &input[at..at + len as usize];
                at += len as usize;
                match field {
                    2 => source = Some(id(bytes, "source_id")?),
                    3 => destination = Some(id(bytes, "destination_id")?),
                    4 => namespace = Some(id(bytes, "namespace")?),
                    6 => {
                        text = Some(
                            String::from_utf8(bytes.to_vec())
                                .ok()
                                .context("payload_utf8 is not UTF-8")?,
                        )
                    }
                    7 => binary = Some(bytes.to_vec()),
                    _ => {}
                }
            }
            _ => bail!("wire type {wire} is not used by CastMessage"),
        }
    }
    let payload = match kind {
        0 => Payload::Text(text.context("a STRING message without payload_utf8")?),
        1 => Payload::Binary(binary.context("a BINARY message without payload_binary")?),
        other => bail!("payload type {other}"),
    };
    Ok(CastMessage {
        source_id: source.context("no source_id")?,
        destination_id: destination.context("no destination_id")?,
        namespace: namespace.context("no namespace")?,
        payload,
    })
}

/// Read one frame. `None` at a clean end of stream before a frame starts. The length is
/// checked against [`MAX_MESSAGE`] before anything is allocated; `first` bounds the wait for
/// the first byte, [`IO_TIMEOUT`] the rest.
pub async fn read_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    first: Duration,
) -> Result<Option<Vec<u8>>> {
    let mut len = [0u8; 4];
    let got = match tokio::time::timeout(first, reader.read(&mut len)).await {
        Err(_) => bail!("idle timeout"),
        Ok(read) => read?,
    };
    if got == 0 {
        return Ok(None);
    }
    tokio::time::timeout(IO_TIMEOUT, reader.read_exact(&mut len[got..]))
        .await
        .context("frame length deadline")??;
    let len = u32::from_be_bytes(len) as usize;
    ensure!(
        len <= MAX_MESSAGE,
        "frame declares {len} bytes, the bound is {MAX_MESSAGE}"
    );
    let mut body = vec![0u8; len];
    tokio::time::timeout(IO_TIMEOUT, reader.read_exact(&mut body))
        .await
        .context("frame body deadline")??;
    Ok(Some(body))
}

/// A `DeviceAuthMessage` carrying `AuthError { error_type: INTERNAL_ERROR }`: the answer of a
/// receiver that has no Google-signed device certificate to prove itself with.
pub fn device_auth_error() -> Vec<u8> {
    vec![0x1a, 0x02, 0x08, 0x00]
}

//! The ADB transport protocol between an adb host and a device's adbd, shared by the server
//! and the client: 24-byte little-endian message headers (command, two arguments, payload
//! length, payload checksum, command XOR 0xffffffff), the sync sub-protocol carried inside a
//! `sync:` stream, and the shell protocol of a `shell,v2` stream.
use anyhow::{bail, ensure, Context, Result};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt};

pub const A_CNXN: u32 = 0x4e58_4e43;
pub const A_AUTH: u32 = 0x4854_5541;
pub const A_OPEN: u32 = 0x4e45_504f;
pub const A_OKAY: u32 = 0x5941_4b4f;
pub const A_CLSE: u32 = 0x4553_4c43;
pub const A_WRTE: u32 = 0x4554_5257;

/// The protocol version spoken: from this version on payload checksums are not sent.
pub const VERSION: u32 = 0x0100_0001;
/// The oldest version, whose payloads carry a checksum.
pub const VERSION_MIN: u32 = 0x0100_0000;
/// Largest payload accepted and announced in CNXN (adbd's own is 1 MiB).
pub const MAX_PAYLOAD: usize = 256 * 1024;
/// What every peer may send before a CNXN has said otherwise.
pub const MAX_PAYLOAD_LEGACY: usize = 4096;
/// Write and handshake deadline.
pub const IO_TIMEOUT: Duration = Duration::from_secs(30);

pub const AUTH_TOKEN: u32 = 1;
pub const AUTH_SIGNATURE: u32 = 2;
pub const AUTH_RSAPUBLICKEY: u32 = 3;
pub const TOKEN_SIZE: usize = 20;

/// Bytes of file content in one sync DATA chunk.
pub const SYNC_DATA_MAX: usize = 64 * 1024;
/// Longest path or name in a sync request.
pub const SYNC_PATH_MAX: usize = 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub command: u32,
    pub arg0: u32,
    pub arg1: u32,
    pub data: Vec<u8>,
}

/// The payload checksum of protocol version 0x01000000: the sum of the bytes.
pub fn checksum(data: &[u8]) -> u32 {
    data.iter()
        .fold(0u32, |sum, b| sum.wrapping_add(u32::from(*b)))
}

impl Message {
    pub fn new(command: u32, arg0: u32, arg1: u32, data: impl Into<Vec<u8>>) -> Self {
        Self {
            command,
            arg0,
            arg1,
            data: data.into(),
        }
    }

    /// The four letters of the command, for logs.
    pub fn name(&self) -> String {
        self.command
            .to_le_bytes()
            .iter()
            .map(|b| {
                if b.is_ascii_uppercase() {
                    *b as char
                } else {
                    '?'
                }
            })
            .collect()
    }

    pub fn encode(&self, with_checksum: bool) -> Vec<u8> {
        let mut out = Vec::with_capacity(24 + self.data.len());
        let sum = if with_checksum {
            checksum(&self.data)
        } else {
            0
        };
        for word in [
            self.command,
            self.arg0,
            self.arg1,
            self.data.len() as u32,
            sum,
            self.command ^ 0xffff_ffff,
        ] {
            out.extend_from_slice(&word.to_le_bytes());
        }
        out.extend_from_slice(&self.data);
        out
    }
}

/// Read one message. `None` on a clean end of stream before a header. The payload length is
/// checked against `max` before any of it is read; the checksum only when `verify` is set.
pub async fn read_message<R: AsyncRead + Unpin>(
    reader: &mut R,
    deadline: Duration,
    max: usize,
    verify: bool,
) -> Result<Option<Message>> {
    tokio::time::timeout(deadline, async {
        let mut header = [0u8; 24];
        match reader.read_exact(&mut header).await {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(e) => return Err(e.into()),
        }
        let word =
            |i: usize| u32::from_le_bytes([header[i], header[i + 1], header[i + 2], header[i + 3]]);
        let (command, length, sum, magic) = (word(0), word(12) as usize, word(16), word(20));
        ensure!(
            magic == command ^ 0xffff_ffff,
            "ADB message magic does not match its command"
        );
        ensure!(
            matches!(command, A_CNXN | A_AUTH | A_OPEN | A_OKAY | A_CLSE | A_WRTE),
            "unknown ADB command 0x{command:08x}"
        );
        ensure!(length <= max, "ADB payload of {length} bytes exceeds {max}");
        let mut data = vec![0u8; length];
        reader.read_exact(&mut data).await?;
        if verify {
            ensure!(checksum(&data) == sum, "ADB payload checksum mismatch");
        }
        Ok(Some(Message {
            command,
            arg0: word(4),
            arg1: word(8),
            data,
        }))
    })
    .await
    .context("ADB read deadline")?
}

/// A device banner: `device::key=value;key=value;features=a,b`.
pub fn device_banner(product: &str, model: &str, device: &str, features: &[&str]) -> String {
    format!(
        "device::ro.product.name={product};ro.product.model={model};ro.product.device={device};features={}",
        features.join(",")
    )
}

/// The properties of a CNXN banner (`<type>:<serial>:<key=value;...>`), with `type` added.
pub fn parse_banner(banner: &[u8]) -> Vec<(String, String)> {
    let text = String::from_utf8_lossy(banner);
    let text = text.trim_end_matches('\0');
    let mut parts = text.splitn(3, ':');
    let mut out = vec![(
        "type".to_string(),
        parts.next().unwrap_or_default().to_string(),
    )];
    let _serial = parts.next();
    for pair in parts.next().unwrap_or_default().split(';') {
        if let Some((key, value)) = pair.split_once('=') {
            out.push((key.to_string(), value.to_string()));
        }
    }
    out
}

// ---------------------------------------------------------------------------------------
// The shell protocol (a `shell,v2` stream): one id byte, a little-endian length, the data.
// ---------------------------------------------------------------------------------------

pub const SHELL_STDOUT: u8 = 1;
pub const SHELL_STDERR: u8 = 2;
pub const SHELL_EXIT: u8 = 3;

pub fn shell_packet(id: u8, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + data.len());
    out.push(id);
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(data);
    out
}

/// Take one whole shell packet off the front of `buf`, if one is there.
pub fn take_shell_packet(buf: &mut Vec<u8>, max: usize) -> Result<Option<(u8, Vec<u8>)>> {
    if buf.len() < 5 {
        return Ok(None);
    }
    let length = u32::from_le_bytes([buf[1], buf[2], buf[3], buf[4]]) as usize;
    ensure!(
        length <= max,
        "shell packet of {length} bytes exceeds {max}"
    );
    if buf.len() < 5 + length {
        return Ok(None);
    }
    let id = buf[0];
    let data = buf[5..5 + length].to_vec();
    buf.drain(..5 + length);
    Ok(Some((id, data)))
}

// ---------------------------------------------------------------------------------------
// The sync sub-protocol, version 1: a four-letter id and a little-endian length or value.
// ---------------------------------------------------------------------------------------

/// One request from the host inside a `sync:` stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncRequest {
    Stat(String),
    List(String),
    Recv(String),
    /// `path,mode` as the host wrote it.
    Send(String),
    Data(Vec<u8>),
    /// The end of a pushed file, with its modification time.
    Done(u32),
    Quit,
}

/// Take one whole sync request off the front of `buf`, if one is there. Lengths are checked
/// before anything is waited for.
pub fn take_sync_request(buf: &mut Vec<u8>) -> Result<Option<SyncRequest>> {
    if buf.len() < 8 {
        return Ok(None);
    }
    let id = [buf[0], buf[1], buf[2], buf[3]];
    let value = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
    let limit = match &id {
        b"STAT" | b"LIST" | b"RECV" | b"SEND" => SYNC_PATH_MAX,
        b"DATA" => SYNC_DATA_MAX,
        b"DONE" | b"QUIT" => {
            buf.drain(..8);
            return Ok(Some(if &id == b"DONE" {
                SyncRequest::Done(value)
            } else {
                SyncRequest::Quit
            }));
        }
        other => bail!("unknown sync request {}", String::from_utf8_lossy(other)),
    };
    let length = value as usize;
    ensure!(
        length <= limit,
        "sync request of {length} bytes exceeds {limit}"
    );
    if buf.len() < 8 + length {
        return Ok(None);
    }
    let body = buf[8..8 + length].to_vec();
    buf.drain(..8 + length);
    let text = || String::from_utf8_lossy(&body).into_owned();
    Ok(Some(match &id {
        b"STAT" => SyncRequest::Stat(text()),
        b"LIST" => SyncRequest::List(text()),
        b"RECV" => SyncRequest::Recv(text()),
        b"SEND" => SyncRequest::Send(text()),
        _ => SyncRequest::Data(body),
    }))
}

/// A sync request or reply with a length-prefixed body: `LIST`, `DATA`, `FAIL`, ...
pub fn sync_body(id: &[u8; 4], body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + body.len());
    out.extend_from_slice(id);
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(body);
    out
}

/// A sync message that is an id and one number: `DONE`, `OKAY`, `QUIT`.
pub fn sync_value(id: &[u8; 4], value: u32) -> Vec<u8> {
    let mut out = id.to_vec();
    out.extend_from_slice(&value.to_le_bytes());
    out
}

/// What `STAT` answers and each `DENT` carries. A mode of zero means "does not exist".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FileStat {
    pub mode: u32,
    pub size: u32,
    pub mtime: u32,
}

pub fn sync_stat(stat: FileStat) -> Vec<u8> {
    let mut out = b"STAT".to_vec();
    for word in [stat.mode, stat.size, stat.mtime] {
        out.extend_from_slice(&word.to_le_bytes());
    }
    out
}

pub fn sync_dent(stat: FileStat, name: &str) -> Vec<u8> {
    let mut out = b"DENT".to_vec();
    for word in [stat.mode, stat.size, stat.mtime, name.len() as u32] {
        out.extend_from_slice(&word.to_le_bytes());
    }
    out.extend_from_slice(name.as_bytes());
    out
}

/// The end of a listing: `DONE` and four unused words.
pub fn sync_list_done() -> Vec<u8> {
    let mut out = b"DONE".to_vec();
    out.extend_from_slice(&[0u8; 16]);
    out
}

/// A file as `DATA` chunks and the closing `DONE`.
pub fn sync_file(content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len() + 16);
    for chunk in content.chunks(SYNC_DATA_MAX) {
        out.extend_from_slice(&sync_body(b"DATA", chunk));
    }
    out.extend_from_slice(&sync_value(b"DONE", 0));
    out
}

pub const S_IFDIR: u32 = 0o040000;
pub const S_IFREG: u32 = 0o100000;
pub const S_IFLNK: u32 = 0o120000;

/// The file type bits for a handler's word, and the word for mode bits.
pub fn type_bits(kind: &str) -> Option<u32> {
    match kind {
        "file" => Some(S_IFREG),
        "directory" => Some(S_IFDIR),
        "link" => Some(S_IFLNK),
        _ => None,
    }
}

pub fn type_name(mode: u32) -> &'static str {
    match mode & 0o170000 {
        S_IFDIR => "directory",
        S_IFLNK => "link",
        S_IFREG => "file",
        _ => "other",
    }
}

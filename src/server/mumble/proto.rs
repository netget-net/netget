//! The Mumble control channel's framing and the messages this server reads or writes, as prost
//! structs with the field numbers of Mumble's `Mumble.proto` (proto2). Only the messages the
//! server uses are declared; every other type is skipped by its length without decoding.
//!
//! A frame is a 2-byte big-endian message type, a 4-byte big-endian payload length, and the
//! protobuf payload. Every message here is flat (no message-typed fields), so decoding cannot
//! recurse.
use anyhow::Result;
use prost::Message;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt};

pub const VERSION: u16 = 0;
pub const UDP_TUNNEL: u16 = 1;
pub const AUTHENTICATE: u16 = 2;
pub const PING: u16 = 3;
pub const REJECT: u16 = 4;
pub const SERVER_SYNC: u16 = 5;
pub const CHANNEL_STATE: u16 = 7;
pub const USER_STATE: u16 = 9;
pub const TEXT_MESSAGE: u16 = 11;
pub const PERMISSION_DENIED: u16 = 12;
pub const SERVER_CONFIG: u16 = 24;

/// Reject types (`Reject.RejectType`).
pub mod reject {
    pub const NONE: i32 = 0;
    pub const WRONG_VERSION: i32 = 1;
    pub const INVALID_USERNAME: i32 = 2;
    pub const WRONG_USER_PW: i32 = 3;
    pub const WRONG_SERVER_PW: i32 = 4;
    pub const USERNAME_IN_USE: i32 = 5;
    pub const SERVER_FULL: i32 = 6;
    pub const AUTHENTICATOR_FAIL: i32 = 8;
}

/// `PermissionDenied.DenyType.Text`: a denial explained by its reason text.
pub const DENY_TEXT: i32 = 0;
/// `PermissionDenied.DenyType.TextTooLong`: a text message over the server's length.
pub const DENY_TEXT_TOO_LONG: i32 = 4;

#[derive(Clone, PartialEq, Message)]
pub struct Version {
    #[prost(uint32, optional, tag = "1")]
    pub version_v1: Option<u32>,
    #[prost(string, optional, tag = "2")]
    pub release: Option<String>,
    #[prost(string, optional, tag = "3")]
    pub os: Option<String>,
    #[prost(string, optional, tag = "4")]
    pub os_version: Option<String>,
}

#[derive(Clone, PartialEq, Message)]
pub struct Authenticate {
    #[prost(string, optional, tag = "1")]
    pub username: Option<String>,
    #[prost(string, optional, tag = "2")]
    pub password: Option<String>,
    #[prost(string, repeated, tag = "3")]
    pub tokens: Vec<String>,
    #[prost(bool, optional, tag = "5")]
    pub opus: Option<bool>,
}

#[derive(Clone, PartialEq, Message)]
pub struct Ping {
    #[prost(uint64, optional, tag = "1")]
    pub timestamp: Option<u64>,
}

#[derive(Clone, PartialEq, Message)]
pub struct Reject {
    #[prost(int32, optional, tag = "1")]
    pub kind: Option<i32>,
    #[prost(string, optional, tag = "2")]
    pub reason: Option<String>,
}

#[derive(Clone, PartialEq, Message)]
pub struct ServerSync {
    #[prost(uint32, optional, tag = "1")]
    pub session: Option<u32>,
    #[prost(uint32, optional, tag = "2")]
    pub max_bandwidth: Option<u32>,
    #[prost(string, optional, tag = "3")]
    pub welcome_text: Option<String>,
    #[prost(uint64, optional, tag = "4")]
    pub permissions: Option<u64>,
}

#[derive(Clone, PartialEq, Message)]
pub struct ChannelState {
    #[prost(uint32, optional, tag = "1")]
    pub channel_id: Option<u32>,
    #[prost(uint32, optional, tag = "2")]
    pub parent: Option<u32>,
    #[prost(string, optional, tag = "3")]
    pub name: Option<String>,
    #[prost(string, optional, tag = "5")]
    pub description: Option<String>,
    #[prost(bool, optional, tag = "8")]
    pub temporary: Option<bool>,
    #[prost(int32, optional, tag = "9")]
    pub position: Option<i32>,
}

#[derive(Clone, PartialEq, Message)]
pub struct UserState {
    #[prost(uint32, optional, tag = "1")]
    pub session: Option<u32>,
    #[prost(uint32, optional, tag = "2")]
    pub actor: Option<u32>,
    #[prost(string, optional, tag = "3")]
    pub name: Option<String>,
    #[prost(uint32, optional, tag = "5")]
    pub channel_id: Option<u32>,
    #[prost(bool, optional, tag = "9")]
    pub self_mute: Option<bool>,
    #[prost(bool, optional, tag = "10")]
    pub self_deaf: Option<bool>,
}

#[derive(Clone, PartialEq, Message)]
pub struct TextMessage {
    #[prost(uint32, optional, tag = "1")]
    pub actor: Option<u32>,
    #[prost(uint32, repeated, packed = "false", tag = "2")]
    pub session: Vec<u32>,
    #[prost(uint32, repeated, packed = "false", tag = "3")]
    pub channel_id: Vec<u32>,
    #[prost(uint32, repeated, packed = "false", tag = "4")]
    pub tree_id: Vec<u32>,
    /// `required` in Mumble.proto: a decoder that checks required fields refuses a
    /// TextMessage without it, so it is always written.
    #[prost(string, required, tag = "5")]
    pub message: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct PermissionDenied {
    #[prost(uint32, optional, tag = "1")]
    pub permission: Option<u32>,
    #[prost(uint32, optional, tag = "2")]
    pub channel_id: Option<u32>,
    #[prost(uint32, optional, tag = "3")]
    pub session: Option<u32>,
    #[prost(string, optional, tag = "4")]
    pub reason: Option<String>,
    #[prost(int32, optional, tag = "5")]
    pub kind: Option<i32>,
}

#[derive(Clone, PartialEq, Message)]
pub struct ServerConfig {
    #[prost(uint32, optional, tag = "1")]
    pub max_bandwidth: Option<u32>,
    #[prost(string, optional, tag = "2")]
    pub welcome_text: Option<String>,
    #[prost(bool, optional, tag = "3")]
    pub allow_html: Option<bool>,
    #[prost(uint32, optional, tag = "4")]
    pub message_length: Option<u32>,
    #[prost(uint32, optional, tag = "5")]
    pub image_message_length: Option<u32>,
    #[prost(uint32, optional, tag = "6")]
    pub max_users: Option<u32>,
}

/// One frame: its type and payload, the payload not yet decoded.
pub struct Frame {
    pub kind: u16,
    pub payload: Vec<u8>,
}

/// What reading the next frame found.
pub enum Read {
    Frame(Frame),
    /// The peer closed cleanly between frames.
    End,
    /// The peer sent nothing for the idle deadline.
    Idle,
    /// The header declared a payload over the bound: nothing of it was read.
    TooLong(u32),
}

/// Encode one frame.
pub fn frame<M: Message>(kind: u16, message: &M) -> Vec<u8> {
    let payload = message.encode_to_vec();
    let mut out = Vec::with_capacity(6 + payload.len());
    out.extend_from_slice(&kind.to_be_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(&payload);
    out
}

/// Read the next frame. The declared length is checked against `max` before anything is
/// allocated for it; the idle deadline covers the wait for a header, and the payload must
/// follow within the same deadline.
pub async fn read_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    max: usize,
    idle: Duration,
) -> Result<Read> {
    let mut header = [0u8; 6];
    let first = tokio::time::timeout(idle, reader.read(&mut header[..1])).await;
    match first {
        Err(_) => return Ok(Read::Idle),
        Ok(Err(e)) => return Err(e.into()),
        Ok(Ok(0)) => return Ok(Read::End),
        Ok(Ok(_)) => {}
    }
    tokio::time::timeout(idle, reader.read_exact(&mut header[1..]))
        .await
        .map_err(|_| anyhow::anyhow!("stalled inside a frame header"))??;
    let kind = u16::from_be_bytes([header[0], header[1]]);
    let len = u32::from_be_bytes([header[2], header[3], header[4], header[5]]);
    if len as usize > max {
        return Ok(Read::TooLong(len));
    }
    let mut payload = vec![0u8; len as usize];
    tokio::time::timeout(idle, reader.read_exact(&mut payload))
        .await
        .map_err(|_| anyhow::anyhow!("stalled inside a frame payload"))??;
    Ok(Read::Frame(Frame { kind, payload }))
}

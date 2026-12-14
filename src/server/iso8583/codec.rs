//! ISO 8583:1987 with ASCII encoding, as `pyiso8583`'s `default_ascii` specification lays it
//! out: a four-digit ASCII MTI, a primary bitmap (16 hex characters, or 8 bytes with
//! `bitmap_encoding = binary`), a secondary bitmap when bit 1 is set, then each present data
//! element in ASCII — fixed-length, or prefixed by a two- (LLVAR) or three-digit (LLLVAR) ASCII
//! length. Binary elements (PIN block, MAC, ICC data) are carried as hex digits, so every
//! element is text. The message travels behind a length header (see [`LengthHeader`]).
//!
//! Shared by the server and the client. Every length the peer declares is checked against the
//! element's maximum and against what is left of the message before anything is sliced.
use anyhow::{bail, ensure, Context, Result};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt};

/// The one data-element table implemented, named so a deployment says which it speaks.
pub const SPEC: &str = "iso8583-1987-ascii";
/// The largest message, length header excluded, unless `max_message_bytes` says otherwise.
pub const DEFAULT_MAX_MESSAGE_BYTES: usize = 8192;
/// The smallest `max_message_bytes`: an MTI, a bitmap and a few elements.
pub const MIN_MAX_MESSAGE_BYTES: usize = 64;
/// Deadline for each write, and for the rest of a message once its header arrived.
pub const IO_TIMEOUT: Duration = Duration::from_secs(30);

/// How the length of each message is announced on the stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LengthHeader {
    /// Two bytes, big-endian, counting the message without the header (the common TCP form).
    TwoByteBinary,
    /// Four ASCII digits, counting the message without the header.
    FourByteAscii,
}

impl LengthHeader {
    pub fn parse(name: &str) -> Result<Self> {
        match name {
            "2-byte-binary" => Ok(Self::TwoByteBinary),
            "4-byte-ascii" => Ok(Self::FourByteAscii),
            other => bail!("length_header must be 2-byte-binary or 4-byte-ascii, not {other}"),
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Self::TwoByteBinary => "2-byte-binary",
            Self::FourByteAscii => "4-byte-ascii",
        }
    }
    /// The largest length the header can express.
    pub fn limit(self) -> usize {
        match self {
            Self::TwoByteBinary => 65535,
            Self::FourByteAscii => 9999,
        }
    }
    fn width(self) -> usize {
        match self {
            Self::TwoByteBinary => 2,
            Self::FourByteAscii => 4,
        }
    }
}

/// How bitmaps are written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BitmapEncoding {
    /// 16 upper-case hex characters per bitmap (`default_ascii`).
    Hex,
    /// 8 bytes per bitmap.
    Binary,
}

impl BitmapEncoding {
    pub fn parse(name: &str) -> Result<Self> {
        match name {
            "hex" => Ok(Self::Hex),
            "binary" => Ok(Self::Binary),
            other => bail!("bitmap_encoding must be hex or binary, not {other}"),
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Self::Hex => "hex",
            Self::Binary => "binary",
        }
    }
}

/// What characters an element may hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    /// Digits.
    N,
    /// `C` or `D`, then digits: a signed amount.
    Xn,
    /// Hex digits: binary data written as text.
    B,
    /// Track data: digits, `=` and `D`.
    Z,
    /// Printable ASCII.
    Ans,
}

impl Class {
    pub fn name(self) -> &'static str {
        match self {
            Self::N => "n",
            Self::Xn => "x+n",
            Self::B => "b (hex)",
            Self::Z => "z",
            Self::Ans => "ans",
        }
    }
    fn admits(self, value: &str) -> bool {
        match self {
            Self::N => value.bytes().all(|b| b.is_ascii_digit()),
            Self::Xn => {
                let mut bytes = value.bytes();
                matches!(bytes.next(), Some(b'C' | b'D')) && bytes.all(|b| b.is_ascii_digit())
            }
            Self::B => value.bytes().all(|b| b.is_ascii_hexdigit()),
            Self::Z => value
                .bytes()
                .all(|b| b.is_ascii_digit() || b == b'=' || b == b'D'),
            Self::Ans => value.bytes().all(|b| (0x20..=0x7e).contains(&b)),
        }
    }
}

/// One data element: its length prefix (0 fixed, 2 LLVAR, 3 LLLVAR), maximum and class.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Field {
    pub prefix: usize,
    pub max: usize,
    pub class: Class,
}

/// The element table for fields 2 to 128, as `default_ascii` sizes them. Field 1 is the
/// secondary bitmap and field 65 (a tertiary bitmap in ISO 8583:1987) is refused.
pub fn field(number: usize) -> Option<Field> {
    use Class::*;
    let (prefix, max, class) = match number {
        2 => (2, 19, N),
        3 => (0, 6, N),
        4..=6 => (0, 12, N),
        7 => (0, 10, N),
        8..=10 => (0, 8, N),
        11 | 12 => (0, 6, N),
        13..=18 => (0, 4, N),
        19..=24 => (0, 3, N),
        25 | 26 => (0, 2, N),
        27 => (0, 1, N),
        28..=31 => (0, 9, Xn),
        32 | 33 => (2, 11, N),
        34 => (2, 28, Ans),
        35 => (2, 37, Z),
        36 => (3, 104, Z),
        37 => (0, 12, Ans),
        38 => (0, 6, Ans),
        39 => (0, 2, Ans),
        40 => (0, 3, Ans),
        41 => (0, 8, Ans),
        42 => (0, 15, Ans),
        43 => (0, 40, Ans),
        44 => (2, 25, Ans),
        45 => (2, 76, Ans),
        46..=48 => (3, 999, Ans),
        49..=51 => (0, 3, Ans),
        52 => (0, 16, B),
        53 => (0, 16, N),
        54 => (3, 240, Ans),
        55 => (3, 510, B),
        56..=63 => (3, 999, Ans),
        64 => (0, 16, B),
        66 => (0, 1, N),
        67 => (0, 2, N),
        68 | 69 | 70 => (0, 3, N),
        71 | 72 => (0, 4, N),
        73 => (0, 6, N),
        74..=81 => (0, 10, N),
        82..=85 => (0, 12, N),
        86..=89 => (0, 16, N),
        90 => (0, 42, N),
        91 => (0, 1, Ans),
        92 => (0, 2, Ans),
        93 => (0, 5, Ans),
        94 => (0, 7, Ans),
        95 => (0, 42, Ans),
        96 => (0, 16, B),
        97 => (0, 17, Xn),
        98 => (0, 25, Ans),
        99 | 100 => (2, 11, N),
        101 => (2, 17, Ans),
        102 | 103 => (2, 28, Ans),
        104 => (3, 100, Ans),
        105..=127 => (3, 999, Ans),
        128 => (0, 16, B),
        _ => return None,
    };
    Some(Field { prefix, max, class })
}

/// Elements whose content is a credential or cardholder secret: the PAN, the expiry date,
/// the extended PAN, track 1, 2 and 3 data and the PIN block. Never shown in full.
pub const SENSITIVE: [usize; 7] = [2, 14, 34, 35, 36, 45, 52];

/// One message: its MTI and its elements by number.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Message {
    pub mti: String,
    pub fields: BTreeMap<usize, String>,
}

/// A message that could not be decoded. `mti` is set when its first four bytes were one, so a
/// receiver can still answer it with a format error.
#[derive(Debug)]
pub struct DecodeError {
    pub mti: Option<String>,
    pub reason: String,
}

impl std::fmt::Display for DecodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.reason)
    }
}

/// Whether `mti` is four digits with a version the 1987 table fits (0).
pub fn valid_mti(mti: &str) -> bool {
    mti.len() == 4 && mti.bytes().all(|b| b.is_ascii_digit())
}

/// The response MTI to a request or advice (function digit 0 or 2): that digit plus one.
pub fn response_mti(mti: &str) -> Option<String> {
    if !valid_mti(mti) {
        return None;
    }
    let function = mti.as_bytes()[2] - b'0';
    matches!(function, 0 | 2).then(|| format!("{}{}{}", &mti[..2], function + 1, &mti[3..]))
}

/// Check one element's value against the table.
pub fn check(number: usize, value: &str) -> Result<()> {
    let spec = field(number).with_context(|| format!("field {number} is not a data element"))?;
    if spec.prefix == 0 {
        ensure!(
            value.len() == spec.max,
            "field {number} is exactly {} characters, not {}",
            spec.max,
            value.len()
        );
    } else {
        ensure!(
            value.len() <= spec.max,
            "field {number} is at most {} characters, not {}",
            spec.max,
            value.len()
        );
    }
    ensure!(
        spec.class.admits(value),
        "field {number} must be {}",
        spec.class.name()
    );
    Ok(())
}

fn bitmap_bytes(bits: &[bool; 129], from: usize) -> [u8; 8] {
    let mut out = [0u8; 8];
    for i in 0..64 {
        if bits[from + i] {
            out[i / 8] |= 0x80 >> (i % 8);
        }
    }
    out
}

/// Encode a message (without its length header).
pub fn encode(message: &Message, bitmap: BitmapEncoding) -> Result<Vec<u8>> {
    ensure!(valid_mti(&message.mti), "the MTI must be four digits");
    let mut bits = [false; 129];
    for (number, value) in &message.fields {
        ensure!(
            *number != 1 && *number != 65,
            "field {number} is a bitmap, written by the codec"
        );
        check(*number, value)?;
        bits[*number] = true;
    }
    let secondary = (66..=128).any(|n| bits[n]);
    bits[1] = secondary;
    let mut out = message.mti.as_bytes().to_vec();
    let put_bitmap = |out: &mut Vec<u8>, from: usize| {
        let bytes = bitmap_bytes(&bits, from);
        match bitmap {
            BitmapEncoding::Hex => out.extend_from_slice(hex::encode_upper(bytes).as_bytes()),
            BitmapEncoding::Binary => out.extend_from_slice(&bytes),
        }
    };
    put_bitmap(&mut out, 1);
    if secondary {
        put_bitmap(&mut out, 65);
    }
    for (number, value) in &message.fields {
        let spec = field(*number).context("unknown field")?;
        if spec.prefix > 0 {
            out.extend_from_slice(
                format!("{:0width$}", value.len(), width = spec.prefix).as_bytes(),
            );
        }
        out.extend_from_slice(value.as_bytes());
    }
    Ok(out)
}

fn read_bitmap(
    body: &[u8],
    at: &mut usize,
    bitmap: BitmapEncoding,
) -> std::result::Result<[u8; 8], &'static str> {
    let width = match bitmap {
        BitmapEncoding::Hex => 16,
        BitmapEncoding::Binary => 8,
    };
    let raw = body
        .get(*at..*at + width)
        .ok_or("the message ends inside a bitmap")?;
    *at += width;
    let bytes = match bitmap {
        BitmapEncoding::Hex => hex::decode(raw).map_err(|_| "a bitmap is not 16 hex digits")?,
        BitmapEncoding::Binary => raw.to_vec(),
    };
    bytes.try_into().map_err(|_| "a bitmap is not 8 bytes")
}

fn set_bits(bits: &mut [bool; 129], bytes: &[u8; 8], from: usize) {
    for i in 0..64 {
        bits[from + i] = bytes[i / 8] & (0x80 >> (i % 8)) != 0;
    }
}

/// Decode a message (without its length header).
pub fn decode(body: &[u8], bitmap: BitmapEncoding) -> std::result::Result<Message, DecodeError> {
    let mti = body
        .get(..4)
        .and_then(|m| std::str::from_utf8(m).ok())
        .filter(|m| valid_mti(m))
        .map(str::to_string);
    let fail = |reason: String| DecodeError {
        mti: mti.clone(),
        reason,
    };
    let Some(mti_text) = mti.clone() else {
        return Err(fail(
            "the message does not start with a four-digit MTI".into(),
        ));
    };
    let mut at = 4;
    let mut bits = [false; 129];
    let first = read_bitmap(body, &mut at, bitmap).map_err(|e| fail(e.into()))?;
    set_bits(&mut bits, &first, 1);
    if bits[1] {
        let second = read_bitmap(body, &mut at, bitmap).map_err(|e| fail(e.into()))?;
        set_bits(&mut bits, &second, 65);
    }
    if bits[65] {
        return Err(fail("field 65 (a tertiary bitmap) is not supported".into()));
    }
    let mut fields = BTreeMap::new();
    for number in 2..=128 {
        if !bits[number] || number == 65 {
            continue;
        }
        let spec = field(number).ok_or_else(|| fail(format!("field {number} is unknown")))?;
        let length = if spec.prefix == 0 {
            spec.max
        } else {
            let digits = body
                .get(at..at + spec.prefix)
                .ok_or_else(|| fail(format!("the message ends inside field {number}'s length")))?;
            at += spec.prefix;
            let declared = std::str::from_utf8(digits)
                .ok()
                .filter(|d| d.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|d| d.parse::<usize>().ok())
                .ok_or_else(|| fail(format!("field {number}'s length is not digits")))?;
            // The declared length is bounded before it is used to slice anything.
            if declared > spec.max {
                return Err(fail(format!(
                    "field {number} declares {declared} characters, over its maximum {}",
                    spec.max
                )));
            }
            declared
        };
        let raw = body
            .get(at..at + length)
            .ok_or_else(|| fail(format!("the message ends inside field {number}")))?;
        at += length;
        let value = std::str::from_utf8(raw)
            .map_err(|_| fail(format!("field {number} is not ASCII")))?
            .to_string();
        check(number, &value).map_err(|e| fail(e.to_string()))?;
        fields.insert(number, value);
    }
    if at != body.len() {
        return Err(fail(format!(
            "{} bytes follow the last field",
            body.len() - at
        )));
    }
    Ok(Message {
        mti: mti_text,
        fields,
    })
}

/// Prefix an encoded message with its length header.
pub fn frame(body: &[u8], header: LengthHeader) -> Result<Vec<u8>> {
    ensure!(
        body.len() <= header.limit(),
        "a message of {} bytes does not fit a {} header",
        body.len(),
        header.name()
    );
    let mut out = match header {
        LengthHeader::TwoByteBinary => (body.len() as u16).to_be_bytes().to_vec(),
        LengthHeader::FourByteAscii => format!("{:04}", body.len()).into_bytes(),
    };
    out.extend_from_slice(body);
    Ok(out)
}

/// What reading one framed message found.
#[derive(Debug)]
pub enum Frame {
    /// A message body.
    Message(Vec<u8>),
    /// The peer closed the stream between messages.
    End,
    /// The header announced more than `max` bytes; nothing of the body was read.
    TooLong(usize),
}

/// Read one framed message. `idle` bounds the wait for its header, [`IO_TIMEOUT`] the rest.
pub async fn read_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    header: LengthHeader,
    max: usize,
    idle: Duration,
) -> Result<Frame> {
    let mut head = [0u8; 4];
    let width = header.width();
    let first = tokio::time::timeout(idle, reader.read(&mut head[..width]))
        .await
        .context("idle deadline")??;
    if first == 0 {
        return Ok(Frame::End);
    }
    if first < width {
        tokio::time::timeout(IO_TIMEOUT, reader.read_exact(&mut head[first..width]))
            .await
            .context("the length header did not arrive")??;
    }
    let declared = match header {
        LengthHeader::TwoByteBinary => u16::from_be_bytes([head[0], head[1]]) as usize,
        LengthHeader::FourByteAscii => {
            let text = std::str::from_utf8(&head[..4])
                .ok()
                .filter(|t| t.bytes().all(|b| b.is_ascii_digit()))
                .context("the length header is not four digits")?;
            text.parse::<usize>()?
        }
    };
    if declared > max {
        return Ok(Frame::TooLong(declared));
    }
    let mut body = vec![0u8; declared];
    tokio::time::timeout(IO_TIMEOUT, reader.read_exact(&mut body))
        .await
        .context("the message did not arrive in full")??;
    Ok(Frame::Message(body))
}

/// A sensitive element as it may be shown: the PAN as its first six and last four digits,
/// anything else as its length only.
pub fn masked(number: usize, value: &str) -> String {
    if number == 2 && value.len() >= 13 {
        format!(
            "{}{}{}",
            &value[..6],
            "*".repeat(value.len() - 10),
            &value[value.len() - 4..]
        )
    } else {
        format!("[{} characters withheld]", value.len())
    }
}

/// A message's elements as event data: numbers as keys, sensitive elements masked, and the
/// PAN's issuer prefix and last four digits beside them.
pub fn public_fields(message: &Message) -> Map<String, Value> {
    let mut fields = Map::new();
    for (number, value) in &message.fields {
        let shown = if SENSITIVE.contains(number) {
            masked(*number, value)
        } else {
            value.clone()
        };
        fields.insert(number.to_string(), json!(shown));
    }
    fields
}

/// The event data of a message: its MTI, its public fields, and PAN facts when it has one.
pub fn event_data(message: &Message) -> Value {
    let mut data = json!({
        "mti": message.mti,
        "fields": public_fields(message),
    });
    if let Some(pan) = message.fields.get(&2).filter(|p| p.len() >= 13) {
        data["pan_bin"] = json!(&pan[..6]);
        data["pan_last4"] = json!(&pan[pan.len() - 4..]);
    }
    if let Some(stan) = message.fields.get(&11) {
        data["stan"] = json!(stan);
    }
    data
}

/// Elements from an action's `fields` object: numeric keys, string values, each checked.
pub fn fields_from_action(value: &Value, refused: &[usize]) -> Result<BTreeMap<usize, String>> {
    let object = match value {
        Value::Null => return Ok(BTreeMap::new()),
        Value::Object(map) => map,
        _ => bail!("fields must be an object of field number to string value"),
    };
    let mut out = BTreeMap::new();
    for (key, value) in object {
        let number: usize = key
            .parse()
            .ok()
            .with_context(|| format!("field key {key} is not a number"))?;
        ensure!(
            number != 1 && number != 65,
            "field {number} is a bitmap, written by the codec"
        );
        ensure!(
            !refused.contains(&number),
            "field {number} may not be set here"
        );
        let value = match value {
            Value::String(s) => s.clone(),
            Value::Number(n) => n.to_string(),
            _ => bail!("field {number} must be a string"),
        };
        check(number, &value)?;
        out.insert(number, value);
    }
    Ok(out)
}

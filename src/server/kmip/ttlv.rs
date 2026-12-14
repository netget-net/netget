//! KMIP's Tag-Type-Length-Value encoding (KMIP 1.0–2.1 §9.1): a 3-byte tag, a 1-byte type, a
//! 4-byte big-endian length, then the value padded to a multiple of eight bytes. A Structure's
//! value is a sequence of items, so the encoding nests, and both the server and the client
//! decode what a peer sent through [`decode`].
//!
//! Two bounds, both checked before anything else is done with a number the peer chose:
//!
//! - **Size.** A message's declared length is refused above [`MAX_MESSAGE_BYTES`] by
//!   [`message_length`] before a byte of the body is read, and every item's declared length is
//!   compared with what is left of its parent before the padding is added to it.
//! - **Depth.** A Structure nested deeper than [`MAX_DEPTH`] is refused. Each level costs the
//!   peer eight bytes, so without the bound one 256 KiB message would be 32 000 frames of
//!   recursion: a `SIGSEGV`, not a panic, and the whole process with it. Real KMIP messages
//!   are at most seven deep (message, batch item, payload, attributes, attribute, value, name).
use std::fmt;

/// The deepest Structure nesting accepted; the message itself is depth 1.
pub const MAX_DEPTH: usize = 16;
/// The largest declared length of a whole message (the value of its outer Structure).
pub const MAX_MESSAGE_BYTES: usize = 256 * 1024;
/// Tag, type and length.
pub const HEADER_BYTES: usize = 8;

pub mod kind {
    pub const STRUCTURE: u8 = 0x01;
    pub const INTEGER: u8 = 0x02;
    pub const LONG_INTEGER: u8 = 0x03;
    pub const BIG_INTEGER: u8 = 0x04;
    pub const ENUMERATION: u8 = 0x05;
    pub const BOOLEAN: u8 = 0x06;
    pub const TEXT_STRING: u8 = 0x07;
    pub const BYTE_STRING: u8 = 0x08;
    pub const DATE_TIME: u8 = 0x09;
    pub const INTERVAL: u8 = 0x0A;
    pub const DATE_TIME_EXTENDED: u8 = 0x0B;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    Structure(Vec<Item>),
    Integer(i32),
    LongInteger(i64),
    BigInteger(Vec<u8>),
    Enumeration(u32),
    Boolean(bool),
    Text(String),
    Bytes(Vec<u8>),
    DateTime(i64),
    Interval(u32),
    DateTimeExtended(i64),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Item {
    pub tag: u32,
    pub value: Value,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TtlvError {
    /// Fewer bytes than an item header or its declared length needs.
    Truncated,
    /// A message declared longer than [`MAX_MESSAGE_BYTES`].
    TooLarge(u64),
    /// Structures nested deeper than [`MAX_DEPTH`].
    TooDeep,
    /// A tag outside KMIP's (0x42xxxx) and extension (0x54xxxx) ranges.
    BadTag(u32),
    BadType(u8),
    /// A length a fixed-size type cannot have.
    BadLength {
        tag: u32,
        kind: u8,
        length: u32,
    },
    BadText(u32),
    BadBoolean(u32),
    /// A message whose outer item is not a Structure, or bytes after it.
    NotAMessage,
}

impl fmt::Display for TtlvError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => write!(f, "truncated TTLV"),
            Self::TooLarge(n) => write!(
                f,
                "a message of {n} bytes is over the {MAX_MESSAGE_BYTES}-byte limit"
            ),
            Self::TooDeep => write!(f, "structures nested deeper than {MAX_DEPTH}"),
            Self::BadTag(t) => write!(f, "tag 0x{t:06x} is not a KMIP tag"),
            Self::BadType(t) => write!(f, "item type 0x{t:02x} is not a KMIP type"),
            Self::BadLength { tag, kind, length } => write!(
                f,
                "tag 0x{tag:06x}: type 0x{kind:02x} cannot be {length} bytes long"
            ),
            Self::BadText(t) => write!(f, "tag 0x{t:06x}: a Text String that is not UTF-8"),
            Self::BadBoolean(t) => write!(f, "tag 0x{t:06x}: a Boolean that is not 0 or 1"),
            Self::NotAMessage => write!(f, "not one TTLV Structure"),
        }
    }
}

impl std::error::Error for TtlvError {}

impl Item {
    pub fn new(tag: u32, value: Value) -> Self {
        Self { tag, value }
    }
    pub fn structure(tag: u32, items: Vec<Item>) -> Self {
        Self::new(tag, Value::Structure(items))
    }
    pub fn text(tag: u32, text: impl Into<String>) -> Self {
        Self::new(tag, Value::Text(text.into()))
    }
    pub fn enumeration(tag: u32, v: u32) -> Self {
        Self::new(tag, Value::Enumeration(v))
    }
    pub fn integer(tag: u32, v: i32) -> Self {
        Self::new(tag, Value::Integer(v))
    }
    pub fn bytes(tag: u32, v: Vec<u8>) -> Self {
        Self::new(tag, Value::Bytes(v))
    }

    /// The items of a Structure; nothing for any other type.
    pub fn items(&self) -> &[Item] {
        match &self.value {
            Value::Structure(items) => items,
            _ => &[],
        }
    }
    pub fn child(&self, tag: u32) -> Option<&Item> {
        self.items().iter().find(|i| i.tag == tag)
    }
    pub fn children(&self, tag: u32) -> impl Iterator<Item = &Item> {
        self.items().iter().filter(move |i| i.tag == tag)
    }
    pub fn as_text(&self) -> Option<&str> {
        match &self.value {
            Value::Text(s) => Some(s),
            _ => None,
        }
    }
    pub fn as_enum(&self) -> Option<u32> {
        match self.value {
            Value::Enumeration(v) => Some(v),
            _ => None,
        }
    }
    pub fn as_int(&self) -> Option<i32> {
        match self.value {
            Value::Integer(v) => Some(v),
            _ => None,
        }
    }
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match &self.value {
            Value::Bytes(v) => Some(v),
            _ => None,
        }
    }
}

fn kind_of(value: &Value) -> u8 {
    match value {
        Value::Structure(_) => kind::STRUCTURE,
        Value::Integer(_) => kind::INTEGER,
        Value::LongInteger(_) => kind::LONG_INTEGER,
        Value::BigInteger(_) => kind::BIG_INTEGER,
        Value::Enumeration(_) => kind::ENUMERATION,
        Value::Boolean(_) => kind::BOOLEAN,
        Value::Text(_) => kind::TEXT_STRING,
        Value::Bytes(_) => kind::BYTE_STRING,
        Value::DateTime(_) => kind::DATE_TIME,
        Value::Interval(_) => kind::INTERVAL,
        Value::DateTimeExtended(_) => kind::DATE_TIME_EXTENDED,
    }
}

/// The encoding of one item.
pub fn encode(item: &Item) -> Vec<u8> {
    let mut out = Vec::new();
    encode_into(item, &mut out);
    out
}

fn encode_into(item: &Item, out: &mut Vec<u8>) {
    out.extend_from_slice(&item.tag.to_be_bytes()[1..]);
    out.push(kind_of(&item.value));
    let length_at = out.len();
    out.extend_from_slice(&[0; 4]);
    let start = out.len();
    match &item.value {
        Value::Structure(items) => items.iter().for_each(|i| encode_into(i, out)),
        Value::Integer(v) => out.extend_from_slice(&v.to_be_bytes()),
        Value::LongInteger(v) | Value::DateTime(v) | Value::DateTimeExtended(v) => {
            out.extend_from_slice(&v.to_be_bytes())
        }
        Value::BigInteger(v) | Value::Bytes(v) => out.extend_from_slice(v),
        Value::Enumeration(v) | Value::Interval(v) => out.extend_from_slice(&v.to_be_bytes()),
        Value::Boolean(v) => out.extend_from_slice(&u64::from(*v).to_be_bytes()),
        Value::Text(v) => out.extend_from_slice(v.as_bytes()),
    }
    let length = (out.len() - start) as u32;
    out[length_at..length_at + 4].copy_from_slice(&length.to_be_bytes());
    out.resize(start + padded(length as usize), 0);
}

fn padded(length: usize) -> usize {
    length + (8 - length % 8) % 8
}

/// The declared length of the message whose first eight bytes these are, refused above
/// [`MAX_MESSAGE_BYTES`] before anything is read or allocated for it.
pub fn message_length(header: &[u8; HEADER_BYTES]) -> Result<usize, TtlvError> {
    let tag = u32::from_be_bytes([0, header[0], header[1], header[2]]);
    check_tag(tag)?;
    if header[3] != kind::STRUCTURE {
        return Err(TtlvError::NotAMessage);
    }
    let length = u32::from_be_bytes([header[4], header[5], header[6], header[7]]);
    if u64::from(length) > MAX_MESSAGE_BYTES as u64 {
        return Err(TtlvError::TooLarge(u64::from(length)));
    }
    if length % 8 != 0 {
        return Err(TtlvError::BadLength {
            tag,
            kind: kind::STRUCTURE,
            length,
        });
    }
    Ok(length as usize)
}

fn check_tag(tag: u32) -> Result<(), TtlvError> {
    match tag >> 16 {
        0x42 | 0x54 => Ok(()),
        _ => Err(TtlvError::BadTag(tag)),
    }
}

/// Decode one whole message: a single Structure, every byte accounted for.
pub fn decode(bytes: &[u8]) -> Result<Item, TtlvError> {
    if bytes.len() < HEADER_BYTES {
        return Err(TtlvError::Truncated);
    }
    let header: [u8; HEADER_BYTES] = bytes[..HEADER_BYTES]
        .try_into()
        .map_err(|_| TtlvError::Truncated)?;
    message_length(&header)?;
    let (item, used) = decode_item(bytes, 1)?;
    if used != bytes.len() {
        return Err(TtlvError::NotAMessage);
    }
    Ok(item)
}

/// One item at the start of `bytes`, at nesting `depth`; (item, bytes used with padding).
fn decode_item(bytes: &[u8], depth: usize) -> Result<(Item, usize), TtlvError> {
    if depth > MAX_DEPTH {
        return Err(TtlvError::TooDeep);
    }
    if bytes.len() < HEADER_BYTES {
        return Err(TtlvError::Truncated);
    }
    let tag = u32::from_be_bytes([0, bytes[0], bytes[1], bytes[2]]);
    check_tag(tag)?;
    let kind = bytes[3];
    let length = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    let rest = &bytes[HEADER_BYTES..];
    // The declared length against what is there, before it is used in any arithmetic.
    if u64::from(length) > rest.len() as u64 {
        return Err(TtlvError::Truncated);
    }
    let length_usize = length as usize;
    let used = padded(length_usize);
    if used > rest.len() {
        return Err(TtlvError::Truncated);
    }
    let raw = &rest[..length_usize];
    let bad = || TtlvError::BadLength { tag, kind, length };
    let fixed = |n: usize| {
        if length_usize == n {
            Ok(())
        } else {
            Err(bad())
        }
    };
    let value = match kind {
        kind::STRUCTURE => {
            let mut items = Vec::new();
            let mut at = 0;
            while at < raw.len() {
                let (item, n) = decode_item(&raw[at..], depth + 1)?;
                items.push(item);
                at += n;
            }
            if at != raw.len() {
                return Err(bad());
            }
            Value::Structure(items)
        }
        kind::INTEGER => {
            fixed(4)?;
            Value::Integer(i32::from_be_bytes(raw.try_into().map_err(|_| bad())?))
        }
        kind::LONG_INTEGER | kind::DATE_TIME | kind::DATE_TIME_EXTENDED => {
            fixed(8)?;
            let v = i64::from_be_bytes(raw.try_into().map_err(|_| bad())?);
            match kind {
                kind::LONG_INTEGER => Value::LongInteger(v),
                kind::DATE_TIME => Value::DateTime(v),
                _ => Value::DateTimeExtended(v),
            }
        }
        kind::BIG_INTEGER => {
            if length_usize == 0 || length_usize % 8 != 0 {
                return Err(bad());
            }
            Value::BigInteger(raw.to_vec())
        }
        kind::ENUMERATION | kind::INTERVAL => {
            fixed(4)?;
            let v = u32::from_be_bytes(raw.try_into().map_err(|_| bad())?);
            if kind == kind::ENUMERATION {
                Value::Enumeration(v)
            } else {
                Value::Interval(v)
            }
        }
        kind::BOOLEAN => {
            fixed(8)?;
            match u64::from_be_bytes(raw.try_into().map_err(|_| bad())?) {
                0 => Value::Boolean(false),
                1 => Value::Boolean(true),
                _ => return Err(TtlvError::BadBoolean(tag)),
            }
        }
        kind::TEXT_STRING => Value::Text(
            std::str::from_utf8(raw)
                .map_err(|_| TtlvError::BadText(tag))?
                .to_owned(),
        ),
        kind::BYTE_STRING => Value::Bytes(raw.to_vec()),
        other => return Err(TtlvError::BadType(other)),
    };
    Ok((Item { tag, value }, HEADER_BYTES + used))
}

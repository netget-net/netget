//! GDB Remote Serial Protocol framing, shared by the server and the client: `$payload#cc`
//! with a modulo-256 checksum, `+`/`-` acknowledgements, the 0x03 interrupt byte, the `}`
//! escape for binary payloads and (for what a stub sends) run-length encoding.
use anyhow::{bail, ensure, Context, Result};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt};

/// Largest packet payload accepted from a peer, advertised as `PacketSize` in hex.
pub const PACKET_SIZE: usize = 0x4000;
/// Bytes one `m` request may read: the hex reply has to fit one packet.
pub const MAX_MEMORY_READ: usize = PACKET_SIZE / 2;
/// Largest payload a run-length encoded packet may expand to (client side).
pub const MAX_EXPANDED: usize = 16 * PACKET_SIZE;
/// Write and reply deadline.
pub const IO_TIMEOUT: Duration = Duration::from_secs(30);

/// One thing a peer can put on the wire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    /// A packet whose checksum matched, with escapes (and, when asked, runs) expanded.
    Packet(Vec<u8>),
    /// A packet whose checksum did not match: the receiver answers `-` in ack mode.
    Corrupt,
    /// `%name:data#cc`, a notification; never acknowledged.
    Notification(Vec<u8>),
    Ack,
    Nak,
    /// The 0x03 byte gdb sends for Ctrl-C.
    Interrupt,
}

/// `$payload#cc`, with `#`, `$`, `}` and `*` in the payload escaped as `}` and the byte
/// XOR 0x20.
pub fn encode(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 4);
    out.push(b'$');
    for &b in payload {
        if matches!(b, b'#' | b'$' | b'}' | b'*') {
            out.push(b'}');
            out.push(b ^ 0x20);
        } else {
            out.push(b);
        }
    }
    let sum = out[1..].iter().fold(0u8, |a, b| a.wrapping_add(*b));
    out.push(b'#');
    out.extend_from_slice(format!("{sum:02x}").as_bytes());
    out
}

/// Expand `}` escapes and, when `runs` is set, run-length encoding (`X*n` repeats `X`
/// `n - 29` more times). Bounded by `max` output bytes.
pub fn expand(raw: &[u8], runs: bool, max: usize) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        match raw[i] {
            b'}' => {
                let next = *raw.get(i + 1).context("escape at the end of a packet")?;
                out.push(next ^ 0x20);
                i += 2;
            }
            b'*' if runs => {
                let count = *raw.get(i + 1).context("run length missing")?;
                ensure!((32..=126).contains(&count), "run length out of range");
                let last = *out.last().context("run with nothing to repeat")?;
                let repeat = usize::from(count - 29);
                ensure!(out.len() + repeat <= max, "packet expands past {max} bytes");
                out.resize(out.len() + repeat, last);
                i += 2;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
        ensure!(out.len() <= max, "packet expands past {max} bytes");
    }
    Ok(out)
}

/// Reads frames from a stream, keeping what it has read but not yet returned.
pub struct Framer<R> {
    reader: R,
    buf: Vec<u8>,
    /// Expand run-length encoding: what a stub may send and gdb never does.
    runs: bool,
    /// Payload bound, before expansion.
    max: usize,
    /// Check each packet's checksum. Apple's debugserver writes every checksum as `00`
    /// once acknowledgements are off, so a client stops checking then.
    verify: bool,
}

impl<R: AsyncRead + Unpin> Framer<R> {
    pub fn new(reader: R, runs: bool, max: usize) -> Self {
        Self {
            reader,
            buf: Vec::new(),
            runs,
            max,
            verify: true,
        }
    }

    /// Stop (or resume) checking checksums.
    pub fn set_verify(&mut self, verify: bool) {
        self.verify = verify;
    }

    /// A frame wholly in the buffer, if there is one.
    fn take(&mut self) -> Result<Option<Frame>> {
        let Some(&first) = self.buf.first() else {
            return Ok(None);
        };
        let simple = match first {
            b'+' => Some(Frame::Ack),
            b'-' => Some(Frame::Nak),
            0x03 => Some(Frame::Interrupt),
            b'$' | b'%' => None,
            other => bail!("byte 0x{other:02x} outside a packet"),
        };
        if let Some(frame) = simple {
            self.buf.remove(0);
            return Ok(Some(frame));
        }
        // The payload may not contain an unescaped '#', so the first one ends it.
        let window = &self.buf[1..self.buf.len().min(self.max + 2)];
        let Some(hash) = window.iter().position(|b| *b == b'#') else {
            ensure!(
                self.buf.len() <= self.max + 1,
                "packet exceeds {} bytes",
                self.max
            );
            return Ok(None);
        };
        let end = 1 + hash;
        if self.buf.len() < end + 3 {
            return Ok(None);
        }
        let raw: Vec<u8> = self.buf[1..end].to_vec();
        let digits = [self.buf[end + 1], self.buf[end + 2]];
        self.buf.drain(..end + 3);
        let want = std::str::from_utf8(&digits)
            .ok()
            .and_then(|d| u8::from_str_radix(d, 16).ok());
        let sum = raw.iter().fold(0u8, |a, b| a.wrapping_add(*b));
        if self.verify && want != Some(sum) {
            return Ok(Some(Frame::Corrupt));
        }
        let limit = if self.runs { MAX_EXPANDED } else { self.max };
        let payload = expand(&raw, self.runs, limit)?;
        Ok(Some(if first == b'%' {
            Frame::Notification(payload)
        } else {
            Frame::Packet(payload)
        }))
    }

    /// The next frame, or `None` at a clean end of stream between frames.
    pub async fn next(&mut self, deadline: Duration) -> Result<Option<Frame>> {
        loop {
            if let Some(frame) = self.take()? {
                return Ok(Some(frame));
            }
            let mut chunk = [0u8; 4096];
            let n = tokio::time::timeout(deadline, self.reader.read(&mut chunk))
                .await
                .context("GDB remote read deadline")??;
            if n == 0 {
                ensure!(self.buf.is_empty(), "stream ended inside a packet");
                return Ok(None);
            }
            self.buf.extend_from_slice(&chunk[..n]);
        }
    }
}

/// An unsigned hex number as the protocol writes addresses, lengths and thread ids.
pub fn hex_u64(text: &str) -> Result<u64> {
    ensure!(
        !text.is_empty() && text.len() <= 16,
        "hex number of {} digits",
        text.len()
    );
    u64::from_str_radix(text, 16).context("not a hex number")
}

/// Hex digits to bytes, bounded by what one packet can carry.
pub fn unhex(text: &[u8]) -> Result<Vec<u8>> {
    ensure!(text.len() % 2 == 0, "odd number of hex digits");
    hex::decode(text).context("not hex")
}

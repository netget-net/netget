//! What a telnet peer sends, as this server reads it: IAC sequences removed, NVT `CR NUL`
//! folded to `CR`, and the data cut into lines no longer than [`MAX_LINE_BYTES`].
//!
//! Synchronous and free of I/O so that `fuzz/fuzz_targets/telnet_lines.rs` drives exactly the
//! code the connection task runs; `TelnetLineReader` in `mod.rs` only adds the socket.
//!
//! **The line bound is a property of the line, not of how the bytes arrived.** The reader used
//! to refuse only when *no* newline was buffered and more than [`MAX_LINE_BYTES`] were, so a
//! line of up to a read chunk past the bound was accepted whenever its newline came in the same
//! read as its 8193rd byte, and refused when it did not. [`LineDecoder::next`] measures the
//! line itself: its content, without the `\n` and one `\r` before it, is at most the bound or
//! it is refused, wherever the reads split it.

use super::MAX_LINE_BYTES;

const IAC: u8 = 255;
const SE: u8 = 240;
const SB: u8 = 250;
const WILL: u8 = 251;
const DONT: u8 = 254;

/// Where the IAC state machine is between reads.
///
/// The whole machine is this one enum, two flags and a buffer whose data never exceeds
/// [`MAX_LINE_BYTES`] plus one read, which is what makes "can option negotiation be driven into
/// unbounded state?" answerable: it cannot. A subnegotiation that never sends `IAC SE`
/// discards bytes as they arrive rather than accumulating them, a nested `IAC SB` inside one is
/// just more discarded payload (nothing here recurses or counts depth), and no arm can panic.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
enum IacState {
    /// Ordinary data.
    #[default]
    Data,
    /// `IAC` seen; the next byte is the command.
    Command,
    /// `IAC WILL/WONT/DO/DONT` seen; the next byte is the option, and is consumed.
    Option,
    /// Inside `IAC SB …`; everything is consumed until `IAC SE`.
    Subnegotiation,
    /// `IAC` inside a subnegotiation: `SE` ends it, anything else is still payload.
    SubnegotiationIac,
}

/// What [`LineDecoder::next`] found in what has been absorbed so far.
#[derive(Debug, PartialEq, Eq)]
pub enum Next {
    /// A complete line, terminator removed, and the data bytes it consumed (terminator
    /// included) — what the connection's byte counter is advanced by.
    Line { line: Vec<u8>, consumed: usize },
    /// The line being read is longer than [`MAX_LINE_BYTES`]. Terminal: the server refuses
    /// and closes, so the decoder's state after this is never read again.
    TooLong,
    /// No complete line yet, and what is buffered is still within the bound.
    NeedMore,
}

/// IAC stripping and line splitting over a byte stream that arrives in arbitrary pieces.
#[derive(Default)]
pub struct LineDecoder {
    /// Data bytes received and not yet returned as a line.
    pending: Vec<u8>,
    /// How much of `pending` is already known to hold no `\n`, so a line arriving a byte at a
    /// time is scanned once rather than once per byte.
    scanned: usize,
    state: IacState,
    /// The previous data byte was `CR`, so a `NUL` now is NVT's "bare carriage return" pair.
    after_cr: bool,
}

impl LineDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    /// Data bytes buffered and not yet returned as a line.
    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    /// Feed raw bytes through the IAC machine, appending only data bytes.
    ///
    /// Stripping runs on the byte stream *before* lines are split out: an option byte can
    /// itself be `0x0A` (`IAC DO NAOCRD` is `FF FD 0A`), and a sequence may straddle two reads.
    ///
    /// RFC 854 sends a carriage return that is not part of an end of line as `CR NUL`, which is
    /// what `telnet(1)` puts on the wire for a `\r` the user's input carries; the `NUL` is
    /// framing, not data, and is dropped here so the handler sees the `CR` alone.
    pub fn absorb(&mut self, raw: &[u8]) {
        for &byte in raw {
            self.state = match self.state {
                IacState::Data => {
                    if byte == IAC {
                        IacState::Command
                    } else {
                        self.push_data(byte);
                        IacState::Data
                    }
                }
                IacState::Command => match byte {
                    // `IAC IAC` is a literal 0xFF in the data stream.
                    IAC => {
                        self.push_data(IAC);
                        IacState::Data
                    }
                    SB => IacState::Subnegotiation,
                    WILL..=DONT => IacState::Option,
                    // Every other command (NOP, DM, BRK, AYT, GA …) is two bytes in total.
                    _ => IacState::Data,
                },
                IacState::Option => IacState::Data,
                IacState::Subnegotiation => {
                    if byte == IAC {
                        IacState::SubnegotiationIac
                    } else {
                        IacState::Subnegotiation
                    }
                }
                IacState::SubnegotiationIac => match byte {
                    SE => IacState::Data,
                    // Anything else, including an escaped 0xFF, is still payload we discard.
                    _ => IacState::Subnegotiation,
                },
            };
        }
    }

    fn push_data(&mut self, byte: u8) {
        if self.after_cr && byte == 0 {
            self.after_cr = false;
            return;
        }
        self.after_cr = byte == b'\r';
        self.pending.push(byte);
    }

    /// The next complete line, a refusal, or a request for more bytes.
    pub fn next(&mut self) -> Next {
        if let Some(offset) = self.pending[self.scanned..]
            .iter()
            .position(|b| *b == b'\n')
        {
            let idx = self.scanned + offset;
            if content_len(&self.pending[..idx]) > MAX_LINE_BYTES {
                return Next::TooLong;
            }
            let mut line: Vec<u8> = self.pending.drain(..=idx).collect();
            self.scanned = 0;
            let consumed = line.len();
            line.pop();
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            return Next::Line { line, consumed };
        }
        self.scanned = self.pending.len();
        if content_len(&self.pending) > MAX_LINE_BYTES {
            return Next::TooLong;
        }
        Next::NeedMore
    }

    /// The peer hung up: whatever is buffered is its last line, with no terminator. `None`
    /// when nothing is.
    pub fn finish(&mut self) -> Option<(Vec<u8>, usize)> {
        if self.pending.is_empty() {
            return None;
        }
        let mut line = std::mem::take(&mut self.pending);
        self.scanned = 0;
        let consumed = line.len();
        if line.last() == Some(&b'\r') {
            line.pop();
        }
        Some((line, consumed))
    }
}

/// A line's length without the one `\r` that may end it: `\r\n` is the terminator, and a `\r`
/// still waiting for its `\n` must not push a line that is exactly the bound over it.
fn content_len(line: &[u8]) -> usize {
    match line.last() {
        Some(b'\r') => line.len() - 1,
        _ => line.len(),
    }
}

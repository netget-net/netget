//! `netget::server::telnet::wire::LineDecoder` — everything the telnet server does to what a
//! peer sends before any handler sees it: IAC commands, option negotiation and subnegotiation
//! stripped, `CR NUL` folded, the stream cut into lines, and the 8 KiB line bound. Nothing in
//! front of it authenticates.
//!
//! Two properties are checked on every input, not just "does not panic":
//!
//! * **Bounded.** No line handed to the handler is longer than `MAX_LINE_BYTES` or holds a
//!   `\n`, and whenever the decoder asks for more bytes it holds at most the bound plus the one
//!   `\r` that may still be waiting for its `\n`.
//! * **Independent of how the reads split the stream.** The same bytes fed whole and fed in
//!   pieces whose sizes the input chooses (1 to `READ_CHUNK_BYTES`, the server's read size)
//!   produce the same lines, the same consumed counts and the same refusal. The bound used to
//!   fail this: a line a few KiB past it was accepted when its newline arrived in the same read
//!   as its 8193rd byte and refused when it did not.
//!
//! Nothing here recurses. The corpus carries the shapes that would matter to a machine that
//! counted or nested: ten thousand `IAC SB` openers with no `IAC SE` (a nesting bomb, which
//! must cost nothing), runs of `IAC IAC`, `CR NUL` runs, and lines at the bound and one past it.

#![no_main]

use libfuzzer_sys::fuzz_target;
use netget::server::telnet::wire::{LineDecoder, Next};
use netget::server::telnet::{MAX_LINE_BYTES, READ_CHUNK_BYTES};

#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Line(Vec<u8>, usize),
    TooLong,
    Last(Vec<u8>, usize),
}

fn drain(decoder: &mut LineDecoder, out: &mut Vec<Outcome>) -> bool {
    loop {
        match decoder.next() {
            Next::Line { line, consumed } => {
                assert!(
                    line.len() <= MAX_LINE_BYTES,
                    "a line past the bound was returned"
                );
                assert!(!line.contains(&b'\n'), "a returned line holds a newline");
                assert!(consumed > line.len(), "a line consumed no terminator");
                out.push(Outcome::Line(line, consumed));
            }
            Next::TooLong => {
                out.push(Outcome::TooLong);
                return false;
            }
            Next::NeedMore => {
                assert!(
                    decoder.pending_len() <= MAX_LINE_BYTES + 1,
                    "{} bytes buffered while asking for more",
                    decoder.pending_len()
                );
                return true;
            }
        }
    }
}

fn decode(data: &[u8], mut sizes: impl FnMut() -> usize) -> Vec<Outcome> {
    let mut decoder = LineDecoder::new();
    let mut out = Vec::new();
    let mut rest = data;
    while !rest.is_empty() {
        let n = sizes().clamp(1, rest.len());
        decoder.absorb(&rest[..n]);
        rest = &rest[n..];
        if !drain(&mut decoder, &mut out) {
            return out;
        }
    }
    if let Some((line, consumed)) = decoder.finish() {
        assert!(line.len() <= MAX_LINE_BYTES);
        out.push(Outcome::Last(line, consumed));
    }
    out
}

fuzz_target!(|data: &[u8]| {
    let Some((&seed, stream)) = data.split_first() else {
        return;
    };
    let whole = decode(stream, || usize::MAX);
    let mut state = u32::from(seed) | 1;
    let pieces = decode(stream, || {
        state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
        1 + (state >> 8) as usize % READ_CHUNK_BYTES
    });
    assert_eq!(
        whole, pieces,
        "the same bytes decoded differently when the reads split them"
    );
    let total: usize = whole
        .iter()
        .map(|o| match o {
            Outcome::Line(_, c) | Outcome::Last(_, c) => *c,
            Outcome::TooLong => 0,
        })
        .sum();
    assert!(
        total <= stream.len(),
        "more data bytes out than wire bytes in"
    );
});

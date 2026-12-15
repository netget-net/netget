//! What the raw `tcp` and `udp` servers derive from a peer's bytes, and the read queue `tcp`
//! answers from.
//!
//! Neither server parses anything: the byte stream or the datagram *is* the protocol. What
//! they do with the bytes is (1) render them into the event the model reads —
//! `tcp::event_payload` and `udp::event_payload`, text when printable and hex otherwise — and,
//! for `tcp`, (2) put every read through `read_queue::ReadQueue`, the state machine that
//! decides which read is answered next and what waits behind the answer in flight. This target
//! drives both from an op stream:
//!
//! - `0x00 len flag bytes…` — a read of `len` bytes (`flag & 1` is batching);
//! - `0x01 flag` — the answer in flight finished (`next_or_idle`);
//! - `0x02 flag` — the model said `wait_for_more` about the payload in flight;
//! - anything else — skipped.
//!
//! and checks them against a model of the queue as one ordered run of bytes: every payload
//! handed out is the front of what is waiting, nothing is lost, duplicated or reordered, a
//! fragment held for more goes back to the front, `queued_len` is always the model's length,
//! and the number of separately kept reads never passes `MAX_QUEUED_READS`. Every read is also
//! rendered both ways and the rendering decoded back to the same bytes.
//!
//! Nothing here recurses, so a depth bomb has nothing to find; one is in the corpus anyway
//! (`depth_bomb`, 255-deep brackets in two reads) so that a parser added to this path later
//! meets one on its first run.

#![no_main]

use std::collections::VecDeque;

use libfuzzer_sys::fuzz_target;
use netget::server::read_queue::{Admitted, Held, ReadQueue, ReadState, MAX_QUEUED_READS};

fn check_renderings(read: &[u8]) {
    let (data, encoding) = netget::server::tcp::event_payload(read);
    match encoding {
        "utf8" => assert_eq!(data.as_bytes(), read),
        "hex" => assert_eq!(hex::decode(&data).expect("tcp hex decodes"), read),
        other => panic!("tcp rendered with an unknown encoding {other}"),
    }

    let (encoding, preview) = netget::server::udp::event_payload(read);
    let shown = &read[..read.len().min(netget::server::udp::PREVIEW_BYTES)];
    let body = preview
        .strip_suffix("...")
        .filter(|_| read.len() > shown.len());
    let body = body.unwrap_or(&preview);
    match encoding {
        "text" => assert_eq!(body.as_bytes(), shown),
        "hex" => assert_eq!(hex::decode(body).expect("udp hex decodes"), shown),
        other => panic!("udp rendered with an unknown encoding {other}"),
    }
}

fn take_front(model: &mut VecDeque<u8>, payload: &[u8]) {
    assert!(
        payload.len() <= model.len(),
        "a payload longer than everything waiting"
    );
    for &b in payload {
        assert_eq!(model.pop_front(), Some(b), "a payload out of arrival order");
    }
}

fuzz_target!(|input: &[u8]| {
    let mut queue = ReadQueue::idle();
    let mut model: VecDeque<u8> = VecDeque::new();
    let mut in_flight: Option<Vec<u8>> = None;
    let mut i = 0;

    while i < input.len() {
        let op = input[i];
        i += 1;
        match op {
            0x00 => {
                let Some(&len) = input.get(i) else { break };
                let batching = input.get(i + 1).is_some_and(|f| f & 1 == 1);
                i += 2;
                let end = (i + len as usize).min(input.len());
                let read = &input[i.min(end)..end];
                i = end;
                check_renderings(read);

                let was = queue.state();
                model.extend(read.iter().copied());
                match queue.admit(read, batching) {
                    Admitted::Start(payload) => {
                        assert_ne!(was, ReadState::Processing, "a second answer started");
                        if batching || was == ReadState::Accumulating {
                            assert_eq!(payload.len(), model.len(), "a whole-queue take left bytes");
                        }
                        take_front(&mut model, &payload);
                        in_flight = Some(payload);
                    }
                    Admitted::Queued(len) => {
                        assert_eq!(was, ReadState::Processing);
                        assert_eq!(len, model.len());
                    }
                }
            }
            0x01 if queue.is_answering() => {
                let batching = input.get(i).is_some_and(|f| f & 1 == 1);
                i += 1;
                match queue.next_or_idle(batching) {
                    Some(payload) => {
                        assert!(!payload.is_empty());
                        if batching {
                            assert_eq!(payload.len(), model.len());
                        }
                        take_front(&mut model, &payload);
                        in_flight = Some(payload);
                    }
                    None => {
                        assert!(model.is_empty(), "went idle with reads waiting");
                        assert_eq!(queue.state(), ReadState::Idle);
                        in_flight = None;
                    }
                }
            }
            0x02 if queue.is_answering() => {
                i += 1;
                let fragment = in_flight.take().unwrap_or_default();
                for &b in fragment.iter().rev() {
                    model.push_front(b);
                }
                match queue.hold_for_more(&fragment) {
                    Held::Resume(payload) => {
                        assert_eq!(payload.len(), model.len(), "a resume left bytes behind");
                        take_front(&mut model, &payload);
                        assert_eq!(queue.state(), ReadState::Processing);
                        in_flight = Some(payload);
                    }
                    Held::Waiting(len) => {
                        assert_eq!(len, model.len());
                        assert_eq!(len, fragment.len());
                        assert_eq!(queue.state(), ReadState::Accumulating);
                    }
                }
            }
            _ => {}
        }
        assert_eq!(
            queue.queued_len(),
            model.len(),
            "queued_len disagrees with the bytes waiting"
        );
        assert!(queue.queued_reads() <= MAX_QUEUED_READS);
    }
});

//! One connection's reads, answered one at a time and in the order they arrived.
//!
//! The byte-stream servers here (`tcp`, `tls`, `socket_file`, `bitcoin`) read on one task and
//! answer on another, so the reader can go back to `read()` while the model — or a script, or a
//! person behind a `manual` rule — composes the answer. What arrives meanwhile has to wait its
//! turn, and that turn has to be decided by the reader, in the order the reads came, under the
//! same lock that says whether an answer is in flight. Each of these servers once decided it in
//! a task spawned per read instead: the task read the state under one lock acquisition and set
//! it under another, so two reads could both find the connection [`ReadState::Idle`] and be
//! answered at once, and since nothing orders spawned tasks a later read could be answered
//! first. On a stream with no message ids the peer cannot tell that a reply belongs to another
//! message. The answering side had the mirror image: "is the queue empty?" and "go Idle" were
//! separate acquisitions, so a read queued between them waited until the peer sent something
//! else.
//!
//! [`ReadQueue`] is the state machine without the lock: each server keeps one inside the
//! per-connection entry its own `Mutex` guards, and every method is one decision made while that
//! guard is held. The rules it encodes:
//!
//! - [`ReadQueue::admit`] is called by the reader for every read, in order. It either starts an
//!   answer (the connection moves to [`ReadState::Processing`] and the caller spawns the one
//!   task that answers it) or queues the read behind the answer in flight.
//! - The answering task leaves `Processing` only through [`ReadQueue::next_or_idle`] (the next
//!   queued payload, or `Idle` when there is none) or [`ReadQueue::hold_for_more`] (the model
//!   said `wait_for_more`). So exactly one answer runs per connection at a time.
//!
//! What "the next payload" is depends on batching: with it on, everything waiting; off, the
//! oldest read on its own. Bytes held for `wait_for_more` are one message with whatever completes
//! it, so they are always taken whole.

use std::collections::VecDeque;

/// Where a connection's reads stand.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ReadState {
    /// Nothing in flight; the next read starts an answer.
    #[default]
    Idle,
    /// An answer is in flight; reads queue behind it.
    Processing,
    /// The model asked for more: the held bytes are the front of the next answer's payload.
    Accumulating,
}

/// What [`ReadQueue::admit`] decided about one read.
#[derive(Debug, PartialEq, Eq)]
pub enum Admitted {
    /// The read starts an answer, with this payload. The caller must run exactly one answering
    /// task for it.
    Start(Vec<u8>),
    /// The read is queued behind the answer in flight; this many bytes are now queued.
    Queued(usize),
}

/// What [`ReadQueue::hold_for_more`] decided.
#[derive(Debug, PartialEq, Eq)]
pub enum Held {
    /// Nothing arrived during the call: this many bytes are held, the connection is
    /// [`ReadState::Accumulating`], and the answering task ends. The next read joins them.
    Waiting(usize),
    /// Bytes arrived during the call — they are the "more" the model asked for. The connection
    /// stays `Processing` and the answering task goes round again with this payload.
    Resume(Vec<u8>),
}

impl Held {
    /// How many bytes the connection is now holding for the message, either way.
    pub fn len(&self) -> usize {
        match self {
            Held::Waiting(len) => *len,
            Held::Resume(payload) => payload.len(),
        }
    }

    /// Whether nothing is held at all.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Most separate reads a queue keeps apart. A read that arrives with this many already waiting
/// is joined onto the newest one instead of becoming one more.
///
/// The byte count a server bounds its queue with (`tcp::MAX_QUEUED_BYTES`, 3 MiB) says nothing
/// about how many reads those bytes came in, and each read was a separate entry: a peer sending
/// one-byte segments with Nagle off during one long answer — a `manual` rule gives a human 300
/// seconds — could queue millions of them, each with bookkeeping of its own and, with batching
/// off, each later answered by a model call of its own. Past this count the boundaries stop
/// being kept, which bounds both. A peer that sends this many reads while one answer is being
/// composed is not waiting for answers, so where its reads split is not worth a model call each.
pub const MAX_QUEUED_READS: usize = 1024;

/// A connection's read state machine and the reads waiting behind its answer.
#[derive(Debug, Default)]
pub struct ReadQueue {
    state: ReadState,
    /// The queued reads, oldest first; at most [`MAX_QUEUED_READS`] of them. With batching off
    /// the next answer takes one read rather than the whole queue.
    ///
    /// One buffer per read rather than one flat buffer with the read lengths beside it: taking
    /// the oldest read from the front of a flat buffer moved every byte behind it, so draining
    /// a full queue one read at a time cost the square of its size.
    reads: VecDeque<Vec<u8>>,
    /// Sum of the lengths in `reads`.
    len: usize,
}

impl ReadQueue {
    /// A connection with nothing in flight.
    pub fn idle() -> Self {
        Self::default()
    }

    /// A connection whose connect event is being answered: reads queue behind it until the
    /// connect handler takes them with [`Self::next_or_idle`].
    pub fn answering() -> Self {
        Self {
            state: ReadState::Processing,
            ..Self::default()
        }
    }

    /// Where the connection stands.
    pub fn state(&self) -> ReadState {
        self.state
    }

    /// Whether an answer is in flight, so a read now would be queued.
    pub fn is_answering(&self) -> bool {
        self.state == ReadState::Processing
    }

    /// Bytes waiting: queued behind an answer, or held for `wait_for_more`.
    pub fn queued_len(&self) -> usize {
        self.len
    }

    /// How many separate reads are waiting; never more than [`MAX_QUEUED_READS`].
    pub fn queued_reads(&self) -> usize {
        self.reads.len()
    }

    /// Take one read, in the order the reader got it.
    ///
    /// Called by the reader itself, never from a task spawned per read, with the connection's
    /// lock held. An `Idle` or `Accumulating` connection moves to `Processing` and the read
    /// becomes (the end of) the payload of a new answer; a `Processing` one queues it. Bounding
    /// the queue is the caller's: [`Admitted::Queued`] carries the length to compare.
    pub fn admit(&mut self, data: &[u8], batching: bool) -> Admitted {
        if self.state != ReadState::Processing {
            // Bytes held for `wait_for_more` are one message with whatever completes it, so
            // they are always taken whole; otherwise batching decides.
            let take_all = batching || self.state == ReadState::Accumulating;
            self.state = ReadState::Processing;
            self.push(data);
            return Admitted::Start(self.take_next(take_all));
        }
        self.push(data);
        Admitted::Queued(self.len)
    }

    /// The answering task's next payload, or `None` with the connection moved to `Idle` when
    /// nothing is queued — one decision, so a read cannot be queued in between and stranded.
    ///
    /// Taken, not peeked: a payload left in place is answered again on every pass.
    pub fn next_or_idle(&mut self, batching: bool) -> Option<Vec<u8>> {
        let next = self.take_next(batching);
        if next.is_empty() {
            self.state = ReadState::Idle;
            None
        } else {
            Some(next)
        }
    }

    /// Everything waiting, as one payload, leaving the state alone. For a framed protocol whose
    /// answering task still holds unparsed bytes and only needs what has arrived since.
    pub fn take_all(&mut self) -> Vec<u8> {
        self.take_next(true)
    }

    /// The model answered `fragment` with `wait_for_more`: these bytes are an incomplete
    /// message, so they go back to the *head* of the queue, ahead of whatever arrived during
    /// the call, as one payload.
    ///
    /// If something did arrive during the call it is the "more" the model asked for, and parking
    /// it until the next read would strand a peer that has already sent its whole message — so
    /// the joined payload is handed straight back and the connection stays `Processing`. Decided
    /// in one step, so the reader can never find the connection `Accumulating` in between and
    /// start a second answer.
    pub fn hold_for_more(&mut self, fragment: &[u8]) -> Held {
        let arrived_during_call = self.len > 0;
        let mut merged = Vec::with_capacity(fragment.len() + self.len);
        merged.extend_from_slice(fragment);
        for read in self.reads.drain(..) {
            merged.extend_from_slice(&read);
        }
        self.len = 0;
        if arrived_during_call {
            self.state = ReadState::Processing;
            return Held::Resume(merged);
        }
        self.state = ReadState::Accumulating;
        let held = merged.len();
        if held > 0 {
            self.len = held;
            self.reads.push_back(merged);
        }
        Held::Waiting(held)
    }

    /// Give up on the answer in flight without closing the connection: `Idle`, with anything
    /// queued left for the next read to start with. For a protocol that has lost its framing
    /// and has nothing to answer.
    pub fn abandon(&mut self) {
        self.state = ReadState::Idle;
    }

    fn push(&mut self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        self.len += data.len();
        if self.reads.len() >= MAX_QUEUED_READS {
            if let Some(newest) = self.reads.back_mut() {
                newest.extend_from_slice(data);
                return;
            }
        }
        self.reads.push_back(data.to_vec());
    }

    /// The whole queue when `take_all`, else the oldest read.
    fn take_next(&mut self, take_all: bool) -> Vec<u8> {
        if take_all || self.reads.len() <= 1 {
            self.len = 0;
            if self.reads.len() <= 1 {
                return self.reads.pop_front().unwrap_or_default();
            }
            return self.reads.drain(..).flatten().collect();
        }
        let oldest = self.reads.pop_front().unwrap_or_default();
        self.len -= oldest.len();
        oldest
    }
}

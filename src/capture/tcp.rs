//! Capturing a TCP connection: a stream wrapper that records what it reads and writes.
//!
//! ```ignore
//! let stream = crate::capture::tcp::CapturedStream::server(&app_state, server_id, stream);
//! let (read_half, write_half) = tokio::io::split(stream);   // unchanged from here on
//! ```
//!
//! The wrapper records each read as a segment from the peer and each accepted write as a
//! segment from NetGet, a read of zero bytes as the peer's FIN and a shutdown as NetGet's.
//! Dropping the last handle on the connection closes whatever direction is still open, so
//! a connection the server simply drops still ends in the file.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::pcap::{self, ACK, FIN, PSH, RST, SYN};
use super::{CaptureOwner, CaptureSlot};
use crate::state::app_state::AppState;
use crate::state::{ClientId, ServerId};

/// Fixed initial sequence numbers. Wireshark shows relative numbers anyway; what matters is
/// that each direction advances by exactly the bytes it carried.
const ISN_INITIATOR: u32 = 0x1000_0000;
const ISN_RESPONDER: u32 = 0x5000_0000;

const INITIATOR: usize = 0;
const RESPONDER: usize = 1;

/// One TCP connection's capture state, shared by both halves of the stream.
pub struct TcpFlow {
    slot: Arc<CaptureSlot>,
    /// `[initiator, responder]`: who sent the SYN, and who answered it.
    ends: [SocketAddr; 2],
    /// Which end NetGet is.
    local: usize,
    state: Mutex<FlowState>,
}

#[derive(Default)]
struct FlowState {
    /// The capture file this flow last wrote to; `0` before any.
    generation: u64,
    next_seq: [u32; 2],
    fin: [bool; 2],
}

impl TcpFlow {
    /// A connection NetGet accepted: the peer is the initiator.
    pub fn accepted(slot: Arc<CaptureSlot>, local: SocketAddr, peer: SocketAddr) -> Arc<Self> {
        Arc::new(Self {
            slot,
            ends: [peer, local],
            local: RESPONDER,
            state: Mutex::new(FlowState::default()),
        })
    }

    /// A connection NetGet opened: NetGet is the initiator.
    pub fn connected(slot: Arc<CaptureSlot>, local: SocketAddr, peer: SocketAddr) -> Arc<Self> {
        Arc::new(Self {
            slot,
            ends: [local, peer],
            local: INITIATOR,
            state: Mutex::new(FlowState::default()),
        })
    }

    /// Bytes the peer sent.
    pub fn inbound(&self, data: &[u8]) {
        self.data(1 - self.local, data);
    }

    /// Bytes NetGet sent.
    pub fn outbound(&self, data: &[u8]) {
        self.data(self.local, data);
    }

    /// The peer closed its direction (a read returned zero bytes).
    pub fn inbound_closed(&self) {
        self.fin(1 - self.local);
    }

    /// NetGet closed its direction.
    pub fn outbound_closed(&self) {
        self.fin(self.local);
    }

    /// NetGet aborted the connection: a RST, which ends both directions at once.
    pub fn outbound_reset(&self) {
        if !self.slot.is_active() {
            return;
        }
        let Some(writer) = self.slot.current() else {
            return;
        };
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        self.open_if_needed(&mut st, &writer);
        let (from, to) = (self.local, 1 - self.local);
        writer.submit(pcap::tcp_packet(
            self.ends[from],
            self.ends[to],
            st.next_seq[from],
            st.next_seq[to],
            RST | ACK,
            &[],
            self.slot.next_ip_id(),
        ));
        st.fin = [true, true];
    }

    fn data(&self, from: usize, data: &[u8]) {
        if data.is_empty() || !self.slot.is_active() {
            return;
        }
        let Some(writer) = self.slot.current() else {
            return;
        };
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        self.open_if_needed(&mut st, &writer);
        let to = 1 - from;
        for chunk in data.chunks(pcap::MAX_SEGMENT_PAYLOAD) {
            let pkt = pcap::tcp_packet(
                self.ends[from],
                self.ends[to],
                st.next_seq[from],
                st.next_seq[to],
                PSH | ACK,
                chunk,
                self.slot.next_ip_id(),
            );
            st.next_seq[from] = st.next_seq[from].wrapping_add(chunk.len() as u32);
            writer.submit(pkt);
        }
    }

    fn fin(&self, from: usize) {
        if !self.slot.is_active() {
            return;
        }
        let Some(writer) = self.slot.current() else {
            return;
        };
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.generation == writer.generation && st.fin[from] {
            return;
        }
        self.open_if_needed(&mut st, &writer);
        self.emit_fin(&mut st, &writer, from);
    }

    fn emit_fin(&self, st: &mut FlowState, writer: &super::writer::CaptureWriter, from: usize) {
        let to = 1 - from;
        writer.submit(pcap::tcp_packet(
            self.ends[from],
            self.ends[to],
            st.next_seq[from],
            st.next_seq[to],
            FIN | ACK,
            &[],
            self.slot.next_ip_id(),
        ));
        st.next_seq[from] = st.next_seq[from].wrapping_add(1);
        st.fin[from] = true;
    }

    /// The first packet this flow puts in a file opens the connection there: SYN, SYN-ACK,
    /// ACK. A capture started while the connection was already open opens it at that point.
    fn open_if_needed(&self, st: &mut FlowState, writer: &super::writer::CaptureWriter) {
        if st.generation == writer.generation {
            return;
        }
        st.generation = writer.generation;
        st.fin = [false, false];
        let (i, r) = (self.ends[INITIATOR], self.ends[RESPONDER]);
        writer.submit(pcap::tcp_packet(
            i,
            r,
            ISN_INITIATOR,
            0,
            SYN,
            &[],
            self.slot.next_ip_id(),
        ));
        writer.submit(pcap::tcp_packet(
            r,
            i,
            ISN_RESPONDER,
            ISN_INITIATOR.wrapping_add(1),
            SYN | ACK,
            &[],
            self.slot.next_ip_id(),
        ));
        writer.submit(pcap::tcp_packet(
            i,
            r,
            ISN_INITIATOR.wrapping_add(1),
            ISN_RESPONDER.wrapping_add(1),
            ACK,
            &[],
            self.slot.next_ip_id(),
        ));
        st.next_seq = [ISN_INITIATOR.wrapping_add(1), ISN_RESPONDER.wrapping_add(1)];
    }
}

impl Drop for TcpFlow {
    /// The connection is gone: close in the file whatever direction is still open, NetGet's
    /// first, so a server that drops a connection without a shutdown still ends its stream.
    fn drop(&mut self) {
        let Some(writer) = self.slot.current() else {
            return;
        };
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.generation != writer.generation {
            // Nothing of this connection is in the current file.
            return;
        }
        for from in [self.local, 1 - self.local] {
            if !st.fin[from] {
                self.emit_fin(&mut st, &writer, from);
            }
        }
    }
}

/// A stream that records what passes through it into its instance's capture.
///
/// Holds no buffer and changes no byte: reads and writes go straight to the socket, and only
/// what the socket reported as read or accepted is recorded.
///
/// It is also where a rule's transport faults act (`crate::faults`), for a server that calls
/// [`CapturedStream::with_fault_slot`]: a write stops after `truncate_bytes`, is paced by
/// `slow_drip`, and the socket is closed here — with a RST for `reset` — rather than whenever
/// the protocol drops its halves. Without a fired fault the bytes are untouched.
pub struct CapturedStream<S> {
    /// `None` once an injected fault has closed the connection.
    inner: Option<S>,
    flow: Arc<TcpFlow>,
    faults: Option<FaultHook<S>>,
}

/// A connection's link to its transport fault slot.
struct FaultHook<S> {
    slot: Arc<crate::faults::transport::TransportSlot>,
    registry: Arc<crate::faults::transport::FaultRegistry>,
    server_id: ServerId,
    connection_id: crate::server::connection::ConnectionId,
    /// Makes the socket send a RST when it is closed.
    reset_on_close: fn(&S),
    /// The pause `slow_drip` put before the next write.
    pause: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl<S> Drop for FaultHook<S> {
    fn drop(&mut self) {
        self.registry
            .forget(self.server_id, self.connection_id, &self.slot);
    }
}

/// The error a write gets after an injected fault closed the connection.
fn closed_by_fault() -> io::Error {
    io::Error::new(
        io::ErrorKind::BrokenPipe,
        "connection closed by an injected fault",
    )
}

/// How many bytes one paced write carries: a twentieth of a second's worth, at least one.
fn drip_chunk(bytes_per_sec: u64) -> usize {
    (bytes_per_sec / 20).max(1) as usize
}

impl<S> CapturedStream<S> {
    pub fn new(inner: S, flow: Arc<TcpFlow>) -> Self {
        Self {
            inner: Some(inner),
            flow,
            faults: None,
        }
    }

    /// The socket, or `None` once an injected fault has closed it.
    pub fn get_ref(&self) -> Option<&S> {
        self.inner.as_ref()
    }

    /// The socket, or `None` once an injected fault has closed it.
    pub fn get_mut(&mut self) -> Option<&mut S> {
        self.inner.as_mut()
    }

    pub fn flow(&self) -> &Arc<TcpFlow> {
        &self.flow
    }

    /// Close the socket now, as an injected fault asked: a RST when `close.reset`, a FIN
    /// otherwise. Every later write fails and every later read is end of stream.
    fn close_for_fault(&mut self, close: crate::faults::transport::Close) {
        let Some(inner) = self.inner.take() else {
            return;
        };
        if close.reset {
            if let Some(hook) = &self.faults {
                (hook.reset_on_close)(&inner);
            }
            self.flow.outbound_reset();
        } else {
            self.flow.outbound_closed();
        }
        drop(inner);
        // A reader parked on the socket that just went away is woken to read end of stream.
        if let Some(hook) = &self.faults {
            hook.slot.wake_reader();
        }
    }

    /// Perform the close a fired fault wants before anything else happens on the connection.
    /// Returns whether the connection is closed.
    fn closed_by_pending_fault(&mut self) -> bool {
        let pending = self
            .faults
            .as_ref()
            .filter(|hook| hook.slot.is_active())
            .and_then(|hook| hook.slot.take_close());
        if let Some(close) = pending {
            self.close_for_fault(close);
        }
        self.inner.is_none()
    }

    /// Whether writes must take the fault path: the connection is closed, or a fault is armed.
    fn fault_active(&self) -> bool {
        self.inner.is_none()
            || self
                .faults
                .as_ref()
                .is_some_and(|hook| hook.slot.is_active())
    }
}

impl CapturedStream<tokio::net::TcpStream> {
    /// Wrap a stream `server_id` accepted. Addresses come from the socket itself; one it
    /// cannot report falls back to the unspecified address, which only affects the headers.
    pub fn server(state: &AppState, server_id: ServerId, stream: tokio::net::TcpStream) -> Self {
        let slot = state.capture.slot(CaptureOwner::Server(server_id));
        let (local, peer) = addrs(&stream);
        Self::new(stream, TcpFlow::accepted(slot, local, peer))
    }

    /// Wrap a stream that belongs to no instance, for code paths that may run without one:
    /// it records nothing, and keeps the type the same as on the captured path.
    pub fn uncaptured(stream: tokio::net::TcpStream) -> Self {
        let (local, peer) = addrs(&stream);
        Self::new(
            stream,
            TcpFlow::accepted(Arc::new(CaptureSlot::default()), local, peer),
        )
    }

    /// Wrap a stream `client_id` connected.
    pub fn client(state: &AppState, client_id: ClientId, stream: tokio::net::TcpStream) -> Self {
        let slot = state.capture.slot(CaptureOwner::Client(client_id));
        let (local, peer) = addrs(&stream);
        Self::new(stream, TcpFlow::connected(slot, local, peer))
    }

    /// Let a rule's transport faults (`reset`, `truncate_bytes`, `slow_drip`) act on this
    /// connection. A server that calls this declares `.transport_faults()` in its
    /// `metadata()`, and passes the same `connection_id` to `call_llm`.
    pub fn with_fault_slot(
        mut self,
        state: &AppState,
        server_id: ServerId,
        connection_id: crate::server::connection::ConnectionId,
    ) -> Self {
        self.faults = Some(FaultHook {
            slot: state.faults.register(server_id, connection_id),
            registry: state.faults.clone(),
            server_id,
            connection_id,
            reset_on_close,
            pause: None,
        });
        self
    }
}

/// `SO_LINGER` 0: closing the socket sends a RST and discards what is unsent.
fn reset_on_close(stream: &tokio::net::TcpStream) {
    #[cfg(not(target_arch = "wasm32"))]
    let result = socket2::SockRef::from(stream).set_linger(Some(std::time::Duration::ZERO));
    #[cfg(target_arch = "wasm32")]
    let result = stream.set_linger(Some(std::time::Duration::ZERO));
    if let Err(e) = result {
        tracing::warn!(
            "fault injection: cannot set SO_LINGER 0 for a reset, closing with a FIN: {e}"
        );
    }
}

fn addrs(stream: &tokio::net::TcpStream) -> (SocketAddr, SocketAddr) {
    let unspecified = SocketAddr::from(([0, 0, 0, 0], 0));
    (
        stream.local_addr().unwrap_or(unspecified),
        stream.peer_addr().unwrap_or(unspecified),
    )
}

impl<S: AsyncRead + Unpin> AsyncRead for CapturedStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.closed_by_pending_fault() {
            // End of stream: the connection is gone, and the protocol's own close path runs.
            return Poll::Ready(Ok(()));
        }
        let Some(inner) = this.inner.as_mut() else {
            return Poll::Ready(Ok(()));
        };
        let before = buf.filled().len();
        let had_room = buf.remaining() > 0;
        let result = Pin::new(inner).poll_read(cx, buf);
        match &result {
            Poll::Ready(Ok(())) => {
                let got = &buf.filled()[before..];
                if !got.is_empty() {
                    this.flow.inbound(got);
                } else if had_room {
                    this.flow.inbound_closed();
                }
            }
            Poll::Pending => {
                // A fault that closes the connection while this task is parked here has to
                // wake it; one that fired between the check above and the registration is
                // caught by looking again.
                if let Some(hook) = &this.faults {
                    hook.slot.register_reader(cx.waker());
                    if hook.slot.close_pending() {
                        cx.waker().wake_by_ref();
                    }
                }
            }
            Poll::Ready(Err(_)) => {}
        }
        result
    }
}

impl<S: AsyncWrite + Unpin> CapturedStream<S> {
    /// A write on a connection with a fault armed: paced, cut short, and closed at its limit.
    fn poll_write_faulted(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if self.closed_by_pending_fault() {
            return Poll::Ready(Err(closed_by_fault()));
        }
        let plan = self.faults.as_ref().and_then(|hook| hook.slot.plan());
        let Some(plan) = plan else {
            return self.poll_write_plain(cx, buf);
        };
        if let Some(hook) = self.faults.as_mut() {
            if let Some(pause) = hook.pause.as_mut() {
                if pause.as_mut().poll(cx).is_pending() {
                    return Poll::Pending;
                }
            }
            hook.pause = None;
        }
        let mut allowed = buf.len();
        if let Some(remaining) = plan.remaining {
            allowed = allowed.min(usize::try_from(remaining).unwrap_or(usize::MAX));
        }
        if let Some(rate) = plan.slow_drip {
            allowed = allowed.min(drip_chunk(rate));
        }
        let written = match self.poll_write_plain(cx, &buf[..allowed]) {
            Poll::Ready(Ok(n)) => n,
            other => return other,
        };
        let close = self
            .faults
            .as_ref()
            .and_then(|hook| hook.slot.wrote(written));
        match close {
            Some(close) => self.close_for_fault(close),
            None => {
                if let (Some(rate), Some(hook)) = (plan.slow_drip, self.faults.as_mut()) {
                    let pause = std::time::Duration::from_secs_f64(written as f64 / rate as f64);
                    hook.pause = Some(Box::pin(tokio::time::sleep(pause)));
                }
            }
        }
        Poll::Ready(Ok(written))
    }

    fn poll_write_plain(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let Some(inner) = self.inner.as_mut() else {
            return Poll::Ready(Err(closed_by_fault()));
        };
        let result = Pin::new(inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &result {
            self.flow.outbound(&buf[..*n]);
        }
        result
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for CapturedStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.fault_active() {
            return this.poll_write_faulted(cx, buf);
        }
        this.poll_write_plain(cx, buf)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.fault_active() {
            // One slice at a time, so the byte limit and the pacing see every byte.
            let first = bufs
                .iter()
                .find(|b| !b.is_empty())
                .map_or(&[][..], |b| &**b);
            return this.poll_write_faulted(cx, first);
        }
        let Some(inner) = this.inner.as_mut() else {
            return Poll::Ready(Err(closed_by_fault()));
        };
        let result = Pin::new(inner).poll_write_vectored(cx, bufs);
        if let Poll::Ready(Ok(n)) = &result {
            // Only the first `n` bytes across the slices were accepted.
            let mut left = *n;
            let mut accepted = Vec::with_capacity(left);
            for b in bufs {
                if left == 0 {
                    break;
                }
                let take = left.min(b.len());
                accepted.extend_from_slice(&b[..take]);
                left -= take;
            }
            this.flow.outbound(&accepted);
        }
        result
    }

    fn is_write_vectored(&self) -> bool {
        self.inner
            .as_ref()
            .is_some_and(|inner| inner.is_write_vectored())
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut().inner.as_mut() {
            Some(inner) => Pin::new(inner).poll_flush(cx),
            None => Poll::Ready(Ok(())),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let Some(inner) = this.inner.as_mut() else {
            return Poll::Ready(Ok(()));
        };
        let result = Pin::new(inner).poll_shutdown(cx);
        if let Poll::Ready(Ok(())) = &result {
            this.flow.outbound_closed();
        }
        result
    }
}

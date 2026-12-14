//! The seam transport faults act through: one slot per connection, shared by the dispatcher
//! that decides a fault and the stream wrapper that carries the connection's bytes.
//!
//! There is no central path for payloads, so a transport fault can only be honoured where a
//! protocol's stream passes through a wrapper NetGet owns. That wrapper is
//! [`crate::capture::tcp::CapturedStream`]: a server that calls
//! [`with_fault_slot`](crate::capture::tcp::CapturedStream::with_fault_slot) on it registers
//! the connection here, and declares `.transport_faults()` in its `metadata()` so rules
//! carrying one are accepted for it and refused everywhere else.
//!
//! The dispatcher writes a [`TransportFault`] into the slot when a rule's fault fires for an
//! event on that connection, and clears it when the next event on the connection is
//! dispatched. The wrapper reads the slot on every write: it stops after `truncate_bytes`,
//! paces at `slow_drip`, and closes the socket itself — with `SO_LINGER` 0 for a RST — so the
//! close does not wait for the protocol to drop its halves.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use futures::task::AtomicWaker;

use super::TransportFault;
use crate::server::connection::ConnectionId;
use crate::state::ServerId;

/// How the wrapper is to close the connection now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Close {
    /// With a RST (`SO_LINGER` 0) instead of a FIN.
    pub reset: bool,
}

/// What is left of the fault armed on a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WritePlan {
    /// Bytes still to be written before the connection is closed; `None` for no limit.
    pub remaining: Option<u64>,
    /// Whether that close is a RST.
    pub reset: bool,
    /// Bytes per second.
    pub slow_drip: Option<u64>,
}

#[derive(Debug, Default)]
struct SlotState {
    plan: Option<WritePlan>,
    close: Option<Close>,
}

/// One connection's transport fault state.
#[derive(Debug, Default)]
pub struct TransportSlot {
    /// Set while a plan or a close is pending, so a connection with no fault pays one atomic
    /// load per write.
    active: AtomicBool,
    state: Mutex<SlotState>,
    /// The task parked reading the connection, woken when the connection is to be closed.
    reader: AtomicWaker,
}

impl TransportSlot {
    /// Whether the wrapper has anything to do for this connection.
    pub fn is_active(&self) -> bool {
        self.active.load(Ordering::Acquire)
    }

    /// Remember the task parked reading, so [`Self::close`] can wake it.
    pub fn register_reader(&self, waker: &std::task::Waker) {
        self.reader.register(waker);
    }

    /// Wake the task parked reading. The wrapper calls this when a write closed the socket:
    /// the reader is parked on a socket that no longer exists and nothing else would wake it,
    /// so the connection would sit in its protocol's tables until an idle deadline.
    pub fn wake_reader(&self) {
        self.reader.wake();
    }

    /// Arm `fault` for the bytes written from now on, or clear what was armed.
    fn arm(&self, fault: Option<TransportFault>) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.plan = fault.map(|fault| WritePlan {
            remaining: fault.truncate_bytes,
            reset: fault.reset,
            slow_drip: fault.slow_drip,
        });
        self.active.store(
            state.plan.is_some() || state.close.is_some(),
            Ordering::Release,
        );
    }

    /// Close the connection at the wrapper's next read or write, waking a parked reader.
    fn close(&self, close: Close) {
        {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            state.plan = None;
            state.close = Some(close);
            self.active.store(true, Ordering::Release);
        }
        self.reader.wake();
    }

    /// Whether a close is waiting for the wrapper to perform it.
    pub fn close_pending(&self) -> bool {
        self.is_active()
            && self
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .close
                .is_some()
    }

    /// The close the wrapper must perform now, if one is pending. Taken once.
    pub fn take_close(&self) -> Option<Close> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let close = state.close.take();
        if close.is_some() {
            self.active.store(state.plan.is_some(), Ordering::Release);
        }
        close
    }

    /// The plan the next write is subject to.
    pub fn plan(&self) -> Option<WritePlan> {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).plan
    }

    /// Account for `written` bytes against the plan. Returns the close to perform when that
    /// was the last byte the plan allowed.
    pub fn wrote(&self, written: usize) -> Option<Close> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let plan = state.plan.as_mut()?;
        let remaining = plan.remaining.as_mut()?;
        *remaining = remaining.saturating_sub(written as u64);
        if *remaining > 0 {
            return None;
        }
        let close = Close { reset: plan.reset };
        state.plan = None;
        self.active.store(state.close.is_some(), Ordering::Release);
        Some(close)
    }
}

/// Every connection that registered a slot, by server and connection.
#[derive(Default)]
pub struct FaultRegistry {
    slots: Mutex<HashMap<(u32, u32), Arc<TransportSlot>>>,
    /// Whether any transport fault has been armed in this process. Until one has, dispatching
    /// an event costs one atomic load here.
    used: AtomicBool,
}

impl FaultRegistry {
    /// Register a connection's slot. Called by the stream wrapper; [`Self::forget`] undoes it
    /// when the wrapper is dropped.
    pub fn register(&self, server_id: ServerId, connection_id: ConnectionId) -> Arc<TransportSlot> {
        let slot = Arc::new(TransportSlot::default());
        self.slots
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert((server_id.as_u32(), connection_id.as_u32()), slot.clone());
        slot
    }

    /// Remove a connection's slot, if `slot` is still the one registered for it.
    pub fn forget(
        &self,
        server_id: ServerId,
        connection_id: ConnectionId,
        slot: &Arc<TransportSlot>,
    ) {
        let mut slots = self.slots.lock().unwrap_or_else(|e| e.into_inner());
        let key = (server_id.as_u32(), connection_id.as_u32());
        if slots.get(&key).is_some_and(|held| Arc::ptr_eq(held, slot)) {
            slots.remove(&key);
        }
    }

    fn slot(&self, server_id: ServerId, connection_id: ConnectionId) -> Option<Arc<TransportSlot>> {
        self.slots
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&(server_id.as_u32(), connection_id.as_u32()))
            .cloned()
    }

    /// Whether the connection has a slot, so a transport fault can act on it.
    pub fn reaches(&self, server_id: ServerId, connection_id: ConnectionId) -> bool {
        self.slot(server_id, connection_id).is_some()
    }

    /// An event is being dispatched on this connection: whatever the previous event armed is
    /// over, and `fault` (when one fired) covers the bytes written from now on. Returns
    /// whether a fault was armed; `false` for a connection with no slot.
    pub fn begin_event(
        &self,
        server_id: ServerId,
        connection_id: ConnectionId,
        fault: Option<TransportFault>,
    ) -> bool {
        if fault.is_none() && !self.used.load(Ordering::Acquire) {
            return false;
        }
        let Some(slot) = self.slot(server_id, connection_id) else {
            return false;
        };
        if fault.is_some() {
            self.used.store(true, Ordering::Release);
        }
        slot.arm(fault);
        fault.is_some()
    }

    /// Close the connection now, with a RST when `reset`. Returns `false` for a connection
    /// with no slot.
    pub fn close_now(&self, server_id: ServerId, connection_id: ConnectionId, reset: bool) -> bool {
        let Some(slot) = self.slot(server_id, connection_id) else {
            return false;
        };
        self.used.store(true, Ordering::Release);
        slot.close(Close { reset });
        true
    }
}

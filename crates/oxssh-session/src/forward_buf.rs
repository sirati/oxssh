//! Sequence-numbered, byte-offset-acked stream relay buffer for TCP, Unix, and
//! Agent forwarding (`-L`, `-R`, `-D`, `-A`).
//!
//! Keeps forwarded streams alive across temporary QUIC outages and graceful
//! daemon restarts without losing or repeating a single byte, subject to a
//! configurable memory cap and disconnected idle timeout.
//!
//! Zero locks, zero `unsafe` code.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use oxssh_core::{OxError, Result, actor};
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, oneshot};

/// Default per-stream outbound retransmission buffer cap (2 MiB).
pub const DEFAULT_FORWARD_BUFFER_BYTES: usize = 2 * 1024 * 1024;

/// Default maximum time a disconnected forwarded stream survives waiting for
/// QUIC reconnection or graceful daemon restart (5 minutes).
pub const DEFAULT_FORWARD_IDLE_TIMEOUT_SECS: u64 = 300;

/// Configuration for [`ReconnectableStreamBuffer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamBufferConfig {
    /// Maximum unacknowledged outbound bytes retained before backpressuring.
    pub max_buffer_bytes: usize,
    /// Maximum duration the stream may remain disconnected before expiring.
    pub idle_timeout: Duration,
}

/// Sequence-numbered, byte-offset-tagged chunk transmitted over a reconnectable
/// forwarded stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamChunk {
    /// Monotonic sequence number assigned by sender (1-based).
    pub seq: u64,
    /// Exact byte offset of `payload[0]` in the sender's stream.
    pub offset: u64,
    /// Raw stream bytes (may be empty if `eof == true`).
    pub payload: Vec<u8>,
    /// True if this chunk also signals sender half-close (EOF).
    pub eof: bool,
}

/// Handshake snapshot exchanged by both endpoints when reattaching a
/// forwarded stream after a QUIC outage or daemon restart.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct StreamResumeState {
    /// Total contiguous inbound bytes already delivered locally (`inbound_next_offset`).
    pub received_offset: u64,
    /// Highest inbound chunk sequence number accepted so far.
    pub last_inbound_seq: Option<u64>,
    /// Whether this side has already observed EOF from its peer.
    pub inbound_eof: bool,
    /// Whether this side has already queued EOF toward its peer.
    pub outbound_eof: bool,
}

/// Wire frame carried over the underlying transport for a reconnectable forward.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum StreamFrame {
    Data(StreamChunk),
    Ack { acked_offset: u64, eof_acked: bool },
    Resume(StreamResumeState),
}

/// Result of feeding an incoming [`StreamChunk`] into [`ReconnectableStreamBuffer::accept_inbound`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InboundDelivery {
    /// Exact non-duplicate bytes to write to the local forwarded socket (`None` if duplicate/EOF-only).
    pub data: Option<Vec<u8>>,
    /// True once (and only once) when the peer's EOF reaches the local stream.
    pub eof: bool,
    /// True if the entire chunk was already received earlier and ignored.
    pub duplicate: bool,
}

/// Pure single-owner state machine implementing sequence-numbered,
/// byte-offset-acked stream buffering and deduplication for forwarded streams.
///
/// Zero locks: owned directly by a single forwarding task or actor.
#[derive(Debug, Clone)]
pub struct ReconnectableStreamBuffer {
    config: StreamBufferConfig,
    outbound_queue: VecDeque<StreamChunk>,
    outbound_buffered_bytes: usize,
    outbound_next_seq: u64,
    outbound_acked_offset: u64,
    outbound_next_offset: u64,
    outbound_eof: bool,
    outbound_eof_acked: bool,

    inbound_next_offset: u64,
    last_inbound_seq: Option<u64>,
    inbound_eof: bool,

    disconnected_since: Option<Instant>,
    last_activity: Instant,
}

// ---------------------------------------------------------------------------
// Zero-lock Tokio actor wrapper for live reconnectable stream forwarding
// ---------------------------------------------------------------------------

enum StreamActorCmd {
    EnqueueOutbound {
        data: Vec<u8>,
        reply: oneshot::Sender<Result<StreamChunk>>,
    },
    EnqueueEof {
        reply: oneshot::Sender<StreamChunk>,
    },
    AckOutbound {
        acked_offset: u64,
        eof_acked: bool,
        reply: oneshot::Sender<usize>,
    },
    AcceptInbound {
        chunk: StreamChunk,
        reply: oneshot::Sender<Result<InboundDelivery>>,
    },
    Disconnect {
        reply: oneshot::Sender<()>,
    },
    Resume {
        peer_state: StreamResumeState,
        reply: oneshot::Sender<Result<Vec<StreamChunk>>>,
    },
    State {
        reply: oneshot::Sender<StreamBufferSnapshot>,
    },
    Shutdown,
}

/// Point-in-time status snapshot of a [`ReconnectableStreamHandle`] actor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamBufferSnapshot {
    pub buffered_bytes: usize,
    pub remaining_capacity: usize,
    pub outbound_acked_offset: u64,
    pub outbound_next_offset: u64,
    pub inbound_next_offset: u64,
    pub disconnected: bool,
    pub expired: bool,
    pub resume_state: StreamResumeState,
}

/// Cloneable, zero-lock handle to a single-owner [`ReconnectableStreamBuffer`]
/// Tokio actor task.
#[derive(Clone)]
pub struct ReconnectableStreamHandle {
    tx: mpsc::Sender<StreamActorCmd>,
}

#[cfg(test)]
mod tests;

impl Default for StreamBufferConfig {
    fn default() -> Self {
        Self {
            max_buffer_bytes: DEFAULT_FORWARD_BUFFER_BYTES,
            idle_timeout: Duration::from_secs(DEFAULT_FORWARD_IDLE_TIMEOUT_SECS),
        }
    }
}

impl StreamChunk {
    /// Exclusive end byte offset (`offset + payload.len()`).
    pub fn end_offset(&self) -> Option<u64> {
        self.offset.checked_add(self.payload.len() as u64)
    }
}

mod reconnectable_stream_buffer_ack_outbound_with_eof;
mod reconnectable_stream_buffer_new;
mod reconnectable_stream_handle;

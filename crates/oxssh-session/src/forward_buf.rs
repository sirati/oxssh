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

impl Default for StreamBufferConfig {
    fn default() -> Self {
        Self {
            max_buffer_bytes: DEFAULT_FORWARD_BUFFER_BYTES,
            idle_timeout: Duration::from_secs(DEFAULT_FORWARD_IDLE_TIMEOUT_SECS),
        }
    }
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

impl StreamChunk {
    /// Exclusive end byte offset (`offset + payload.len()`).
    pub fn end_offset(&self) -> Option<u64> {
        self.offset.checked_add(self.payload.len() as u64)
    }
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
    Ack {
        acked_offset: u64,
        eof_acked: bool,
    },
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

impl Default for ReconnectableStreamBuffer {
    fn default() -> Self {
        Self::new(StreamBufferConfig::default())
    }
}

impl ReconnectableStreamBuffer {
    /// Create a new stream buffer with the given capacity and idle timeout.
    pub fn new(config: StreamBufferConfig) -> Self {
        Self::new_at(config, Instant::now())
    }

    /// Deterministic constructor taking an explicit clock instant (useful in tests).
    pub fn new_at(config: StreamBufferConfig, now: Instant) -> Self {
        Self {
            config,
            outbound_queue: VecDeque::new(),
            outbound_buffered_bytes: 0,
            outbound_next_seq: 1,
            outbound_acked_offset: 0,
            outbound_next_offset: 0,
            outbound_eof: false,
            outbound_eof_acked: false,
            inbound_next_offset: 0,
            last_inbound_seq: None,
            inbound_eof: false,
            disconnected_since: None,
            last_activity: now,
        }
    }

    /// Configuration of this buffer.
    pub fn config(&self) -> StreamBufferConfig {
        self.config
    }

    /// Current unacknowledged outbound byte count.
    pub fn buffered_bytes(&self) -> usize {
        self.outbound_buffered_bytes
    }

    /// Maximum allowed unacknowledged outbound bytes.
    pub fn max_buffer_bytes(&self) -> usize {
        self.config.max_buffer_bytes
    }

    /// Remaining outbound capacity before backpressure must pause local reads.
    pub fn remaining_capacity(&self) -> usize {
        self.config
            .max_buffer_bytes
            .saturating_sub(self.outbound_buffered_bytes)
    }

    /// Whether `len` additional outbound bytes fit within `max_buffer_bytes`.
    pub fn can_enqueue(&self, len: usize) -> bool {
        self.outbound_buffered_bytes
            .checked_add(len)
            .is_some_and(|total| total <= self.config.max_buffer_bytes)
    }

    /// Highest outbound byte offset acknowledged by the remote peer.
    pub fn outbound_acked_offset(&self) -> u64 {
        self.outbound_acked_offset
    }

    /// Next byte offset to be assigned to new outbound data.
    pub fn outbound_next_offset(&self) -> u64 {
        self.outbound_next_offset
    }

    /// Next expected contiguous inbound byte offset from the remote peer.
    pub fn inbound_next_offset(&self) -> u64 {
        self.inbound_next_offset
    }

    /// Highest inbound sequence number accepted so far.
    pub fn last_inbound_seq(&self) -> Option<u64> {
        self.last_inbound_seq
    }

    /// Whether local outbound EOF has been queued.
    pub fn outbound_eof(&self) -> bool {
        self.outbound_eof
    }

    /// Whether remote inbound EOF has been observed.
    pub fn inbound_eof(&self) -> bool {
        self.inbound_eof
    }

    /// Snapshot of our state to advertise to the peer upon reconnect.
    pub fn resume_state(&self) -> StreamResumeState {
        StreamResumeState {
            received_offset: self.inbound_next_offset,
            last_inbound_seq: self.last_inbound_seq,
            inbound_eof: self.inbound_eof,
            outbound_eof: self.outbound_eof,
        }
    }

    /// Record that the underlying transport disconnected at `now`.
    pub fn mark_disconnected(&mut self, now: Instant) {
        if self.disconnected_since.is_none() {
            self.disconnected_since = Some(now);
        }
    }

    /// Record that the underlying transport reconnected at `now`.
    pub fn mark_connected(&mut self, now: Instant) {
        self.disconnected_since = None;
        self.last_activity = now;
    }

    /// Returns `true` if currently marked disconnected.
    pub fn is_disconnected(&self) -> bool {
        self.disconnected_since.is_some()
    }

    /// Returns `true` if the stream has been disconnected for at least `idle_timeout`.
    /// `Duration::ZERO` disables disconnected idle expiry.
    pub fn is_expired(&self, now: Instant) -> bool {
        if self.config.idle_timeout.is_zero() {
            return false;
        }
        self.disconnected_since
            .is_some_and(|since| now.saturating_duration_since(since) >= self.config.idle_timeout)
    }

    /// Remaining duration before disconnected idle expiry, or `None` if connected or infinite.
    pub fn time_until_expiry(&self, now: Instant) -> Option<Duration> {
        if self.config.idle_timeout.is_zero() {
            return None;
        }
        self.disconnected_since.map(|since| {
            let elapsed = now.saturating_duration_since(since);
            self.config.idle_timeout.saturating_sub(elapsed)
        })
    }

    /// Timestamp of the last outbound/inbound/connect activity.
    pub fn last_activity(&self) -> Instant {
        self.last_activity
    }

    /// Enqueue outbound stream bytes for transmission and retransmission retention.
    ///
    /// Fails with [`OxError::FrameTooLarge`] if adding `data` would exceed
    /// `max_buffer_bytes` (callers should backpressure reads from the local socket).
    pub fn enqueue_outbound(&mut self, data: &[u8]) -> Result<StreamChunk> {
        self.enqueue_outbound_at(data, Instant::now())
    }

    /// Like [`ReconnectableStreamBuffer::enqueue_outbound`] with an explicit clock instant.
    pub fn enqueue_outbound_at(&mut self, data: &[u8], now: Instant) -> Result<StreamChunk> {
        if self.outbound_eof {
            return Err(OxError::Protocol(
                "cannot enqueue outbound data after stream EOF".to_owned(),
            ));
        }
        let new_buffered = self.outbound_buffered_bytes.saturating_add(data.len());
        if new_buffered > self.config.max_buffer_bytes {
            return Err(OxError::FrameTooLarge {
                actual: new_buffered,
                max: self.config.max_buffer_bytes,
            });
        }

        let seq = self.outbound_next_seq;
        self.outbound_next_seq = self.outbound_next_seq.saturating_add(1);
        let offset = self.outbound_next_offset;
        self.outbound_next_offset = self
            .outbound_next_offset
            .checked_add(data.len() as u64)
            .ok_or_else(|| OxError::Protocol("outbound stream offset overflow".to_owned()))?;

        let chunk = StreamChunk {
            seq,
            offset,
            payload: data.to_vec(),
            eof: false,
        };

        if !data.is_empty() {
            self.outbound_buffered_bytes = new_buffered;
            self.outbound_queue.push_back(chunk.clone());
        }
        self.last_activity = now;
        Ok(chunk)
    }

    /// Mark outbound half-close (EOF) and queue an EOF sentinel chunk so the
    /// peer still receives EOF if the link disconnects before delivery.
    pub fn enqueue_outbound_eof(&mut self) -> StreamChunk {
        self.enqueue_outbound_eof_at(Instant::now())
    }

    /// Like [`ReconnectableStreamBuffer::enqueue_outbound_eof`] with an explicit instant.
    pub fn enqueue_outbound_eof_at(&mut self, now: Instant) -> StreamChunk {
        if self.outbound_eof {
            return StreamChunk {
                seq: self.outbound_next_seq.saturating_sub(1),
                offset: self.outbound_next_offset,
                payload: Vec::new(),
                eof: true,
            };
        }
        self.outbound_eof = true;
        let seq = self.outbound_next_seq;
        self.outbound_next_seq = self.outbound_next_seq.saturating_add(1);
        let chunk = StreamChunk {
            seq,
            offset: self.outbound_next_offset,
            payload: Vec::new(),
            eof: true,
        };
        self.outbound_queue.push_back(chunk.clone());
        self.last_activity = now;
        chunk
    }

    /// Acknowledge all outbound bytes strictly before `acked_offset`, freeing
    /// retained buffer memory. Returns the number of bytes freed.
    ///
    /// Out-of-order or regressive acknowledgements are safely ignored.
    pub fn ack_outbound(&mut self, acked_offset: u64) -> usize {
        self.ack_outbound_with_eof(acked_offset, false)
    }

    /// Acknowledge outbound bytes up to `acked_offset` and optionally acknowledge
    /// delivery of the outbound EOF marker. Returns the number of bytes freed.
    pub fn ack_outbound_with_eof(&mut self, acked_offset: u64, eof_acked: bool) -> usize {
        let clamped = acked_offset.min(self.outbound_next_offset);
        let mut freed = 0usize;

        if clamped > self.outbound_acked_offset {
            self.outbound_acked_offset = clamped;
            self.last_activity = Instant::now();

            while let Some(front) = self.outbound_queue.front_mut() {
                if front.payload.is_empty() && front.eof {
                    // Retain zero-byte EOF chunk until peer explicitly acks EOF.
                    break;
                }
                let end = front.offset.saturating_add(front.payload.len() as u64);
                if end <= clamped {
                    let removed = self.outbound_queue.pop_front().expect("front exists");
                    freed = freed.saturating_add(removed.payload.len());
                    self.outbound_buffered_bytes = self
                        .outbound_buffered_bytes
                        .saturating_sub(removed.payload.len());
                    if removed.eof && !eof_acked {
                        // Preserve unacknowledged EOF marker at `end`.
                        self.outbound_queue.push_front(StreamChunk {
                            seq: removed.seq,
                            offset: end,
                            payload: Vec::new(),
                            eof: true,
                        });
                        break;
                    }
                } else if front.offset < clamped {
                    // Partial acknowledgement within the front chunk: trim prefix.
                    let trim = (clamped - front.offset) as usize;
                    front.payload.drain(..trim);
                    front.offset = clamped;
                    freed = freed.saturating_add(trim);
                    self.outbound_buffered_bytes =
                        self.outbound_buffered_bytes.saturating_sub(trim);
                    break;
                } else {
                    break;
                }
            }
        }

        if eof_acked && self.outbound_eof {
            self.outbound_eof_acked = true;
            while let Some(front) = self.outbound_queue.front() {
                if front.payload.is_empty() && front.eof {
                    self.outbound_queue.pop_front();
                } else {
                    break;
                }
            }
        }

        freed
    }

    /// Inspect all unacknowledged outbound chunks starting from `peer_received_offset`
    /// without mutating acknowledgement state.
    pub fn pending_outbound_from(&self, peer_received_offset: u64) -> Result<Vec<StreamChunk>> {
        if peer_received_offset < self.outbound_acked_offset {
            return Err(OxError::Protocol(format!(
                "peer resume offset {peer_received_offset} regressed behind acked offset {}",
                self.outbound_acked_offset
            )));
        }
        if peer_received_offset > self.outbound_next_offset {
            return Err(OxError::Protocol(format!(
                "peer resume offset {peer_received_offset} exceeds sent offset {}",
                self.outbound_next_offset
            )));
        }

        let mut replay = Vec::new();
        for chunk in &self.outbound_queue {
            if chunk.payload.is_empty() && chunk.eof {
                if !self.outbound_eof_acked && chunk.offset >= peer_received_offset {
                    replay.push(chunk.clone());
                }
                continue;
            }
            let end = chunk.offset.saturating_add(chunk.payload.len() as u64);
            if end <= peer_received_offset {
                continue;
            }
            if chunk.offset < peer_received_offset {
                let skip = (peer_received_offset - chunk.offset) as usize;
                replay.push(StreamChunk {
                    seq: chunk.seq,
                    offset: peer_received_offset,
                    payload: chunk.payload[skip..].to_vec(),
                    eof: chunk.eof,
                });
            } else {
                replay.push(chunk.clone());
            }
        }

        Ok(replay)
    }

    /// Reconcile with the peer's advertised `peer_received_offset` upon reconnect:
    /// frees acknowledged prefix bytes and returns the exact chunks that must be
    /// retransmitted so zero bytes are lost or repeated.
    pub fn resume_outbound(&mut self, peer_received_offset: u64) -> Result<Vec<StreamChunk>> {
        self.resume_outbound_from_state(StreamResumeState {
            received_offset: peer_received_offset,
            last_inbound_seq: None,
            inbound_eof: false,
            outbound_eof: false,
        })
    }

    /// Reconcile using the peer's full [`StreamResumeState`] upon reconnect.
    pub fn resume_outbound_from_state(
        &mut self,
        peer_state: StreamResumeState,
    ) -> Result<Vec<StreamChunk>> {
        if peer_state.received_offset < self.outbound_acked_offset {
            return Err(OxError::Protocol(format!(
                "peer resume offset {} regressed behind acked offset {}",
                peer_state.received_offset, self.outbound_acked_offset
            )));
        }
        if peer_state.received_offset > self.outbound_next_offset {
            return Err(OxError::Protocol(format!(
                "peer resume offset {} exceeds sent offset {}",
                peer_state.received_offset, self.outbound_next_offset
            )));
        }

        self.ack_outbound_with_eof(peer_state.received_offset, peer_state.inbound_eof);
        self.mark_connected(Instant::now());
        self.pending_outbound_from(peer_state.received_offset)
    }

    /// Process an inbound [`StreamChunk`] from the peer, deduplicating already-seen
    /// byte ranges (including partial overlaps) and rejecting gaps.
    pub fn accept_inbound(&mut self, chunk: StreamChunk) -> Result<InboundDelivery> {
        let chunk_end = chunk
            .end_offset()
            .ok_or_else(|| OxError::Protocol("inbound stream chunk offset overflow".to_owned()))?;
        let expected = self.inbound_next_offset;

        if chunk.offset > expected {
            return Err(OxError::Protocol(format!(
                "inbound stream gap: expected offset {expected}, received {}",
                chunk.offset
            )));
        }

        self.last_activity = Instant::now();

        if chunk.payload.is_empty() {
            if chunk.eof && chunk.offset == expected && !self.inbound_eof {
                self.inbound_eof = true;
                self.last_inbound_seq = Some(
                    self.last_inbound_seq
                        .map_or(chunk.seq, |prev| prev.max(chunk.seq)),
                );
                return Ok(InboundDelivery {
                    data: None,
                    eof: true,
                    duplicate: false,
                });
            }
            return Ok(InboundDelivery {
                data: None,
                eof: false,
                duplicate: true,
            });
        }

        if chunk_end <= expected {
            let newly_eof = chunk.eof && chunk_end == expected && !self.inbound_eof;
            if newly_eof {
                self.inbound_eof = true;
                return Ok(InboundDelivery {
                    data: None,
                    eof: true,
                    duplicate: false,
                });
            }
            return Ok(InboundDelivery {
                data: None,
                eof: false,
                duplicate: true,
            });
        }

        let fresh = if chunk.offset < expected {
            let skip = (expected - chunk.offset) as usize;
            chunk.payload[skip..].to_vec()
        } else {
            chunk.payload
        };

        self.inbound_next_offset = chunk_end;
        self.last_inbound_seq = Some(
            self.last_inbound_seq
                .map_or(chunk.seq, |prev| prev.max(chunk.seq)),
        );
        let newly_eof = chunk.eof && !self.inbound_eof;
        if newly_eof {
            self.inbound_eof = true;
        }

        Ok(InboundDelivery {
            data: Some(fresh),
            eof: newly_eof,
            duplicate: false,
        })
    }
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

impl ReconnectableStreamHandle {
    /// Spawn a new single-owner [`ReconnectableStreamBuffer`] actor with an
    /// automatic disconnected idle-timeout watchdog.
    pub fn spawn(config: StreamBufferConfig) -> Self {
        let (tx, mut rx) = mpsc::channel::<StreamActorCmd>(256);
        tokio::spawn(async move {
            let mut state = ReconnectableStreamBuffer::new(config);
            loop {
                let maybe_expiry = state.time_until_expiry(Instant::now());
                let cmd = match maybe_expiry {
                    Some(rem) if rem.is_zero() => break,
                    Some(rem) => {
                        tokio::select! {
                            c = rx.recv() => c,
                            _ = tokio::time::sleep(rem) => {
                                if state.is_expired(Instant::now()) {
                                    break;
                                }
                                continue;
                            }
                        }
                    }
                    None => rx.recv().await,
                };

                let Some(cmd) = cmd else {
                    break;
                };

                match cmd {
                    StreamActorCmd::EnqueueOutbound { data, reply } => {
                        let _ = reply.send(state.enqueue_outbound(&data));
                    }
                    StreamActorCmd::EnqueueEof { reply } => {
                        let _ = reply.send(state.enqueue_outbound_eof());
                    }
                    StreamActorCmd::AckOutbound {
                        acked_offset,
                        eof_acked,
                        reply,
                    } => {
                        let _ = reply.send(state.ack_outbound_with_eof(acked_offset, eof_acked));
                    }
                    StreamActorCmd::AcceptInbound { chunk, reply } => {
                        let _ = reply.send(state.accept_inbound(chunk));
                    }
                    StreamActorCmd::Disconnect { reply } => {
                        state.mark_disconnected(Instant::now());
                        let _ = reply.send(());
                    }
                    StreamActorCmd::Resume { peer_state, reply } => {
                        let _ = reply.send(state.resume_outbound_from_state(peer_state));
                    }
                    StreamActorCmd::State { reply } => {
                        let now = Instant::now();
                        let _ = reply.send(StreamBufferSnapshot {
                            buffered_bytes: state.buffered_bytes(),
                            remaining_capacity: state.remaining_capacity(),
                            outbound_acked_offset: state.outbound_acked_offset(),
                            outbound_next_offset: state.outbound_next_offset(),
                            inbound_next_offset: state.inbound_next_offset(),
                            disconnected: state.is_disconnected(),
                            expired: state.is_expired(now),
                            resume_state: state.resume_state(),
                        });
                    }
                    StreamActorCmd::Shutdown => break,
                }
            }
        });
        Self { tx }
    }

    pub async fn enqueue_outbound(&self, data: Vec<u8>) -> Result<StreamChunk> {
        actor::ask(&self.tx, |reply| StreamActorCmd::EnqueueOutbound {
            data,
            reply,
        })
        .await?
    }

    pub async fn enqueue_outbound_eof(&self) -> Result<StreamChunk> {
        actor::ask(&self.tx, |reply| StreamActorCmd::EnqueueEof { reply }).await
    }

    pub async fn ack_outbound(&self, acked_offset: u64, eof_acked: bool) -> Result<usize> {
        actor::ask(&self.tx, |reply| StreamActorCmd::AckOutbound {
            acked_offset,
            eof_acked,
            reply,
        })
        .await
    }

    pub async fn accept_inbound(&self, chunk: StreamChunk) -> Result<InboundDelivery> {
        actor::ask(&self.tx, |reply| StreamActorCmd::AcceptInbound {
            chunk,
            reply,
        })
        .await?
    }

    pub async fn mark_disconnected(&self) -> Result<()> {
        actor::ask(&self.tx, |reply| StreamActorCmd::Disconnect { reply }).await
    }

    pub async fn resume_outbound(&self, peer_state: StreamResumeState) -> Result<Vec<StreamChunk>> {
        actor::ask(&self.tx, |reply| StreamActorCmd::Resume {
            peer_state,
            reply,
        })
        .await?
    }

    pub async fn snapshot(&self) -> Result<StreamBufferSnapshot> {
        actor::ask(&self.tx, |reply| StreamActorCmd::State { reply }).await
    }

    pub async fn shutdown(&self) {
        let _ = self.tx.send(StreamActorCmd::Shutdown).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reconnectable_buffer_survives_disconnect_without_loss_or_duplication() {
        let cfg = StreamBufferConfig {
            max_buffer_bytes: 1024,
            idle_timeout: Duration::from_secs(60),
        };
        let mut client = ReconnectableStreamBuffer::new(cfg);
        let mut server = ReconnectableStreamBuffer::new(cfg);
        let mut delivered_on_server = Vec::new();
        let mut delivered_on_client = Vec::new();

        // Phase 1: normal bidirectional traffic before disconnect.
        let c1 = client.enqueue_outbound(b"GET /status ").expect("c1");
        let d1 = server.accept_inbound(c1.clone()).expect("s accept c1");
        assert!(!d1.duplicate);
        delivered_on_server.extend_from_slice(d1.data.as_deref().unwrap());
        // Ack arrives on client.
        assert_eq!(client.ack_outbound(server.inbound_next_offset()), 12);
        assert_eq!(client.buffered_bytes(), 0);

        let s1 = server.enqueue_outbound(b"HTTP/1.1 ").expect("s1");
        let cs1 = client.accept_inbound(s1.clone()).expect("c accept s1");
        delivered_on_client.extend_from_slice(cs1.data.as_deref().unwrap());
        // Suppose server does NOT receive client's ack for s1 before QUIC drops!

        // Phase 2: QUIC link goes dark! Both sides continue enqueueing locally.
        let t0 = Instant::now();
        client.mark_disconnected(t0);
        server.mark_disconnected(t0);

        let c2 = client.enqueue_outbound(b"HTTP/1.1\r\n").expect("c2");
        let c3 = client.enqueue_outbound(b"Host: oxssh\r\n\r\n").expect("c3");
        // Suppose c2 reached server, but server's ack was lost in transit; c3 was dropped completely.
        let d2 = server.accept_inbound(c2.clone()).expect("s accept c2");
        delivered_on_server.extend_from_slice(d2.data.as_deref().unwrap());

        let _s2 = server.enqueue_outbound(b"200 OK\r\n\r\n").expect("s2");
        let _s_eof = server.enqueue_outbound_eof();

        assert!(!client.is_expired(t0 + Duration::from_secs(30)));
        assert!(client.is_expired(t0 + Duration::from_secs(60)));

        // Phase 3: QUIC reconnects! Exchange resume states.
        let server_state = server.resume_state();
        let client_state = client.resume_state();

        // Even if client blindly re-sends c1 & c2 (duplicates), server MUST deduplicate them!
        let dup1 = server.accept_inbound(c1).expect("dup c1");
        assert!(dup1.duplicate && dup1.data.is_none());
        let dup2 = server.accept_inbound(c2).expect("dup c2");
        assert!(dup2.duplicate && dup2.data.is_none());

        // Client reconciles against server_state -> only c3 is retransmitted!
        let c_replay = client
            .resume_outbound_from_state(server_state)
            .expect("client resume");
        assert_eq!(c_replay.len(), 1);
        assert_eq!(c_replay[0], c3);

        for chunk in c_replay {
            let d = server.accept_inbound(chunk).expect("s accept replay");
            assert!(!d.duplicate);
            if let Some(bytes) = d.data {
                delivered_on_server.extend_from_slice(&bytes);
            }
        }
        client.ack_outbound(server.inbound_next_offset());
        assert_eq!(client.buffered_bytes(), 0);

        // Server reconciles against client_state -> s1 was already received by client,
        // so only s2 + EOF are retransmitted!
        let s_replay = server
            .resume_outbound_from_state(client_state)
            .expect("server resume");
        assert_eq!(s_replay.len(), 2);
        assert_eq!(s_replay[0].payload, b"200 OK\r\n\r\n");
        assert!(s_replay[1].eof);

        let mut saw_server_eof = false;
        for chunk in s_replay {
            let d = client.accept_inbound(chunk).expect("c accept replay");
            if let Some(bytes) = d.data {
                delivered_on_client.extend_from_slice(&bytes);
            }
            if d.eof {
                saw_server_eof = true;
            }
        }
        assert!(saw_server_eof);
        server.ack_outbound_with_eof(client.inbound_next_offset(), client.inbound_eof());
        assert_eq!(server.buffered_bytes(), 0);

        // Exact byte-for-byte integrity across both directions!
        assert_eq!(
            delivered_on_server,
            b"GET /status HTTP/1.1\r\nHost: oxssh\r\n\r\n"
        );
        assert_eq!(delivered_on_client, b"HTTP/1.1 200 OK\r\n\r\n");
    }

    #[test]
    fn partial_overlap_and_mid_chunk_ack_preserve_exact_bytes() {
        let mut sender = ReconnectableStreamBuffer::new(StreamBufferConfig {
            max_buffer_bytes: 32,
            idle_timeout: Duration::from_secs(10),
        });
        let mut receiver = ReconnectableStreamBuffer::new(StreamBufferConfig::default());

        let c1 = sender.enqueue_outbound(b"0123456789").expect("enqueue");
        // Receiver already got first 4 bytes ("0123") via an earlier smaller split.
        let r0 = receiver
            .accept_inbound(StreamChunk {
                seq: 1,
                offset: 0,
                payload: b"0123".to_vec(),
                eof: false,
            })
            .expect("accept prefix");
        assert_eq!(r0.data.as_deref(), Some(b"0123".as_slice()));

        // Retransmitting full c1 overlaps 0..4 and yields ONLY fresh "456789".
        let r1 = receiver.accept_inbound(c1).expect("accept overlap");
        assert!(!r1.duplicate);
        assert_eq!(r1.data.as_deref(), Some(b"456789".as_slice()));
        assert_eq!(receiver.inbound_next_offset(), 10);

        // Mid-chunk ack on sender trims prefix and frees exact bytes.
        assert_eq!(sender.ack_outbound(4), 4);
        assert_eq!(sender.buffered_bytes(), 6);
        let replay = sender.resume_outbound(4).expect("resume mid-chunk");
        assert_eq!(replay.len(), 1);
        assert_eq!(replay[0].offset, 4);
        assert_eq!(replay[0].payload, b"456789");

        // Gap is rejected.
        let gap_err = receiver.accept_inbound(StreamChunk {
            seq: 99,
            offset: 12,
            payload: b"xx".to_vec(),
            eof: false,
        });
        assert!(matches!(gap_err, Err(OxError::Protocol(_))));

        // Buffer capacity cap enforced.
        let cap_err = sender.enqueue_outbound(&[b'Z'; 30]);
        assert!(matches!(cap_err, Err(OxError::FrameTooLarge { .. })));
    }

    #[tokio::test]
    async fn actor_handle_survives_reconnect_and_expires_after_idle_timeout() {
        let handle = ReconnectableStreamHandle::spawn(StreamBufferConfig {
            max_buffer_bytes: 4096,
            idle_timeout: Duration::from_millis(80),
        });

        let c1 = handle.enqueue_outbound(b"alpha-".to_vec()).await.expect("c1");
        let c2 = handle.enqueue_outbound(b"beta".to_vec()).await.expect("c2");
        assert_eq!(c1.offset, 0);
        assert_eq!(c2.offset, 6);

        // Disconnect and resume before timeout expires.
        handle.mark_disconnected().await.expect("disconnect");
        tokio::time::sleep(Duration::from_millis(20)).await;
        let replay = handle
            .resume_outbound(StreamResumeState {
                received_offset: 6,
                last_inbound_seq: Some(1),
                inbound_eof: false,
                outbound_eof: false,
            })
            .await
            .expect("resume");
        assert_eq!(replay, vec![c2]);

        let snap = handle.snapshot().await.expect("snapshot");
        assert!(!snap.disconnected);
        assert_eq!(snap.outbound_acked_offset, 6);
        assert_eq!(snap.buffered_bytes, 4);

        // Now disconnect and let idle timeout expire -> actor shuts down cleanly.
        handle.mark_disconnected().await.expect("disconnect 2");
        tokio::time::sleep(Duration::from_millis(140)).await;
        assert!(
            matches!(handle.snapshot().await, Err(OxError::ActorClosed(_))),
            "disconnected forward actor must expire after idle_timeout"
        );
    }
}

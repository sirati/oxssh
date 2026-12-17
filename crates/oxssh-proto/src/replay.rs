//! Lock-free anti-replay and dual-UDP handshake deduplication state machine & actor.
//!
//! When the client sends two redundant UDP handshakes (`attempt_idx = 0` and `1`)
//! sharing the same `handshake_id`, the first valid packet wins (`AcceptFirst`).
//! When the sibling packet (`attempt_idx = 1` after `0`, or vice versa) arrives
//! within the replay window, it is classified as `BenignDuplicate` (dropped cleanly
//! without creating a second session or penalizing the peer). Any replay of an
//! already-seen `(handshake_id, attempt_idx)` or any timestamp outside
//! `±ZERO_RTT_REPLAY_WINDOW_MS` is rejected as an attack (`ReplayAttack` / `ExpiredTimestamp`).

use std::collections::{HashMap, VecDeque};

use oxssh_core::{HandshakeId, Result, ZERO_RTT_REPLAY_WINDOW_MS, actor::ask};
use tokio::sync::{mpsc, oneshot};

/// Maximum entries retained in the replay/dedup cache to bound memory under DDoS.
pub const MAX_REPLAY_CACHE_ENTRIES: usize = 65_536;

/// Outcome of validating a 0-RTT or dual-UDP handshake attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DedupOutcome {
    /// First valid arrival for this `handshake_id` — proceed to create/resume session.
    AcceptFirst,
    /// Sibling redundant packet (`attempt_idx` differs, same `handshake_id`) — drop cleanly.
    BenignDuplicate { winning_attempt: u8 },
    /// Replay, invalid attempt index, or no capacity to safely track a new handshake.
    ReplayAttack,
    /// Timestamp outside `±window_ms` — reject!
    ExpiredTimestamp,
}

#[derive(Debug, Clone, Copy)]
struct HandshakeRecord {
    winning_attempt: u8,
    seen_attempts_mask: u8,
    recorded_at_ms: u64,
}

/// Single-owner pure state machine (zero locks) for anti-replay and dual-UDP dedup.
pub struct ReplayDedupTable {
    window_ms: u64,
    max_entries: usize,
    // Once records have expired, a clock rollback must never reopen their validity window.
    oldest_valid_ms: u64,
    records: HashMap<HandshakeId, HandshakeRecord>,
    expiry_queue: VecDeque<(u64, HandshakeId)>,
}

impl ReplayDedupTable {
    pub fn new(window_ms: u64, max_entries: usize) -> Self {
        Self {
            window_ms,
            max_entries: max_entries.max(16),
            oldest_valid_ms: 0,
            records: HashMap::new(),
            expiry_queue: VecDeque::new(),
        }
    }

    pub fn with_defaults() -> Self {
        Self::new(ZERO_RTT_REPLAY_WINDOW_MS, MAX_REPLAY_CACHE_ENTRIES)
    }

    /// Retain through the inclusive validity boundary, even for future-dated packets.
    fn gc(&mut self, now_ms: u64) {
        let retention = self.window_ms.saturating_mul(2);
        while let Some(&(ts, hid)) = self.expiry_queue.front() {
            if now_ms.saturating_sub(ts) <= retention {
                break;
            }
            self.expiry_queue.pop_front();
            if let Some(rec) = self.records.get(&hid)
                && rec.recorded_at_ms == ts
            {
                self.records.remove(&hid);
            }
        }
    }

    /// Validate and record a handshake attempt.
    /// `attempt_idx` must be `0` or `1` (the two dual-UDP sockets) or `2` (TCP fallback).
    pub fn check_and_record(
        &mut self,
        handshake_id: HandshakeId,
        attempt_idx: u8,
        packet_timestamp_ms: u64,
        now_ms: u64,
    ) -> DedupOutcome {
        if attempt_idx > 2 {
            return DedupOutcome::ReplayAttack;
        }
        let delta = now_ms.abs_diff(packet_timestamp_ms);
        if delta > self.window_ms || packet_timestamp_ms < self.oldest_valid_ms {
            return DedupOutcome::ExpiredTimestamp;
        }

        self.oldest_valid_ms = self.oldest_valid_ms.max(now_ms.saturating_sub(self.window_ms));
        self.gc(now_ms);
        let bit = 1u8 << attempt_idx;

        if let Some(rec) = self.records.get_mut(&handshake_id) {
            if rec.seen_attempts_mask & bit != 0 {
                return DedupOutcome::ReplayAttack;
            }
            rec.seen_attempts_mask |= bit;
            return DedupOutcome::BenignDuplicate {
                winning_attempt: rec.winning_attempt,
            };
        }

        // Evicting a live record would make its original packet acceptable again.
        if self.records.len() >= self.max_entries {
            return DedupOutcome::ReplayAttack;
        }

        self.records.insert(
            handshake_id,
            HandshakeRecord {
                winning_attempt: attempt_idx,
                seen_attempts_mask: bit,
                recorded_at_ms: now_ms,
            },
        );
        self.expiry_queue.push_back((now_ms, handshake_id));
        DedupOutcome::AcceptFirst
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }
}

enum ReplayCmd {
    Check {
        handshake_id: HandshakeId,
        attempt_idx: u8,
        packet_timestamp_ms: u64,
        now_ms: u64,
        reply: oneshot::Sender<DedupOutcome>,
    },
    Stats {
        reply: oneshot::Sender<usize>,
    },
}

/// Lock-free async handle to the `ReplayDedupTable` actor.
#[derive(Clone)]
pub struct ReplayHandle {
    tx: mpsc::Sender<ReplayCmd>,
}

impl ReplayHandle {
    pub fn spawn(window_ms: u64, max_entries: usize) -> Self {
        let (tx, mut rx) = mpsc::channel::<ReplayCmd>(4096);
        let mut table = ReplayDedupTable::new(window_ms, max_entries);
        tokio::spawn(async move {
            while let Some(cmd) = rx.recv().await {
                match cmd {
                    ReplayCmd::Check {
                        handshake_id,
                        attempt_idx,
                        packet_timestamp_ms,
                        now_ms,
                        reply,
                    } => {
                        let out = table.check_and_record(
                            handshake_id,
                            attempt_idx,
                            packet_timestamp_ms,
                            now_ms,
                        );
                        let _ = reply.send(out);
                    }
                    ReplayCmd::Stats { reply } => {
                        let _ = reply.send(table.len());
                    }
                }
            }
        });
        Self { tx }
    }

    pub async fn check_and_record(
        &self,
        handshake_id: HandshakeId,
        attempt_idx: u8,
        packet_timestamp_ms: u64,
        now_ms: u64,
    ) -> Result<DedupOutcome> {
        ask(&self.tx, |reply| ReplayCmd::Check {
            handshake_id,
            attempt_idx,
            packet_timestamp_ms,
            now_ms,
            reply,
        })
        .await
    }

    pub async fn cached_count(&self) -> Result<usize> {
        ask(&self.tx, |reply| ReplayCmd::Stats { reply }).await
    }
}

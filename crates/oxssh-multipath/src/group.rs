//! Shared starting-request identification, authenticated multipath join tokens,
//! and lock-free single-owner multipath group bonding registry.
//!
//! When dual-stack IPv4+IPv6 and multi-target parallel dialing receive multiple
//! healthy sibling responses for the same starting `handshake_id`, each path
//! presents an authenticated [`MultipathJoinPacket`]. Instead of discarding
//! sibling paths, [`MultipathGroupRegistry`] bonds every authenticated distinct
//! path into the same logical connection group while strictly rejecting replays,
//! tampered MACs, and expired timestamps.
//!
//! Zero locks, `#![forbid(unsafe_code)]`.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::net::SocketAddr;

use oxssh_core::actor::ask;
use oxssh_core::{HandshakeId, OxError, Result, ZERO_RTT_REPLAY_WINDOW_MS};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, oneshot};

use crate::targets::AddrFamily;

/// Default maximum simultaneous physical paths bonded into one logical multipath group.
pub const MAX_PATHS_PER_GROUP: usize = 8;

/// Default maximum active groups retained in [`MultipathGroupRegistry`] to bound memory.
pub const MAX_MULTIPATH_GROUPS: usize = 65_536;

/// Default maximum clock skew / replay window for [`MultipathJoinPacket`] (30s).
pub const DEFAULT_JOIN_MAX_SKEW_MS: u64 = ZERO_RTT_REPLAY_WINDOW_MS;

/// Wire prefix identifying a serialized [`MultipathJoinPacket`].
pub const MULTIPATH_JOIN_MAGIC: &[u8; 4] = b"OXMP";

/// Current binary wire version of [`MultipathJoinPacket`].
pub const MULTIPATH_JOIN_VERSION: u8 = 1;

/// Exact encoded byte length of [`MultipathJoinPacket::to_bytes`].
/// Layout: magic(4) + version(1) + handshake_id(16) + group_id(16) + path_id(4)
/// + attempt_idx(1) + timestamp_ms(8) + join_mac(32) = 82 bytes.
pub const MULTIPATH_JOIN_WIRE_LEN: usize = 4 + 1 + 16 + 16 + 4 + 1 + 8 + 32;

const JOIN_MAC_DOMAIN: &[u8] = b"oxssh-multipath-join-v1";
const GROUP_SECRET_DOMAIN: &str = "oxssh-multipath-group-secret-v1";

/// 128-bit identifier for a bonded multipath connection group.
///
/// Can be derived directly from the starting request's [`HandshakeId`] so every
/// concurrent IPv4/IPv6/multi-target dial attempt carries the same group ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct MultipathGroupId(pub [u8; 16]);

impl MultipathGroupId {
    /// Derive a [`MultipathGroupId`] directly from a [`HandshakeId`].
    pub const fn from_handshake(handshake_id: HandshakeId) -> Self {
        Self(handshake_id.0)
    }

    /// Generate a cryptographically random [`MultipathGroupId`].
    pub fn random() -> Self {
        let mut bytes = [0u8; 16];
        rand::rng().fill_bytes(&mut bytes);
        Self(bytes)
    }
}

impl From<HandshakeId> for MultipathGroupId {
    fn from(handshake_id: HandshakeId) -> Self {
        Self::from_handshake(handshake_id)
    }
}

impl fmt::Display for MultipathGroupId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex::encode(self.0))
    }
}

/// Unique identifier for a physical path within a multipath group.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct PathId(pub u32);

impl fmt::Display for PathId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "path#{}", self.0)
    }
}

/// Operational lifecycle state of a physical path in a multipath group.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PathState {
    Connecting,
    Active,
    Degraded,
    Standby,
    Dead,
}

impl PathState {
    pub const fn is_usable(self) -> bool {
        matches!(self, Self::Active | Self::Degraded | Self::Standby)
    }
}

/// Identity metadata describing a physical transport path.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
pub struct PathIdentity {
    pub path_id: PathId,
    pub remote_addr: SocketAddr,
    pub family: AddrFamily,
    pub transport: &'static str,
}

impl PathIdentity {
    pub const fn new(path_id: PathId, remote_addr: SocketAddr, transport: &'static str) -> Self {
        Self {
            path_id,
            remote_addr,
            family: AddrFamily::from_socket_addr(remote_addr),
            transport,
        }
    }
}

/// Derive a 256-bit group join secret from a handshake ID and shared session/exporter key material.
pub fn derive_group_secret(handshake_id: HandshakeId, shared_key_material: &[u8]) -> [u8; 32] {
    let mut input = Vec::with_capacity(16 + shared_key_material.len());
    input.extend_from_slice(&handshake_id.0);
    input.extend_from_slice(shared_key_material);
    blake3::derive_key(GROUP_SECRET_DOMAIN, &input)
}

/// Authenticated wire packet binding a sibling connection attempt to the same
/// starting request (`handshake_id`) and [`MultipathGroupId`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MultipathJoinPacket {
    pub handshake_id: HandshakeId,
    pub group_id: MultipathGroupId,
    pub path_id: PathId,
    pub attempt_idx: u8,
    pub timestamp_ms: u64,
    pub join_mac: [u8; 32],
}

impl MultipathJoinPacket {
    fn compute_mac(
        group_secret: &[u8; 32],
        handshake_id: HandshakeId,
        group_id: MultipathGroupId,
        path_id: PathId,
        attempt_idx: u8,
        timestamp_ms: u64,
    ) -> blake3::Hash {
        let mut msg = [0u8; JOIN_MAC_DOMAIN.len() + 16 + 16 + 4 + 1 + 8];
        let mut off = 0;
        msg[off..off + JOIN_MAC_DOMAIN.len()].copy_from_slice(JOIN_MAC_DOMAIN);
        off += JOIN_MAC_DOMAIN.len();
        msg[off..off + 16].copy_from_slice(&handshake_id.0);
        off += 16;
        msg[off..off + 16].copy_from_slice(&group_id.0);
        off += 16;
        msg[off..off + 4].copy_from_slice(&path_id.0.to_be_bytes());
        off += 4;
        msg[off] = attempt_idx;
        off += 1;
        msg[off..off + 8].copy_from_slice(&timestamp_ms.to_be_bytes());
        blake3::keyed_hash(group_secret, &msg)
    }

    /// Create and sign a [`MultipathJoinPacket`] using a BLAKE3 keyed MAC.
    pub fn sign(
        group_secret: &[u8; 32],
        handshake_id: HandshakeId,
        group_id: MultipathGroupId,
        path_id: PathId,
        attempt_idx: u8,
        timestamp_ms: u64,
    ) -> Self {
        let mac = Self::compute_mac(
            group_secret,
            handshake_id,
            group_id,
            path_id,
            attempt_idx,
            timestamp_ms,
        );
        Self {
            handshake_id,
            group_id,
            path_id,
            attempt_idx,
            timestamp_ms,
            join_mac: *mac.as_bytes(),
        }
    }

    /// Convenience constructor deriving `group_id` directly from `handshake_id`.
    pub fn sign_for_handshake(
        group_secret: &[u8; 32],
        handshake_id: HandshakeId,
        path_id: PathId,
        attempt_idx: u8,
        timestamp_ms: u64,
    ) -> Self {
        Self::sign(
            group_secret,
            handshake_id,
            MultipathGroupId::from_handshake(handshake_id),
            path_id,
            attempt_idx,
            timestamp_ms,
        )
    }

    /// Verify timestamp freshness (`±max_skew_ms`) and constant-time keyed MAC validity.
    pub fn verify(
        &self,
        group_secret: &[u8; 32],
        now_ms: u64,
        max_skew_ms: u64,
    ) -> Result<()> {
        if now_ms.abs_diff(self.timestamp_ms) > max_skew_ms {
            return Err(OxError::ReplayRejected(format!(
                "multipath join timestamp {} outside ±{}ms window (now={})",
                self.timestamp_ms, max_skew_ms, now_ms
            )));
        }

        let expected = Self::compute_mac(
            group_secret,
            self.handshake_id,
            self.group_id,
            self.path_id,
            self.attempt_idx,
            self.timestamp_ms,
        );

        // `blake3::Hash::eq` performs constant-time comparison across all 32 bytes.
        let provided = blake3::Hash::from_bytes(self.join_mac);
        if provided != expected {
            return Err(OxError::AuthFailed(
                "invalid multipath join MAC".into(),
            ));
        }
        Ok(())
    }

    /// Encode this packet into a compact fixed-size 82-byte binary representation.
    pub fn to_bytes(&self) -> [u8; MULTIPATH_JOIN_WIRE_LEN] {
        let mut out = [0u8; MULTIPATH_JOIN_WIRE_LEN];
        out[0..4].copy_from_slice(MULTIPATH_JOIN_MAGIC);
        out[4] = MULTIPATH_JOIN_VERSION;
        out[5..21].copy_from_slice(&self.handshake_id.0);
        out[21..37].copy_from_slice(&self.group_id.0);
        out[37..41].copy_from_slice(&self.path_id.0.to_be_bytes());
        out[41] = self.attempt_idx;
        out[42..50].copy_from_slice(&self.timestamp_ms.to_be_bytes());
        out[50..82].copy_from_slice(&self.join_mac);
        out
    }

    /// Decode a [`MultipathJoinPacket`] from its 82-byte binary wire representation.
    pub fn from_bytes(buf: &[u8]) -> Result<Self> {
        if buf.len() != MULTIPATH_JOIN_WIRE_LEN {
            return Err(OxError::Protocol(format!(
                "invalid MultipathJoinPacket length: expected {MULTIPATH_JOIN_WIRE_LEN}, got {}",
                buf.len()
            )));
        }
        if &buf[0..4] != MULTIPATH_JOIN_MAGIC {
            return Err(OxError::Protocol(
                "invalid MultipathJoinPacket magic prefix".into(),
            ));
        }
        if buf[4] != MULTIPATH_JOIN_VERSION {
            return Err(OxError::Protocol(format!(
                "unsupported MultipathJoinPacket version {}",
                buf[4]
            )));
        }

        let mut handshake_bytes = [0u8; 16];
        handshake_bytes.copy_from_slice(&buf[5..21]);
        let mut group_bytes = [0u8; 16];
        group_bytes.copy_from_slice(&buf[21..37]);
        let path_id = u32::from_be_bytes([buf[37], buf[38], buf[39], buf[40]]);
        let attempt_idx = buf[41];
        let timestamp_ms = u64::from_be_bytes([
            buf[42], buf[43], buf[44], buf[45], buf[46], buf[47], buf[48], buf[49],
        ]);
        let mut join_mac = [0u8; 32];
        join_mac.copy_from_slice(&buf[50..82]);

        Ok(Self {
            handshake_id: HandshakeId(handshake_bytes),
            group_id: MultipathGroupId(group_bytes),
            path_id: PathId(path_id),
            attempt_idx,
            timestamp_ms,
            join_mac,
        })
    }
}

/// Decision returned when admitting a path into [`MultipathGroupRegistry`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JoinOutcome {
    /// First authenticated path for this `handshake_id`; creates a new bonded group.
    Primary {
        group_id: MultipathGroupId,
        path_id: PathId,
    },
    /// Subsequent distinct path authenticated for an existing group; bonded as sibling!
    JoinedSibling {
        group_id: MultipathGroupId,
        path_id: PathId,
        active_paths: usize,
    },
    /// Group already holds `max_paths` live paths.
    GroupFull {
        group_id: MultipathGroupId,
        max_paths: usize,
    },
    /// Replay cache full, duplicate/replayed `(group_id, path_id, attempt_idx)` or already-live `path_id`.
    ReplayRejected,
    /// Invalid keyed MAC, mismatched secret/group binding, or expired timestamp.
    AuthFailed,
}

/// Snapshot of a single path within a multipath group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathRecord {
    pub identity: PathIdentity,
    pub state: PathState,
    pub attempt_idx: u8,
    pub joined_at_ms: u64,
}

/// Read-only snapshot of an active multipath group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupSnapshot {
    pub group_id: MultipathGroupId,
    pub handshake_id: HandshakeId,
    pub paths: Vec<PathRecord>,
    pub active_count: usize,
    pub created_at_ms: u64,
}

/// Configuration parameters for [`MultipathGroupTable`] and [`MultipathGroupRegistry`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MultipathGroupConfig {
    pub max_paths_per_group: usize,
    pub max_groups: usize,
    pub max_skew_ms: u64,
    pub max_replay_entries: usize,
}

impl Default for MultipathGroupConfig {
    fn default() -> Self {
        Self {
            max_paths_per_group: MAX_PATHS_PER_GROUP,
            max_groups: MAX_MULTIPATH_GROUPS,
            max_skew_ms: DEFAULT_JOIN_MAX_SKEW_MS,
            max_replay_entries: MAX_MULTIPATH_GROUPS * 4,
        }
    }
}

struct GroupEntry {
    group_id: MultipathGroupId,
    handshake_id: HandshakeId,
    group_secret: [u8; 32],
    paths: HashMap<PathId, PathRecord>,
    created_at_ms: u64,
}

impl GroupEntry {
    fn active_count(&self) -> usize {
        self.paths
            .values()
            .filter(|r| r.state == PathState::Active)
            .count()
    }

    fn snapshot(&self) -> GroupSnapshot {
        let mut paths: Vec<PathRecord> = self.paths.values().cloned().collect();
        paths.sort_by_key(|p| p.identity.path_id);
        GroupSnapshot {
            group_id: self.group_id,
            handshake_id: self.handshake_id,
            active_count: self.active_count(),
            paths,
            created_at_ms: self.created_at_ms,
        }
    }
}

type ReplayKey = (MultipathGroupId, PathId, u8);

/// Pure, deterministic, zero-lock state machine tracking multipath groups and
/// per-`(group_id, path_id, attempt_idx)` anti-replay records.
pub struct MultipathGroupTable {
    cfg: MultipathGroupConfig,
    by_handshake: HashMap<HandshakeId, MultipathGroupId>,
    groups: HashMap<MultipathGroupId, GroupEntry>,
    group_order: VecDeque<MultipathGroupId>,
    seen_joins: HashMap<ReplayKey, u64>,
    replay_expiry: VecDeque<(u64, ReplayKey)>,
}

impl MultipathGroupTable {
    pub fn new(cfg: MultipathGroupConfig) -> Self {
        Self {
            cfg: MultipathGroupConfig {
                max_paths_per_group: cfg.max_paths_per_group.max(1),
                max_groups: cfg.max_groups.max(1),
                max_skew_ms: cfg.max_skew_ms,
                max_replay_entries: cfg.max_replay_entries.max(1),
            },
            by_handshake: HashMap::new(),
            groups: HashMap::new(),
            group_order: VecDeque::new(),
            seen_joins: HashMap::new(),
            replay_expiry: VecDeque::new(),
        }
    }

    pub fn with_defaults() -> Self {
        Self::new(MultipathGroupConfig::default())
    }

    fn gc_replays(&mut self, now_ms: u64) {
        // A future-dated join can remain valid through arrival + 2 * skew, inclusive.
        let retention = self.cfg.max_skew_ms.saturating_mul(2);
        while let Some(&(ts, key)) = self.replay_expiry.front() {
            if now_ms.saturating_sub(ts) <= retention {
                break;
            }
            self.replay_expiry.pop_front();
            if let Some(&recorded_ts) = self.seen_joins.get(&key)
                && recorded_ts == ts
            {
                self.seen_joins.remove(&key);
            }
        }
    }

    fn evict_oldest_group_if_full(&mut self) {
        while self.groups.len() >= self.cfg.max_groups {
            let Some(oldest_gid) = self.group_order.pop_front() else {
                break;
            };
            if let Some(removed) = self.groups.remove(&oldest_gid) {
                self.by_handshake.remove(&removed.handshake_id);
            }
        }
    }

    /// Admit a primary or sibling path presenting a signed [`MultipathJoinPacket`].
    ///
    /// - On first valid arrival for `handshake_id`, creates a new group bound to `group_secret`
    ///   and returns [`JoinOutcome::Primary`].
    /// - On subsequent distinct path arrivals for the same `handshake_id`, verifies against the
    ///   group's stored `group_secret` (and ensures `group_secret` matches) and admits the path
    ///   as [`JoinOutcome::JoinedSibling`].
    /// - Invalid MACs, secret mismatches, or expired timestamps return [`JoinOutcome::AuthFailed`].
    /// - Exact `(group_id, path_id, attempt_idx)` replays or already-live duplicate `path_id`s
    ///   return [`JoinOutcome::ReplayRejected`].
    pub fn admit_path(
        &mut self,
        packet: &MultipathJoinPacket,
        group_secret: &[u8; 32],
        identity: PathIdentity,
        now_ms: u64,
    ) -> JoinOutcome {
        if identity.path_id != packet.path_id {
            return JoinOutcome::AuthFailed;
        }

        if packet
            .verify(group_secret, now_ms, self.cfg.max_skew_ms)
            .is_err()
        {
            return JoinOutcome::AuthFailed;
        }

        self.gc_replays(now_ms);
        let replay_key = (packet.group_id, packet.path_id, packet.attempt_idx);

        if let Some(&existing_gid) = self.by_handshake.get(&packet.handshake_id) {
            if existing_gid != packet.group_id {
                return JoinOutcome::AuthFailed;
            }
            let Some(group) = self.groups.get_mut(&existing_gid) else {
                return JoinOutcome::AuthFailed;
            };

            // Constant-time secret binding check against the group's authoritative secret.
            if blake3::Hash::from_bytes(group.group_secret)
                != blake3::Hash::from_bytes(*group_secret)
            {
                return JoinOutcome::AuthFailed;
            }

            if self.seen_joins.contains_key(&replay_key)
                || self.seen_joins.len() >= self.cfg.max_replay_entries
            {
                return JoinOutcome::ReplayRejected;
            }

            // Reject duplicate active/live path_id; allow re-joining only if previously marked Dead.
            if let Some(existing_path) = group.paths.get(&packet.path_id) {
                if existing_path.state != PathState::Dead {
                    return JoinOutcome::ReplayRejected;
                }
            } else if group.paths.len() >= self.cfg.max_paths_per_group {
                // Reclaim a dead record before admitting a distinct replacement.
                if let Some(dead) = group.paths.iter().find_map(|(&id, path)| {
                    (path.state == PathState::Dead).then_some(id)
                }) {
                    group.paths.remove(&dead);
                } else {
                    return JoinOutcome::GroupFull {
                        group_id: existing_gid,
                        max_paths: self.cfg.max_paths_per_group,
                    };
                }
            }

            self.seen_joins.insert(replay_key, now_ms);
            self.replay_expiry.push_back((now_ms, replay_key));

            group.paths.insert(
                packet.path_id,
                PathRecord {
                    identity,
                    state: PathState::Active,
                    attempt_idx: packet.attempt_idx,
                    joined_at_ms: now_ms,
                },
            );

            return JoinOutcome::JoinedSibling {
                group_id: existing_gid,
                path_id: packet.path_id,
                active_paths: group.active_count(),
            };
        }

        // Prevent hijacking an existing group_id under a different handshake_id.
        if self.groups.contains_key(&packet.group_id) {
            return JoinOutcome::AuthFailed;
        }

        // Reject replay of a join packet from a previously closed group within the window.
        if self.seen_joins.contains_key(&replay_key)
            || self.seen_joins.len() >= self.cfg.max_replay_entries
        {
            return JoinOutcome::ReplayRejected;
        }

        self.evict_oldest_group_if_full();

        self.seen_joins.insert(replay_key, now_ms);
        self.replay_expiry.push_back((now_ms, replay_key));

        let mut paths = HashMap::with_capacity(self.cfg.max_paths_per_group.min(8));
        paths.insert(
            packet.path_id,
            PathRecord {
                identity,
                state: PathState::Active,
                attempt_idx: packet.attempt_idx,
                joined_at_ms: now_ms,
            },
        );

        let entry = GroupEntry {
            group_id: packet.group_id,
            handshake_id: packet.handshake_id,
            group_secret: *group_secret,
            paths,
            created_at_ms: now_ms,
        };
        self.by_handshake
            .insert(packet.handshake_id, packet.group_id);
        self.groups.insert(packet.group_id, entry);
        self.group_order.push_back(packet.group_id);

        JoinOutcome::Primary {
            group_id: packet.group_id,
            path_id: packet.path_id,
        }
    }

    /// Admit a sibling path to an ALREADY-CREATED group using the group's stored secret.
    pub fn admit_sibling(
        &mut self,
        packet: &MultipathJoinPacket,
        identity: PathIdentity,
        now_ms: u64,
    ) -> JoinOutcome {
        let Some(&gid) = self.by_handshake.get(&packet.handshake_id) else {
            return JoinOutcome::AuthFailed;
        };
        let Some(secret) = self.groups.get(&gid).map(|g| g.group_secret) else {
            return JoinOutcome::AuthFailed;
        };
        self.admit_path(packet, &secret, identity, now_ms)
    }

    /// Update the operational state of a bonded path.
    pub fn set_path_state(
        &mut self,
        group_id: MultipathGroupId,
        path_id: PathId,
        state: PathState,
    ) -> bool {
        if let Some(group) = self.groups.get_mut(&group_id)
            && let Some(rec) = group.paths.get_mut(&path_id)
        {
            rec.state = state;
            return true;
        }
        false
    }

    /// Remove a path from a group.
    pub fn remove_path(&mut self, group_id: MultipathGroupId, path_id: PathId) -> bool {
        if let Some(group) = self.groups.get_mut(&group_id) {
            return group.paths.remove(&path_id).is_some();
        }
        false
    }

    /// Close and remove an entire multipath group (anti-replay records remain until expiry).
    pub fn close_group(&mut self, group_id: MultipathGroupId) -> bool {
        if let Some(removed) = self.groups.remove(&group_id) {
            self.by_handshake.remove(&removed.handshake_id);
            self.group_order.retain(|gid| *gid != group_id);
            return true;
        }
        false
    }

    pub fn get_group(&self, group_id: MultipathGroupId) -> Option<GroupSnapshot> {
        self.groups.get(&group_id).map(GroupEntry::snapshot)
    }

    pub fn lookup_by_handshake(&self, handshake_id: HandshakeId) -> Option<GroupSnapshot> {
        let gid = self.by_handshake.get(&handshake_id)?;
        self.groups.get(gid).map(GroupEntry::snapshot)
    }

    pub fn group_count(&self) -> usize {
        self.groups.len()
    }
}

enum GroupCmd {
    Admit {
        packet: MultipathJoinPacket,
        group_secret: [u8; 32],
        identity: PathIdentity,
        now_ms: u64,
        reply: oneshot::Sender<JoinOutcome>,
    },
    AdmitSibling {
        packet: MultipathJoinPacket,
        identity: PathIdentity,
        now_ms: u64,
        reply: oneshot::Sender<JoinOutcome>,
    },
    SetPathState {
        group_id: MultipathGroupId,
        path_id: PathId,
        state: PathState,
        reply: oneshot::Sender<bool>,
    },
    RemovePath {
        group_id: MultipathGroupId,
        path_id: PathId,
        reply: oneshot::Sender<bool>,
    },
    CloseGroup {
        group_id: MultipathGroupId,
        reply: oneshot::Sender<bool>,
    },
    GetGroup {
        group_id: MultipathGroupId,
        reply: oneshot::Sender<Option<GroupSnapshot>>,
    },
    LookupByHandshake {
        handshake_id: HandshakeId,
        reply: oneshot::Sender<Option<GroupSnapshot>>,
    },
    GroupCount {
        reply: oneshot::Sender<usize>,
    },
}

/// Single-owner Tokio actor hosting [`MultipathGroupTable`] with zero locks.
pub struct MultipathGroupRegistry;

impl MultipathGroupRegistry {
    /// Spawn the lock-free multipath group registry actor with default configuration.
    pub fn spawn_default() -> MultipathGroupHandle {
        Self::spawn(MultipathGroupConfig::default())
    }

    /// Spawn the lock-free multipath group registry actor with explicit configuration.
    pub fn spawn(cfg: MultipathGroupConfig) -> MultipathGroupHandle {
        let (tx, mut rx) = mpsc::channel::<GroupCmd>(2048);
        let mut table = MultipathGroupTable::new(cfg);

        tokio::spawn(async move {
            while let Some(cmd) = rx.recv().await {
                match cmd {
                    GroupCmd::Admit {
                        packet,
                        group_secret,
                        identity,
                        now_ms,
                        reply,
                    } => {
                        let out = table.admit_path(&packet, &group_secret, identity, now_ms);
                        let _ = reply.send(out);
                    }
                    GroupCmd::AdmitSibling {
                        packet,
                        identity,
                        now_ms,
                        reply,
                    } => {
                        let out = table.admit_sibling(&packet, identity, now_ms);
                        let _ = reply.send(out);
                    }
                    GroupCmd::SetPathState {
                        group_id,
                        path_id,
                        state,
                        reply,
                    } => {
                        let _ = reply.send(table.set_path_state(group_id, path_id, state));
                    }
                    GroupCmd::RemovePath {
                        group_id,
                        path_id,
                        reply,
                    } => {
                        let _ = reply.send(table.remove_path(group_id, path_id));
                    }
                    GroupCmd::CloseGroup { group_id, reply } => {
                        let _ = reply.send(table.close_group(group_id));
                    }
                    GroupCmd::GetGroup { group_id, reply } => {
                        let _ = reply.send(table.get_group(group_id));
                    }
                    GroupCmd::LookupByHandshake {
                        handshake_id,
                        reply,
                    } => {
                        let _ = reply.send(table.lookup_by_handshake(handshake_id));
                    }
                    GroupCmd::GroupCount { reply } => {
                        let _ = reply.send(table.group_count());
                    }
                }
            }
        });

        MultipathGroupHandle { tx }
    }
}

/// Cloneable, lock-free handle to a running [`MultipathGroupRegistry`] actor.
#[derive(Clone)]
pub struct MultipathGroupHandle {
    tx: mpsc::Sender<GroupCmd>,
}

impl MultipathGroupHandle {
    pub async fn admit_path(
        &self,
        packet: MultipathJoinPacket,
        group_secret: [u8; 32],
        identity: PathIdentity,
        now_ms: u64,
    ) -> Result<JoinOutcome> {
        ask(&self.tx, |reply| GroupCmd::Admit {
            packet,
            group_secret,
            identity,
            now_ms,
            reply,
        })
        .await
    }

    pub async fn admit_sibling(
        &self,
        packet: MultipathJoinPacket,
        identity: PathIdentity,
        now_ms: u64,
    ) -> Result<JoinOutcome> {
        ask(&self.tx, |reply| GroupCmd::AdmitSibling {
            packet,
            identity,
            now_ms,
            reply,
        })
        .await
    }

    pub async fn set_path_state(
        &self,
        group_id: MultipathGroupId,
        path_id: PathId,
        state: PathState,
    ) -> Result<bool> {
        ask(&self.tx, |reply| GroupCmd::SetPathState {
            group_id,
            path_id,
            state,
            reply,
        })
        .await
    }

    pub async fn remove_path(
        &self,
        group_id: MultipathGroupId,
        path_id: PathId,
    ) -> Result<bool> {
        ask(&self.tx, |reply| GroupCmd::RemovePath {
            group_id,
            path_id,
            reply,
        })
        .await
    }

    pub async fn close_group(&self, group_id: MultipathGroupId) -> Result<bool> {
        ask(&self.tx, |reply| GroupCmd::CloseGroup { group_id, reply }).await
    }

    pub async fn get_group(&self, group_id: MultipathGroupId) -> Result<Option<GroupSnapshot>> {
        ask(&self.tx, |reply| GroupCmd::GetGroup { group_id, reply }).await
    }

    pub async fn lookup_by_handshake(
        &self,
        handshake_id: HandshakeId,
    ) -> Result<Option<GroupSnapshot>> {
        ask(&self.tx, |reply| GroupCmd::LookupByHandshake {
            handshake_id,
            reply,
        })
        .await
    }

    pub async fn group_count(&self) -> Result<usize> {
        ask(&self.tx, |reply| GroupCmd::GroupCount { reply }).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn test_addr_v4(last: u8) -> SocketAddr {
        SocketAddr::from((Ipv4Addr::new(100, 110, 132, last), 2222))
    }

    fn test_addr_v6(last: u16) -> SocketAddr {
        SocketAddr::from((Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, last), 2222))
    }

    #[test]
    fn replay_pressure_preserves_closed_group_through_inclusive_skew_boundary() {
        let mut table = MultipathGroupTable::new(MultipathGroupConfig {
            max_replay_entries: 1,
            max_skew_ms: 10,
            ..Default::default()
        });
        let hid = HandshakeId([7; 16]);
        let secret = [9; 32];
        let join = |attempt, time| {
            MultipathJoinPacket::sign_for_handshake(&secret, hid, PathId(1), attempt, time)
        };
        let id = PathIdentity::new(PathId(1), test_addr_v4(1), "quic");
        let first = join(0, 10);
        assert!(matches!(
            table.admit_path(&first, &secret, id.clone(), 0),
            JoinOutcome::Primary { .. }
        ));
        assert!(table.close_group(first.group_id));
        assert!(table.group_order.is_empty());
        for packet in [join(1, 20), first] {
            assert_eq!(
                table.admit_path(&packet, &secret, id.clone(), 20),
                JoinOutcome::ReplayRejected
            );
        }
        assert!(matches!(
            table.admit_path(&join(1, 21), &secret, id, 21),
            JoinOutcome::Primary { .. }
        ));
    }

    #[test]
    fn replacing_dead_paths_bounds_retained_identities() {
        let mut table = MultipathGroupTable::new(MultipathGroupConfig {
            max_paths_per_group: 1,
            ..Default::default()
        });
        for n in 1..=4 {
            let packet = MultipathJoinPacket::sign_for_handshake(
                &[1; 32],
                HandshakeId([2; 16]),
                PathId(n),
                0,
                100,
            );
            let id = PathIdentity::new(PathId(n), test_addr_v4(1), "quic");
            table.admit_path(&packet, &[1; 32], id, 100);
            assert_eq!(table.get_group(packet.group_id).unwrap().paths.len(), 1);
            assert!(table.set_path_state(packet.group_id, PathId(n), PathState::Dead));
        }
    }

    #[test]
    fn join_packet_sign_verify_and_wire_roundtrip() {
        let hid = HandshakeId([0x42; 16]);
        let secret = derive_group_secret(hid, b"tls-exporter-session-material");
        let now_ms = 1_700_000_000_000;

        let pkt = MultipathJoinPacket::sign_for_handshake(&secret, hid, PathId(7), 1, now_ms);
        assert_eq!(pkt.group_id, MultipathGroupId::from_handshake(hid));
        pkt.verify(&secret, now_ms + 500, DEFAULT_JOIN_MAX_SKEW_MS)
            .unwrap();

        // Wire roundtrip.
        let encoded = pkt.to_bytes();
        let decoded = MultipathJoinPacket::from_bytes(&encoded).unwrap();
        assert_eq!(decoded, pkt);

        // Tampered MAC rejected.
        let mut tampered = pkt.clone();
        tampered.join_mac[0] ^= 0x01;
        assert!(matches!(
            tampered.verify(&secret, now_ms, DEFAULT_JOIN_MAX_SKEW_MS),
            Err(OxError::AuthFailed(_))
        ));

        // Tampered path_id rejected.
        let mut tampered_path = pkt.clone();
        tampered_path.path_id = PathId(8);
        assert!(matches!(
            tampered_path.verify(&secret, now_ms, DEFAULT_JOIN_MAX_SKEW_MS),
            Err(OxError::AuthFailed(_))
        ));

        // Expired timestamp rejected.
        assert!(matches!(
            pkt.verify(&secret, now_ms + DEFAULT_JOIN_MAX_SKEW_MS + 1, DEFAULT_JOIN_MAX_SKEW_MS),
            Err(OxError::ReplayRejected(_))
        ));
    }

    #[tokio::test]
    async fn registry_bonds_siblings_and_enforces_anti_replay_and_cap() {
        let reg = MultipathGroupRegistry::spawn(MultipathGroupConfig {
            max_paths_per_group: 3,
            ..MultipathGroupConfig::default()
        });

        let hid = HandshakeId([0xAB; 16]);
        let gid = MultipathGroupId::from_handshake(hid);
        let secret = derive_group_secret(hid, b"secret-key");
        let now_ms = 2_000_000;

        // 1) Primary IPv6 path creates the group.
        let p1 = MultipathJoinPacket::sign_for_handshake(&secret, hid, PathId(1), 0, now_ms);
        let id1 = PathIdentity::new(PathId(1), test_addr_v6(1), "quic");
        let out1 = reg.admit_path(p1.clone(), secret, id1.clone(), now_ms).await.unwrap();
        assert_eq!(
            out1,
            JoinOutcome::Primary {
                group_id: gid,
                path_id: PathId(1)
            }
        );

        // 2) Exact replay of primary packet MUST be rejected.
        let replay = reg.admit_path(p1, secret, id1, now_ms + 10).await.unwrap();
        assert_eq!(replay, JoinOutcome::ReplayRejected);

        // 3) Sibling IPv4 path with SAME handshake_id joins the SAME group!
        let p2 = MultipathJoinPacket::sign_for_handshake(&secret, hid, PathId(2), 0, now_ms + 5);
        let id2 = PathIdentity::new(PathId(2), test_addr_v4(92), "quic");
        let out2 = reg.admit_sibling(p2.clone(), id2.clone(), now_ms + 5).await.unwrap();
        assert_eq!(
            out2,
            JoinOutcome::JoinedSibling {
                group_id: gid,
                path_id: PathId(2),
                active_paths: 2,
            }
        );

        // 4) Replay of sibling rejected.
        assert_eq!(
            reg.admit_sibling(p2, id2, now_ms + 20).await.unwrap(),
            JoinOutcome::ReplayRejected
        );

        // 5) Bad secret / tampered MAC rejected.
        let bad_secret = [0x99; 32];
        let p_bad =
            MultipathJoinPacket::sign_for_handshake(&bad_secret, hid, PathId(3), 0, now_ms + 10);
        let id3 = PathIdentity::new(PathId(3), test_addr_v4(93), "ssh2");
        assert_eq!(
            reg.admit_path(p_bad, bad_secret, id3.clone(), now_ms + 10)
                .await
                .unwrap(),
            JoinOutcome::AuthFailed
        );

        // 6) Third valid sibling fills max_paths_per_group = 3; fourth is GroupFull.
        let p3 = MultipathJoinPacket::sign_for_handshake(&secret, hid, PathId(3), 0, now_ms + 15);
        assert_eq!(
            reg.admit_sibling(p3, id3, now_ms + 15).await.unwrap(),
            JoinOutcome::JoinedSibling {
                group_id: gid,
                path_id: PathId(3),
                active_paths: 3,
            }
        );

        let p4 = MultipathJoinPacket::sign_for_handshake(&secret, hid, PathId(4), 0, now_ms + 20);
        let id4 = PathIdentity::new(PathId(4), test_addr_v6(4), "udpmux");
        assert_eq!(
            reg.admit_sibling(p4, id4, now_ms + 20).await.unwrap(),
            JoinOutcome::GroupFull {
                group_id: gid,
                max_paths: 3,
            }
        );

        let snap = reg.lookup_by_handshake(hid).await.unwrap().unwrap();
        assert_eq!(snap.active_count, 3);
        assert_eq!(snap.paths.len(), 3);

        // 7) Expired timestamp rejected as AuthFailed.
        let p_old = MultipathJoinPacket::sign_for_handshake(&secret, hid, PathId(5), 0, now_ms);
        let id5 = PathIdentity::new(PathId(5), test_addr_v4(95), "quic");
        assert_eq!(
            reg.admit_sibling(p_old, id5, now_ms + DEFAULT_JOIN_MAX_SKEW_MS + 100)
                .await
                .unwrap(),
            JoinOutcome::AuthFailed
        );

        // 8) Dead path can reconnect with a NEW attempt_idx, while replaying old attempt is rejected.
        assert!(
            reg.set_path_state(gid, PathId(2), PathState::Dead)
                .await
                .unwrap()
        );
        let p2_rejoin =
            MultipathJoinPacket::sign_for_handshake(&secret, hid, PathId(2), 1, now_ms + 30);
        let id2_rejoin = PathIdentity::new(PathId(2), test_addr_v4(92), "quic");
        assert_eq!(
            reg.admit_sibling(p2_rejoin.clone(), id2_rejoin.clone(), now_ms + 30)
                .await
                .unwrap(),
            JoinOutcome::JoinedSibling {
                group_id: gid,
                path_id: PathId(2),
                active_paths: 3,
            }
        );

        // 9) Closing the group still preserves anti-replay protection within the window.
        assert!(reg.close_group(gid).await.unwrap());
        assert_eq!(reg.group_count().await.unwrap(), 0);
        assert_eq!(
            reg.admit_path(p2_rejoin, secret, id2_rejoin, now_ms + 40)
                .await
                .unwrap(),
            JoinOutcome::ReplayRejected
        );
    }
}

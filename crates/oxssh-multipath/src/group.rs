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

/// Unique identifier for a physical path within a multipath group.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct PathId(pub u32);

/// Operational lifecycle state of a physical path in a multipath group.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PathState {
    Connecting,
    Active,
    Degraded,
    Standby,
    Dead,
}

/// Identity metadata describing a physical transport path.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
pub struct PathIdentity {
    pub path_id: PathId,
    pub remote_addr: SocketAddr,
    pub family: AddrFamily,
    pub transport: &'static str,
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

struct GroupEntry {
    group_id: MultipathGroupId,
    handshake_id: HandshakeId,
    group_secret: [u8; 32],
    paths: HashMap<PathId, PathRecord>,
    created_at_ms: u64,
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

/// Cloneable, lock-free handle to a running [`MultipathGroupRegistry`] actor.
#[derive(Clone)]
pub struct MultipathGroupHandle {
    tx: mpsc::Sender<GroupCmd>,
}

#[cfg(test)]
mod tests;

mod multipath_group_id;

impl fmt::Display for PathId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "path#{}", self.0)
    }
}

impl PathState {
    pub const fn is_usable(self) -> bool {
        matches!(self, Self::Active | Self::Degraded | Self::Standby)
    }
}

mod path_identity;
pub use path_identity::*;
mod multipath_join_packet;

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

mod multipath_group_handle;
mod multipath_group_registry;
mod multipath_group_table;

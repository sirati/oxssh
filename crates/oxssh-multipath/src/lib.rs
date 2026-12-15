//! Dual-stack IPv4+IPv6 parallel dialing, multi-target alias resolution,
//! shared-handshake multipath group bonding, adaptive split-tunnel scheduling
//! (preferring fastest path or splitting proportionally e.g. 50/50 when balanced),
//! and lock-free receiver reorder buffering with instant failover.
//!
//! Zero locks (`Mutex`/`RwLock`), `#![forbid(unsafe_code)]`.

#![forbid(unsafe_code)]

pub mod group;
pub mod scheduler;
pub mod stripe;
pub mod targets;

pub use group::{
    DEFAULT_JOIN_MAX_SKEW_MS, GroupSnapshot, JoinOutcome, MAX_MULTIPATH_GROUPS,
    MAX_PATHS_PER_GROUP, MULTIPATH_JOIN_MAGIC, MULTIPATH_JOIN_VERSION, MULTIPATH_JOIN_WIRE_LEN,
    MultipathGroupConfig, MultipathGroupHandle, MultipathGroupId, MultipathGroupRegistry,
    MultipathGroupTable, MultipathJoinPacket, PathId, PathIdentity, PathRecord, PathState,
    derive_group_secret,
};
pub use scheduler::{
    DEFAULT_MAX_REDUNDANT_PAYLOAD_BYTES, DEFAULT_REDUNDANCY_2X_LOSS_PPM,
    DEFAULT_REDUNDANCY_3X_LOSS_PPM, MAX_HEALTHY_LOSS_PPM, MultipathScheduler, PathMetrics,
    ScheduleDecision, SplitPolicy, TrafficClass,
};
pub use stripe::{
    DEFAULT_MAX_INFLIGHT_BYTES, DEFAULT_MAX_INFLIGHT_FRAMES, DEFAULT_MAX_REORDER_BYTES,
    DEFAULT_MAX_REORDER_FRAMES, DeliveredFrame, MissingSeqRequest, MultipathBond,
    MultipathBondConfig, MultipathBondHandle, MultipathBondSnapshot, MultipathReorderBuffer,
    PathTelemetry, ReorderOutcome, STRIPE_FLAG_ACK, STRIPE_FLAG_DATA, STRIPE_FLAG_FIN,
    STRIPE_FLAG_NACK, STRIPE_FLAG_REDUNDANT, STRIPE_FLAG_RETRANSMIT, STRIPE_HEADER_LEN, StripeAck,
    StripeFrame,
};
pub use targets::{
    AddrFamily, AddressFamilyFilter, DEFAULT_DNS_TIMEOUT, DEFAULT_MAX_DIAL_CONCURRENCY,
    DEFAULT_MAX_DNS_CONCURRENCY, DialPlan, ResolvedTarget, TargetResolutionFailure, TargetSpec,
    interleave_dual_stack, parse_target_list, parse_target_spec, resolve_all_targets,
};

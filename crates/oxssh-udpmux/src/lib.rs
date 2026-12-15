#![forbid(unsafe_code)]
//! Lock-free, actor-based 20-link UDP-over-TCP multiplexer for OxSSH.
//!
//! `oxssh-udpmux` carries UDP and QUIC datagrams across `N` (default 20)
//! independent parallel TCP or SSH2 `direct-tcpip` streams without single-TCP
//! head-of-line collapse, without subprocesses, and with zero locks (`#![forbid(unsafe_code)]`).
//!
//! - [`frame`]: Bounded `"QMUX"` stream handshake (`Hello`) and self-delimited
//!   datagram/control framing (`Frame`).
//! - [`pool`]: Single-owner Tokio actor [`MuxPool`], cloneable [`MuxPoolHandle`],
//!   round-robin non-blocking dispatch, staggered per-link keepalives,
//!   [`LinkConnector`] trait, and per-slot reconnecting supervisors.
//! - [`virtual_udp`]: Lock-free [`VirtualUdpSocket`] implementing
//!   [`quinn::AsyncUdpSocket`] over [`MuxPool`], plus server-side
//!   [`MuxServerBridge`] grouping `"QMUX"` links by `session_token` onto
//!   per-client ephemeral loopback UDP sockets.
//! - [`raw_udp`]: Lock-free [`MuxRawUdpBridge`] for forwarding arbitrary
//!   non-QUIC UDP ports across the parallel TCP bundle.

pub mod frame;
pub mod pool;
pub mod raw_udp;
pub mod virtual_udp;

pub use frame::{
    FLAG_SRC_V6, Frame, HEADER_LEN, HELLO_BODY_LEN, HELLO_LEN, Hello, KIND_DATA, KIND_KEEPALIVE,
    KIND_SHUTDOWN, KIND_TELEMETRY, MAGIC, MAX_PAYLOAD, MAX_SLOTS, SESSION_TOKEN_LEN, is_v6,
    kind_of, random_session_token, read_frame, read_frame_bounded, read_hello,
    read_hello_after_magic, write_frame, write_hello,
};
pub use pool::{
    BoxRead, BoxWrite, DEFAULT_DATA_CHANNEL_DEPTH, DEFAULT_INBOUND_CHANNEL_DEPTH,
    DEFAULT_KEEPALIVE_INTERVAL, DEFAULT_LINK_QUEUE_DEPTH, DEFAULT_MAX_FRAME_BYTES,
    DEFAULT_SUPERVISOR_BACKOFF_MAX, DEFAULT_SUPERVISOR_BACKOFF_MIN, LinkConnector, MuxPool,
    MuxPoolConfig, MuxPoolHandle, MuxStats, OutboundFrame, PoolCmd, SupervisorConfig,
    SupervisorGroup, TcpLinkConnector, spawn_link_supervisors, spawn_link_supervisors_with_config,
};
pub use raw_udp::{MuxRawUdpBridge, RawUdpClientConfig, RawUdpServerConfig};
pub use virtual_udp::{
    DEFAULT_HANDSHAKE_TIMEOUT, DEFAULT_MAX_SESSIONS, DEFAULT_SERVER_IDLE_TIMEOUT, MuxServerBridge,
    MuxServerBridgeHandle, MuxServerConfig, VirtualUdpSocket,
};

//! Lightweight, zero-lock direct survival listener run inside each detached
//! `oxsshd --session-holder` subprocess.
//!
//! Security model (privilege separation 100% preserved):
//! - Never touches or sees the SSH host private key.
//! - Generates a fresh ephemeral Ed25519 self-signed X.509 certificate and exposes
//!   its SHA-256 fingerprint (`holder_cert_sha256: [u8; 32]`) to `oxsshd`, which
//!   delivers `OxMessage::SessionHandoff` to the client over the already-authenticated
//!   primary `oxssh/1` session.
//! - Accepts ONLY the single owned `(session_id, resume_secret)` verified in constant
//!   time (256-bit CSPRNG secret).
//! - Serves BOTH UDP QUIC (`ALPN "oxssh/1"`) AND TCP `"QMUX"` (bridged into the local
//!   UDP QUIC endpoint via `MuxServerBridge`) on ephemeral high ports so clients stay
//!   seamlessly connected even when `oxsshd` stops completely and even on UDP-blocked
//!   networks!
//!
//! Zero locks (`Mutex`/`RwLock`), zero `unsafe` code.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use oxssh_core::{
    ALPN_OXSSH_V1, OxError, Result, ResumeSecret, SessionId, StreamPriority, TCP_MAGIC_QMUX,
    WindowSize,
};
use oxssh_crypto::build_pinned_server_tls_config_with_pq;
use oxssh_proto::{
    AuthMethodPayload, Capabilities, DedupOutcome, OXSSH_PROTO_VERSION, OxMessage, read_message,
    write_message,
};
use oxssh_session::{AttachAuth, DirectSurvivalEndpoint, SessionHolderHandle};
use oxssh_shell::BandwidthTier;
use oxssh_transport::{
    DdosConfig, DdosHandle, OXSSH_APP_ERR_AUTH_FAILED, OXSSH_APP_ERR_DUPLICATE, OXSSH_APP_ERR_OK,
    OXSSH_APP_ERR_PROTOCOL, OXSSH_APP_ERR_REPLAY, negotiated_alpn, now_unix_ms,
};
use oxssh_udpmux::{MuxServerBridge, MuxServerBridgeHandle, MuxServerConfig};
use quinn_flaky::{
    AdaptiveRedundancySocket, RedundancyConfig, build_server_config, flaky_endpoint_config,
    flaky_transport_config,
};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{debug, warn};

use crate::backend::bridge_ox_session_attachment_shifted;
use crate::shell_assist::{ShellAssistController, ShellAssistSessionConfig};

const DIRECT_TCP_PEEK_TIMEOUT: Duration = Duration::from_secs(5);
const DIRECT_LOGIN_GRACE: Duration = Duration::from_secs(15);
const DIRECT_MAX_AUTH_TRIES: usize = 3;

/// Configuration for [`DirectSurvivalServer`] inside `oxsshd --session-holder`.
#[derive(Clone)]
pub struct DirectSurvivalConfig {
    pub session_id: SessionId,
    pub resume_secret: ResumeSecret,
    pub username: String,
    pub bind_ip: Option<IpAddr>,
    pub require_post_quantum: bool,
    pub default_cwd: Option<PathBuf>,
    pub handle: SessionHolderHandle,
}

/// Running direct survival UDP QUIC + TCP `QMUX` endpoint owned by a detached `--session-holder`.
pub struct DirectSurvivalServer {
    endpoint_info: DirectSurvivalEndpoint,
    udp_addr: SocketAddr,
    tcp_addr: SocketAddr,
    quic_endpoint: quinn::Endpoint,
    mux_bridge: MuxServerBridgeHandle,
    ddos: DdosHandle,
    shutdown_tx: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
}

mod direct_holder_connection;
mod direct_survival_server;
use direct_holder_connection::*;

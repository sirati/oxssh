//! Unified lock-free `OxServerRuntime` and `RunningServer` wiring `DualServer`
//! (`OxQuicServer` + `Ssh2Server` + `Ssh3ServerHandler` + `MuxServerBridge` + `DdosActor`),
//! `SessionRegistryHandle` (with restart survival discovery), `InternalSftpServer`,
//! all forwarding handlers, live `SIGHUP` config reload, and `GracefulRestartNotice`.
//!
//! Zero locks (`Mutex`/`RwLock`), zero `unsafe` code.

pub(crate) mod login_policy;
mod login_warning;

mod quic_dispatch;
mod ssh2_dispatch;
mod ssh3_dispatch;

mod privsep_connection;

mod quic_launch;
use quic_launch::drive_ox_session_open;

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use aws_lc_rs::hmac;
use bytes::Bytes;
use oxssh_config::{EffectiveServerConfig, PermitRootLogin, ServerConfig};
use oxssh_core::{
    ALPN_HTTP3, ALPN_OXSSH_V1, DEFAULT_MAX_CHANNELS_PER_CONN, DEFAULT_SESSION_RING_BYTES, OxError,
    Result, ResumeSecret, SessionId, StreamPriority, WindowSize, actor::ask,
};
use oxssh_crypto::{
    AuthorizedPermissions, HostKeyPair, ServerChallengePool, ServerChallengePoolConfig,
    ServerChallengePoolHandle, ServerTlsOptions, ct_eq_sha256, load_or_create_stateless_reset_key,
};
use oxssh_platform::{
    PtyCommand, SystemNoticeEvent, SystemNoticeKind, SystemNoticeMonitorConfig,
    check_nologin_in_paths, spawn_system_notice_monitor,
};
use oxssh_proto::{
    AuthFrame, AuthMethodPayload, AuthMethodsReply, Capabilities, DedupOutcome,
    OXSSH_PROTO_VERSION, OxMessage, SessionSummary, read_auth_frame, read_message,
    write_auth_methods_reply, write_message,
};
use oxssh_session::{
    DirectSurvivalEndpoint, InternalSftpServer, SessionAttachment, SessionEvent,
    SessionRegistryHandle, SftpConfig, generate_resume_secret, generate_session_id,
};
use oxssh_shell::BandwidthTier;
use oxssh_ssh2::{
    ConnectionId, KbdInteractiveStep, PubkeyAuthSource, SessionRequestReply, Ssh2ServerAuth,
    Ssh2ServerConfig, Ssh2ServerEvent, default_authorized_permissions,
};
use oxssh_ssh3::{
    AuthenticatedConversation, Ssh3ChannelMessage, Ssh3ChannelRequest, Ssh3ServerConfig,
    Ssh3ServerEvent, Ssh3ServerHandler, Ssh3ServerSession,
};
use oxssh_transport::{
    DEFAULT_AUTH_FAILURE_FLOOR, DdosConfig, DdosHandle, DualServer, DualServerConfig,
    DualServerSenders, GENERIC_AUTH_FAILED_MSG, GENERIC_ZERO_RTT_REJECTED_MSG,
    MAX_PUBKEY_PROBES_PER_CONN, OXSSH_APP_ERR_AUTH_FAILED, OXSSH_APP_ERR_DUPLICATE,
    OXSSH_APP_ERR_PROTOCOL, OxConnectionId, OxKbdStep, OxMultipathHub, OxQuicServerConfig,
    OxServerAuth, OxServerConnectionHandle, OxServerEvent, PUBKEY_PROBE_REJECT_FLOOR,
    StartupPermit, auth_failure_deadline, export_oxssh_auth_secret, negotiated_alpn, now_unix_ms,
};
use quinn_flaky::{build_server_config, flaky_endpoint_config};
use rand::RngCore;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

use crate::auth::{
    ServerAuthOverrides, UserAccountSummary, enforce_root_forced_command_policy,
    expand_server_path_tokens, lookup_user_group_names, resolve_authorized_keys_sync,
    verify_password_sync,
};
use crate::forwarding::{
    ConnectionForwardState, ForwardingPolicy, can_serve_user_streamlocal, handle_ox_agent_forward,
    handle_ox_reverse_tcp_cancel, handle_ox_reverse_tcp_listen_owned, handle_ox_reverse_udp_cancel,
    handle_ox_reverse_udp_listen_owned, handle_ox_streamlocal_cancel, handle_ox_streamlocal_listen,
    handle_ox_x11_forward, handle_ssh2_agent_forward, handle_ssh2_reverse_tcp_cancel,
    handle_ssh2_reverse_tcp_listen_owned, handle_ssh2_streamlocal_cancel,
    handle_ssh2_streamlocal_listen, handle_ssh2_x11_forward, handle_ssh3_agent_forward,
    spawn_ox_direct_tcp_owned, spawn_ox_direct_udp_owned, spawn_ox_streamlocal_open,
    spawn_ox_tunnel_open, spawn_ssh2_direct_streamlocal, spawn_ssh2_direct_tcp_owned,
    spawn_ssh3_direct_tcp_owned, spawn_ssh3_direct_udp_owned,
};
use crate::privsep_ipc::{
    InProcessPrivsepConfig, PrivsepAuthHandle, PrivsepAuthMethod, SpawnCommandSpec, SpawnPtySpec,
    SpawnSessionRequest, build_privsep_server_tls_config, drop_to_privsep_user,
};
use crate::shell_assist::{
    DEFAULT_IDLE_PROBE_DELAY, ShellAssistController, ShellAssistOutputs, ShellAssistSessionConfig,
    decode_shell_assist_payload, encode_shell_assist_payload,
};

/// Minimum chunk size before zstd compression is attempted on `oxssh/1` session output.
const ZSTD_MIN_COMPRESS_BYTES: usize = 512;

enum RuntimeControlCmd {
    BroadcastGracefulRestart {
        retry_after_ms: u32,
        reply: oneshot::Sender<usize>,
    },
    BroadcastSystemNotice {
        notice: SystemNoticeEvent,
        reply: oneshot::Sender<usize>,
    },
    RegisterSessionHandoff {
        conn_id: OxConnectionId,
        session_id: SessionId,
        endpoint: DirectSurvivalEndpoint,
    },
    RegisterAttachedSession(OxConnectionId, SessionId),
    UnregisterAttachedSession(OxConnectionId, SessionId),
    SessionEnded { session_id: SessionId },
    ActiveOxConnCount {
        reply: oneshot::Sender<usize>,
    },
    Shutdown,
}

/// Live handle to a running `oxsshd` server instance (serving QUIC `oxssh/1` + SSH3 `h3` +
/// SSHv2 `SSH-2.0` + `QMUX` simultaneously on configured UDP+TCP addresses).
pub struct RunningServer {
    dual_servers: Vec<DualServer>,
    listen_addrs: Vec<SocketAddr>,
    host_key: Arc<HostKeyPair>,
    sessions: SessionRegistryHandle,
    multipath_hub: OxMultipathHub,
    challenge_pool: ServerChallengePoolHandle,
    config_tx: watch::Sender<Arc<ServerConfig>>,
    privsep: PrivsepAuthHandle,
    runtime_ctrl_tx: mpsc::Sender<RuntimeControlCmd>,
    runtime_task: Option<JoinHandle<()>>,
    sessions_dir: PathBuf,
}

// ============================================================================
// Single-Owner Lock-Free Backend Actor (`OxServerRuntime`)
// ============================================================================

enum Ssh2ChannelCtrl {
    Resize(WindowSize),
    Signal(String),
    Eof,
    Close,
}

#[derive(Default)]
struct Ssh2ChannelState {
    pty: Option<SpawnPtySpec>,
    env: Vec<(String, String)>,
    stdin_tx: Option<mpsc::Sender<Vec<u8>>>,
    ctrl_tx: Option<mpsc::Sender<Ssh2ChannelCtrl>>,
    is_subsystem: bool,
}

struct Ssh2ConnEntry {
    user: String,
    peer_addr: Option<SocketAddr>,
    permissions: AuthorizedPermissions,
    effective: EffectiveServerConfig,
    account: UserAccountSummary,
    auth_key_algorithm: Option<String>,
    session_handle: oxssh_ssh2::russh::server::Handle,
    forwards: ConnectionForwardState,
    channels: HashMap<oxssh_ssh2::russh::ChannelId, Ssh2ChannelState>,
}

// QUIC stream IDs are unique only within a single connection.
type Ssh3ConversationKey = ([u8; oxssh_ssh3::SSH3_CONVERSATION_ID_LEN], u64);

struct Ssh3ConnEntry {
    effective: EffectiveServerConfig,
    account: UserAccountSummary,
    permissions: AuthorizedPermissions,
    forwards: ConnectionForwardState,
}

/// Unified single-owner lock-free runtime orchestrating QUIC (`oxssh/1`), SSHv2, and SSH3 events.
pub struct OxServerRuntime {
    degraded_config: bool,
    config_rx: watch::Receiver<Arc<ServerConfig>>,
    privsep: PrivsepAuthHandle,
    sessions: SessionRegistryHandle,
    sessions_dir: PathBuf,
    server_addrs: Vec<SocketAddr>,
    single_user: bool,
    nologin_paths: Vec<PathBuf>,
    host_label: String,
    runtime_ctrl_tx: mpsc::Sender<RuntimeControlCmd>,
    challenge_pool: Option<ServerChallengePoolHandle>,
    leases: crate::forwarding::leases::Hub,
    lease_events: (
        mpsc::Sender<oxssh_transport::oxssh_quic::LeaseOpen>,
        mpsc::Receiver<oxssh_transport::oxssh_quic::LeaseOpen>,
    ),
    forward_grants: crate::forwarding::grants::ForwardGrantStore,
    grant_events: (
        mpsc::Sender<oxssh_transport::oxssh_quic::ForwardGrantStreamRequest>,
        mpsc::Receiver<oxssh_transport::oxssh_quic::ForwardGrantStreamRequest>,
    ),
    ox_conns: HashMap<OxConnectionId, OxConnEntry>,
    next_attach_gen: u64,
    pending_clean_detach_revocations: HashMap<SessionId, u64>,
    ssh2_conns: HashMap<ConnectionId, Ssh2ConnEntry>,
    ssh3_conns: HashMap<Ssh3ConversationKey, Ssh3ConnEntry>,
}

// ============================================================================
// `oxssh/1` Session Stream Driver (Shell, Exec, PTY, Persistent Holder, SFTP)
// ============================================================================

struct OxSessionLaunchContext {
    degraded_config: bool,
    rich_driver: Option<quinn_bulk::BulkSidecarDriver>,
    sftp_driver: Option<quinn_bulk::BulkSidecarDriver>,
    conn: OxServerConnectionHandle,
    effective: EffectiveServerConfig,
    account: UserAccountSummary,
    agent_sock: Option<PathBuf>,
    x11_display: Option<String>,
    server_addr: SocketAddr,
    require_post_quantum: bool,
    privsep: PrivsepAuthHandle,
    sessions: SessionRegistryHandle,
    sessions_dir: PathBuf,
    runtime_ctrl_tx: mpsc::Sender<RuntimeControlCmd>,
    challenge_pool: Option<ServerChallengePoolHandle>,
    session_id: SessionId,
    resume_secret: ResumeSecret,
    name: Option<String>,
    persist: bool,
}

struct AssistTimers<'a> {
    settle_armed: &'a mut bool,
    settle_sleep: Pin<&'a mut tokio::time::Sleep>,
    fg_check_armed: &'a mut bool,
    fg_check_sleep: Pin<&'a mut tokio::time::Sleep>,
}

// Credential changes are process-wide. The privileged daemon must not open
// a user's file on its behalf, even briefly during subsystem initialization.
enum SftpEndpoint {
    Local(Box<InternalSftpServer>),
    Worker(Box<crate::sftp_worker::SftpWorker>),
}

#[cfg(test)]
mod tests;

mod inetd;
pub use inetd::serve_inetd;
mod running_server_options;
pub use running_server_options::*;
mod ox_conn_entry;
mod running_server_sessions_dir;
mod running_server_start;
use ox_conn_entry::*;
mod dispatch_shell_assist_outputs;
mod ox_server_runtime;
use dispatch_shell_assist_outputs::*;
mod bridge_ox_session_attachment_shifted;
pub(crate) use bridge_ox_session_attachment_shifted::*;
mod ephemeral_ox_piped_exec;
use ephemeral_ox_piped_exec::*;
mod drive_ssh3_session;
use drive_ssh3_session::*;
mod privsep_net_child;
pub use privsep_net_child::*;
mod ssh3_server_config;
use ssh3_server_config::build_ssh3_server_config;
mod ssh2_server_config;
use ssh2_server_config::*;
mod sftp_endpoint;
pub(crate) use sftp_endpoint::*;
mod session_env;
pub use session_env::*;

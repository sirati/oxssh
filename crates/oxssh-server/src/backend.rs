//! Unified lock-free `OxServerRuntime` and `RunningServer` wiring `DualServer`
//! (`OxQuicServer` + `Ssh2Server` + `Ssh3ServerHandler` + `MuxServerBridge` + `DdosActor`),
//! `SessionRegistryHandle` (with restart survival discovery), `InternalSftpServer`,
//! all forwarding handlers, live `SIGHUP` config reload, and `GracefulRestartNotice`.
//!
//! Zero locks (`Mutex`/`RwLock`), zero `unsafe` code.

mod login_warning;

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
    ALPN_HTTP3, ALPN_OXSSH_V1, DEFAULT_MAX_CHANNELS_PER_CONN, DEFAULT_SESSION_RING_BYTES,
    OxError, Result, ResumeSecret, SessionId, StreamPriority, WindowSize, actor::ask,
};
use oxssh_crypto::{
    AuthorizedPermissions, HostKeyPair, ServerChallengePool, ServerChallengePoolConfig,
    ServerChallengePoolHandle, ServerTlsOptions, ct_eq_sha256, load_or_create_stateless_reset_key,
};
use quinn_flaky::{
    AdaptiveRedundancySocket, RedundancyConfig, build_server_config, flaky_endpoint_config,
    flaky_transport_config,
};
use oxssh_platform::{
    PtyCommand, SystemNoticeEvent, SystemNoticeKind, SystemNoticeMonitorConfig,
    check_nologin_in_paths, spawn_pty, spawn_system_notice_monitor,
};
use oxssh_proto::{
    AuthMethodPayload, Capabilities, DedupOutcome, OXSSH_PROTO_VERSION, OxMessage, SessionSummary,
    read_message, write_message,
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
    ConnectionForwardState, ForwardingPolicy, handle_ox_agent_forward,
    handle_ox_reverse_tcp_cancel, handle_ox_reverse_tcp_listen, handle_ox_reverse_udp_cancel,
    handle_ox_reverse_udp_listen, handle_ox_streamlocal_cancel, handle_ox_streamlocal_listen,
    handle_ox_x11_forward, handle_ssh2_agent_forward, handle_ssh2_reverse_tcp_cancel,
    handle_ssh2_reverse_tcp_listen, handle_ssh2_streamlocal_cancel,
    handle_ssh2_streamlocal_listen, handle_ssh2_x11_forward, handle_ssh3_agent_forward,
    spawn_ox_direct_tcp, spawn_ox_direct_udp, spawn_ox_streamlocal_open, spawn_ox_tunnel_open,
    spawn_ssh2_direct_streamlocal, spawn_ssh2_direct_tcp, spawn_ssh3_direct_tcp,
    spawn_ssh3_direct_udp,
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

/// Options for starting an in-process or standalone [`RunningServer`].
#[derive(Clone)]
pub struct RunningServerOptions {
    pub config: ServerConfig,
    pub host_keys: Vec<HostKeyPair>,
    pub data_dir: PathBuf,
    pub sessions_dir: PathBuf,
    pub single_user: bool,
    pub strict_modes: bool,
    pub use_subprocess_holders: bool,
    pub holder_executable: Option<PathBuf>,
    pub auth_overrides: ServerAuthOverrides,
    pub system_notice_config: SystemNoticeMonitorConfig,
}

impl RunningServerOptions {
    /// Convenience constructor for a single host key with sensible defaults.
    pub fn new(
        config: ServerConfig,
        host_key: HostKeyPair,
        data_dir: PathBuf,
        sessions_dir: PathBuf,
    ) -> Self {
        Self {
            config,
            host_keys: vec![host_key],
            data_dir,
            sessions_dir,
            single_user: false,
            strict_modes: true,
            use_subprocess_holders: false,
            holder_executable: None,
            auth_overrides: ServerAuthOverrides::default(),
            system_notice_config: SystemNoticeMonitorConfig::default(),
        }
    }
}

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
    SessionEnded {
        session_id: SessionId,
    },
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

impl RunningServer {
    /// Start a complete `oxsshd` server with [`RunningServerOptions`].
    pub async fn start(options: RunningServerOptions) -> Result<Self> {
        Self::start_with_algorithms(options, &Default::default()).await
    }

    /// Start using the OpenSSH transport lists returned by the extended loader.
    pub async fn start_with_algorithms(options: RunningServerOptions, algorithms: &std::collections::BTreeMap<String,String>) -> Result<Self> {
        options.config.validate()?;
        if options.host_keys.is_empty() {
            return Err(OxError::Config(
                "RunningServer requires at least one host key".into(),
            ));
        }

        oxssh_platform::create_private_dir(&options.data_dir)?;
        oxssh_platform::create_private_dir(&options.sessions_dir)?;

        let primary_host_key = Arc::new(options.host_keys[0].clone());
        let (config_tx, config_rx) = watch::channel(Arc::new(options.config.clone()));

        let privsep = PrivsepAuthHandle::in_process(InProcessPrivsepConfig {
            host_key: Arc::clone(&primary_host_key),
            config_rx: config_rx.clone(),
            sessions_dir: options.sessions_dir.clone(),
            single_user: options.single_user,
            strict_modes: options.strict_modes,
            use_subprocess_holders: options.use_subprocess_holders,
            holder_executable: options.holder_executable.clone(),
            overrides: options.auth_overrides.clone(),
        });

        // Discover any surviving detached `--session-holder` sessions from prior runs!
        let sessions = SessionRegistryHandle::spawn();
        match sessions
            .discover_surviving_sessions(&options.sessions_dir)
            .await
        {
            Ok(found) if !found.is_empty() => {
                info!(
                    count = found.len(),
                    dir = %options.sessions_dir.display(),
                    "rediscovered surviving persistent sessions"
                );
            }
            Ok(_) => {}
            Err(err) => {
                warn!(error = %err, "surviving session discovery returned error");
            }
        }

        let (ox_quic_tx, ox_quic_rx) = mpsc::channel::<OxServerEvent>(512);
        let (ssh3_tx, ssh3_rx) = mpsc::channel::<Ssh3ServerEvent>(512);
        let (ssh2_tx, ssh2_rx) = mpsc::channel::<Ssh2ServerEvent>(512);
        let senders = DualServerSenders {
            ox_quic_tx,
            ssh3_tx,
            ssh2_tx,
        };

        // ONE shared lock-free multipath hub across all `listen_addrs` listeners so dual-stack
        // IPv6 + IPv4 sibling connections bond into the exact same multipath group table.
        let multipath_hub = OxMultipathHub::spawn_default();

        // RAM-only forward-secret single-use 0-RTT challenge pool so `server_eph_sk` and
        // `challenge_secret` never hit CoW APFS/Btrfs/ZFS SSD blocks or snapshots.
        let challenge_pool = ServerChallengePool::spawn(
            &primary_host_key,
            ServerChallengePoolConfig {
                data_dir: None,
                sibling_window: Duration::from_millis(options.config.zero_rtt_sibling_window_ms),
                ..ServerChallengePoolConfig::default()
            },
        )?;

        let nologin_paths = options.system_notice_config.nologin_paths.clone();
        let nologin_check = build_nologin_check(nologin_paths.clone());

        let banner_text = read_banner_file(options.config.banner.as_deref());
        let ox_cfg = build_ox_quic_server_config(
            Arc::clone(&primary_host_key),
            privsep.clone(),
            &options.config,
            banner_text.clone(),
            multipath_hub.clone(),
            challenge_pool.clone(),
            Some(Arc::clone(&nologin_check)),
        );
        let mut ssh2_cfg = build_ssh2_server_config(
            &options.host_keys,
            privsep.clone(),
            &options.config,
            banner_text,
            Some(nologin_check),
        );
        let degraded = options.config.tcp_enabled && crate::algorithms::configure(
            &mut ssh2_cfg, &options.config, algorithms, &options.host_keys,
        )?;
        let ssh3_cfg = build_ssh3_server_config(
            config_rx.clone(),
            options.auth_overrides.clone(),
            options.single_user,
            options.strict_modes,
        );

        let ddos_cfg = DdosConfig::from_server_config(&options.config);
        let listen_order = order_listen_addrs(&options.config.listen_addrs);
        let mut dual_servers = Vec::new();
        let mut bound_addrs = Vec::new();
        let mut last_bind_err: Option<OxError> = None;

        for addr in listen_order {
            let mut dual_cfg = DualServerConfig::new(
                addr,
                Arc::clone(&primary_host_key),
                Some(ox_cfg.clone()),
                if options.config.ssh3_enabled {
                    Some(ssh3_cfg.clone())
                } else {
                    None
                },
                Some(ssh2_cfg.clone()),
            );
            dual_cfg.udp_enabled = options.config.udp_enabled;
            dual_cfg.tcp_enabled = options.config.tcp_enabled;
            dual_cfg.require_post_quantum = options.config.require_post_quantum;
            dual_cfg.stateless_reset_key_dir = Some(options.data_dir.clone());
            dual_cfg.ddos = ddos_cfg.clone();
            dual_cfg.quic_handshake_timeout =
                Duration::from_secs(options.config.login_grace_time_secs.clamp(5, 120));

            match DualServer::start_with_senders(dual_cfg, senders.clone()).await {
                Ok(srv) => {
                    bound_addrs.push(srv.local_addr());
                    dual_servers.push(srv);
                }
                Err(err) => {
                    // When both `[::]:P` (dual-stack) and `0.0.0.0:P` are configured, the second
                    // may fail with AddrInUse because the dual-stack IPv6 socket already covers IPv4.
                    if !dual_servers.is_empty()
                        && matches!(&err, OxError::Io(io_e) if io_e.kind() == std::io::ErrorKind::AddrInUse)
                    {
                        debug!(%addr, error = %err, "skipping overlapping dual-stack listen address");
                        continue;
                    }
                    last_bind_err = Some(err);
                }
            }
        }

        if dual_servers.is_empty() {
            return Err(last_bind_err.unwrap_or_else(|| {
                OxError::Transport("failed to bind any configured listen_addrs".into())
            }));
        }

        let (runtime_ctrl_tx, runtime_ctrl_rx) = mpsc::channel::<RuntimeControlCmd>(64);
        let sys_notice_rx = spawn_system_notice_monitor(options.system_notice_config);
        let mut runtime = OxServerRuntime::new(
            config_rx,
            privsep.clone(),
            sessions.clone(),
            options.sessions_dir.clone(),
            bound_addrs.clone(),
            options.single_user,
            nologin_paths,
            runtime_ctrl_tx.clone(),
            Some(challenge_pool.clone()),
        );
        runtime.degraded_config = degraded;
        #[cfg(target_os = "linux")]
        if degraded {
            crate::algorithms::notify_degraded();
        }
        let runtime_task = tokio::spawn(runtime.run(
            ox_quic_rx,
            ssh3_rx,
            ssh2_rx,
            runtime_ctrl_rx,
            sys_notice_rx,
        ));

        Ok(Self {
            dual_servers,
            listen_addrs: bound_addrs,
            host_key: primary_host_key,
            sessions,
            multipath_hub,
            challenge_pool,
            config_tx,
            privsep,
            runtime_ctrl_tx,
            runtime_task: Some(runtime_task),
            sessions_dir: options.sessions_dir,
        })
    }

    /// Convenience starter using a single host key and default options.
    pub async fn start_simple(
        config: ServerConfig,
        host_key: HostKeyPair,
        data_dir: PathBuf,
        sessions_dir: PathBuf,
    ) -> Result<Self> {
        Self::start(RunningServerOptions::new(
            config,
            host_key,
            data_dir,
            sessions_dir,
        ))
        .await
    }

    /// Primary bound address (`listen_addrs[0]`).
    pub fn local_addr(&self) -> SocketAddr {
        self.listen_addrs[0]
    }

    /// Primary bound UDP address if UDP is enabled.
    pub fn udp_addr(&self) -> Option<SocketAddr> {
        self.dual_servers.first().and_then(DualServer::udp_addr)
    }

    /// Primary bound TCP address if TCP is enabled.
    pub fn tcp_addr(&self) -> Option<SocketAddr> {
        self.dual_servers.first().and_then(DualServer::tcp_addr)
    }

    /// All bound listening addresses.
    pub fn listen_addrs(&self) -> &[SocketAddr] {
        &self.listen_addrs
    }

    /// Primary server SSH host key pair.
    pub fn host_key(&self) -> &Arc<HostKeyPair> {
        &self.host_key
    }

    /// Lock-free handle to the server's session registry.
    pub fn sessions(&self) -> &SessionRegistryHandle {
        &self.sessions
    }

    /// Shared lock-free multipath hub across all bound listeners.
    pub fn multipath_hub(&self) -> &OxMultipathHub {
        &self.multipath_hub
    }

    /// Lock-free handle to the host-key-bound forward-secret 0-RTT challenge pool actor.
    pub fn challenge_pool(&self) -> &ServerChallengePoolHandle {
        &self.challenge_pool
    }

    /// Primary listener's DDoS / anti-replay actor handle.
    pub fn ddos(&self) -> &DdosHandle {
        self.dual_servers[0].ddos()
    }

    /// Subscribe to live-reloaded `ServerConfig` snapshots (zero locks).
    pub fn config_rx(&self) -> watch::Receiver<Arc<ServerConfig>> {
        self.config_tx.subscribe()
    }

    /// Access the privilege-separated authentication/session handle.
    pub fn privsep(&self) -> &PrivsepAuthHandle {
        &self.privsep
    }

    /// Directory where detached session-holder IPC sockets live.
    pub fn sessions_dir(&self) -> &Path {
        &self.sessions_dir
    }

    /// Live-reload server configuration (used on Unix `SIGHUP`) via `watch::Sender<Arc<ServerConfig>>`
    /// with zero locks and without dropping active sessions.
    pub fn reload_config(&self, new_config: ServerConfig) -> Result<()> {
        new_config.validate()?;
        self.config_tx.send_replace(Arc::new(new_config));
        info!("live-reloaded oxsshd ServerConfig without dropping active sessions");
        Ok(())
    }

    /// Broadcast `OxMessage::GracefulRestartNotice { retry_after_ms }` to all active QUIC clients.
    pub async fn broadcast_graceful_restart(&self, retry_after_ms: u32) -> Result<usize> {
        ask(&self.runtime_ctrl_tx, |reply| {
            RuntimeControlCmd::BroadcastGracefulRestart {
                retry_after_ms,
                reply,
            }
        })
        .await
    }

    /// Broadcast a system notice (shutdown, reboot, sleep, hibernate, resume, wall, nologin, general)
    /// to every active `oxssh/1` QUIC client and every active `SSH-2.0` session channel.
    pub async fn broadcast_system_notice(
        &self,
        kind: SystemNoticeKind,
        message: impl Into<String>,
        scheduled_unix_secs: Option<u64>,
    ) -> Result<usize> {
        self.broadcast_system_notice_event(SystemNoticeEvent {
            kind,
            message: message.into(),
            scheduled_unix_secs,
        })
        .await
    }

    /// Broadcast a pre-built [`SystemNoticeEvent`] to all active clients.
    pub async fn broadcast_system_notice_event(&self, notice: SystemNoticeEvent) -> Result<usize> {
        ask(&self.runtime_ctrl_tx, |reply| {
            RuntimeControlCmd::BroadcastSystemNotice { notice, reply }
        })
        .await
    }

    /// Count currently connected `oxssh/1` QUIC clients.
    pub async fn active_quic_connections(&self) -> Result<usize> {
        ask(&self.runtime_ctrl_tx, |reply| {
            RuntimeControlCmd::ActiveOxConnCount { reply }
        })
        .await
    }

    /// Count currently active legacy TCP SSHv2 sessions across all bound listeners.
    pub fn active_ssh2_connections(&self) -> usize {
        self.dual_servers
            .iter()
            .map(DualServer::active_ssh2_connections)
            .sum()
    }

    /// Immediately stop accepting new TCP and UDP connections and release listening sockets so a
    /// successor `oxsshd` can bind the exact same port immediately, while existing SSHv2 sessions
    /// remain uninterrupted until drained or shut down.
    pub async fn stop_accepting(&mut self) {
        for srv in &mut self.dual_servers {
            srv.stop_accepting().await;
        }
    }

    /// Perform a graceful restart shutdown:
    /// 1. Re-send `SessionHandoff` (direct `--session-holder` endpoints) + broadcast
    ///    `GracefulRestartNotice { retry_after_ms }` to every connected QUIC client.
    /// 2. Allow a brief flush window so clients receive the notice before transport close.
    /// 3. Shut down all `DualServer` listeners and the backend actor WITHOUT killing detached
    ///    persistent `SessionHolder` sessions so a successor `oxsshd` rediscovers and resumes them!
    pub async fn graceful_restart(self, retry_after_ms: u32) -> Result<()> {
        self.graceful_restart_with_drain(retry_after_ms, Duration::ZERO)
            .await
    }

    /// Perform a graceful restart shutdown with non-disruptive SSHv2 drain:
    /// 1. Broadcast `SessionHandoff` + `GracefulRestartNotice { retry_after_ms }` to QUIC clients.
    /// 2. Immediately drop listening TCP/UDP sockets (`stop_accepting`) so a new `oxsshd` can
    ///    bind the same port right away.
    /// 3. Keep the backend runtime serving already-active TCP SSHv2 sessions for up to
    ///    `ssh2_drain_timeout` (returning immediately once all SSHv2 connections close).
    /// 4. Cleanly shut down remaining listeners and backend actor while detached persistent
    ///    `--session-holder` processes keep running!
    pub async fn graceful_restart_with_drain(
        mut self,
        retry_after_ms: u32,
        ssh2_drain_timeout: Duration,
    ) -> Result<()> {
        let notified = self
            .broadcast_graceful_restart(retry_after_ms)
            .await
            .unwrap_or(0);
        if notified > 0 {
            info!(
                notified,
                retry_after_ms,
                "broadcasted SessionHandoff + GracefulRestartNotice to active QUIC clients"
            );
            tokio::time::sleep(Duration::from_millis(80)).await;
        }

        self.stop_accepting().await;

        if !ssh2_drain_timeout.is_zero() && self.active_ssh2_connections() > 0 {
            let active = self.active_ssh2_connections();
            info!(
                active_ssh2 = active,
                drain_secs = ssh2_drain_timeout.as_secs(),
                "listening sockets released; draining active SSHv2 connections"
            );
            let deadline = tokio::time::Instant::now() + ssh2_drain_timeout;
            let mut watchers: Vec<watch::Receiver<usize>> = self
                .dual_servers
                .iter()
                .map(DualServer::active_ssh2_rx)
                .collect();
            while self.active_ssh2_connections() > 0 {
                let now = tokio::time::Instant::now();
                if now >= deadline {
                    break;
                }
                let remaining = deadline.saturating_duration_since(now);
                let step = remaining.min(Duration::from_millis(100));
                if let Some(first) = watchers.first_mut() {
                    let _ = tokio::time::timeout(step, first.changed()).await;
                } else {
                    tokio::time::sleep(step).await;
                }
            }
        }

        self.shutdown().await;
        Ok(())
    }

    /// Shut down listeners and backend runtime cleanly (persistent detached sessions survive).
    pub async fn shutdown(mut self) {
        let _ = self.runtime_ctrl_tx.send(RuntimeControlCmd::Shutdown).await;
        for srv in self.dual_servers.drain(..) {
            srv.shutdown().await;
        }
        if let Some(task) = self.runtime_task.take() {
            let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
        }
        let _ = self.challenge_pool.shutdown().await;
    }
}

// ============================================================================
// Single-Owner Lock-Free Backend Actor (`OxServerRuntime`)
// ============================================================================

struct PendingBulkGroup {
    paths: Vec<oxssh_transport::BulkSidecarServerHandle>,
    bytes: usize,
}

struct OxConnEntry {
    bulk_groups: HashMap<[u8; 16], PendingBulkGroup>,
    conn: OxServerConnectionHandle,
    effective: EffectiveServerConfig,
    account: UserAccountSummary,
    forwards: ConnectionForwardState,
    attached_sessions: HashMap<SessionId, DirectSurvivalEndpoint>,
}

impl OxConnEntry {
    fn permits_extension(&self, ext: &str) -> bool {
        let forced = effective_force_command(&self.effective, &self.conn.permissions);
        match ext {
            oxssh_core::EXT_BULK_TRANSPORT_V1 => true,
            oxssh_core::EXT_APP_TRANSPORT_V1 => self.effective.permit_rich_transport && forced.is_none(),
            oxssh_core::EXT_SFTP_BULK_V1 | oxssh_core::EXT_SFTP_PIPELINE_V3 => can_access_user_files(self.account.uid) && forced
                .or_else(|| self.effective.subsystems.get("sftp").map(String::as_str))
                .is_some_and(is_internal_sftp_command),
            oxssh_core::EXT_TRUSTED_PROXY_V1 => self.effective.permit_bulk_relay,
            _ => false,
        }
    }
}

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
    session_handle: oxssh_ssh2::russh::server::Handle,
    forwards: ConnectionForwardState,
    channels: HashMap<oxssh_ssh2::russh::ChannelId, Ssh2ChannelState>,
}

// QUIC stream IDs are unique only within a single connection.
type Ssh3ConversationKey = ([u8; oxssh_ssh3::SSH3_CONVERSATION_ID_LEN], u64);

fn ssh3_key(conv: &AuthenticatedConversation) -> Ssh3ConversationKey {
    (conv.conversation_id, conv.conversation_control_stream_id)
}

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
    ox_conns: HashMap<OxConnectionId, OxConnEntry>,
    ssh2_conns: HashMap<ConnectionId, Ssh2ConnEntry>,
    ssh3_conns: HashMap<Ssh3ConversationKey, Ssh3ConnEntry>,
}

impl OxServerRuntime {
    #[allow(clippy::too_many_arguments)]
    fn new(
        config_rx: watch::Receiver<Arc<ServerConfig>>,
        privsep: PrivsepAuthHandle,
        sessions: SessionRegistryHandle,
        sessions_dir: PathBuf,
        server_addrs: Vec<SocketAddr>,
        single_user: bool,
        nologin_paths: Vec<PathBuf>,
        runtime_ctrl_tx: mpsc::Sender<RuntimeControlCmd>,
        challenge_pool: Option<ServerChallengePoolHandle>,
    ) -> Self {
        let host_label = hostname::get()
            .ok()
            .and_then(|s| s.into_string().ok())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "localhost".to_owned());
        Self {
            config_rx,
            privsep,
            sessions,
            sessions_dir,
            server_addrs,
            single_user,
            nologin_paths,
            host_label,
            runtime_ctrl_tx,
            challenge_pool,
            degraded_config: false,
            ox_conns: HashMap::new(),
            ssh2_conns: HashMap::new(),
            ssh3_conns: HashMap::new(),
        }
    }

    async fn run(
        mut self,
        mut ox_rx: mpsc::Receiver<OxServerEvent>,
        mut ssh3_rx: mpsc::Receiver<Ssh3ServerEvent>,
        mut ssh2_rx: mpsc::Receiver<Ssh2ServerEvent>,
        mut ctrl_rx: mpsc::Receiver<RuntimeControlCmd>,
        mut sys_notice_rx: mpsc::Receiver<SystemNoticeEvent>,
    ) {
        let mut ox_closed = false;
        let mut ssh3_closed = false;
        let mut ssh2_closed = false;
        let mut notice_closed = false;

        loop {
            if ox_closed && ssh3_closed && ssh2_closed {
                break;
            }

            tokio::select! {
                biased;

                maybe_ctrl = ctrl_rx.recv() => {
                    match maybe_ctrl {
                        Some(RuntimeControlCmd::BroadcastGracefulRestart { retry_after_ms, reply }) => {
                            let mut sent = 0usize;
                            for entry in self.ox_conns.values() {
                                for (&sid, ep) in &entry.attached_sessions {
                                    let _ = entry
                                        .conn
                                        .send_session_handoff(
                                            sid,
                                            ep.direct_udp_port,
                                            ep.direct_tcp_port,
                                            ep.holder_cert_sha256,
                                        )
                                        .await;
                                }
                                if entry.conn.send_graceful_restart(retry_after_ms).await.is_ok() {
                                    sent += 1;
                                }
                            }
                            let _ = reply.send(sent);
                        }
                        Some(RuntimeControlCmd::BroadcastSystemNotice { notice, reply }) => {
                            let delivered = self.broadcast_notice(&notice).await;
                            let _ = reply.send(delivered);
                        }
                        Some(RuntimeControlCmd::RegisterSessionHandoff {
                            conn_id,
                            session_id,
                            endpoint,
                        }) => {
                            if let Some(entry) = self.ox_conns.get_mut(&conn_id) {
                                entry.attached_sessions.insert(session_id, endpoint);
                            }
                        }
                        Some(RuntimeControlCmd::SessionEnded { session_id }) => {
                            if let Some(pool) = self.challenge_pool.clone() {
                                tokio::spawn(async move {
                                    let _ = pool.revoke_session(session_id).await;
                                });
                            }
                        }
                        Some(RuntimeControlCmd::ActiveOxConnCount { reply }) => {
                            let _ = reply.send(self.ox_conns.len());
                        }
                        Some(RuntimeControlCmd::Shutdown) | None => break,
                    }
                }

                maybe_notice = sys_notice_rx.recv(), if !notice_closed => {
                    match maybe_notice {
                        Some(notice) => {
                            let delivered = self.broadcast_notice(&notice).await;
                            info!(
                                kind = %notice.kind,
                                delivered,
                                message = %notice.message,
                                "broadcasted OS system notice to connected clients"
                            );
                        }
                        None => notice_closed = true,
                    }
                }

                ev = ox_rx.recv(), if !ox_closed => {
                    match ev {
                        Some(event) => self.handle_ox_event(event).await,
                        None => ox_closed = true,
                    }
                }

                ev = ssh2_rx.recv(), if !ssh2_closed => {
                    match ev {
                        Some(event) => self.handle_ssh2_event(event).await,
                        None => ssh2_closed = true,
                    }
                }

                ev = ssh3_rx.recv(), if !ssh3_closed => {
                    match ev {
                        Some(event) => self.handle_ssh3_event(event).await,
                        None => ssh3_closed = true,
                    }
                }
            }
        }

        // Release connection forwarders cleanly while leaving detached persistent sessions alive.
        self.ox_conns.clear();
        self.ssh2_conns.clear();
        self.ssh3_conns.clear();
    }

    async fn broadcast_notice(&self, notice: &SystemNoticeEvent) -> usize {
        let mut delivered = 0usize;
        for entry in self.ox_conns.values() {
            if entry
                .conn
                .send_system_notice(
                    notice.kind,
                    notice.message.clone(),
                    notice.scheduled_unix_secs,
                )
                .await
                .is_ok()
            {
                delivered += 1;
            }
        }

        if !self.ssh2_conns.is_empty() {
            let formatted = format!(
                "\r\nBroadcast message from {} ({}): {}\r\n",
                self.host_label,
                notice.kind,
                notice.message.replace('\r', "").replace('\n', "\r\n"),
            );
            let payload = Bytes::from(formatted);
            for entry in self.ssh2_conns.values() {
                let mut conn_delivered = false;
                for (&channel_id, ch_state) in &entry.channels {
                    if ch_state.is_subsystem {
                        continue;
                    }
                    if entry
                        .session_handle
                        .extended_data(channel_id, 1, payload.clone())
                        .await
                        .is_ok()
                    {
                        conn_delivered = true;
                    }
                }
                if conn_delivered {
                    delivered += 1;
                }
            }
        }

        delivered
    }

    fn nologin_denial_for(&self, username: &str, uid: u32) -> Option<String> {
        if username == "root" || uid == 0 {
            return None;
        }
        check_nologin_in_paths(&self.nologin_paths)
    }

    fn primary_server_addr(&self) -> SocketAddr {
        self.server_addrs
            .first()
            .copied()
            .unwrap_or_else(|| SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 22))
    }

    // ------------------------------------------------------------------------
    // Native `oxssh/1` QUIC Event Dispatch
    // ------------------------------------------------------------------------

    async fn handle_ox_event(&mut self, event: OxServerEvent) {
        match event {
            OxServerEvent::ZeroRttResumeCheck {
                username,
                peer_addr,
                session_id,
                resume_secret,
                last_acked_offset: _,
                reply,
            } => {
                let outcome = self
                    .verify_session_resume(
                        &username,
                        peer_addr.ip(),
                        session_id,
                        resume_secret,
                    )
                    .await;
                let _ = reply.send(outcome);
            }
            OxServerEvent::Authenticated {
                conn,
                zero_rtt_fresh: _,
                resumed_session: _,
            } => {
                let max_conns = self.config_rx.borrow().max_connections;
                if max_conns > 0 && self.ox_conns.len() + self.ssh2_conns.len() + self.ssh3_conns.len() >= max_conns {
                    conn.close(b"max connections reached");
                    return;
                }
                let policy = self
                    .privsep
                    .get_effective_policy(&conn.username, conn.peer_addr.ip())
                    .await;
                let (mut effective, account) = match policy {
                    Ok(bundle) => (bundle.effective, bundle.account),
                    Err(err) => {
                        warn!(user = %conn.username, error = %err, "policy lookup failed after auth");
                        conn.close(b"policy lookup failed");
                        return;
                    }
                };
                if conn.scoped_session_id.is_some() {
                    // Resume credentials authorize attachment only, regardless of key defaults.
                    effective.disable_forwarding = true;
                } else if enforce_root_forced_command_policy(
                    &conn.username, &effective, &conn.permissions,
                ).is_err() {
                    conn.close(b"forced command required");
                    return;
                }
                if !effective.login_allowed {
                    conn.close(b"login not allowed");
                    return;
                }
                if let Some(nologin_msg) = self.nologin_denial_for(&conn.username, account.uid) {
                    let _ = conn
                        .send_system_notice(SystemNoticeKind::NoLogin, nologin_msg, None)
                        .await;
                    conn.close(b"nologin active");
                    return;
                }
                self.ox_conns.insert(
                    conn.conn_id,
                    OxConnEntry {
                        bulk_groups: HashMap::new(),
                        conn,
                        effective,
                        account,
                        forwards: ConnectionForwardState::default(),
                        attached_sessions: HashMap::new(),
                    },
                );
            }
            OxServerEvent::ExtensionNegotiate { conn, extensions, reply } => {
                let mut answer = oxssh_transport::ExtensionNegotiateAnswer::empty();
                if let Some(entry) = self.ox_conns.get(&conn.conn_id)
                    && conn.scoped_session_id.is_none()
                {
                    answer.max_rx_ram_bytes = u64::from(oxssh_core::DEFAULT_BULK_RAM_MB) << 20;
                    for ext in [
                        oxssh_core::EXT_BULK_TRANSPORT_V1,
                        oxssh_core::EXT_APP_TRANSPORT_V1,
                        oxssh_core::EXT_SFTP_BULK_V1,
                        oxssh_core::EXT_SFTP_PIPELINE_V3,
                        oxssh_core::EXT_TRUSTED_PROXY_V1,
                    ] {
                        if extensions.iter().any(|e| e == ext) && entry.permits_extension(ext) {
                            answer.supported.push(ext.to_owned());
                        }
                    }
                }
                let _ = reply.send(answer);
            }
            OxServerEvent::BulkSidecarAttached { conn_id, username, sidecar, max_rx_ram_bytes, group_id } => {
                let Some(entry) = self.ox_conns.get_mut(&conn_id) else { return };
                if entry.conn.username != username || entry.conn.scoped_session_id.is_some() {
                    return;
                }
                entry.bulk_groups.retain(|_, group| group.paths.iter().any(|p| p.connection().close_reason().is_none()));
                if entry.bulk_groups.len() >= 16 && !entry.bulk_groups.contains_key(&group_id) {
                    sidecar.connection().close(0u32.into(), b"too many pending transfers");
                    return;
                }
                let bytes = max_rx_ram_bytes.min(u64::from(oxssh_core::DEFAULT_BULK_RAM_MB) << 20) as usize;
                if bytes < 1 << 20 { return; }
                let group = entry.bulk_groups.entry(group_id).or_insert_with(|| PendingBulkGroup {
                    paths: Vec::new(), bytes,
                });
                if group.paths.len() < 16 && bytes == group.bytes {
                    group.paths.push(sidecar);
                } else {
                    sidecar.connection().close(0u32.into(), b"invalid bulk path");
                }
            }
            OxServerEvent::RichTransportOpen { mut send, .. } => {
                // A free-standing stream has no authenticated command binding.
                tokio::spawn(async move {
                    let _ = write_message(&mut send, &OxMessage::RichTransportAck {
                        accepted: false, max_rx_ram: 0, message: "use a session-bound sidecar".into(),
                    }).await;
                    let _ = send.finish();
                });
            }
            OxServerEvent::TrustedRelayOpen { ref conn, ref target_host, target_port, ref ticket, .. } => {
                let mut limit = 0;
                if let Some(entry) = self.ox_conns.get(&conn.conn_id)
                    && conn.scoped_session_id.is_none() && entry.effective.permit_bulk_relay
                {
                    let policy = ForwardingPolicy::new(&entry.effective, &conn.permissions);
                    let allowed = if ticket.first().copied().unwrap_or_default() > 0 {
                        policy.check_local_tcp(target_host, target_port)
                    } else {
                        policy.check_local_udp(target_host, target_port)
                    };
                    if allowed.is_ok() {
                        limit = u64::from(entry.effective.relay_custody_ram_mb) << 20;
                    }
                }
                tokio::spawn(oxssh_transport::serve_trusted_relay(event, limit));
            }
            OxServerEvent::SessionOpen {
                conn,
                name,
                persist,
                send,
                recv,
            } => {
                if conn.scoped_session_id.is_some() {
                    debug!(
                        user = %conn.username,
                        scoped = ?conn.scoped_session_id,
                        "session open rejected: session-scoped reconnect connection"
                    );
                    let mut s = send;
                    let _ = write_message(
                        &mut s,
                        &OxMessage::ErrorNotice {
                            code: 403,
                            message:
                                "session-scoped reconnect connection cannot open a new session"
                                    .into(),
                        },
                    )
                    .await;
                    let _ = s.finish();
                    return;
                }

                let Some(entry) = self.ox_conns.get_mut(&conn.conn_id) else {
                    let mut s = send;
                    let _ = write_message(
                        &mut s,
                        &OxMessage::ErrorNotice {
                            code: 403,
                            message: "connection not authenticated".into(),
                        },
                    )
                    .await;
                    let _ = s.finish();
                    return;
                };

                let mut rich_driver = None;
                let mut sftp_driver = None;
                if !persist && let Some(binding) = name.as_deref().and_then(|n| n.strip_prefix(oxssh_core::BULK_SESSION_PREFIX)) {
                    let Some((kind, token)) = binding.split_once('/') else { return };
                    let rich = kind == "app";
                    let ext = match kind {
                        "app" => oxssh_core::EXT_APP_TRANSPORT_V1,
                        "sftp" => oxssh_core::EXT_SFTP_BULK_V1,
                        _ => return,
                    };
                    let mut group_id = [0;16];
                    if !entry.permits_extension(ext) || hex::decode_to_slice(token, &mut group_id).is_err() {
                        return;
                    }
                    let Some(group) = entry.bulk_groups.remove(&group_id) else { return };
                    let config = quinn_bulk::BulkConfig {
                        budget: quinn_bulk::MemoryBudget::new(group.bytes, group.bytes),
                        rtt_hint: conn.connection().rtt(),
                        ..Default::default()
                    };
                    let driver = oxssh_transport::BulkSidecarServerHandle::multipath_driver(group.paths, config);
                    if rich { rich_driver = Some(driver); } else { sftp_driver = Some(driver); }
                }

                let session_id = match generate_session_id() {
                    Ok(id) => id,
                    Err(_) => return,
                };
                let resume_secret = match generate_resume_secret() {
                    Ok(sec) => sec,
                    Err(_) => return,
                };
                let require_post_quantum = self.config_rx.borrow().require_post_quantum;
                let ctx = OxSessionLaunchContext {
                    degraded_config: self.degraded_config,
                    rich_driver,
                    sftp_driver,
                    conn,
                    effective: entry.effective.clone(),
                    account: entry.account.clone(),
                    agent_sock: entry.forwards.agent_socket_path().map(Path::to_path_buf),
                    x11_display: entry.forwards.x11_display().map(ToOwned::to_owned),
                    server_addr: self.primary_server_addr(),
                    require_post_quantum,
                    privsep: self.privsep.clone(),
                    sessions: self.sessions.clone(),
                    sessions_dir: self.sessions_dir.clone(),
                    runtime_ctrl_tx: self.runtime_ctrl_tx.clone(),
                    challenge_pool: self.challenge_pool.clone(),
                    session_id,
                    resume_secret,
                    name,
                    persist,
                };
                tokio::spawn(drive_ox_session_open(ctx, send, recv));
            }
            OxServerEvent::SessionResume {
                conn,
                session_id,
                resume_secret,
                last_acked_offset,
                mut send,
                recv,
            } => {
                // Enforce strict session scope: a session-scoped reconnect connection may ONLY
                // resume its own authorized session_id.
                if conn.scoped_session_id.is_some_and(|sid| sid != session_id) {
                    debug!(
                        user = %conn.username,
                        scoped = ?conn.scoped_session_id,
                        requested = %session_id,
                        "session resume rejected: session-scoped connection targeting different session"
                    );
                    let _ = write_message(
                        &mut send,
                        &OxMessage::ErrorNotice {
                            code: 403,
                            message:
                                "session-scoped reconnect connection cannot access another session"
                                    .into(),
                        },
                    )
                    .await;
                    let _ = send.finish();
                    return;
                }

                let single_user = self.single_user;
                let sessions = self.sessions.clone();
                let sessions_dir = self.sessions_dir.clone();
                let runtime_ctrl_tx = self.runtime_ctrl_tx.clone();
                let challenge_pool = self.challenge_pool.clone();
                let account_opt = self.ox_conns.get(&conn.conn_id).map(|e| e.account.clone());
                let bw_tier = connection_bandwidth_tier(&conn);
                let caps = conn.capabilities;

                tokio::spawn(async move {
                    let owner = (!single_user).then_some(conn.username.as_str());
                    let attachment = match sessions
                        .resume_for(session_id, resume_secret.clone(), last_acked_offset, owner)
                        .await
                    {
                        Ok(att) => Ok(att),
                        Err(OxError::SessionNotFound(_)) => {
                            let _ = sessions.discover_surviving_sessions(&sessions_dir).await;
                            sessions
                                .resume_for(session_id, resume_secret, last_acked_offset, owner)
                                .await
                        }
                        Err(e) => Err(e),
                    };

                    let mut att = match attachment {
                        Ok(a) => a,
                        Err(err) => {
                            debug!(
                                user = %conn.username,
                                %session_id,
                                error = %err,
                                "session resume rejected"
                            );
                            let _ = write_message(
                                &mut send,
                                &OxMessage::ErrorNotice {
                                    code: 403,
                                    message: "session resume rejected".into(),
                                },
                            )
                            .await;
                            let _ = send.finish();
                            return;
                        }
                    };

                    if write_message(
                        &mut send,
                        &OxMessage::SessionResumed {
                            session_id,
                            replay_from_offset: att.replay_from_offset(),
                            truncated: att.truncated(),
                            last_input_seq: att.last_input_seq().unwrap_or(0),
                        },
                    )
                    .await
                    .is_err()
                    {
                        return;
                    }

                    // Advertise the detached `--session-holder`'s direct survival endpoint over the
                    // authenticated `oxssh/1` control stream right after reattaching!
                    if let Ok(info) = sessions.get_info(session_id).await
                        && let Some(ep) = info.direct_endpoint
                    {
                        let _ = conn
                            .send_session_handoff(
                                session_id,
                                ep.direct_udp_port,
                                ep.direct_tcp_port,
                                ep.holder_cert_sha256,
                            )
                            .await;
                        let _ = runtime_ctrl_tx.try_send(RuntimeControlCmd::RegisterSessionHandoff {
                            conn_id: conn.conn_id,
                            session_id,
                            endpoint: ep,
                        });
                    }

                    // Opt-in double-sided ScreenDiff on PTY session resume: skip raw ring replay
                    // and request a crisp full_resync MotionDiffFrame immediately. When
                    // `caps.screen_diff == false` (default), preserve 100% raw byte-exact replay.
                    let initial_snap = att.snapshot_terminal().await.ok().flatten();
                    let is_pty = initial_snap.is_some();
                    let initial_size = initial_snap
                        .as_ref()
                        .map(|s| WindowSize {
                            cols: u32::from(s.cols),
                            rows: u32::from(s.rows),
                            pixel_width: 0,
                            pixel_height: 0,
                        })
                        .unwrap_or_default();

                    if is_pty && caps.screen_diff {
                        let _ = att.take_replay_chunks();
                        let _ = att.set_screen_diff(true, true).await;
                    }

                    let assist_cfg = ShellAssistSessionConfig {
                        is_pty,
                        initial_size,
                        shell_assist_enabled: is_pty && caps.shell_assist,
                        nested_passthrough_enabled: is_pty && caps.nested_passthrough,
                        max_history: 1000,
                        default_cwd: account_opt.as_ref().and_then(default_cwd),
                        user_home_dir: account_opt.as_ref().map(|a| a.home_dir.clone()),
                        user_uid: account_opt.as_ref().map(|a| a.uid),
                        user_gid: account_opt.as_ref().map(|a| a.gid),
                        enable_zstd: caps.zstd_compression,
                        bandwidth_tier: bw_tier,
                    };

                    let ended = bridge_ox_session_attachment_shifted(
                        att,
                        send,
                        recv,
                        caps.zstd_compression,
                        true,
                        0,
                        ShellAssistController::new(assist_cfg),
                    )
                    .await;
                    if ended {
                        let _ = sessions.terminate(session_id).await;
                        if let Some(pool) = challenge_pool {
                            let _ = pool.revoke_session(session_id).await;
                        }
                        let _ = runtime_ctrl_tx
                            .try_send(RuntimeControlCmd::SessionEnded { session_id });
                    }
                });
            }
            OxServerEvent::SessionList { conn, reply } => {
                let sessions = self.sessions.clone();
                let sessions_dir = self.sessions_dir.clone();
                let user = conn.username.clone();
                let scoped_sid = conn.scoped_session_id;
                let single_user = self.single_user;
                tokio::spawn(async move {
                    let _ = sessions.discover_surviving_sessions(&sessions_dir).await;
                    let owner = (!single_user).then_some(user.as_str());
                    let list = sessions.list_sessions_for(owner).await.unwrap_or_default();
                    let filtered: Vec<SessionSummary> = list
                        .into_iter()
                        .filter(|s| scoped_sid.is_none_or(|sid| sid == s.session_id))
                        .collect();
                    let _ = reply.send(filtered);
                });
            }
            OxServerEvent::SessionEnd { conn, session_id } => {
                if conn.scoped_session_id.is_some_and(|sid| sid != session_id) {
                    return;
                }
                let owner = (!self.single_user).then(|| conn.username.clone());
                let sessions = self.sessions.clone();
                let challenge_pool = self.challenge_pool.clone();
                tokio::spawn(async move {
                    if sessions.terminate_for(session_id, owner.as_deref()).await.is_err() {
                        return;
                    }
                    if let Some(pool) = challenge_pool {
                        let _ = pool.revoke_session(session_id).await;
                    }
                });
            }
            OxServerEvent::DirectTcpOpen {
                conn,
                target_host,
                target_port,
                recv,
                responder,
                ..
            }
            | OxServerEvent::StdioForwardOpen {
                conn,
                target_host,
                target_port,
                recv,
                responder,
            } => {
                if let Some(entry) = self.ox_conns.get(&conn.conn_id) {
                    let pol = ForwardingPolicy::new(&entry.effective, &conn.permissions);
                    spawn_ox_direct_tcp(pol, target_host, target_port, recv, responder);
                } else {
                    tokio::spawn(async move {
                        responder.reject("not authenticated").await;
                    });
                }
            }
            OxServerEvent::ReverseTcpListen {
                conn,
                bind_host,
                bind_port,
                reply,
            } => {
                let res = if let Some(entry) = self.ox_conns.get_mut(&conn.conn_id) {
                    let perms = conn.permissions.clone();
                    let pol = ForwardingPolicy::new(&entry.effective, &perms);
                    handle_ox_reverse_tcp_listen(
                        pol,
                        &mut entry.forwards,
                        conn,
                        bind_host,
                        bind_port,
                    )
                    .await
                } else {
                    oxssh_transport::OxControlReply::reject("not authenticated")
                };
                let _ = reply.send(res);
            }
            OxServerEvent::ReverseTcpCancel {
                conn,
                bind_host,
                bind_port,
                reply,
            } => {
                let res = if let Some(entry) = self.ox_conns.get_mut(&conn.conn_id) {
                    handle_ox_reverse_tcp_cancel(&mut entry.forwards, &bind_host, bind_port)
                } else {
                    oxssh_transport::OxControlReply::reject("not authenticated")
                };
                let _ = reply.send(res);
            }
            OxServerEvent::DirectUdpOpen {
                conn,
                target_host,
                target_port,
                responder,
                ..
            }
            | OxServerEvent::ProxyJumpUdpOpen {
                conn,
                target_host,
                target_port,
                responder,
                ..
            } => {
                if let Some(entry) = self.ox_conns.get(&conn.conn_id) {
                    let pol = ForwardingPolicy::new(&entry.effective, &conn.permissions);
                    spawn_ox_direct_udp(pol, target_host, target_port, responder);
                } else {
                    tokio::spawn(async move {
                        responder.reject("not authenticated").await;
                    });
                }
            }
            OxServerEvent::ReverseUdpListen {
                conn,
                channel_id,
                bind_host,
                bind_port,
                responder,
            } => {
                if let Some(entry) = self.ox_conns.get_mut(&conn.conn_id) {
                    let pol = ForwardingPolicy::new(&entry.effective, &conn.permissions);
                    handle_ox_reverse_udp_listen(
                        pol,
                        &mut entry.forwards,
                        channel_id,
                        bind_host,
                        bind_port,
                        responder,
                    )
                    .await;
                } else {
                    responder.reject("not authenticated").await;
                }
            }
            OxServerEvent::ReverseUdpCancel {
                conn,
                channel_id,
                reply,
            } => {
                let res = if let Some(entry) = self.ox_conns.get_mut(&conn.conn_id) {
                    handle_ox_reverse_udp_cancel(&mut entry.forwards, channel_id)
                } else {
                    oxssh_transport::OxControlReply::reject("not authenticated")
                };
                let _ = reply.send(res);
            }
            OxServerEvent::StreamLocalOpen {
                conn,
                socket_path,
                recv,
                responder,
            } => {
                if let Some(entry) = self.ox_conns.get(&conn.conn_id)
                    && can_access_user_files(entry.account.uid)
                {
                    let pol = ForwardingPolicy::new(&entry.effective, &conn.permissions);
                    spawn_ox_streamlocal_open(pol, socket_path, recv, responder);
                } else {
                    tokio::spawn(async move {
                        responder.reject("not authenticated").await;
                    });
                }
            }
            OxServerEvent::StreamLocalListen {
                conn,
                socket_path,
                bind_mask,
                unlink,
                reply,
            } => {
                let res = if let Some(entry) = self.ox_conns.get_mut(&conn.conn_id)
                    && can_access_user_files(entry.account.uid)
                {
                    let perms = conn.permissions.clone();
                    let pol = ForwardingPolicy::new(&entry.effective, &perms);
                    handle_ox_streamlocal_listen(
                        pol,
                        &mut entry.forwards,
                        conn,
                        socket_path,
                        bind_mask,
                        unlink,
                    )
                } else {
                    oxssh_transport::OxControlReply::reject("not authenticated")
                };
                let _ = reply.send(res);
            }
            OxServerEvent::StreamLocalCancel {
                conn,
                socket_path,
                reply,
            } => {
                let res = if let Some(entry) = self.ox_conns.get_mut(&conn.conn_id) {
                    handle_ox_streamlocal_cancel(&mut entry.forwards, &socket_path)
                } else {
                    oxssh_transport::OxControlReply::reject("not authenticated")
                };
                let _ = reply.send(res);
            }
            OxServerEvent::AgentForwardRequest { conn, reply } => {
                let res = if let Some(entry) = self.ox_conns.get_mut(&conn.conn_id) {
                    let perms = conn.permissions.clone();
                    let pol = ForwardingPolicy::new(&entry.effective, &perms);
                    let uid = entry.account.uid;
                    handle_ox_agent_forward(pol, &mut entry.forwards, conn, uid)
                } else {
                    oxssh_transport::OxControlReply::reject("not authenticated")
                };
                let _ = reply.send(res);
            }
            OxServerEvent::X11ForwardRequest {
                conn,
                single_connection,
                auth_protocol,
                auth_cookie,
                screen_number,
                reply,
            } => {
                let res = if let Some(entry) = self.ox_conns.get_mut(&conn.conn_id) {
                    let perms = conn.permissions.clone();
                    let pol = ForwardingPolicy::new(&entry.effective, &perms);
                    handle_ox_x11_forward(
                        pol,
                        &mut entry.forwards,
                        conn,
                        single_connection,
                        auth_protocol,
                        auth_cookie,
                        screen_number,
                    )
                    .await
                } else {
                    oxssh_transport::OxControlReply::reject("not authenticated")
                };
                let _ = reply.send(res);
            }
            OxServerEvent::TunnelOpen {
                conn,
                mode,
                unit,
                recv,
                responder,
            } => {
                if let Some(entry) = self.ox_conns.get(&conn.conn_id) {
                    let pol = ForwardingPolicy::new(&entry.effective, &conn.permissions);
                    spawn_ox_tunnel_open(pol, mode, unit, recv, responder);
                } else {
                    tokio::spawn(async move {
                        responder.reject("not authenticated").await;
                    });
                }
            }
            OxServerEvent::Disconnected { conn_id, .. } => {
                self.ox_conns.remove(&conn_id);
            }
        }
    }

    /// Read-only verification of `(session_id, resume_secret)` during 0-RTT/1-RTT pre-auth.
    ///
    /// Never attaches or modifies live session attachments during pre-auth: the actual attachment
    /// is created exclusively when the authenticated client opens its `OxMessage::SessionResume`
    /// stream.
    async fn verify_session_resume(
        &mut self,
        username: &str,
        peer_ip: IpAddr,
        session_id: SessionId,
        resume_secret: ResumeSecret,
    ) -> Option<AuthorizedPermissions> {
        let policy = self.privsep.get_effective_policy(username, peer_ip).await.ok()?;
        if !policy.effective.login_allowed {
            return None;
        }
        let owner = (!self.single_user).then_some(username);
        let valid = match self
            .sessions
            .verify_resume_secret_for(session_id, resume_secret.clone(), owner)
            .await
        {
            Ok(v) => v,
            Err(OxError::SessionNotFound(_)) => {
                let _ = self
                    .sessions
                    .discover_surviving_sessions(&self.sessions_dir)
                    .await;
                match self
                    .sessions
                    .verify_resume_secret_for(session_id, resume_secret, owner)
                    .await
                {
                    Ok(v) => v,
                    Err(OxError::SessionNotFound(_)) => {
                        // Session is gone: proactively burn any remaining in-memory session challenges.
                        if let Some(ref pool) = self.challenge_pool {
                            let _ = pool.revoke_session(session_id).await;
                        }
                        return None;
                    }
                    Err(_) => return None,
                }
            }
            Err(_) => return None,
        };
        if !valid {
            return None;
        }
        Some(default_authorized_permissions())
    }

    // ------------------------------------------------------------------------
    // SSHv2 (`russh`) Event Dispatch
    // ------------------------------------------------------------------------

    async fn handle_ssh2_event(&mut self, event: Ssh2ServerEvent) {
        match event {
            Ssh2ServerEvent::Authenticated {
                conn_id,
                user,
                peer_addr,
                permissions,
                effective_policy,
                session_handle,
                ..
            } => {
                let peer_ip = peer_addr
                    .map(|a| a.ip())
                    .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
                let Ok(bundle) = self.privsep.get_effective_policy(&user, peer_ip).await else {
                    return;
                };
                let effective = effective_policy
                    .map(|b| *b)
                    .unwrap_or(bundle.effective);
                if !effective.login_allowed
                    || enforce_root_forced_command_policy(&user, &effective, &permissions).is_err()
                {
                    let _ = session_handle
                        .disconnect(
                            oxssh_ssh2::russh::Disconnect::NoMoreAuthMethodsAvailable,
                            "login denied by server policy".into(),
                            "en".into(),
                        )
                        .await;
                    return;
                }
                if let Some(nologin_msg) = self.nologin_denial_for(&user, bundle.account.uid) {
                    let _ = session_handle
                        .disconnect(
                            oxssh_ssh2::russh::Disconnect::NoMoreAuthMethodsAvailable,
                            nologin_msg,
                            "en".into(),
                        )
                        .await;
                    return;
                }
                self.ssh2_conns.insert(
                    conn_id,
                    Ssh2ConnEntry {
                        user,
                        peer_addr,
                        permissions,
                        effective,
                        account: bundle.account,
                        session_handle,
                        forwards: ConnectionForwardState::default(),
                        channels: HashMap::new(),
                    },
                );
            }
            Ssh2ServerEvent::SessionOpened {
                conn_id,
                channel_id,
                reply,
                ..
            } => {
                if let Some(entry) = self.ssh2_conns.get_mut(&conn_id) {
                    if entry.channels.len() >= entry.effective.max_sessions.max(1) {
                        let _ = reply.send(Err(
                            oxssh_ssh2::ChannelOpenFailure::ResourceShortage,
                        ));
                        return;
                    }
                    entry.channels.insert(channel_id, Ssh2ChannelState::default());
                    let _ = reply.send(Ok(()));
                } else {
                    let _ = reply.send(Err(
                        oxssh_ssh2::ChannelOpenFailure::AdministrativelyProhibited,
                    ));
                }
            }
            Ssh2ServerEvent::PtyRequest {
                conn_id,
                channel_id,
                term,
                window,
                reply,
                ..
            } => {
                let ok = if let Some(entry) = self.ssh2_conns.get_mut(&conn_id)
                    && entry.effective.permit_tty
                    && entry.permissions.allow_pty
                    && let Some(ch) = entry.channels.get_mut(&channel_id)
                {
                    ch.pty = Some(SpawnPtySpec { term, size: window });
                    true
                } else {
                    false
                };
                let _ = reply.send(ok);
            }
            Ssh2ServerEvent::EnvRequest {
                conn_id,
                channel_id,
                name,
                value,
                reply,
            } => {
                let ok = if let Some(entry) = self.ssh2_conns.get_mut(&conn_id)
                    && entry.effective.is_env_accepted(&name)
                    && let Some(ch) = entry.channels.get_mut(&channel_id)
                {
                    ch.env.push((name, value));
                    true
                } else {
                    false
                };
                let _ = reply.send(ok);
            }
            Ssh2ServerEvent::WindowChangeRequest {
                conn_id,
                channel_id,
                window,
                reply,
            } => {
                let ok = if let Some(entry) = self.ssh2_conns.get(&conn_id)
                    && let Some(ch) = entry.channels.get(&channel_id)
                    && let Some(ref ctrl) = ch.ctrl_tx
                {
                    ctrl.try_send(Ssh2ChannelCtrl::Resize(window)).is_ok()
                } else {
                    false
                };
                let _ = reply.send(ok);
            }
            Ssh2ServerEvent::Signal {
                conn_id,
                channel_id,
                signal,
            } => {
                if let Some(entry) = self.ssh2_conns.get(&conn_id)
                    && let Some(ch) = entry.channels.get(&channel_id)
                    && let Some(ref ctrl) = ch.ctrl_tx
                {
                    let _ = ctrl.try_send(Ssh2ChannelCtrl::Signal(format!("{signal:?}")));
                }
            }
            Ssh2ServerEvent::AgentRequest {
                conn_id,
                session_handle,
                reply,
                ..
            } => {
                let ok = if let Some(entry) = self.ssh2_conns.get_mut(&conn_id) {
                    let pol = ForwardingPolicy::new(&entry.effective, &entry.permissions);
                    let uid = entry.account.uid;
                    handle_ssh2_agent_forward(pol, &mut entry.forwards, session_handle, uid)
                } else {
                    false
                };
                let _ = reply.send(ok);
            }
            Ssh2ServerEvent::X11Request {
                conn_id,
                single_connection,
                auth_protocol,
                auth_cookie,
                screen_number,
                reply,
                ..
            } => {
                let ok = if let Some(entry) = self.ssh2_conns.get_mut(&conn_id) {
                    let pol = ForwardingPolicy::new(&entry.effective, &entry.permissions);
                    let sh = entry.session_handle.clone();
                    handle_ssh2_x11_forward(
                        pol,
                        &mut entry.forwards,
                        sh,
                        single_connection,
                        auth_protocol,
                        auth_cookie,
                        screen_number,
                    )
                    .await
                } else {
                    false
                };
                let _ = reply.send(ok);
            }
            Ssh2ServerEvent::SubsystemRequest {
                conn_id,
                channel_id,
                name,
                channel,
                reply,
                ..
            } => {
                let server_addr = self.primary_server_addr();
                let Some(entry) = self.ssh2_conns.get_mut(&conn_id) else {
                    let _ = reply.send(SessionRequestReply::Reject);
                    return;
                };
                if let Some(ch_state) = entry.channels.get_mut(&channel_id) {
                    ch_state.is_subsystem = true;
                }
                let Some(ch) = channel else {
                    let _ = reply.send(SessionRequestReply::Reject);
                    return;
                };
                let forced = effective_force_command(&entry.effective, &entry.permissions);
                let target_cmd = if let Some(fc) = forced {
                    fc.to_owned()
                } else if let Some(sub_cmd) = entry.effective.subsystems.get(&name) {
                    sub_cmd.clone()
                } else {
                    let _ = reply.send(SessionRequestReply::Reject);
                    return;
                };

                if is_internal_sftp_command(&target_cmd) {
                    match SftpEndpoint::new(&target_cmd, &entry.effective, &entry.account) {
                        Ok(sftp) => sftp.start_ssh2(ch, reply),
                        Err(err) => {
                            warn!(error = %err, "failed initializing internal-sftp for SSH2");
                            let _ = reply.send(SessionRequestReply::Reject);
                        }
                    }
                } else {
                    let env = build_session_env(
                        &entry.effective,
                        &entry.permissions,
                        &entry.account,
                        entry.peer_addr,
                        server_addr,
                        entry.forwards.agent_socket_path(),
                        entry.forwards.x11_display(),
                        None,
                        entry
                            .channels
                            .get(&channel_id)
                            .map(|c| c.env.as_slice())
                            .unwrap_or(&[]),
                        Some(&name),
                    );
                    let cwd = default_cwd(&entry.account);
                    let user_drop = piped_user_drop(&entry.account);
                    let _ = reply.send(SessionRequestReply::AcceptStream);
                    let stream = ch.into_stream();
                    tokio::spawn(async move {
                        let _ = run_external_subsystem_stream(
                            &target_cmd,
                            env,
                            cwd,
                            user_drop,
                            stream,
                        )
                        .await;
                    });
                }
            }
            Ssh2ServerEvent::ShellRequest {
                conn_id,
                channel_id,
                session_handle,
                channel,
                reply,
            } => {
                self.start_ssh2_command(conn_id, channel_id, None, session_handle, channel, reply)
                    .await;
            }
            Ssh2ServerEvent::ExecRequest {
                conn_id,
                channel_id,
                command,
                session_handle,
                channel,
                reply,
            } => {
                let cmd_str = String::from_utf8_lossy(&command).into_owned();
                self.start_ssh2_command(
                    conn_id,
                    channel_id,
                    Some(cmd_str),
                    session_handle,
                    channel,
                    reply,
                )
                .await;
            }
            Ssh2ServerEvent::ChannelData {
                conn_id,
                channel_id,
                data,
            } => {
                if let Some(entry) = self.ssh2_conns.get(&conn_id)
                    && let Some(ch) = entry.channels.get(&channel_id)
                    && let Some(ref stdin_tx) = ch.stdin_tx
                {
                    let _ = stdin_tx.send(data.to_vec()).await;
                }
            }
            Ssh2ServerEvent::ChannelEof {
                conn_id,
                channel_id,
            } => {
                if let Some(entry) = self.ssh2_conns.get_mut(&conn_id)
                    && let Some(ch) = entry.channels.get_mut(&channel_id)
                {
                    ch.stdin_tx = None;
                    if let Some(ref ctrl) = ch.ctrl_tx {
                        let _ = ctrl.try_send(Ssh2ChannelCtrl::Eof);
                    }
                }
            }
            Ssh2ServerEvent::ChannelClose {
                conn_id,
                channel_id,
            } => {
                if let Some(entry) = self.ssh2_conns.get_mut(&conn_id)
                    && let Some(ch) = entry.channels.remove(&channel_id)
                    && let Some(ctrl) = ch.ctrl_tx
                {
                    let _ = ctrl.try_send(Ssh2ChannelCtrl::Close);
                }
            }
            Ssh2ServerEvent::DirectTcpipOpen {
                conn_id,
                host_to_connect,
                port_to_connect,
                channel,
                acceptor,
                ..
            } => {
                if let Some(entry) = self.ssh2_conns.get(&conn_id) {
                    let pol = ForwardingPolicy::new(&entry.effective, &entry.permissions);
                    spawn_ssh2_direct_tcp(
                        pol,
                        host_to_connect,
                        port_to_connect,
                        channel,
                        acceptor,
                    );
                } else {
                    tokio::spawn(async move {
                        acceptor
                            .reject(oxssh_ssh2::ChannelOpenFailure::AdministrativelyProhibited)
                            .await;
                    });
                }
            }
            Ssh2ServerEvent::DirectStreamLocalOpen {
                conn_id,
                socket_path,
                channel,
                acceptor,
                ..
            } => {
                if let Some(entry) = self.ssh2_conns.get(&conn_id)
                    && can_access_user_files(entry.account.uid)
                {
                    let pol = ForwardingPolicy::new(&entry.effective, &entry.permissions);
                    spawn_ssh2_direct_streamlocal(pol, socket_path, channel, acceptor);
                } else {
                    tokio::spawn(async move {
                        acceptor
                            .reject(oxssh_ssh2::ChannelOpenFailure::AdministrativelyProhibited)
                            .await;
                    });
                }
            }
            Ssh2ServerEvent::TcpipForward {
                conn_id,
                address,
                port,
                session_handle,
                reply,
            } => {
                let res = if let Some(entry) = self.ssh2_conns.get_mut(&conn_id) {
                    let pol = ForwardingPolicy::new(&entry.effective, &entry.permissions);
                    handle_ssh2_reverse_tcp_listen(
                        pol,
                        &mut entry.forwards,
                        address,
                        port,
                        session_handle,
                    )
                    .await
                } else {
                    oxssh_ssh2::TcpipForwardReply::Rejected
                };
                let _ = reply.send(res);
            }
            Ssh2ServerEvent::CancelTcpipForward {
                conn_id,
                address,
                port,
                reply,
            } => {
                let ok = if let Some(entry) = self.ssh2_conns.get_mut(&conn_id) {
                    handle_ssh2_reverse_tcp_cancel(&mut entry.forwards, &address, port)
                } else {
                    false
                };
                let _ = reply.send(ok);
            }
            Ssh2ServerEvent::StreamLocalForward {
                conn_id,
                socket_path,
                session_handle,
                reply,
            } => {
                let ok = if let Some(entry) = self.ssh2_conns.get_mut(&conn_id)
                    && can_access_user_files(entry.account.uid)
                {
                    let pol = ForwardingPolicy::new(&entry.effective, &entry.permissions);
                    handle_ssh2_streamlocal_listen(
                        pol,
                        &mut entry.forwards,
                        socket_path,
                        session_handle,
                    )
                } else {
                    false
                };
                let _ = reply.send(ok);
            }
            Ssh2ServerEvent::CancelStreamLocalForward {
                conn_id,
                socket_path,
                reply,
            } => {
                let ok = if let Some(entry) = self.ssh2_conns.get_mut(&conn_id) {
                    handle_ssh2_streamlocal_cancel(&mut entry.forwards, &socket_path)
                } else {
                    false
                };
                let _ = reply.send(ok);
            }
            Ssh2ServerEvent::Disconnected { conn_id, .. } => {
                self.ssh2_conns.remove(&conn_id);
            }
            Ssh2ServerEvent::ChannelExtendedData { .. } => {}
        }
    }

    async fn start_ssh2_command(
        &mut self,
        conn_id: ConnectionId,
        channel_id: oxssh_ssh2::russh::ChannelId,
        requested_exec: Option<String>,
        session_handle: oxssh_ssh2::russh::server::Handle,
        channel: Option<oxssh_ssh2::russh::Channel<oxssh_ssh2::russh::server::Msg>>,
        reply: oneshot::Sender<SessionRequestReply>,
    ) {
        let server_addr = self.primary_server_addr();
        let Some(entry) = self.ssh2_conns.get_mut(&conn_id) else {
            let _ = reply.send(SessionRequestReply::Reject);
            return;
        };
        let forced = effective_force_command(&entry.effective, &entry.permissions).map(ToOwned::to_owned);
        if entry.user == "root"
            && entry.effective.permit_root_login == PermitRootLogin::ForcedCommandsOnly
            && forced.is_none()
        {
            let _ = reply.send(SessionRequestReply::Reject);
            return;
        }

        // Handle `ForceCommand internal-sftp ...` directly on raw stream.
        if let Some(ref fc) = forced
            && is_internal_sftp_command(fc)
        {
            if let Some(ch_state) = entry.channels.get_mut(&channel_id) {
                ch_state.is_subsystem = true;
            }
            let Some(ch) = channel else {
                let _ = reply.send(SessionRequestReply::Reject);
                return;
            };
            match SftpEndpoint::new(fc, &entry.effective, &entry.account) {
                Ok(sftp) => sftp.start_ssh2(ch, reply),
                Err(_) => {
                    let _ = reply.send(SessionRequestReply::Reject);
                }
            }
            return;
        }

        let Some(ch_state) = entry.channels.get_mut(&channel_id) else {
            let _ = reply.send(SessionRequestReply::Reject);
            return;
        };

        let is_shell = requested_exec.is_none() && forced.is_none();
        let pty_spec = ch_state.pty.clone();
        let env = build_session_env(
            &entry.effective,
            &entry.permissions,
            &entry.account,
            entry.peer_addr,
            server_addr,
            entry.forwards.agent_socket_path(),
            entry.forwards.x11_display(),
            pty_spec.as_ref().map(|p| p.term.as_str()),
            &ch_state.env,
            if forced.is_some() {
                requested_exec.as_deref()
            } else {
                None
            },
        );
        let cwd = default_cwd(&entry.account);
        let effective_cmd = forced.or(requested_exec);
        let warn_login = login_warning::should_warn(
            self.degraded_config, is_shell, pty_spec.is_some(), &entry.account.shell,
        );
        let print_motd = is_shell && entry.effective.print_motd;
        let user_drop = if oxssh_platform::current_euid() == 0 && entry.account.uid != 0 {
            Some(entry.account.to_user_identity())
        } else {
            None
        };

        let (stdin_tx, mut stdin_rx) = mpsc::channel::<Vec<u8>>(128);
        let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<Ssh2ChannelCtrl>(32);
        ch_state.stdin_tx = Some(stdin_tx);
        ch_state.ctrl_tx = Some(ctrl_tx);

        let _ = reply.send(SessionRequestReply::AcceptEvents);

        tokio::spawn(async move {
            if warn_login {
                let _ = session_handle.extended_data(channel_id, 1, login_warning::stderr()).await;
            }
            if print_motd && let Some(motd) = read_motd_bytes() {
                let _ = session_handle.data(channel_id, Bytes::from(motd)).await;
            }

            if let Some(pty) = pty_spec {
                let pty_cmd = match effective_cmd {
                    Some(cmd) => PtyCommand::Command(cmd),
                    None => PtyCommand::Shell(None),
                };
                let Ok(async_pty) = spawn_pty(pty_cmd, &env, cwd.as_deref(), pty.size, user_drop)
                else {
                    let _ = session_handle.exit_status_request(channel_id, 127).await;
                    let _ = session_handle.eof(channel_id).await;
                    let _ = session_handle.close(channel_id).await;
                    return;
                };
                let (pty_in, mut pty_out, pty_ctrl) = async_pty.into_parts();
                let mut exit_rx = pty_ctrl.wait_exit();

                let mut stdin_open = true;
                let mut exit_code: Option<i32> = None;

                loop {
                    tokio::select! {
                        data = stdin_rx.recv(), if stdin_open => {
                            match data {
                                Some(bytes) => {
                                    if pty_in.send(bytes).await.is_err() {
                                        stdin_open = false;
                                    }
                                }
                                None => stdin_open = false,
                            }
                        }
                        ctrl = ctrl_rx.recv() => {
                            match ctrl {
                                Some(Ssh2ChannelCtrl::Resize(ws)) => {
                                    let _ = pty_ctrl.resize(ws).await;
                                }
                                Some(Ssh2ChannelCtrl::Signal(sig)) => {
                                    let _ = pty_ctrl.send_signal(&sig).await;
                                }
                                Some(Ssh2ChannelCtrl::Eof) => stdin_open = false,
                                Some(Ssh2ChannelCtrl::Close) | None => {
                                    let _ = pty_ctrl.shutdown().await;
                                    break;
                                }
                            }
                        }
                        out = pty_out.recv() => {
                            match out {
                                Some(bytes) => {
                                    if session_handle.data(channel_id, Bytes::from(bytes)).await.is_err() {
                                        let _ = pty_ctrl.shutdown().await;
                                        break;
                                    }
                                }
                                None => break,
                            }
                        }
                        code = &mut exit_rx, if exit_code.is_none() => {
                            exit_code = Some(code.unwrap_or(-1));
                            // Brief drain of remaining PTY output before closing.
                            let drain_deadline = tokio::time::Instant::now() + Duration::from_millis(150);
                            while let Ok(Some(bytes)) = tokio::time::timeout_at(drain_deadline, pty_out.recv()).await {
                                let _ = session_handle.data(channel_id, Bytes::from(bytes)).await;
                            }
                            break;
                        }
                    }
                }

                let code = match exit_code {
                    Some(c) => c,
                    None => tokio::time::timeout(Duration::from_secs(1), exit_rx)
                        .await
                        .ok()
                        .and_then(|r| r.ok())
                        .unwrap_or(0),
                };
                let _ = session_handle
                    .exit_status_request(channel_id, code.max(0) as u32)
                    .await;
                let _ = session_handle.eof(channel_id).await;
                let _ = session_handle.close(channel_id).await;
            } else {
                let mut child = match spawn_piped_command(
                    effective_cmd.as_deref(),
                    &env,
                    cwd.as_deref(),
                    user_drop.as_ref(),
                ) {
                    Ok(c) => c,
                    Err(_) => {
                        let _ = session_handle.exit_status_request(channel_id, 127).await;
                        let _ = session_handle.eof(channel_id).await;
                        let _ = session_handle.close(channel_id).await;
                        return;
                    }
                };

                let child_stdin = child.stdin.take();
                let child_stdout = child.stdout.take();
                let child_stderr = child.stderr.take();

                if let Some(mut c_in) = child_stdin {
                    tokio::spawn(async move {
                        while let Some(bytes) = stdin_rx.recv().await {
                            if c_in.write_all(&bytes).await.is_err() {
                                break;
                            }
                            let _ = c_in.flush().await;
                        }
                        let _ = c_in.shutdown().await;
                    });
                }

                let sh_out = session_handle.clone();
                let out_task = tokio::spawn(async move {
                    if let Some(mut c_out) = child_stdout {
                        let mut buf = vec![0u8; 8192];
                        while let Ok(n) = c_out.read(&mut buf).await {
                            if n == 0 {
                                break;
                            }
                            if sh_out
                                .data(channel_id, Bytes::copy_from_slice(&buf[..n]))
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                    }
                });

                let sh_err = session_handle.clone();
                let err_task = tokio::spawn(async move {
                    if let Some(mut c_err) = child_stderr {
                        let mut buf = vec![0u8; 8192];
                        while let Ok(n) = c_err.read(&mut buf).await {
                            if n == 0 {
                                break;
                            }
                            if sh_err
                                .extended_data(channel_id, 1, Bytes::copy_from_slice(&buf[..n]))
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                    }
                });

                let exit_code = loop {
                    tokio::select! {
                        status = child.wait() => {
                            break status.ok().and_then(|s| s.code()).unwrap_or(-1);
                        }
                        ctrl = ctrl_rx.recv() => {
                            match ctrl {
                                Some(Ssh2ChannelCtrl::Signal(_)) | Some(Ssh2ChannelCtrl::Close) => {
                                    let _ = child.kill().await;
                                    break child.wait().await.ok().and_then(|s| s.code()).unwrap_or(-1);
                                }
                                Some(Ssh2ChannelCtrl::Resize(_)) | Some(Ssh2ChannelCtrl::Eof) => {}
                                None => {
                                    break child.wait().await.ok().and_then(|s| s.code()).unwrap_or(-1);
                                }
                            }
                        }
                    }
                };

                let _ = out_task.await;
                let _ = err_task.await;
                let _ = session_handle
                    .exit_status_request(channel_id, exit_code.max(0) as u32)
                    .await;
                let _ = session_handle.eof(channel_id).await;
                let _ = session_handle.close(channel_id).await;
            }
        });
    }

    // ------------------------------------------------------------------------
    // SSH3 (`h3`) Event Dispatch
    // ------------------------------------------------------------------------

    async fn handle_ssh3_event(&mut self, event: Ssh3ServerEvent) {
        match event {
            Ssh3ServerEvent::ConversationEstablished(conv) => {
                let Ok(bundle) = self
                    .privsep
                    .get_effective_policy(&conv.username, conv.peer_addr.ip())
                    .await
                else {
                    return;
                };
                if !bundle.effective.login_allowed
                    || self
                        .nologin_denial_for(&conv.username, bundle.account.uid)
                        .is_some()
                {
                    return;
                }
                let perms = conv
                    .permissions
                    .clone()
                    .unwrap_or_else(default_authorized_permissions);
                if enforce_root_forced_command_policy(&conv.username, &bundle.effective, &perms).is_err() {
                    return;
                }
                self.ssh3_conns.insert(
                    ssh3_key(&conv),
                    Ssh3ConnEntry {
                        effective: bundle.effective,
                        account: bundle.account,
                        permissions: perms,
                        forwards: ConnectionForwardState::default(),
                    },
                );
            }
            Ssh3ServerEvent::ConversationClosed {
                conversation_id,
                conversation_control_stream_id,
                ..
            } => {
                self.ssh3_conns.remove(&(conversation_id, conversation_control_stream_id));
            }
            Ssh3ServerEvent::SessionOpened {
                conversation,
                session,
            } => {
                let Some(entry) = self
                    .ssh3_conns
                    .get(&ssh3_key(&conversation))
                else {
                    return;
                };
                let effective = entry.effective.clone();
                let account = entry.account.clone();
                let permissions = entry.permissions.clone();
                let agent_sock = entry.forwards.agent_socket_path().map(Path::to_path_buf);
                let x11_display = entry.forwards.x11_display().map(ToOwned::to_owned);
                let server_addr = self.primary_server_addr();
                tokio::spawn(drive_ssh3_session(
                    self.degraded_config,
                    conversation,
                    session,
                    effective,
                    account,
                    permissions,
                    agent_sock,
                    x11_display,
                    server_addr,
                ));
            }
            Ssh3ServerEvent::DirectTcpOpened {
                conversation,
                target_host,
                target_port,
                stream,
                ..
            } => {
                if let Some(entry) = self
                    .ssh3_conns
                    .get(&ssh3_key(&conversation))
                {
                    let pol = ForwardingPolicy::new(&entry.effective, &entry.permissions);
                    spawn_ssh3_direct_tcp(pol, target_host, target_port, stream);
                }
            }
            Ssh3ServerEvent::DirectUdpOpened {
                conversation,
                target_host,
                target_port,
                channel,
                ..
            } => {
                if let Some(entry) = self
                    .ssh3_conns
                    .get(&ssh3_key(&conversation))
                {
                    let pol = ForwardingPolicy::new(&entry.effective, &entry.permissions);
                    spawn_ssh3_direct_udp(pol, target_host, target_port, channel);
                }
            }
            Ssh3ServerEvent::AuthAgentOpened {
                conversation,
                stream: _,
            } => {
                if let Some(entry) = self
                    .ssh3_conns
                    .get_mut(&ssh3_key(&conversation))
                {
                    let pol = ForwardingPolicy::new(&entry.effective, &entry.permissions);
                    let uid = entry.account.uid;
                    let _ = handle_ssh3_agent_forward(pol, &mut entry.forwards, conversation, uid);
                }
            }
        }
    }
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

async fn drive_ox_session_open(
    ctx: OxSessionLaunchContext,
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
) {
    if write_message(
        &mut send,
        &OxMessage::SessionOpened {
            session_id: ctx.session_id,
            resume_secret: ctx.resume_secret.clone(),
        },
    )
    .await
    .is_err()
    {
        return;
    }

    let mut pty_spec: Option<SpawnPtySpec> = None;
    let mut client_env: Vec<(String, String)> = Vec::new();
    let mut pre_screen_diff: Option<(bool, bool)> = None;
    let mut pre_shell_assist: Option<(bool, bool, u32)> = None;

    enum LaunchAction {
        Shell,
        Exec(String),
        Subsystem(String),
    }

    let action = loop {
        match read_message(&mut recv).await {
            Ok(OxMessage::EnvRequest { key, value }) => {
                if ctx.effective.is_env_accepted(&key) {
                    client_env.push((key, value));
                }
            }
            Ok(OxMessage::PtyRequest { term, size, .. }) => {
                if ctx.effective.permit_tty && ctx.conn.permissions.allow_pty {
                    pty_spec = Some(SpawnPtySpec { term, size });
                } else {
                    let _ = write_message(
                        &mut send,
                        &OxMessage::ErrorNotice {
                            code: 403,
                            message: "PTY allocation is disabled by policy".into(),
                        },
                    )
                    .await;
                    let _ = send.finish();
                    return;
                }
            }
            Ok(OxMessage::ScreenDiffControl {
                enabled,
                request_full_resync,
            }) => {
                pre_screen_diff = Some((enabled, request_full_resync));
            }
            Ok(OxMessage::ShellAssistConfig {
                enabled,
                nested_passthrough,
                max_history,
            }) => {
                pre_shell_assist = Some((enabled, nested_passthrough, max_history));
            }
            Ok(OxMessage::ShellRequest) => break LaunchAction::Shell,
            Ok(OxMessage::ExecRequest { command }) => break LaunchAction::Exec(command),
            Ok(OxMessage::SubsystemRequest { name }) => break LaunchAction::Subsystem(name),
            Ok(other) => {
                debug!(?other, "unexpected message before session start");
            }
            Err(_) => return,
        }
    };

    if (ctx.rich_driver.is_some() && (!matches!(action, LaunchAction::Exec(_)) || pty_spec.is_some()))
        || (ctx.sftp_driver.is_some() && !matches!(&action, LaunchAction::Subsystem(n) if n == "sftp"))
    {
        return;
    }
    let forced = effective_force_command(&ctx.effective, &ctx.conn.permissions).map(ToOwned::to_owned);
    if ctx.conn.username == "root"
        && ctx.effective.permit_root_login == PermitRootLogin::ForcedCommandsOnly
        && forced.is_none()
    {
        let _ = write_message(
            &mut send,
            &OxMessage::ErrorNotice {
                code: 403,
                message: "root login requires a forced command".into(),
            },
        )
        .await;
        let _ = send.finish();
        return;
    }

    // 1. Subsystems (or `ForceCommand internal-sftp ...`)
    match &action {
        LaunchAction::Subsystem(name) => {
            let sub_cmd = if let Some(ref fc) = forced {
                fc.clone()
            } else if let Some(cmd) = ctx.effective.subsystems.get(name) {
                cmd.clone()
            } else {
                let _ = write_message(
                    &mut send,
                    &OxMessage::ErrorNotice {
                        code: 404,
                        message: format!("unknown subsystem '{name}'"),
                    },
                )
                .await;
                let _ = send.finish();
                return;
            };

            if is_internal_sftp_command(&sub_cmd) {
                let _ = send.set_priority(StreamPriority::Bulk.as_i32());
                match SftpEndpoint::new(&sub_cmd, &ctx.effective, &ctx.account) {
                    Ok(sftp) => {
                        let result = sftp.serve_quic(recv, send, ctx.sftp_driver).await;
                        if let Err(err) = result {
                            debug!(error = %err, "oxssh/1 internal-sftp ended");
                        }
                    }
                    Err(err) => {
                        let _ = write_message(
                            &mut send,
                            &OxMessage::ErrorNotice {
                                code: 500,
                                message: err.to_string(),
                            },
                        )
                        .await;
                        let _ = send.finish();
                    }
                }
                return;
            }

            let env = build_session_env(
                &ctx.effective,
                &ctx.conn.permissions,
                &ctx.account,
                Some(ctx.conn.peer_addr),
                ctx.server_addr,
                ctx.agent_sock.as_deref(),
                ctx.x11_display.as_deref(),
                None,
                &client_env,
                Some(name),
            );
            let cwd = default_cwd(&ctx.account);
            let user_drop = piped_user_drop(&ctx.account);
            let stream = oxssh_transport::OxByteStream::new(send, recv);
            let _ = run_external_subsystem_stream(&sub_cmd, env, cwd, user_drop, stream).await;
            return;
        }
        _ => {
            if let Some(ref fc) = forced
                && is_internal_sftp_command(fc)
            {
                let _ = send.set_priority(StreamPriority::Bulk.as_i32());
                if let Ok(sftp) = SftpEndpoint::new(fc, &ctx.effective, &ctx.account) {
                    let _ = sftp.serve_quic(recv, send, None).await;
                }
                return;
            }
        }
    }

    let original_cmd = match &action {
        LaunchAction::Exec(cmd) => Some(cmd.as_str()),
        _ => None,
    };
    let is_interactive_shell = matches!(action, LaunchAction::Shell) && forced.is_none();

    let env = build_session_env(
        &ctx.effective,
        &ctx.conn.permissions,
        &ctx.account,
        Some(ctx.conn.peer_addr),
        ctx.server_addr,
        ctx.agent_sock.as_deref(),
        ctx.x11_display.as_deref(),
        pty_spec.as_ref().map(|p| p.term.as_str()),
        &client_env,
        if forced.is_some() { original_cmd } else { None },
    );
    let cwd = default_cwd(&ctx.account);

    let spawn_cmd = match (forced, action) {
        (Some(fc), _) => SpawnCommandSpec::Command(fc),
        (None, LaunchAction::Shell) => SpawnCommandSpec::Shell(None),
        (None, LaunchAction::Exec(cmd)) => SpawnCommandSpec::Command(cmd),
        (None, LaunchAction::Subsystem(_)) => unreachable!(),
    };

    // Fast path for non-persistent non-PTY `exec`: direct piped process so client EOF cleanly
    // closes child stdin (essential for `cat`, `git-receive-pack`, `scp`, etc.).
    if !ctx.persist && pty_spec.is_none() {
        let cmd_str = match &spawn_cmd {
            SpawnCommandSpec::Command(c) => Some(c.as_str()),
            SpawnCommandSpec::Shell(_) => None,
            SpawnCommandSpec::Exec { .. } => None,
        };
        let user_drop = piped_user_drop(&ctx.account);
        run_ephemeral_ox_piped_exec(
            cmd_str,
            &env,
            cwd.as_deref(),
            user_drop.as_ref(),
            send,
            recv,
            ctx.conn.capabilities.zstd_compression,
            ctx.rich_driver,
        )
        .await;
        return;
    }

    let is_pty = pty_spec.is_some();
    let initial_size = pty_spec
        .as_ref()
        .map(|p| p.size)
        .unwrap_or_default();

    // Persistent sessions (and PTY shells) run inside a `SessionHolder` (with IPC socket in
    // `sessions_dir` when `persist == true`) via `PrivsepAuthHandle::spawn_session`!
    let spawned = match ctx
        .privsep
        .spawn_session(SpawnSessionRequest {
            exec_grant: None,
            username: ctx.conn.username.clone(),
            name: ctx.name,
            command: spawn_cmd,
            pty: pty_spec,
            env,
            cwd: cwd.clone(),
            persist: ctx.persist,
            require_ipc: false,
            session_id: Some(ctx.session_id),
            resume_secret: Some(ctx.resume_secret.clone()),
            idle_timeout_secs: ctx.effective.session_timeout_secs,
            ring_capacity: DEFAULT_SESSION_RING_BYTES,
            survival_bind_ip: Some(ctx.server_addr.ip()),
            require_post_quantum: ctx.require_post_quantum,
        })
        .await
    {
        Ok(s) => s,
        Err(err) => {
            let _ = write_message(
                &mut send,
                &OxMessage::ErrorNotice {
                    code: 500,
                    message: format!("failed spawning session: {err}"),
                },
            )
            .await;
            let _ = send.finish();
            return;
        }
    };

    if let Some(local_handle) = spawned.local_handle {
        if let Err(err) = ctx.sessions.register_local(local_handle).await {
            let _ = write_message(
                &mut send,
                &OxMessage::ErrorNotice {
                    code: 500,
                    message: format!("failed registering session: {err}"),
                },
            )
            .await;
            let _ = send.finish();
            return;
        }
    } else if spawned.ipc_path.is_some() || ctx.persist {
        // Detached `--session-holder` or privsep parent IPC holder: discover and register its IPC socket!
        let _ = ctx
            .sessions
            .discover_surviving_sessions(&ctx.sessions_dir)
            .await;
    }

    let mut att = match ctx
        .sessions
        .resume(spawned.session_id, spawned.resume_secret, 0)
        .await
    {
        Ok(a) => a,
        Err(err) => {
            let _ = write_message(
                &mut send,
                &OxMessage::ErrorNotice {
                    code: 500,
                    message: format!("failed attaching to spawned session: {err}"),
                },
            )
            .await;
            let _ = send.finish();
            return;
        }
    };

    // Deliver the detached `--session-holder`'s direct survival endpoint over the authenticated
    // primary `oxssh/1` control stream right after attaching!
    let direct_ep = match spawned.direct_endpoint {
        Some(ep) => Some(ep),
        None if ctx.persist => ctx
            .sessions
            .get_info(spawned.session_id)
            .await
            .ok()
            .and_then(|i| i.direct_endpoint),
        None => None,
    };
    if let Some(ep) = direct_ep {
        let _ = ctx
            .conn
            .send_session_handoff(
                spawned.session_id,
                ep.direct_udp_port,
                ep.direct_tcp_port,
                ep.holder_cert_sha256,
            )
            .await;
        let _ = ctx
            .runtime_ctrl_tx
            .try_send(RuntimeControlCmd::RegisterSessionHandoff {
                conn_id: ctx.conn.conn_id,
                session_id: spawned.session_id,
                endpoint: ep,
            });
    }

    // Opt-in double-sided ScreenDiff: strictly dormant when client leaves `screen_diff == false`.
    let mut screen_diff_enabled = false;
    if is_pty {
        if let Some((enabled, full_resync)) = pre_screen_diff {
            if enabled {
                let _ = att.take_replay_chunks();
            }
            if att.set_screen_diff(enabled, full_resync).await.is_ok() {
                screen_diff_enabled = enabled;
            }
        } else if ctx.conn.capabilities.screen_diff {
            let _ = att.take_replay_chunks();
            if att.set_screen_diff(true, false).await.is_ok() {
                screen_diff_enabled = true;
            }
        }
    }

    // Emit `/etc/motd` on non-persistent interactive shells without disturbing persistent ring
    // offsets or opt-in `screen_diff` streams.
    let mut offset_shift = 0u64;
    if login_warning::should_warn(ctx.degraded_config, is_interactive_shell, is_pty, &ctx.account.shell) {
        let (notice, shift) = login_warning::quic_message(ctx.persist, screen_diff_enabled);
        let _ = write_message(&mut send, &notice).await;
        offset_shift = shift;
    }
    if is_interactive_shell
        && !ctx.persist
        && !screen_diff_enabled
        && ctx.effective.print_motd
        && let Some(motd) = read_motd_bytes()
    {
        let offset = offset_shift;
        offset_shift += motd.len() as u64;
        let _ = write_message(
            &mut send,
            &OxMessage::SessionData {
                offset,
                is_stderr: false,
                compressed_zstd: false,
                payload: motd,
            },
        )
        .await;
    }

    let (shell_assist_enabled, nested_passthrough_enabled, max_history) =
        if let Some((enabled, nested, max_h)) = pre_shell_assist {
            (enabled, nested, (max_h as usize).max(1))
        } else {
            (
                ctx.conn.capabilities.shell_assist,
                ctx.conn.capabilities.nested_passthrough,
                1000,
            )
        };
    let assist_cfg = ShellAssistSessionConfig {
        is_pty,
        initial_size,
        shell_assist_enabled: is_pty && shell_assist_enabled,
        nested_passthrough_enabled: is_pty && nested_passthrough_enabled,
        max_history,
        default_cwd: cwd,
        user_home_dir: Some(ctx.account.home_dir.clone()),
        user_uid: Some(ctx.account.uid),
        user_gid: Some(ctx.account.gid),
        enable_zstd: ctx.conn.capabilities.zstd_compression,
        bandwidth_tier: connection_bandwidth_tier(&ctx.conn),
    };

    let ended = bridge_ox_session_attachment_shifted(
        att,
        send,
        recv,
        ctx.conn.capabilities.zstd_compression,
        ctx.persist,
        offset_shift,
        ShellAssistController::new(assist_cfg),
    )
    .await;
    if ended {
        let _ = ctx.sessions.terminate(spawned.session_id).await;
        if let Some(pool) = ctx.challenge_pool {
            let _ = pool.revoke_session(spawned.session_id).await;
        }
        let _ = ctx.runtime_ctrl_tx.try_send(RuntimeControlCmd::SessionEnded {
            session_id: spawned.session_id,
        });
    }
}

async fn bridge_ox_session_attachment(
    att: SessionAttachment,
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    enable_zstd: bool,
    persist: bool,
) {
    bridge_ox_session_attachment_shifted(
        att,
        send,
        recv,
        enable_zstd,
        persist,
        0,
        ShellAssistController::new(ShellAssistSessionConfig::default()),
    )
    .await;
}

struct AssistTimers<'a> {
    settle_armed: &'a mut bool,
    settle_sleep: Pin<&'a mut tokio::time::Sleep>,
    fg_check_armed: &'a mut bool,
    fg_check_sleep: Pin<&'a mut tokio::time::Sleep>,
}

async fn dispatch_shell_assist_outputs(
    out: ShellAssistOutputs,
    att: &SessionAttachment,
    send: &mut quinn::SendStream,
    enable_zstd: bool,
    timers: &mut AssistTimers<'_>,
) -> bool {
    if out.set_probe_suppression == Some(true) {
        let _ = att.set_probe_suppression(true).await;
    }
    for raw in out.pty_writes {
        let _ = att.send_raw_pty_input(raw).await;
    }
    if out.set_probe_suppression == Some(false) {
        let _ = att.set_probe_suppression(false).await;
    }
    for msg in out.upstream_messages {
        match encode_shell_assist_payload(&msg, enable_zstd) {
            Ok(wire) => {
                if write_message(send, &wire).await.is_err() {
                    return false;
                }
            }
            Err(err) => {
                warn!(error = %err, "failed encoding ShellAssistPayload");
            }
        }
    }
    if out.cancel_settle_timer {
        *timers.settle_armed = false;
    }
    if let Some(delay) = out.arm_settle_timer {
        *timers.settle_armed = true;
        timers
            .settle_sleep
            .as_mut()
            .reset(tokio::time::Instant::now() + delay);
    }
    if out.cancel_fg_check_timer {
        *timers.fg_check_armed = false;
    }
    if let Some(delay) = out.arm_fg_check_timer {
        let new_dl = tokio::time::Instant::now() + delay;
        if !*timers.fg_check_armed || new_dl < timers.fg_check_sleep.deadline() {
            *timers.fg_check_armed = true;
            timers.fg_check_sleep.as_mut().reset(new_dl);
        }
    }
    true
}

pub(crate) async fn bridge_ox_session_attachment_shifted(
    mut att: SessionAttachment,
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    enable_zstd: bool,
    persist: bool,
    offset_shift: u64,
    mut assist: ShellAssistController,
) -> bool {
    let (in_tx, mut in_rx) = mpsc::channel::<OxMessage>(128);
    let reader_task = tokio::spawn(async move {
        while let Ok(msg) = read_message(&mut recv).await {
            if in_tx.send(msg).await.is_err() {
                break;
            }
        }
    });

    let mut settle_armed = false;
    let settle_sleep = tokio::time::sleep(Duration::from_secs(3600));
    tokio::pin!(settle_sleep);

    let mut fg_check_armed = false;
    let fg_check_sleep = tokio::time::sleep(Duration::from_secs(3600));
    tokio::pin!(fg_check_sleep);

    let mut idle_probe_armed = assist.should_schedule_idle_probe();
    let idle_probe_sleep = tokio::time::sleep(if idle_probe_armed {
        DEFAULT_IDLE_PROBE_DELAY
    } else {
        Duration::from_secs(3600)
    });
    tokio::pin!(idle_probe_sleep);

    let mut client_eof = false;
    let mut session_ended = false;
    loop {
        tokio::select! {
            biased;
            ev = att.next_event() => {
                match ev {
                    Some(SessionEvent::Data(mut chunk)) => {
                        if !chunk.is_stderr && assist.is_active() {
                            let mut out = assist.handle_pty_output(&chunk.payload, &att).await;
                            let clean = std::mem::take(&mut out.clean_pty_bytes);
                            let mut timers = AssistTimers {
                                settle_armed: &mut settle_armed,
                                settle_sleep: settle_sleep.as_mut(),
                                fg_check_armed: &mut fg_check_armed,
                                fg_check_sleep: fg_check_sleep.as_mut(),
                            };
                            if !dispatch_shell_assist_outputs(
                                out,
                                &att,
                                &mut send,
                                enable_zstd,
                                &mut timers,
                            )
                            .await
                            {
                                break;
                            }
                            let fg_out = assist.sync_foreground_shell_status(&att, false).await;
                            if !dispatch_shell_assist_outputs(
                                fg_out,
                                &att,
                                &mut send,
                                enable_zstd,
                                &mut timers,
                            )
                            .await
                            {
                                break;
                            }
                            if !clean.is_empty() {
                                chunk.offset = chunk.offset.saturating_add(offset_shift);
                                chunk.payload = clean;
                                let msg = chunk.to_ox_message(enable_zstd, ZSTD_MIN_COMPRESS_BYTES);
                                if write_message(&mut send, &msg).await.is_err() {
                                    break;
                                }
                            }
                            if assist.should_schedule_idle_probe() {
                                idle_probe_armed = true;
                                idle_probe_sleep
                                    .as_mut()
                                    .reset(tokio::time::Instant::now() + DEFAULT_IDLE_PROBE_DELAY);
                            }
                        } else {
                            // Dormant default fast path: 100% raw byte-exact passthrough!
                            chunk.offset = chunk.offset.saturating_add(offset_shift);
                            let msg = chunk.to_ox_message(enable_zstd, ZSTD_MIN_COMPRESS_BYTES);
                            if write_message(&mut send, &msg).await.is_err() {
                                break;
                            }
                        }
                    }
                    Some(SessionEvent::ScreenDiff(mut chunk)) => {
                        if assist.is_shell_assist_enabled() {
                            let fg_out = assist.sync_foreground_shell_status(&att, false).await;
                            let mut timers = AssistTimers {
                                settle_armed: &mut settle_armed,
                                settle_sleep: settle_sleep.as_mut(),
                                fg_check_armed: &mut fg_check_armed,
                                fg_check_sleep: fg_check_sleep.as_mut(),
                            };
                            if !dispatch_shell_assist_outputs(
                                fg_out,
                                &att,
                                &mut send,
                                enable_zstd,
                                &mut timers,
                            )
                            .await
                            {
                                break;
                            }
                        }
                        chunk.offset = chunk.offset.saturating_add(offset_shift);
                        let msg = chunk.to_ox_message(enable_zstd, ZSTD_MIN_COMPRESS_BYTES);
                        if write_message(&mut send, &msg).await.is_err() {
                            break;
                        }
                        if assist.should_schedule_idle_probe() && !idle_probe_armed {
                            idle_probe_armed = true;
                            idle_probe_sleep
                                .as_mut()
                                .reset(tokio::time::Instant::now() + DEFAULT_IDLE_PROBE_DELAY);
                        }
                    }
                    Some(SessionEvent::ProbePtyBytes(raw)) => {
                        if assist.is_shell_assist_enabled() {
                            let out = assist.handle_probe_pty_bytes(&raw);
                            let mut timers = AssistTimers {
                                settle_armed: &mut settle_armed,
                                settle_sleep: settle_sleep.as_mut(),
                                fg_check_armed: &mut fg_check_armed,
                                fg_check_sleep: fg_check_sleep.as_mut(),
                            };
                            if !dispatch_shell_assist_outputs(
                                out,
                                &att,
                                &mut send,
                                enable_zstd,
                                &mut timers,
                            )
                            .await
                            {
                                break;
                            }
                        }
                    }
                    Some(SessionEvent::ExitStatus(code)) => {
                        if write_message(&mut send, &OxMessage::ExitStatus { code })
                            .await
                            .is_ok()
                        {
                            session_ended = true;
                        }
                        let _ = send.finish();
                        break;
                    }
                    Some(SessionEvent::BackpressureDetached) => {
                        let _ = send.finish();
                        break;
                    }
                    Some(SessionEvent::Terminated) => {
                        session_ended = true;
                        let _ = send.finish();
                        break;
                    }
                    None => {
                        let _ = send.finish();
                        break;
                    }
                }
            }
            maybe_async = assist.recv_async_message(), if assist.is_active() => {
                if let Some(msg) = maybe_async {
                    assist.observe_async_message(&msg);
                    match encode_shell_assist_payload(&msg, enable_zstd) {
                        Ok(wire) => {
                            if write_message(&mut send, &wire).await.is_err() {
                                break;
                            }
                        }
                        Err(err) => {
                            warn!(error = %err, "failed encoding async ShellAssistPayload");
                        }
                    }
                }
            }
            maybe_in = in_rx.recv(), if !client_eof => {
                match maybe_in {
                    Some(OxMessage::SessionInput { seq, payload }) => {
                        if assist.is_probing() {
                            let out = assist.handle_user_input();
                            let mut timers = AssistTimers {
                                settle_armed: &mut settle_armed,
                                settle_sleep: settle_sleep.as_mut(),
                                fg_check_armed: &mut fg_check_armed,
                                fg_check_sleep: fg_check_sleep.as_mut(),
                            };
                            if !dispatch_shell_assist_outputs(
                                out,
                                &att,
                                &mut send,
                                enable_zstd,
                                &mut timers,
                            )
                            .await
                            {
                                break;
                            }
                        }
                        if idle_probe_armed {
                            idle_probe_armed = false;
                        }
                        let _ = att.send_input(seq, payload).await;
                    }
                    Some(OxMessage::SessionAck { acked_offset }) => {
                        let _ = att.send_ack(acked_offset.saturating_sub(offset_shift)).await;
                    }
                    Some(OxMessage::WindowChange { size }) => {
                        let _ = att.resize(size).await;
                        assist.handle_resize(size);
                    }
                    Some(OxMessage::SignalRequest { signal }) => {
                        let _ = att.send_signal(&signal).await;
                    }
                    Some(OxMessage::ScreenDiffControl {
                        enabled,
                        request_full_resync,
                    }) => {
                        if enabled {
                            let _ = att.take_replay_chunks();
                        }
                        if let Err(err) = att.set_screen_diff(enabled, request_full_resync).await {
                            debug!(error = %err, "ScreenDiffControl ignored");
                        }
                    }
                    Some(OxMessage::ShellAssistConfig {
                        enabled,
                        nested_passthrough,
                        max_history,
                    }) => {
                        let mut out = assist.handle_config(enabled, nested_passthrough, max_history);
                        let flushed = std::mem::take(&mut out.clean_pty_bytes);
                        if !flushed.is_empty() {
                            let msg = OxMessage::SessionData {
                                offset: offset_shift,
                                is_stderr: false,
                                compressed_zstd: false,
                                payload: flushed,
                            };
                            if write_message(&mut send, &msg).await.is_err() {
                                break;
                            }
                        }
                        let mut timers = AssistTimers {
                            settle_armed: &mut settle_armed,
                            settle_sleep: settle_sleep.as_mut(),
                            fg_check_armed: &mut fg_check_armed,
                            fg_check_sleep: fg_check_sleep.as_mut(),
                        };
                        if !dispatch_shell_assist_outputs(
                            out,
                            &att,
                            &mut send,
                            enable_zstd,
                            &mut timers,
                        )
                        .await
                        {
                            break;
                        }
                        if assist.should_schedule_idle_probe() {
                            idle_probe_armed = true;
                            idle_probe_sleep
                                .as_mut()
                                .reset(tokio::time::Instant::now() + DEFAULT_IDLE_PROBE_DELAY);
                        } else {
                            idle_probe_armed = false;
                        }
                    }
                    Some(OxMessage::ShellAssistPrefetch {
                        prefix,
                        is_filepath,
                        max_candidates,
                        max_depth,
                    }) => {
                        let out = assist
                            .handle_prefetch(prefix, is_filepath, max_candidates, max_depth, &att)
                            .await;
                        let mut timers = AssistTimers {
                            settle_armed: &mut settle_armed,
                            settle_sleep: settle_sleep.as_mut(),
                            fg_check_armed: &mut fg_check_armed,
                            fg_check_sleep: fg_check_sleep.as_mut(),
                        };
                        if !dispatch_shell_assist_outputs(
                            out,
                            &att,
                            &mut send,
                            enable_zstd,
                            &mut timers,
                        )
                        .await
                        {
                            break;
                        }
                    }
                    Some(msg @ OxMessage::ShellAssistPayload { .. }) => {
                        if let Ok(Some(inner)) = decode_shell_assist_payload(&msg) {
                            assist.handle_inbound_client_payload(inner);
                        }
                    }
                    Some(OxMessage::SessionEnd { .. }) => {
                        let _ = att.terminate().await;
                        reader_task.abort();
                        let _ = send.finish();
                        return true;
                    }
                    Some(_) => {}
                    None => {
                        // Client finished its send stream (stdin EOF); keep draining output until exit!
                        client_eof = true;
                    }
                }
            }
            _ = &mut settle_sleep, if settle_armed => {
                settle_armed = false;
                let out = assist.handle_probe_settle(&att).await;
                let mut timers = AssistTimers {
                    settle_armed: &mut settle_armed,
                    settle_sleep: settle_sleep.as_mut(),
                    fg_check_armed: &mut fg_check_armed,
                    fg_check_sleep: fg_check_sleep.as_mut(),
                };
                if !dispatch_shell_assist_outputs(
                    out,
                    &att,
                    &mut send,
                    enable_zstd,
                    &mut timers,
                )
                .await
                {
                    break;
                }
            }
            _ = &mut fg_check_sleep, if fg_check_armed => {
                fg_check_armed = false;
                let fg_out = assist.sync_foreground_shell_status(&att, true).await;
                let mut timers = AssistTimers {
                    settle_armed: &mut settle_armed,
                    settle_sleep: settle_sleep.as_mut(),
                    fg_check_armed: &mut fg_check_armed,
                    fg_check_sleep: fg_check_sleep.as_mut(),
                };
                if !dispatch_shell_assist_outputs(
                    fg_out,
                    &att,
                    &mut send,
                    enable_zstd,
                    &mut timers,
                )
                .await
                {
                    break;
                }
            }
            _ = &mut idle_probe_sleep, if idle_probe_armed => {
                idle_probe_armed = false;
                let out = assist.handle_idle_probe_tick(&att).await;
                let mut timers = AssistTimers {
                    settle_armed: &mut settle_armed,
                    settle_sleep: settle_sleep.as_mut(),
                    fg_check_armed: &mut fg_check_armed,
                    fg_check_sleep: fg_check_sleep.as_mut(),
                };
                if !dispatch_shell_assist_outputs(
                    out,
                    &att,
                    &mut send,
                    enable_zstd,
                    &mut timers,
                )
                .await
                {
                    break;
                }
            }
        }
    }

    reader_task.abort();
    if !persist || session_ended {
        let _ = att.terminate().await;
        session_ended = true;
    } else {
        // Explicit detach leaves the SessionHolder + child running with OutputRingBuffer intact!
        let _ = att.detach().await;
    }
    session_ended
}

#[allow(clippy::too_many_arguments)]
async fn run_ephemeral_ox_piped_exec(
    cmd: Option<&str>,
    env: &[(String, String)],
    cwd: Option<&Path>,
    user_drop: Option<&oxssh_platform::UserIdentity>,
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    enable_zstd: bool,
    rich_driver: Option<quinn_bulk::BulkSidecarDriver>,
) {
    if let Some(driver) = rich_driver {
        let mut rich_env = env.to_vec();
        let endpoint = match crate::rich::Endpoint::new(&mut rich_env, user_drop) {
            Ok(endpoint) => endpoint,
            Err(error) => {
                debug!(%error, "rich endpoint setup failed");
                return;
            }
        };
        match spawn_piped_command(cmd, &rich_env, cwd, user_drop) {
            Ok(mut child) => {
                if let Err(error) = crate::rich::serve(endpoint, &mut child, send, recv, driver).await {
                    debug!(%error, "rich command session failed");
                    let _ = child.kill().await;
                }
            }
            Err(error) => debug!(%error, "rich command spawn failed"),
        }
        return;
    }
    let mut child = match spawn_piped_command(cmd, env, cwd, user_drop) {
        Ok(c) => c,
        Err(err) => {
            let _ = write_message(
                &mut send,
                &OxMessage::ErrorNotice {
                    code: 500,
                    message: format!("failed spawning command: {err}"),
                },
            )
            .await;
            let _ = send.finish();
            return;
        }
    };

    let mut child_stdin = child.stdin.take();
    let child_stdout = child.stdout.take();
    let child_stderr = child.stderr.take();

    let (out_tx, mut out_rx) = mpsc::channel::<(bool, Vec<u8>)>(128);
    if let Some(mut c_out) = child_stdout {
        let tx = out_tx.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 64 * 1024];
            while let Ok(n) = c_out.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                if tx.send((false, buf[..n].to_vec())).await.is_err() {
                    break;
                }
            }
        });
    }
    if let Some(mut c_err) = child_stderr {
        let tx = out_tx.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 8192];
            while let Ok(n) = c_err.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                if tx.send((true, buf[..n].to_vec())).await.is_err() {
                    break;
                }
            }
        });
    }
    drop(out_tx);

    let (in_tx, mut in_rx) = mpsc::channel::<OxMessage>(128);
    let reader_task = tokio::spawn(async move {
        while let Ok(msg) = read_message(&mut recv).await {
            if in_tx.send(msg).await.is_err() {
                break;
            }
        }
    });

    let mut offset = 0u64;
    let mut last_seq: Option<u64> = None;
    let mut stdin_eof = false;
    let mut out_eof = false;
    let mut exit_code: Option<i32> = None;

    while !out_eof || exit_code.is_none() {
        tokio::select! {
            biased;
            maybe_out = out_rx.recv(), if !out_eof => {
                match maybe_out {
                    Some((is_stderr, data)) => {
                        let len = data.len() as u64;
                        let chunk = oxssh_session::SessionDataChunk {
                            offset,
                            is_stderr,
                            payload: data,
                        };
                        offset += len;
                        let msg = chunk.to_ox_message(enable_zstd, ZSTD_MIN_COMPRESS_BYTES);
                        if write_message(&mut send, &msg).await.is_err() {
                            let _ = child.kill().await;
                            break;
                        }
                    }
                    None => out_eof = true,
                }
            }
            maybe_in = in_rx.recv(), if !stdin_eof => {
                match maybe_in {
                    Some(OxMessage::SessionInput { seq, payload }) => {
                        if last_seq.is_some_and(|l| seq <= l) {
                            continue;
                        }
                        last_seq = Some(seq);
                        if let Some(ref mut sin) = child_stdin {
                            if sin.write_all(&payload).await.is_err() {
                                child_stdin = None;
                            } else {
                                let _ = sin.flush().await;
                            }
                        }
                    }
                    Some(OxMessage::SignalRequest { .. }) => {
                        let _ = child.start_kill();
                    }
                    Some(_) => {}
                    None => {
                        stdin_eof = true;
                        if let Some(mut sin) = child_stdin.take() {
                            let _ = sin.shutdown().await;
                        }
                    }
                }
            }
            status = child.wait(), if exit_code.is_none() => {
                exit_code = Some(status.ok().and_then(|s| s.code()).unwrap_or(-1));
            }
        }
    }

    reader_task.abort();
    let _ = write_message(
        &mut send,
        &OxMessage::ExitStatus {
            code: exit_code.unwrap_or(0),
        },
    )
    .await;
    let _ = send.finish();
}

// ============================================================================
// SSH3 (`h3`) Session Driver
// ============================================================================

#[allow(clippy::too_many_arguments)]
async fn drive_ssh3_session(
    degraded_config: bool,
    conv: AuthenticatedConversation,
    mut session: Ssh3ServerSession,
    effective: EffectiveServerConfig,
    account: UserAccountSummary,
    permissions: AuthorizedPermissions,
    agent_sock: Option<PathBuf>,
    x11_display: Option<String>,
    server_addr: SocketAddr,
) {
    let mut pty_spec: Option<SpawnPtySpec> = None;
    let mut client_env: Vec<(String, String)> = Vec::new();

    enum Ssh3Launch {
        Shell,
        Exec(String),
        Subsystem(String),
    }

    let launch = loop {
        match session.recv_message().await {
            Ok(Some(Ssh3ChannelMessage::Request { request, .. })) => match request {
                Ssh3ChannelRequest::Env { name, value } => {
                    if effective.is_env_accepted(&name) {
                        client_env.push((name, value));
                    }
                }
                Ssh3ChannelRequest::PtyReq {
                    term,
                    cols,
                    rows,
                    pixel_width,
                    pixel_height,
                    ..
                } => {
                    if effective.permit_tty && permissions.allow_pty {
                        pty_spec = Some(SpawnPtySpec {
                            term,
                            size: WindowSize {
                                cols,
                                rows,
                                pixel_width,
                                pixel_height,
                            },
                        });
                    }
                }
                Ssh3ChannelRequest::Shell => break Ssh3Launch::Shell,
                Ssh3ChannelRequest::Exec { command } => break Ssh3Launch::Exec(command),
                Ssh3ChannelRequest::Subsystem { name } => break Ssh3Launch::Subsystem(name),
                _ => {}
            },
            Ok(Some(_)) => {}
            Ok(None) | Err(_) => return,
        }
    };

    let forced = effective_force_command(&effective, &permissions).map(ToOwned::to_owned);
    if conv.username == "root"
        && effective.permit_root_login == PermitRootLogin::ForcedCommandsOnly
        && forced.is_none()
    {
        let _ = session.send_exit_status(126).await;
        let _ = session.finish();
        return;
    }

    // Subsystem / `ForceCommand internal-sftp`
    if matches!(launch, Ssh3Launch::Subsystem(_))
        || forced.as_deref().is_some_and(is_internal_sftp_command)
    {
        let name = match &launch {
            Ssh3Launch::Subsystem(name) => name.as_str(),
            _ => "sftp",
        };
        let sub_cmd = match forced.clone().or_else(|| effective.subsystems.get(name).cloned()) {
            Some(c) => c,
            None => {
                let _ = session.send_exit_status(127).await;
                let _ = session.finish();
                return;
            }
        };
        if is_internal_sftp_command(&sub_cmd) {
            if let Ok(sftp) = SftpEndpoint::new(&sub_cmd, &effective, &account) {
                let (client_side, server_side) = tokio::io::duplex(256 * 1024);
                let sftp_task = tokio::spawn(async move {
                    let _ = sftp.serve(server_side).await;
                });
                bridge_ssh3_session_to_duplex(session, client_side).await;
                let _ = sftp_task.await;
            }
            return;
        }
    }

    let original_cmd = match &launch {
        Ssh3Launch::Exec(c) => Some(c.as_str()),
        Ssh3Launch::Subsystem(n) => Some(n.as_str()),
        Ssh3Launch::Shell => None,
    };
    let is_shell = matches!(launch, Ssh3Launch::Shell) && forced.is_none();
    let env = build_session_env(
        &effective,
        &permissions,
        &account,
        Some(conv.peer_addr),
        server_addr,
        agent_sock.as_deref(),
        x11_display.as_deref(),
        pty_spec.as_ref().map(|p| p.term.as_str()),
        &client_env,
        if forced.is_some() { original_cmd } else { None },
    );
    let cwd = default_cwd(&account);
    let effective_cmd = match (forced, launch) {
        (Some(fc), _) => Some(fc),
        (None, Ssh3Launch::Exec(c)) => Some(c),
        (None, Ssh3Launch::Subsystem(n)) => effective.subsystems.get(&n).cloned(),
        (None, Ssh3Launch::Shell) => None,
    };

    let (mut writer, mut reader) = session.split();
    if login_warning::should_warn(degraded_config, is_shell, pty_spec.is_some(), &account.shell) {
        let _ = writer.send_stderr(login_warning::stderr()).await;
    }
    if is_shell && effective.print_motd && let Some(motd) = read_motd_bytes() {
        let _ = writer.send_stdout(Bytes::from(motd)).await;
    }

    if let Some(pty) = pty_spec {
        let user_drop = if oxssh_platform::current_euid() == 0 && account.uid != 0 {
            Some(account.to_user_identity())
        } else {
            None
        };
        let pty_cmd = match effective_cmd {
            Some(c) => PtyCommand::Command(c),
            None => PtyCommand::Shell(None),
        };
        let Ok(async_pty) = spawn_pty(pty_cmd, &env, cwd.as_deref(), pty.size, user_drop) else {
            let _ = writer.send_exit_status(127).await;
            let _ = writer.finish();
            return;
        };
        let (pty_in, mut pty_out, pty_ctrl) = async_pty.into_parts();
        let mut exit_rx = pty_ctrl.wait_exit();

        let (in_tx, mut in_rx) = mpsc::channel::<Ssh3ChannelMessage>(128);
        let r_task = tokio::spawn(async move {
            while let Ok(Some(msg)) = reader.recv_message().await {
                if in_tx.send(msg).await.is_err() {
                    break;
                }
            }
        });

        let mut exit_code: Option<i32> = None;
        let mut client_eof = false;
        loop {
            tokio::select! {
                out = pty_out.recv() => {
                    match out {
                        Some(bytes) => {
                            if writer.send_stdout(Bytes::from(bytes)).await.is_err() {
                                let _ = pty_ctrl.shutdown().await;
                                break;
                            }
                        }
                        None => break,
                    }
                }
                msg = in_rx.recv(), if !client_eof => {
                    match msg {
                        Some(Ssh3ChannelMessage::Data(d)) => {
                            let _ = pty_in.send(d.to_vec()).await;
                        }
                        Some(Ssh3ChannelMessage::Request { request: Ssh3ChannelRequest::WindowChange { cols, rows, pixel_width, pixel_height }, .. }) => {
                            let _ = pty_ctrl.resize(WindowSize { cols, rows, pixel_width, pixel_height }).await;
                        }
                        Some(Ssh3ChannelMessage::Request { request: Ssh3ChannelRequest::Signal { signal_name }, .. }) => {
                            let _ = pty_ctrl.send_signal(&signal_name).await;
                        }
                        Some(_) => {}
                        None => client_eof = true,
                    }
                }
                code = &mut exit_rx, if exit_code.is_none() => {
                    exit_code = Some(code.unwrap_or(-1));
                    let deadline = tokio::time::Instant::now() + Duration::from_millis(150);
                    while let Ok(Some(bytes)) = tokio::time::timeout_at(deadline, pty_out.recv()).await {
                        let _ = writer.send_stdout(Bytes::from(bytes)).await;
                    }
                    break;
                }
            }
        }
        r_task.abort();
        let code = exit_code.unwrap_or(0).max(0) as u32;
        let _ = writer.send_exit_status(code).await;
        let _ = writer.finish();
    } else {
        let user_drop = piped_user_drop(&account);
        let mut child = match spawn_piped_command(
            effective_cmd.as_deref(),
            &env,
            cwd.as_deref(),
            user_drop.as_ref(),
        ) {
            Ok(c) => c,
            Err(_) => {
                let _ = writer.send_exit_status(127).await;
                let _ = writer.finish();
                return;
            }
        };
        let mut c_in = child.stdin.take();
        let c_out = child.stdout.take();
        let c_err = child.stderr.take();

        let (out_tx, mut out_rx) = mpsc::channel::<(bool, Vec<u8>)>(128);
        if let Some(mut stdout) = c_out {
            let tx = out_tx.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                while let Ok(n) = stdout.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if tx.send((false, buf[..n].to_vec())).await.is_err() {
                        break;
                    }
                }
            });
        }
        if let Some(mut stderr) = c_err {
            let tx = out_tx.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                while let Ok(n) = stderr.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if tx.send((true, buf[..n].to_vec())).await.is_err() {
                        break;
                    }
                }
            });
        }
        drop(out_tx);

        let (in_tx, mut in_rx) = mpsc::channel::<Ssh3ChannelMessage>(128);
        let r_task = tokio::spawn(async move {
            while let Ok(Some(msg)) = reader.recv_message().await {
                if in_tx.send(msg).await.is_err() {
                    break;
                }
            }
        });

        let mut out_eof = false;
        let mut in_eof = false;
        let mut exit_code: Option<i32> = None;

        while !out_eof || exit_code.is_none() {
            tokio::select! {
                maybe_out = out_rx.recv(), if !out_eof => {
                    match maybe_out {
                        Some((false, bytes)) => {
                            if writer.send_stdout(Bytes::from(bytes)).await.is_err() {
                                let _ = child.kill().await;
                                break;
                            }
                        }
                        Some((true, bytes)) => {
                            if writer.send_stderr(Bytes::from(bytes)).await.is_err() {
                                let _ = child.kill().await;
                                break;
                            }
                        }
                        None => out_eof = true,
                    }
                }
                maybe_in = in_rx.recv(), if !in_eof => {
                    match maybe_in {
                        Some(Ssh3ChannelMessage::Data(d)) => {
                            if let Some(ref mut sin) = c_in {
                                if sin.write_all(&d).await.is_err() {
                                    c_in = None;
                                } else {
                                    let _ = sin.flush().await;
                                }
                            }
                        }
                        Some(Ssh3ChannelMessage::Request { request: Ssh3ChannelRequest::Signal { .. }, .. }) => {
                            let _ = child.start_kill();
                        }
                        Some(_) => {}
                        None => {
                            in_eof = true;
                            if let Some(mut sin) = c_in.take() {
                                let _ = sin.shutdown().await;
                            }
                        }
                    }
                }
                status = child.wait(), if exit_code.is_none() => {
                    exit_code = Some(status.ok().and_then(|s| s.code()).unwrap_or(-1));
                }
            }
        }
        r_task.abort();
        let code = exit_code.unwrap_or(0).max(0) as u32;
        let _ = writer.send_exit_status(code).await;
        let _ = writer.finish();
    }
}

async fn bridge_ssh3_session_to_duplex(
    session: Ssh3ServerSession,
    mut duplex: tokio::io::DuplexStream,
) {
    let (mut writer, mut reader) = session.split();
    let (in_tx, mut in_rx) = mpsc::channel::<Bytes>(128);
    let r_task = tokio::spawn(async move {
        while let Ok(Some(msg)) = reader.recv_message().await {
            if let Ssh3ChannelMessage::Data(d) = msg
                && in_tx.send(d).await.is_err()
            {
                break;
            }
        }
    });

    let mut read_buf = vec![0u8; 256 * 1024];
    let mut in_eof = false;
    loop {
        tokio::select! {
            n = duplex.read(&mut read_buf) => {
                match n {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if writer.send_stdout(Bytes::copy_from_slice(&read_buf[..n])).await.is_err() {
                            break;
                        }
                    }
                }
            }
            maybe_in = in_rx.recv(), if !in_eof => {
                match maybe_in {
                    Some(d) => {
                        if duplex.write_all(&d).await.is_err() {
                            break;
                        }
                    }
                    None => {
                        in_eof = true;
                        let _ = duplex.shutdown().await;
                    }
                }
            }
        }
    }
    r_task.abort();
    let _ = writer.send_exit_status(0).await;
    let _ = writer.finish();
}

// ============================================================================
// Unprivileged `--privsep-net-child` Runtime (ZERO SSH host private key!)
// ============================================================================

/// Run the unprivileged network parser child (`--privsep-net-child`).
///
/// Drops privileges to `config.privsep_user` BEFORE binding/processing any untrusted packets,
/// generates an ephemeral TLS certificate signed by the privileged parent via
/// `PrivsepRequest::SignHostTranscript`, and delegates all 0-RTT unsealing, authentication,
/// and session spawning strictly over `privsep` IPC.
pub async fn run_privsep_net_child(
    config: ServerConfig,
    data_dir: PathBuf,
    sessions_dir: PathBuf,
    privsep: PrivsepAuthHandle,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<Vec<SocketAddr>> {
    config.validate()?;

    // 1. Drop to unprivileged privsep user BEFORE binding/parsing untrusted packets!
    drop_to_privsep_user(&config.privsep_user)?;

    let host_info = privsep.host_public_info().await?;
    let mut alpns = vec![ALPN_OXSSH_V1.to_vec()];
    if config.ssh3_enabled {
        alpns.push(ALPN_HTTP3.to_vec());
    }
    let server_tls = build_privsep_server_tls_config(
        &privsep,
        &ServerTlsOptions {
            alpn_protocols: alpns,
            server_names: vec!["localhost".to_owned()],
            enable_zero_rtt: true,
        },
        config.require_post_quantum,
    )
    .await?;

    let reset_key = load_or_create_stateless_reset_key(&data_dir).unwrap_or_else(|_| {
        let mut k = [0u8; 64];
        rand::rng().fill_bytes(&mut k);
        k
    });

    let mut ep_cfg = flaky_endpoint_config();
    ep_cfg.reset_key(Arc::new(hmac::Key::new(hmac::HMAC_SHA256, &reset_key)));
    // Generous 10-minute idle timeout (600 s) with 15 s keepalives so flaky links,
    // Wi-Fi roams, and temporary blackouts survive just as reliably as (or better than) TCP.
    let transport = Arc::new(flaky_transport_config(true, 600, 15));
    let quic_srv_cfg = build_server_config(server_tls, transport)?;

    let ddos = DdosHandle::spawn(DdosConfig::from_server_config(&config));
    let sessions = SessionRegistryHandle::spawn();
    let _ = sessions.discover_surviving_sessions(&sessions_dir).await;

    let (config_tx, config_rx) = watch::channel(Arc::new(config.clone()));
    let _keep_cfg_tx = config_tx;

    let (ox_tx, ox_rx) = mpsc::channel::<OxServerEvent>(512);
    let (ssh3_tx, ssh3_rx) = mpsc::channel::<Ssh3ServerEvent>(512);
    let (_ssh2_tx, ssh2_rx) = mpsc::channel::<Ssh2ServerEvent>(16);
    let (ctrl_tx, ctrl_rx) = mpsc::channel::<RuntimeControlCmd>(32);

    let mut bound_addrs = Vec::new();
    let mut endpoints = Vec::new();
    for addr in order_listen_addrs(&config.listen_addrs) {
        if let Ok(udp_sock) = AdaptiveRedundancySocket::bind(addr, RedundancyConfig::server()) {
            let local = udp_sock.local_addr().unwrap_or(addr);
            let ep = quinn::Endpoint::new_with_abstract_socket(
                ep_cfg.clone(),
                Some(quic_srv_cfg.clone()),
                Arc::clone(&udp_sock) as Arc<dyn quinn::AsyncUdpSocket>,
                Arc::new(quinn::TokioRuntime),
            )?;
            bound_addrs.push(local);
            endpoints.push(ep);
        }
    }
    if endpoints.is_empty() {
        return Err(OxError::Transport(
            "privsep net child failed to bind any UDP address".into(),
        ));
    }

    let sys_notice_cfg = SystemNoticeMonitorConfig::default();
    let nologin_paths = sys_notice_cfg.nologin_paths.clone();
    let sys_notice_rx = spawn_system_notice_monitor(sys_notice_cfg);
    let runtime = OxServerRuntime::new(
        config_rx,
        privsep.clone(),
        sessions.clone(),
        sessions_dir,
        bound_addrs.clone(),
        false,
        nologin_paths,
        ctrl_tx,
        None,
    );
    let runtime_task = tokio::spawn(runtime.run(
        ox_rx,
        ssh3_rx,
        ssh2_rx,
        ctrl_rx,
        sys_notice_rx,
    ));

    let next_conn_id = Arc::new(AtomicU64::new(1));
    let banner = read_banner_file(config.banner.as_deref());
    let ssh3_handler = if config.ssh3_enabled {
        Some(Ssh3ServerHandler::new(Ssh3ServerConfig::with_url_path(
            &config.ssh3_url_path,
        )))
    } else {
        None
    };

    let mut accept_tasks = Vec::new();
    for ep in endpoints.clone() {
        let ddos_c = ddos.clone();
        let privsep_c = privsep.clone();
        let sessions_c = sessions.clone();
        let host_info_c = host_info.clone();
        let ox_tx_c = ox_tx.clone();
        let ssh3_tx_c = ssh3_tx.clone();
        let ssh3_h = ssh3_handler.clone();
        let conn_ids = Arc::clone(&next_conn_id);
        let banner_c = banner.clone();
        let max_auth = config.max_auth_tries;
        let grace = Duration::from_secs(config.login_grace_time_secs.clamp(5, 120));
        let mut stop_rx = shutdown_rx.clone();

        accept_tasks.push(tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    changed = stop_rx.changed() => {
                        if changed.is_err() || *stop_rx.borrow() {
                            break;
                        }
                    }
                    maybe_inc = ep.accept() => {
                        let Some(incoming) = maybe_inc else { break; };
                        let peer_addr = incoming.remote_address();
                        let peer_ip = peer_addr.ip();
                        if matches!(ddos_c.is_blocked(peer_ip).await, Ok(Some(_))) {
                            incoming.ignore();
                            continue;
                        }
                        if ddos_c.should_require_quic_retry()
                            && !incoming.remote_address_validated()
                            && incoming.may_retry()
                        {
                            let _ = incoming.retry();
                            continue;
                        }
                        let Ok(permit) = ddos_c.try_acquire_startup(peer_ip).await else {
                            incoming.refuse();
                            continue;
                        };

                        let ddos_i = ddos_c.clone();
                        let privsep_i = privsep_c.clone();
                        let sessions_i = sessions_c.clone();
                        let host_i = host_info_c.clone();
                        let ox_i = ox_tx_c.clone();
                        let ssh3_i = ssh3_tx_c.clone();
                        let ssh3_hi = ssh3_h.clone();
                        let cid = OxConnectionId(conn_ids.fetch_add(1, Ordering::Relaxed));
                        let b_i = banner_c.clone();

                        tokio::spawn(async move {
                            let Ok(connecting) = incoming.accept() else { return; };
                            let Ok(Ok(conn)) = tokio::time::timeout(grace, connecting).await else {
                                let _ = ddos_i.record_grace_timeout(peer_ip).await;
                                return;
                            };
                            match negotiated_alpn(&conn).as_deref() {
                                Some(a) if a == ALPN_OXSSH_V1 => {
                                    let _ = handle_privsep_ox_connection(
                                        cid,
                                        conn,
                                        ddos_i,
                                        permit,
                                        privsep_i,
                                        sessions_i,
                                        host_i,
                                        b_i,
                                        max_auth,
                                        grace,
                                        ox_i,
                                    )
                                    .await;
                                }
                                Some(a) if a == ALPN_HTTP3 => {
                                    if let Some(handler) = ssh3_hi {
                                        permit.release();
                                        let _ = handler.handle_connection(conn, ssh3_i).await;
                                    } else {
                                        let _ = ddos_i.record_no_auth(peer_ip).await;
                                        conn.close(
                                            quinn::VarInt::from_u32(OXSSH_APP_ERR_PROTOCOL),
                                            b"h3 disabled",
                                        );
                                        drop(permit);
                                    }
                                }
                                _ => {
                                    let _ = ddos_i.record_no_auth(peer_ip).await;
                                    conn.close(
                                        quinn::VarInt::from_u32(OXSSH_APP_ERR_PROTOCOL),
                                        b"unsupported ALPN",
                                    );
                                }
                            }
                        });
                    }
                }
            }
        }));
    }

    // Wait for shutdown signal.
    while shutdown_rx.changed().await.is_ok() {
        if *shutdown_rx.borrow() {
            break;
        }
    }
    for ep in endpoints {
        ep.close(0u32.into(), b"privsep child shutdown");
    }
    for t in accept_tasks {
        let _ = tokio::time::timeout(Duration::from_secs(2), t).await;
    }
    drop(ox_tx);
    drop(ssh3_tx);
    let _ = tokio::time::timeout(Duration::from_secs(2), runtime_task).await;
    ddos.shutdown().await;
    Ok(bound_addrs)
}

// Release even if a policy rejection, a failed response write, or task
// cancellation prevents the connection handler from reaching its normal exit.
struct ExecGrantGuard {
    parent: PrivsepAuthHandle,
    token: Option<ResumeSecret>,
}

impl Drop for ExecGrantGuard {
    fn drop(&mut self) {
        if let Some(grant) = self.token.take()
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            let parent = self.parent.clone();
            runtime.spawn(async move { parent.release_exec_grant(grant).await; });
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_privsep_ox_connection(
    _conn_id: OxConnectionId,
    conn: quinn::Connection,
    ddos: DdosHandle,
    permit: StartupPermit,
    privsep: PrivsepAuthHandle,
    sessions: SessionRegistryHandle,
    host_info: crate::privsep_ipc::HostPublicInfo,
    banner: Option<String>,
    max_auth_tries: usize,
    login_grace: Duration,
    event_tx: mpsc::Sender<OxServerEvent>,
) -> Result<()> {
    let peer_addr = conn.remote_address();
    let peer_ip = peer_addr.ip();

    let mut guard = ExecGrantGuard { parent: privsep.clone(), token: None };
    let auth_fut = async {
        let (mut ctrl_send, mut ctrl_recv) = conn
            .accept_bi()
            .await
            .map_err(|e| OxError::Transport(e.to_string()))?;
        let _ = ctrl_send.set_priority(StreamPriority::Control.as_i32());

        let OxMessage::ClientHello {
            version,
            handshake_id,
            attempt_idx,
            username,
            capabilities: client_caps,
            zero_rtt,
        } = read_message(&mut ctrl_recv).await?
        else {
            let _ = ddos.record_no_auth(peer_ip).await;
            return Err(OxError::Protocol("expected ClientHello".into()));
        };

        if version != OXSSH_PROTO_VERSION {
            return Err(OxError::Protocol("unsupported version".into()));
        }

        let now_ms = now_unix_ms();
        let negotiated_caps = client_caps.intersect(Capabilities::all());

        let auth_failure_floor = DEFAULT_AUTH_FAILURE_FLOOR;
        let probe_reject_floor = auth_failure_floor.min(PUBKEY_PROBE_REJECT_FLOOR);

        // 0-RTT unsealing runs strictly in privileged parent via IPC!
        if let Some(env) = zero_rtt {
            let z_started = tokio::time::Instant::now();
            let pt = match privsep.unseal_zero_rtt(env).await {
                Ok(pt) => pt,
                Err(e) => {
                    debug!(%peer_addr, error = %e, "privsep 0-RTT unseal failed");
                    let _ = ddos.record_auth_fail(peer_ip).await;
                    tokio::time::sleep_until(auth_failure_deadline(z_started, auth_failure_floor))
                        .await;
                    let _ = write_message(
                        &mut ctrl_send,
                        &OxMessage::ServerHello {
                            version: OXSSH_PROTO_VERSION,
                            accepted: false,
                            duplicate_winner: false,
                            capabilities: Capabilities::default(),
                            server_time_ms: now_ms,
                            banner: Some(GENERIC_ZERO_RTT_REJECTED_MSG.into()),
                            resumed_session: None,
                        },
                    )
                    .await;
                    let _ = ctrl_send.finish();
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    conn.close(
                        quinn::VarInt::from_u32(OXSSH_APP_ERR_AUTH_FAILED),
                        GENERIC_ZERO_RTT_REJECTED_MSG.as_bytes(),
                    );
                    return Err(OxError::AuthFailed(GENERIC_ZERO_RTT_REJECTED_MSG.into()));
                }
            };
            if pt.handshake_id != handshake_id
                || pt.attempt_idx != attempt_idx
                || !ct_eq_sha256(pt.username.as_bytes(), username.as_bytes())
            {
                debug!(%peer_addr, "privsep 0-RTT handshake mismatch");
                let _ = ddos.record_auth_fail(peer_ip).await;
                tokio::time::sleep_until(auth_failure_deadline(z_started, auth_failure_floor))
                    .await;
                let _ = write_message(
                    &mut ctrl_send,
                    &OxMessage::ServerHello {
                        version: OXSSH_PROTO_VERSION,
                        accepted: false,
                        duplicate_winner: false,
                        capabilities: Capabilities::default(),
                        server_time_ms: now_ms,
                        banner: Some(GENERIC_ZERO_RTT_REJECTED_MSG.into()),
                        resumed_session: None,
                    },
                )
                .await;
                let _ = ctrl_send.finish();
                tokio::time::sleep(Duration::from_millis(25)).await;
                conn.close(
                    quinn::VarInt::from_u32(OXSSH_APP_ERR_AUTH_FAILED),
                    GENERIC_ZERO_RTT_REJECTED_MSG.as_bytes(),
                );
                return Err(OxError::AuthFailed(GENERIC_ZERO_RTT_REJECTED_MSG.into()));
            }
            let dedup = ddos
                .check_and_record_zero_rtt(pt.handshake_id, pt.attempt_idx, pt.timestamp_ms, now_ms)
                .await?;
            match dedup {
                DedupOutcome::AcceptFirst => {}
                DedupOutcome::BenignDuplicate { .. } => {
                    conn.close(quinn::VarInt::from_u32(OXSSH_APP_ERR_DUPLICATE), b"duplicate");
                    return Err(OxError::DuplicateHandshake);
                }
                DedupOutcome::ReplayAttack | DedupOutcome::ExpiredTimestamp => {
                    debug!(%peer_addr, ?dedup, "privsep 0-RTT replay/expired rejected");
                    let _ = ddos.record_auth_fail(peer_ip).await;
                    tokio::time::sleep_until(auth_failure_deadline(z_started, auth_failure_floor))
                        .await;
                    let _ = write_message(
                        &mut ctrl_send,
                        &OxMessage::ServerHello {
                            version: OXSSH_PROTO_VERSION,
                            accepted: false,
                            duplicate_winner: false,
                            capabilities: Capabilities::default(),
                            server_time_ms: now_ms,
                            banner: Some(GENERIC_ZERO_RTT_REJECTED_MSG.into()),
                            resumed_session: None,
                        },
                    )
                    .await;
                    let _ = ctrl_send.finish();
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    conn.close(
                        quinn::VarInt::from_u32(OXSSH_APP_ERR_AUTH_FAILED),
                        GENERIC_ZERO_RTT_REJECTED_MSG.as_bytes(),
                    );
                    return Err(OxError::AuthFailed(GENERIC_ZERO_RTT_REJECTED_MSG.into()));
                }
            }
            if let Some((public_key_openssh, signature_blob)) = pt.fresh_proof {
                let out = privsep
                    .verify_auth(
                        &username,
                        peer_addr,
                        PrivsepAuthMethod::ZeroRttFresh {
                            public_key_openssh,
                            signature_blob,
                            handshake_id: pt.handshake_id,
                            attempt_idx: pt.attempt_idx,
                            timestamp_ms: pt.timestamp_ms,
                            client_nonce: pt.client_nonce,
                        },
                    )
                    .await?;
                if out.accepted {
                    guard.token.clone_from(&out.exec_grant);
                    write_message(
                        &mut ctrl_send,
                        &OxMessage::ServerHello {
                            version: OXSSH_PROTO_VERSION,
                            accepted: true,
                            duplicate_winner: false,
                            capabilities: negotiated_caps,
                            server_time_ms: now_ms,
                            banner: banner.clone(),
                            resumed_session: None,
                        },
                    )
                    .await?;
                    write_message(
                        &mut ctrl_send,
                        &OxMessage::AuthResult {
                            ok: true,
                            key_accepted_probe: false,
                            message: out.message,
                            server_x25519_pub: Some(host_info.x25519_public_bytes),
                        },
                    )
                    .await?;
                    let perms: AuthorizedPermissions = out
                        .permissions
                        .map(Into::into)
                        .unwrap_or_else(default_authorized_permissions);
                    return Ok((username, perms, None, out.exec_grant, ctrl_send, ctrl_recv));
                }
                debug!(%peer_addr, user = %username, reason = %out.message, "privsep 0-RTT fresh connect rejected");
                let _ = ddos.record_auth_fail(peer_ip).await;
                tokio::time::sleep_until(auth_failure_deadline(z_started, auth_failure_floor))
                    .await;
                write_message(
                    &mut ctrl_send,
                    &OxMessage::ServerHello {
                        version: OXSSH_PROTO_VERSION,
                        accepted: true,
                        duplicate_winner: false,
                        capabilities: negotiated_caps,
                        server_time_ms: now_ms,
                        banner: banner.clone(),
                        resumed_session: None,
                    },
                )
                .await?;
                write_message(
                    &mut ctrl_send,
                    &OxMessage::AuthResult {
                        ok: false,
                        key_accepted_probe: false,
                        message: GENERIC_ZERO_RTT_REJECTED_MSG.into(),
                        server_x25519_pub: Some(host_info.x25519_public_bytes),
                    },
                )
                .await?;
            } else {
                debug!(%peer_addr, user = %username, "privsep 0-RTT intent unsupported; falling back to 1-RTT");
                let _ = ddos.record_auth_fail(peer_ip).await;
                tokio::time::sleep_until(auth_failure_deadline(z_started, auth_failure_floor))
                    .await;
                write_message(
                    &mut ctrl_send,
                    &OxMessage::ServerHello {
                        version: OXSSH_PROTO_VERSION,
                        accepted: true,
                        duplicate_winner: false,
                        capabilities: negotiated_caps,
                        server_time_ms: now_ms,
                        banner: banner.clone(),
                        resumed_session: None,
                    },
                )
                .await?;
                write_message(
                    &mut ctrl_send,
                    &OxMessage::AuthResult {
                        ok: false,
                        key_accepted_probe: false,
                        message: GENERIC_ZERO_RTT_REJECTED_MSG.into(),
                        server_x25519_pub: Some(host_info.x25519_public_bytes),
                    },
                )
                .await?;
            }
        } else {
            let dedup = ddos
                .check_and_record_handshake(handshake_id, attempt_idx, now_ms, now_ms)
                .await?;
            if !matches!(dedup, DedupOutcome::AcceptFirst) {
                conn.close(quinn::VarInt::from_u32(OXSSH_APP_ERR_DUPLICATE), b"duplicate");
                return Err(OxError::DuplicateHandshake);
            }
            write_message(
                &mut ctrl_send,
                &OxMessage::ServerHello {
                    version: OXSSH_PROTO_VERSION,
                    accepted: true,
                    duplicate_winner: false,
                    capabilities: negotiated_caps,
                    server_time_ms: now_ms,
                    banner: banner.clone(),
                    resumed_session: None,
                },
            )
            .await?;
        }

        let exporter_secret = export_oxssh_auth_secret(&conn)?;
        let mut failed = 0usize;
        let mut probe_count = 0usize;
        loop {
            let OxMessage::AuthRequest {
                username: req_user,
                method,
            } = read_message(&mut ctrl_recv).await?
            else {
                return Err(OxError::Protocol("expected AuthRequest".into()));
            };
            let started = tokio::time::Instant::now();
            let user = if req_user.is_empty() {
                username.clone()
            } else {
                req_user
            };

            let is_probe = matches!(method, AuthMethodPayload::PublicKeyProbe { .. });
            if is_probe {
                probe_count = probe_count.saturating_add(1);
                if probe_count > MAX_PUBKEY_PROBES_PER_CONN {
                    debug!(
                        %peer_addr,
                        %user,
                        probe_count,
                        "privsep unsigned PublicKeyProbe cap exceeded"
                    );
                    if !probe_reject_floor.is_zero() {
                        tokio::time::sleep_until(started + probe_reject_floor).await;
                    }
                    let _ = write_message(
                        &mut ctrl_send,
                        &OxMessage::AuthResult {
                            ok: false,
                            key_accepted_probe: false,
                            message: GENERIC_AUTH_FAILED_MSG.into(),
                            server_x25519_pub: None,
                        },
                    )
                    .await;
                    conn.close(
                        quinn::VarInt::from_u32(OXSSH_APP_ERR_AUTH_FAILED),
                        GENERIC_AUTH_FAILED_MSG.as_bytes(),
                    );
                    return Err(OxError::AuthFailed(GENERIC_AUTH_FAILED_MSG.into()));
                }
            }

            let privsep_method = match method {
                AuthMethodPayload::PublicKeyProbe {
                    public_key_openssh,
                    certificate_openssh,
                } => PrivsepAuthMethod::PublicKeyProbe {
                    public_key_openssh,
                    certificate_openssh,
                },
                AuthMethodPayload::PublicKey {
                    public_key_openssh,
                    certificate_openssh,
                    signature_blob,
                } => PrivsepAuthMethod::PublicKey {
                    public_key_openssh,
                    certificate_openssh,
                    signature_blob,
                    exporter_secret,
                },
                AuthMethodPayload::Password { password } => {
                    PrivsepAuthMethod::Password { password }
                }
                AuthMethodPayload::KeyboardInteractiveResponse { responses } => {
                    PrivsepAuthMethod::KeyboardInteractive { responses }
                }
                AuthMethodPayload::SessionResume {
                    session_id,
                    resume_secret,
                } => {
                    let (reply_tx, reply_rx) = oneshot::channel();
                    let verified = if event_tx
                        .send(OxServerEvent::ZeroRttResumeCheck {
                            username: user.clone(),
                            peer_addr,
                            session_id,
                            resume_secret,
                            last_acked_offset: None,
                            reply: reply_tx,
                        })
                        .await
                        .is_ok()
                    {
                        reply_rx.await.ok().flatten()
                    } else {
                        None
                    };
                    if let Some(perms) = verified {
                        write_message(
                            &mut ctrl_send,
                            &OxMessage::AuthResult {
                                ok: true,
                                key_accepted_probe: false,
                                message: "session resume authenticated".into(),
                                server_x25519_pub: Some(host_info.x25519_public_bytes),
                            },
                        )
                        .await?;
                        return Ok((user, perms, Some(session_id), None, ctrl_send, ctrl_recv));
                    }
                    debug!(%peer_addr, %user, "privsep SessionResume auth method rejected");
                    failed += 1;
                    let _ = ddos.record_auth_fail(peer_ip).await;
                    tokio::time::sleep_until(auth_failure_deadline(started, auth_failure_floor))
                        .await;
                    write_message(
                        &mut ctrl_send,
                        &OxMessage::AuthResult {
                            ok: false,
                            key_accepted_probe: false,
                            message: GENERIC_AUTH_FAILED_MSG.into(),
                            server_x25519_pub: None,
                        },
                    )
                    .await?;
                    if failed >= max_auth_tries {
                        conn.close(
                            quinn::VarInt::from_u32(OXSSH_APP_ERR_AUTH_FAILED),
                            GENERIC_AUTH_FAILED_MSG.as_bytes(),
                        );
                        return Err(OxError::AuthFailed(GENERIC_AUTH_FAILED_MSG.into()));
                    }
                    continue;
                }
            };

            let out = privsep.verify_auth(&user, peer_addr, privsep_method).await?;
            if out.accepted {
                guard.token.clone_from(&out.exec_grant);
                write_message(
                    &mut ctrl_send,
                    &OxMessage::AuthResult {
                        ok: true,
                        key_accepted_probe: false,
                        message: out.message,
                        server_x25519_pub: Some(host_info.x25519_public_bytes),
                    },
                )
                .await?;
                let perms: AuthorizedPermissions = out
                    .permissions
                    .map(Into::into)
                    .unwrap_or_else(default_authorized_permissions);
                return Ok((user, perms, None, out.exec_grant, ctrl_send, ctrl_recv));
            }
            if let Some(ch) = out.challenge {
                write_message(
                    &mut ctrl_send,
                    &OxMessage::AuthChallenge {
                        name: ch.name,
                        instruction: ch.instruction,
                        prompts: ch.prompts,
                    },
                )
                .await?;
                continue;
            }
            if is_probe {
                // Unsigned PublicKeyProbe rejections NEVER burn `failed` tries!
                if !out.probe_ok && !probe_reject_floor.is_zero() {
                    tokio::time::sleep_until(started + probe_reject_floor).await;
                }
                write_message(
                    &mut ctrl_send,
                    &OxMessage::AuthResult {
                        ok: false,
                        key_accepted_probe: out.probe_ok,
                        message: if out.probe_ok {
                            "public key probe accepted".into()
                        } else {
                            GENERIC_AUTH_FAILED_MSG.into()
                        },
                        server_x25519_pub: None,
                    },
                )
                .await?;
                continue;
            }

            debug!(%peer_addr, %user, reason = %out.message, "privsep auth rejected");
            failed += 1;
            let _ = ddos.record_auth_fail(peer_ip).await;
            tokio::time::sleep_until(auth_failure_deadline(started, auth_failure_floor)).await;
            write_message(
                &mut ctrl_send,
                &OxMessage::AuthResult {
                    ok: false,
                    key_accepted_probe: false,
                    message: GENERIC_AUTH_FAILED_MSG.into(),
                    server_x25519_pub: None,
                },
            )
            .await?;

            if failed >= max_auth_tries {
                conn.close(
                    quinn::VarInt::from_u32(OXSSH_APP_ERR_AUTH_FAILED),
                    GENERIC_AUTH_FAILED_MSG.as_bytes(),
                );
                return Err(OxError::AuthFailed(GENERIC_AUTH_FAILED_MSG.into()));
            }
        }
    };

    let (username, perms, scoped_session_id, exec_grant, mut ctrl_send, mut ctrl_recv) =
        match tokio::time::timeout(login_grace, auth_fut).await {
            Ok(Ok(ok)) => ok,
            Ok(Err(e)) => return Err(e),
            Err(_) => {
                let _ = ddos.record_grace_timeout(peer_ip).await;
                return Err(OxError::Timeout("login grace expired".into()));
            }
        };

    permit.release();
    let _ = event_tx;

    let policy = privsep.get_effective_policy(&username, peer_ip).await?;
    if !policy.effective.login_allowed {
        return Err(OxError::AuthFailed(GENERIC_AUTH_FAILED_MSG.into()));
    }
    privsep_exec_policy(&username, &policy.effective, &perms)?;

    // Minimal post-auth control + session loop for privsep child (`Ping`, `SessionOpen` -> parent `SpawnSession`).
    let (ctrl_in_tx, mut ctrl_in_rx) = mpsc::channel::<Result<OxMessage>>(64);
    let ctrl_reader_task = tokio::spawn(async move {
        loop {
            let res = read_message(&mut ctrl_recv).await;
            let stop = res.is_err();
            if ctrl_in_tx.send(res).await.is_err() || stop {
                break;
            }
        }
    });
    loop {
        tokio::select! {
            maybe_msg = ctrl_in_rx.recv() => {
                let Some(msg) = maybe_msg else { break; };
                match msg {
                    Ok(OxMessage::Ping { id, sent_ms }) => {
                        let _ = write_message(&mut ctrl_send, &OxMessage::Pong { id, sent_ms }).await;
                    }
                    Ok(_) => {}
                    Err(_) => break,
                }
            }
            bi = conn.accept_bi() => {
                let Ok((mut send, mut recv)) = bi else { break; };
                let privsep_c = privsep.clone();
                let sessions_c = sessions.clone();
                let user_c = username.clone();
                let exec_grant = exec_grant.clone();
                tokio::spawn(async move {
                    if let Ok(OxMessage::SessionOpen { name, persist }) = read_message(&mut recv).await {
                        if scoped_session_id.is_some() {
                            let _ = write_message(
                                &mut send,
                                &OxMessage::ErrorNotice {
                                    code: 403,
                                    message: "session-scoped reconnect connection cannot open a new session".into(),
                                },
                            )
                            .await;
                            let _ = send.finish();
                            return;
                        }
                        let Some(token) = exec_grant.as_ref() else { return; };
                        let Ok((sid, secret)) = privsep_c.reserve_exec(token).await else { return; };
                        if write_message(&mut send, &OxMessage::SessionOpened {
                            session_id: sid,
                            resume_secret: secret.clone(),
                        }).await.is_err() {
                            return;
                        }
                        if let Ok(OxMessage::ExecRequest { command }) = read_message(&mut recv).await {
                            let res = privsep_c
                                .spawn_session(SpawnSessionRequest {
                                    exec_grant,
                                    username: user_c,
                                    name,
                                    command: SpawnCommandSpec::Command(command),
                                    pty: None,
                                    env: Vec::new(),
                                    cwd: None,
                                    persist,
                                    require_ipc: true,
                                    session_id: Some(sid),
                                    resume_secret: Some(secret.clone()),
                                    idle_timeout_secs: oxssh_core::limits::DEFAULT_SESSION_TIMEOUT_SECS,
                                    ring_capacity: DEFAULT_SESSION_RING_BYTES,
                                    survival_bind_ip: None,
                                    require_post_quantum: false,
                                })
                                .await;
                            if let Ok(spawned) = res {
                                if let Some(relay) = spawned.relay {
                                    privsep_c.bridge_exec(relay, send, recv).await;
                                    return;
                                }
                                if let Some(h) = spawned.local_handle {
                                    let _ = sessions_c.register_local(h).await;
                                } else if let Some(dir) = spawned.ipc_path.as_ref().and_then(|p| p.parent()) {
                                    let _ = sessions_c.discover_surviving_sessions(dir).await;
                                }
                                if let Ok(att) = sessions_c.resume(spawned.session_id, spawned.resume_secret, 0).await {
                                    bridge_ox_session_attachment(att, send, recv, false, persist).await;
                                }
                            }
                        }
                    }
                });
            }
        }
    }

    ctrl_reader_task.abort();
    if let Some(grant) = guard.token.take() {
        privsep.release_exec_grant(grant).await;
    }
    Ok(())
}

// ============================================================================
// Server Config Builders & Policy Helpers
// ============================================================================

fn connection_bandwidth_tier(conn: &OxServerConnectionHandle) -> BandwidthTier {
    let stats = conn.connection().stats().path;
    let rtt_ms = stats.rtt.as_millis().min(u128::from(u32::MAX)) as u32;
    let loss_ppm = stats
        .lost_packets
        .saturating_mul(1_000_000)
        .checked_div(stats.sent_packets)
        .unwrap_or(0)
        .min(1_000_000) as u32;
    BandwidthTier::from_metrics(rtt_ms, loss_ppm)
}

fn build_nologin_check(
    nologin_paths: Vec<PathBuf>,
) -> oxssh_transport::oxssh_quic::OxNologinCheck {
    Arc::new(move |username: &str| {
        if username == "root" {
            return None;
        }
        #[cfg(unix)]
        if let Ok(id) = oxssh_platform::UserIdentity::lookup(username)
            && id.uid == 0
        {
            return None;
        }
        check_nologin_in_paths(&nologin_paths)
    })
}

fn build_ox_quic_server_config(
    host_key: Arc<HostKeyPair>,
    privsep: PrivsepAuthHandle,
    cfg: &ServerConfig,
    banner: Option<String>,
    multipath_hub: OxMultipathHub,
    challenge_pool: ServerChallengePoolHandle,
    nologin_check: Option<oxssh_transport::OxNologinCheck>,
) -> OxQuicServerConfig {
    let p_keys = privsep.clone();
    let resolver: oxssh_transport::OxAuthorizedKeysResolver = Arc::new(move |user, peer_ip| {
        let p = p_keys.clone();
        Box::pin(async move {
            let (verifier, _eff) = p.resolve_authorized_keys(user, peer_ip).await?;
            Ok(verifier)
        })
    });

    let p_pass = privsep.clone();
    let pass_verifier: oxssh_transport::OxPasswordVerifier =
        Arc::new(move |user, password, peer_ip| {
            let p = p_pass.clone();
            Box::pin(async move {
                let out = p
                    .verify_auth(
                        user,
                        SocketAddr::new(peer_ip, 0),
                        PrivsepAuthMethod::Password {
                            password: (*password).clone(),
                        },
                    )
                    .await?;
                if out.accepted {
                    Ok(Some(
                        out.permissions
                            .map(Into::into)
                            .unwrap_or_else(default_authorized_permissions),
                    ))
                } else {
                    Ok(None)
                }
            })
        });

    let p_kbd = privsep;
    let kbd_verifier: oxssh_transport::OxKbdInteractiveVerifier =
        Arc::new(move |user, peer_ip, responses| {
            let p = p_kbd.clone();
            Box::pin(async move {
                let out = p
                    .verify_auth(
                        user,
                        SocketAddr::new(peer_ip, 0),
                        PrivsepAuthMethod::KeyboardInteractive { responses },
                    )
                    .await?;
                if out.accepted {
                    Ok(OxKbdStep::Accept(
                        out.permissions
                            .map(Into::into)
                            .unwrap_or_else(default_authorized_permissions),
                    ))
                } else if let Some(ch) = out.challenge {
                    Ok(OxKbdStep::Challenge {
                        name: ch.name,
                        instruction: ch.instruction,
                        prompts: ch.prompts,
                    })
                } else {
                    Ok(OxKbdStep::Reject)
                }
            })
        });

    let auth = OxServerAuth::dynamic_authorized_keys(resolver)
        .with_password_verifier(pass_verifier)
        .with_kbd_interactive_verifier(kbd_verifier);

    let mut ox_cfg = OxQuicServerConfig::new(host_key, auth)
        .with_multipath_hub(multipath_hub)
        .with_challenge_pool(challenge_pool)
        .with_zero_rtt_challenge_pool_size(cfg.zero_rtt_challenge_pool_size);
    ox_cfg.banner = banner;
    ox_cfg.max_auth_tries = cfg.max_auth_tries;
    ox_cfg.login_grace_time = Duration::from_secs(cfg.login_grace_time_secs.clamp(5, 600));
    ox_cfg.max_channels_per_conn = DEFAULT_MAX_CHANNELS_PER_CONN;
    ox_cfg.nologin_check = nologin_check;
    ox_cfg
}

fn build_ssh2_server_config(
    host_keys: &[HostKeyPair],
    privsep: PrivsepAuthHandle,
    cfg: &ServerConfig,
    banner: Option<String>,
    nologin_check: Option<oxssh_ssh2::Ssh2NologinCheck>,
) -> Ssh2ServerConfig {
    let p_keys = privsep.clone();
    let resolver: oxssh_ssh2::AuthorizedKeysResolver = Arc::new(move |user, peer_ip| {
        let p = p_keys.clone();
        Box::pin(async move {
            let (verifier, _eff) = p.resolve_authorized_keys(user, peer_ip).await?;
            Ok(verifier)
        })
    });

    let mut auth = Ssh2ServerAuth {
        pubkey: PubkeyAuthSource::Dynamic {
            resolver,
            may_have_cas: true,
        },
        password: None,
        kbd_interactive: None,
        allow_none: false,
    };

    if cfg.password_authentication {
        let p_pass = privsep.clone();
        auth = auth.with_password_verifier(Arc::new(move |user, password, peer_ip| {
            let p = p_pass.clone();
            Box::pin(async move {
                let out = p
                    .verify_auth(
                        user,
                        SocketAddr::new(peer_ip, 0),
                        PrivsepAuthMethod::Password {
                            password: (*password).clone(),
                        },
                    )
                    .await?;
                if out.accepted {
                    Ok(Some(
                        out.permissions
                            .map(Into::into)
                            .unwrap_or_else(default_authorized_permissions),
                    ))
                } else {
                    Ok(None)
                }
            })
        }));
    }

    if cfg.kbd_interactive_authentication {
        let p_kbd = privsep;
        auth = auth.with_kbd_interactive_verifier(Arc::new(
            move |user, _submethods, peer_ip, responses| {
                let p = p_kbd.clone();
                Box::pin(async move {
                    let out = p
                        .verify_auth(
                            user,
                            SocketAddr::new(peer_ip, 0),
                            PrivsepAuthMethod::KeyboardInteractive {
                                responses: responses.unwrap_or_default(),
                            },
                        )
                        .await?;
                    if out.accepted {
                        Ok(KbdInteractiveStep::Accept(
                            out.permissions
                                .map(Into::into)
                                .unwrap_or_else(default_authorized_permissions),
                        ))
                    } else if let Some(ch) = out.challenge {
                        Ok(KbdInteractiveStep::Prompt {
                            name: ch.name,
                            instructions: ch.instruction,
                            prompts: ch.prompts,
                        })
                    } else {
                        Ok(KbdInteractiveStep::Reject)
                    }
                })
            },
        ));
    }

    let mut ssh2_cfg = Ssh2ServerConfig::from_host_key_pair(&host_keys[0], auth);
    for extra in &host_keys[1..] {
        ssh2_cfg = ssh2_cfg.with_host_key_pair(extra);
    }
    ssh2_cfg.banner = banner;
    ssh2_cfg.nologin_check = nologin_check;
    ssh2_cfg = ssh2_cfg.with_server_policy(Arc::new(cfg.clone()));
    ssh2_cfg.user_groups_resolver = Some(Arc::new(lookup_user_group_names));
    ssh2_cfg
}

fn build_ssh3_server_config(
    config_rx: watch::Receiver<Arc<ServerConfig>>,
    overrides: ServerAuthOverrides,
    single_user: bool,
    strict_modes: bool,
) -> Ssh3ServerConfig {
    let cur = config_rx.borrow().clone();
    let mut ssh3_cfg = Ssh3ServerConfig::with_url_path(&cur.ssh3_url_path);

    let cfg_rx_k = config_rx.clone();
    let ov_k = overrides.clone();
    ssh3_cfg.authorized_keys_for_user = Some(Arc::new(move |user: &str, peer_ip: IpAddr| {
        let cfg = cfg_rx_k.borrow().clone();
        resolve_authorized_keys_sync(&cfg, &ov_k, user, peer_ip, single_user, strict_modes)
    }));

    if cur.password_authentication || overrides.sync_password_verifier.is_some() {
        let cfg_rx_p = config_rx;
        let ov_p = overrides;
        ssh3_cfg.password_verifier = Some(Arc::new(move |user: &str, pass: &str, peer_ip: IpAddr| {
            let cfg = cfg_rx_p.borrow().clone();
            verify_password_sync(&cfg, &ov_p, user, pass, peer_ip, single_user)
        }));
    }

    ssh3_cfg
}

fn order_listen_addrs(addrs: &[SocketAddr]) -> Vec<SocketAddr> {
    let mut out = Vec::with_capacity(addrs.len());
    // Put IPv6 wildcard `[::]` before IPv4 wildcard `0.0.0.0` so dual-stack binds cleanly first.
    for &a in addrs {
        if a.ip() == IpAddr::V6(Ipv6Addr::UNSPECIFIED) && !out.contains(&a) {
            out.push(a);
        }
    }
    for &a in addrs {
        if !out.contains(&a) {
            out.push(a);
        }
    }
    out
}

fn read_banner_file(path: Option<&Path>) -> Option<String> {
    let p = path?;
    if p.to_string_lossy().eq_ignore_ascii_case("none") {
        return None;
    }
    std::fs::read_to_string(p).ok()
}

fn read_motd_bytes() -> Option<Vec<u8>> {
    #[cfg(unix)]
    {
        std::fs::read("/etc/motd")
            .ok()
            .filter(|b| !b.is_empty())
    }
    #[cfg(not(unix))]
    {
        None
    }
}

pub(crate) fn privsep_exec_policy(
    username: &str,
    eff: &EffectiveServerConfig,
    perms: &AuthorizedPermissions,
) -> Result<Option<String>> {
    enforce_root_forced_command_policy(username, eff, perms)?;
    let forced = effective_force_command(eff, perms);
    // This minimal driver has no in-process subsystem handler.
    if forced.is_some_and(is_internal_sftp_command) {
        return Err(OxError::PermissionDenied("internal-sftp requires subsystem support".into()));
    }
    Ok(forced.map(str::to_owned))
}

fn effective_force_command<'a>(
    eff: &'a EffectiveServerConfig,
    perms: &'a AuthorizedPermissions,
) -> Option<&'a str> {
    eff.force_command
        .as_deref()
        .filter(|s| !s.trim().is_empty() && !s.trim().eq_ignore_ascii_case("none"))
        // Only server configuration recognizes the "none" sentinel. A key's
        // literal command must never fall back to a client-selected command.
        .or(perms.force_command.as_deref())
}

fn is_internal_sftp_command(cmd: &str) -> bool {
    cmd.split_whitespace()
        .next()
        .is_some_and(|first| first == "internal-sftp")
}

// In-process filesystem handlers cannot switch credentials per async task.
fn can_access_user_files(uid: u32) -> bool {
    oxssh_platform::current_euid() == uid
}

// Credential changes are process-wide. The privileged daemon must not open
// a user's file on its behalf, even briefly during subsystem initialization.
enum SftpEndpoint {
    Local(Box<InternalSftpServer>),
    Worker(Box<crate::sftp_worker::SftpWorker>),
}

impl SftpEndpoint {
    fn new(cmd: &str, eff: &EffectiveServerConfig, account: &UserAccountSummary) -> Result<Self> {
        if can_access_user_files(account.uid) {
            Ok(Self::Local(Box::new(build_internal_sftp_server(cmd, eff, account)?)))
        } else {
            Ok(Self::Worker(Box::new(crate::sftp_worker::SftpWorker::spawn(cmd, eff, account)?)))
        }
    }

    fn start_ssh2(
        mut self,
        channel: oxssh_ssh2::russh::Channel<oxssh_ssh2::russh::server::Msg>,
        reply: oneshot::Sender<SessionRequestReply>,
    ) {
        // Keep the backend actor responsive while the worker verifies its
        // credentials and initializes the jail. Never accept on setup failure.
        tokio::spawn(async move {
            if let Self::Worker(worker) = &mut self
                && worker.prepare().await.is_err()
            {
                let _ = reply.send(SessionRequestReply::Reject);
                return;
            }
            if reply.send(SessionRequestReply::AcceptStream).is_ok()
                && let Err(err) = self.serve(channel.into_stream()).await
            {
                debug!(error = %err, "SSH2 internal-sftp ended");
            }
        });
    }

    async fn serve<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
        self, stream: S,
    ) -> Result<()> {
        match self {
            Self::Local(server) => server.serve(stream).await,
            Self::Worker(worker) => worker.serve(stream).await,
        }
    }

    async fn serve_quic(
        self,
        recv: quinn::RecvStream,
        send: quinn::SendStream,
        driver: Option<quinn_bulk::BulkSidecarDriver>,
    ) -> Result<()> {
        match (self, driver) {
            (Self::Local(server), Some(driver)) => crate::sftp_bulk::serve(*server, recv, send, driver).await,
            (Self::Local(server), None) => server.serve_split(recv, send).await,
            (Self::Worker(worker), None) => worker.serve_split(recv, send).await,
            (Self::Worker(_), Some(_)) => Err(OxError::PermissionDenied(
                "cross-user SFTP requires an isolated, ordered stream".into(),
            )),
        }
    }
}

/// Parse OpenSSH `internal-sftp` flags (`-R`, `-d <dir>`, `-u <octal_umask>`) combined with
/// `ChrootDirectory` (`root_jail`) to build an [`InternalSftpServer`].
pub fn build_internal_sftp_server(
    cmd: &str,
    eff: &EffectiveServerConfig,
    account: &UserAccountSummary,
) -> Result<InternalSftpServer> {
    if !can_access_user_files(account.uid) {
        return Err(OxError::PermissionDenied(
            "internal-sftp must run as the authenticated user".into(),
        ));
    }
    let mut read_only = false;
    let mut start_dir_arg: Option<PathBuf> = None;
    let mut umask: Option<u32> = None;

    let tokens: Vec<&str> = cmd.split_whitespace().collect();
    let mut i = 1usize; // skip "internal-sftp"
    while i < tokens.len() {
        match tokens[i] {
            "-R" => read_only = true,
            "-d" => {
                if let Some(&dir) = tokens.get(i + 1) {
                    start_dir_arg = Some(expand_server_path_tokens(dir, account));
                    i += 1;
                }
            }
            "-u" => {
                if let Some(&mask_str) = tokens.get(i + 1) {
                    umask = u32::from_str_radix(mask_str.trim(), 8).ok();
                    i += 1;
                }
            }
            "-l" | "-f" | "-p" | "-P" | "-m" => {
                // Consume flag argument safely.
                i += 1;
            }
            "-e" | "-q" => {}
            _ => {}
        }
        i += 1;
    }

    let root_jail = eff.chroot_directory.as_ref().and_then(|p| {
        let s = p.to_string_lossy();
        if s.trim().is_empty() || s.trim().eq_ignore_ascii_case("none") {
            None
        } else {
            Some(expand_server_path_tokens(&s, account))
        }
    });

    let start_dir = match (&root_jail, start_dir_arg) {
        (Some(jail), Some(rel)) => {
            let rel_str = rel.to_string_lossy();
            let trimmed = rel_str.trim_start_matches(['/', '\\']);
            if trimmed.is_empty() {
                jail.clone()
            } else {
                jail.join(trimmed)
            }
        }
        (Some(jail), None) => jail.clone(),
        (None, Some(dir)) => dir,
        (None, None) => {
            if account.home_dir.is_dir() {
                account.home_dir.clone()
            } else {
                std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"))
            }
        }
    };

    let mut cfg = SftpConfig::new(start_dir).with_read_only(read_only);
    if let Some(jail) = root_jail {
        cfg = cfg.with_root_jail(jail);
    }
    if let Some(mask) = umask {
        cfg = cfg.with_umask(mask);
    }
    InternalSftpServer::new(cfg)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_session_env(
    eff: &EffectiveServerConfig,
    perms: &AuthorizedPermissions,
    account: &UserAccountSummary,
    peer_addr: Option<SocketAddr>,
    server_addr: SocketAddr,
    agent_sock: Option<&Path>,
    x11_display: Option<&str>,
    pty_term: Option<&str>,
    accepted_client_env: &[(String, String)],
    ssh_original_command: Option<&str>,
) -> Vec<(String, String)> {
    let mut map: std::collections::BTreeMap<String, String> = std::collections::BTreeMap::new();

    if let Some(peer) = peer_addr {
        map.insert(
            "SSH_CONNECTION".to_owned(),
            format!(
                "{} {} {} {}",
                peer.ip(),
                peer.port(),
                server_addr.ip(),
                server_addr.port()
            ),
        );
        map.insert(
            "SSH_CLIENT".to_owned(),
            format!("{} {} {}", peer.ip(), peer.port(), server_addr.port()),
        );
    }
    map.insert("USER".to_owned(), account.username.clone());
    map.insert("LOGNAME".to_owned(), account.username.clone());
    map.insert(
        "HOME".to_owned(),
        account.home_dir.to_string_lossy().into_owned(),
    );
    #[cfg(target_os = "linux")]
    {
        let mut runtime_env = Vec::new();
        // The child's environment is cleared. Validate the target account's
        // directory and bus even when the daemon itself inherited both names.
        oxssh_session::apply_linux_user_runtime_env_with_base(
            &mut runtime_env, account.uid, Path::new("/run/user"), false, false,
        );
        for (k, v) in runtime_env {
            map.insert(k, v);
        }
    }
    if let Some(term) = pty_term {
        let t = if term.is_empty() {
            "xterm-256color"
        } else {
            term
        };
        map.insert("TERM".to_owned(), t.to_owned());
    }
    if let Some(sock) = agent_sock {
        map.insert(
            "SSH_AUTH_SOCK".to_owned(),
            sock.to_string_lossy().into_owned(),
        );
    }
    if let Some(disp) = x11_display {
        map.insert("DISPLAY".to_owned(), disp.to_owned());
    }
    // Client-supplied env vars (already filtered by `AcceptEnv`).
    for (k, v) in accepted_client_env {
        map.insert(k.clone(), v.clone());
    }
    // `authorized_keys` `environment="KEY=VAL"`.
    for (k, v) in &perms.environment {
        map.insert(k.clone(), v.clone());
    }
    // Server `SetEnv` overrides.
    for (k, v) in &eff.set_env {
        map.insert(k.clone(), v.clone());
    }
    if let Some(orig) = ssh_original_command {
        map.insert("SSH_ORIGINAL_COMMAND".to_owned(), orig.to_owned());
    }

    map.into_iter().collect()
}

fn default_cwd(account: &UserAccountSummary) -> Option<PathBuf> {
    if account.home_dir.is_dir() {
        Some(account.home_dir.clone())
    } else {
        None
    }
}

fn piped_user_drop(account: &UserAccountSummary) -> Option<oxssh_platform::UserIdentity> {
    if oxssh_platform::current_euid() == 0 && account.uid != 0 {
        Some(account.to_user_identity())
    } else {
        None
    }
}

fn spawn_piped_command(
    command: Option<&str>,
    env: &[(String, String)],
    cwd: Option<&Path>,
    user_drop: Option<&oxssh_platform::UserIdentity>,
) -> Result<tokio::process::Child> {
    #[cfg(unix)]
    let mut c = match command {
        Some(cmdline) => {
            let mut cmd = Command::new("/bin/sh");
            cmd.args(["-c", cmdline]);
            cmd
        }
        None => Command::new("/bin/sh"),
    };
    #[cfg(windows)]
    let mut c = {
        let shell = std::env::var_os("ComSpec")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("cmd.exe"));
        let mut cmd = Command::new(shell);
        if let Some(cmdline) = command {
            cmd.args(["/C", cmdline]);
        }
        cmd
    };

    #[cfg(unix)]
    c.env_clear().env("PATH", "/run/current-system/sw/bin:/usr/local/bin:/usr/bin:/bin");
    c.stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    if let Some(dir) = cwd {
        c.current_dir(dir);
    }
    for (k, v) in env {
        c.env(k, v);
    }
    if let Some(id) = user_drop {
        oxssh_platform::configure_command_user_drop(c.as_std_mut(), id);
    }
    Ok(c.spawn()?)
}

async fn run_external_subsystem_stream<S>(
    cmd_line: &str,
    env: Vec<(String, String)>,
    cwd: Option<PathBuf>,
    user_drop: Option<oxssh_platform::UserIdentity>,
    mut stream: S,
) -> Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut child = spawn_piped_command(Some(cmd_line), &env, cwd.as_deref(), user_drop.as_ref())?;
    let mut c_in = child
        .stdin
        .take()
        .ok_or_else(|| OxError::Io(std::io::Error::other("subsystem stdin missing")))?;
    let mut c_out = child
        .stdout
        .take()
        .ok_or_else(|| OxError::Io(std::io::Error::other("subsystem stdout missing")))?;

    let mut s_buf = vec![0u8; 256 * 1024];
    let mut c_buf = vec![0u8; 256 * 1024];
    let mut s_eof = false;
    let mut c_eof = false;

    while !c_eof {
        tokio::select! {
            r = stream.read(&mut s_buf), if !s_eof => {
                match r {
                    Ok(0) | Err(_) => {
                        s_eof = true;
                        let _ = c_in.shutdown().await;
                    }
                    Ok(n) => {
                        if c_in.write_all(&s_buf[..n]).await.is_err() {
                            s_eof = true;
                        }
                    }
                }
            }
            r = c_out.read(&mut c_buf) => {
                match r {
                    Ok(0) | Err(_) => c_eof = true,
                    Ok(n) => {
                        if stream.write_all(&c_buf[..n]).await.is_err() {
                            let _ = child.kill().await;
                            break;
                        }
                        let _ = stream.flush().await;
                    }
                }
            }
        }
    }
    let _ = stream.shutdown().await;
    let _ = child.wait().await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn in_process_filesystem_access_requires_matching_uid() {
        let uid = oxssh_platform::current_euid();
        assert!(can_access_user_files(uid));
        assert!(!can_access_user_files(uid.wrapping_add(1)));
    }

    #[test]
    fn privsep_exec_honors_server_and_key_commands() {
        let mut eff = ServerConfig::default().resolve_for_login("alice", &[], "127.0.0.1".parse().unwrap());
        let mut perms = default_authorized_permissions();
        assert_eq!(privsep_exec_policy("alice", &eff, &perms).unwrap(), None);
        for literal in ["none", "", "restricted"] {
            perms.force_command = Some(literal.into());
            assert_eq!(privsep_exec_policy("alice", &eff, &perms).unwrap().as_deref(), Some(literal));
        }
        eff.force_command = Some("server-command".into());
        assert_eq!(privsep_exec_policy("alice", &eff, &perms).unwrap().as_deref(), Some("server-command"));
        eff.force_command = Some("internal-sftp -R".into());
        assert!(privsep_exec_policy("alice", &eff, &perms).is_err());
        eff.force_command = None;
        perms.force_command = None;
        eff.permit_root_login = PermitRootLogin::ForcedCommandsOnly;
        assert!(privsep_exec_policy("root", &eff, &perms).is_err());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn linux_build_session_env_and_piped_exec_provide_xdg_and_dbus() {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};

        let me = oxssh_platform::UserIdentity::current().expect("current user");
        let account = UserAccountSummary {
            username: me.username.clone(),
            uid: me.uid,
            gid: me.gid,
            supplementary_gids: me.supplementary_gids.clone(),
            home_dir: me.home_dir.clone(),
            shell: me.shell.clone(),
            groups: Vec::new(),
        };
        let srv_addr: SocketAddr = "127.0.0.1:22".parse().expect("addr");
        let eff = ServerConfig::default().resolve_for_login(&account.username, &[], srv_addr.ip());
        let perms = default_authorized_permissions();

        // 1. Default session env passed into non-PTY `spawn_piped_command` must expose
        //    XDG_RUNTIME_DIR and DBUS_SESSION_BUS_ADDRESS whenever `/run/user/{uid}` (+ `bus`)
        //    exist and are owned by `uid`.
        let env = build_session_env(
            &eff,
            &perms,
            &account,
            None,
            srv_addr,
            None,
            None,
            None,
            &[],
            None,
        );
        let runtime_dir = PathBuf::from(format!("/run/user/{}", me.uid));
        let has_real_dir = std::fs::symlink_metadata(&runtime_dir)
            .ok()
            .is_some_and(|m| m.file_type().is_dir() && m.uid() == me.uid);
        let bus_path = runtime_dir.join("bus");
        let has_real_bus = has_real_dir
            && std::fs::symlink_metadata(&bus_path)
                .ok()
                .is_some_and(|m| m.file_type().is_socket() && m.uid() == me.uid);

        let child = spawn_piped_command(
            Some("printf '%s|%s' \"$XDG_RUNTIME_DIR\" \"$DBUS_SESSION_BUS_ADDRESS\""),
            &env,
            None,
            None,
        )
        .expect("spawn piped command");
        let output = child.wait_with_output().await.expect("wait output");
        assert!(output.status.success());
        let stdout = String::from_utf8_lossy(&output.stdout);
        let (xdg_val, dbus_val) = stdout.split_once('|').expect("pipe separator");
        if has_real_dir {
            assert!(
                !xdg_val.is_empty(),
                "XDG_RUNTIME_DIR must be set when /run/user/{} exists",
                me.uid
            );
        }
        if has_real_bus {
            assert!(
                !dbus_val.is_empty(),
                "DBUS_SESSION_BUS_ADDRESS must be set when /run/user/{}/bus exists",
                me.uid
            );
        }

        // 2. Explicit server `SetEnv` overrides win over default runtime values.
        let mut eff_override =
            ServerConfig::default().resolve_for_login(&account.username, &[], srv_addr.ip());
        eff_override.set_env.insert(
            "XDG_RUNTIME_DIR".to_owned(),
            "/custom/xdg-override".to_owned(),
        );
        eff_override.set_env.insert(
            "DBUS_SESSION_BUS_ADDRESS".to_owned(),
            "unix:path=/custom/bus-override".to_owned(),
        );
        let env_ov = build_session_env(
            &eff_override,
            &perms,
            &account,
            None,
            srv_addr,
            None,
            None,
            None,
            &[],
            None,
        );
        assert!(env_ov
            .iter()
            .any(|(k, v)| k == "XDG_RUNTIME_DIR" && v == "/custom/xdg-override"));
        assert!(env_ov
            .iter()
            .any(|(k, v)| k == "DBUS_SESSION_BUS_ADDRESS" && v == "unix:path=/custom/bus-override"));
    }
}

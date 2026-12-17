//! Dual-protocol UDP + TCP demultiplexing server listener ([`DualServer`]).
//!
//! Serves ALL protocols simultaneously on a single configured `SocketAddr` (same UDP + TCP port)
//! with zero locks (`#![forbid(unsafe_code)]`):
//! - **UDP** ([`AdaptiveRedundancySocket`] + [`quinn::Endpoint`] with persistent stateless reset
//!   key and DDoS stateless Retry toggle under flood):
//!   - ALPN `"oxssh/1"` -> [`OxQuicServer`]
//!   - ALPN `"h3"` -> [`Ssh3ServerHandler`]
//! - **TCP** (`tokio::net::TcpListener` with 4-byte strict-timeout magic demux):
//!   - `b"SSH-"` -> [`Ssh2Server::serve_prefixed_stream`]
//!   - `b"QMUX"` -> [`MuxServerBridgeHandle::accept_after_magic`] feeding the local UDP QUIC listener
//!   - Unknown prefix -> records `noauth` penalty in [`DdosHandle`] and closes immediately.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use aws_lc_rs::hmac;
use bytes::Bytes;
use oxssh_core::{
    ALPN_HTTP3, ALPN_OXSSH_BULK_V1, ALPN_OXSSH_V1, OxError, Result, TCP_MAGIC_QMUX,
    TCP_MAGIC_SSH2,
};
use oxssh_crypto::{
    HostKeyPair, ServerTlsOptions, build_server_tls_config_with_pq,
    load_or_create_stateless_reset_key,
};
use quinn_flaky::{
    AdaptiveRedundancySocket, RedundancyConfig, build_server_config, flaky_endpoint_config,
    flaky_transport_config,
};
use oxssh_ssh2::{ConnectionId, Ssh2Server, Ssh2ServerConfig, Ssh2ServerEvent};
use oxssh_ssh3::{Ssh3ServerConfig, Ssh3ServerEvent, Ssh3ServerHandler};
use oxssh_udpmux::{MuxServerBridge, MuxServerBridgeHandle, MuxServerConfig};
use rand::RngCore;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

use crate::ddos::{DdosConfig, DdosHandle, PenaltyKind, StartupPermit};
use crate::oxssh_quic::{
    OXSSH_APP_ERR_PROTOCOL, OxQuicServer, OxQuicServerConfig, OxServerEvent, negotiated_alpn,
};

/// Default timeout waiting for the first 4 magic bytes (`"SSH-"` or `"QMUX"`) on a TCP socket.
pub const DEFAULT_TCP_PEEK_TIMEOUT: Duration = Duration::from_secs(5);

/// Configuration for [`DualServer`].
#[derive(Clone)]
pub struct DualServerConfig {
    /// Address & port to bind for both UDP and TCP (`port == 0` picks one shared ephemeral port).
    pub listen_addr: SocketAddr,
    /// Enable the UDP QUIC listener (`oxssh/1` + `h3`) and `"QMUX"` TCP->UDP bridge.
    pub udp_enabled: bool,
    /// Enable the TCP listener (`"SSH-"` + `"QMUX"`).
    pub tcp_enabled: bool,
    /// Server host key pair (used for host-key-bound TLS cert + 0-RTT X25519 unsealing).
    pub host_key: Arc<HostKeyPair>,
    /// Optional directory to persist the 64-byte QUIC stateless reset key (`quic_stateless_reset.key`).
    /// When `None`, generates an ephemeral in-memory 64-byte key.
    pub stateless_reset_key_dir: Option<PathBuf>,
    /// Advertised QUIC ALPN protocols (defaults to `["oxssh/1", "h3"]`).
    pub alpn_protocols: Vec<Vec<u8>>,
    /// SAN hostnames embedded in the server's host-key-bound TLS certificate.
    pub tls_server_names: Vec<String>,
    /// DDoS, `MaxStartups`, penalty, and anti-replay configuration.
    pub ddos: DdosConfig,
    /// Optional native `"oxssh/1"` server handler configuration (enabled when `Some`).
    pub ox_quic: Option<OxQuicServerConfig>,
    /// Optional SSH3 (`"h3"`) server handler configuration (enabled when `Some`).
    pub ssh3: Option<Ssh3ServerConfig>,
    /// Optional SSHv2 (`"SSH-"`) server configuration (enabled when `Some`).
    pub ssh2: Option<Ssh2ServerConfig>,
    /// Strict timeout for reading the leading 4-byte protocol magic on accepted TCP connections.
    pub tcp_peek_timeout: Duration,
    /// QUIC handshake grace timeout before penalizing peer with `grace_timeout`.
    pub quic_handshake_timeout: Duration,
    /// Use BBR congestion control for QUIC (default `true`).
    pub enable_bbr: bool,
    /// QUIC idle timeout in seconds (`0` disables).
    pub quic_idle_timeout_secs: u64,
    /// QUIC keepalive interval in seconds (`0` disables).
    pub quic_keepalive_secs: u64,
    /// Bounded event channel depth for `OxServerEvent` / `Ssh3ServerEvent` / `Ssh2ServerEvent`.
    pub event_queue_depth: usize,
    /// Require post-quantum hybrid key exchange on QUIC TLS 1.3 (`X25519MLKEM768` / ML-KEM).
    pub require_post_quantum: bool,
}

impl std::fmt::Debug for DualServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DualServerConfig")
            .field("listen_addr", &self.listen_addr)
            .field("udp_enabled", &self.udp_enabled)
            .field("tcp_enabled", &self.tcp_enabled)
            .field("alpn_protocols", &self.alpn_protocols)
            .field("has_ox_quic", &self.ox_quic.is_some())
            .field("has_ssh3", &self.ssh3.is_some())
            .field("has_ssh2", &self.ssh2.is_some())
            .field("tcp_peek_timeout", &self.tcp_peek_timeout)
            .finish()
    }
}

impl DualServerConfig {
    /// Construct a default dual-stack (UDP + TCP) configuration serving `oxssh/1`, `h3`, and `SSH-2.0`.
    pub fn new(
        listen_addr: SocketAddr,
        host_key: Arc<HostKeyPair>,
        ox_quic: Option<OxQuicServerConfig>,
        ssh3: Option<Ssh3ServerConfig>,
        ssh2: Option<Ssh2ServerConfig>,
    ) -> Self {
        let mut alpns = Vec::new();
        if ox_quic.is_some() {
            alpns.push(ALPN_OXSSH_V1.to_vec());
            alpns.push(ALPN_OXSSH_BULK_V1.to_vec());
        }
        if ssh3.is_some() {
            alpns.push(ALPN_HTTP3.to_vec());
        }

        Self {
            listen_addr,
            udp_enabled: true,
            tcp_enabled: true,
            host_key,
            stateless_reset_key_dir: None,
            alpn_protocols: alpns,
            tls_server_names: vec!["localhost".to_owned()],
            ddos: DdosConfig::default(),
            ox_quic,
            ssh3,
            ssh2,
            tcp_peek_timeout: DEFAULT_TCP_PEEK_TIMEOUT,
            quic_handshake_timeout: Duration::from_secs(30),
            enable_bbr: true,
            quic_idle_timeout_secs: 120,
            quic_keepalive_secs: 15,
            event_queue_depth: 512,
            require_post_quantum: false,
        }
    }
}

/// Event receivers paired with a running [`DualServer`].
pub struct DualServerBackends {
    pub ox_quic_rx: mpsc::Receiver<OxServerEvent>,
    pub ssh3_rx: mpsc::Receiver<Ssh3ServerEvent>,
    pub ssh2_rx: mpsc::Receiver<Ssh2ServerEvent>,
}

/// Custom caller-supplied event senders for [`DualServer::start_with_senders`].
#[derive(Clone)]
pub struct DualServerSenders {
    pub ox_quic_tx: mpsc::Sender<OxServerEvent>,
    pub ssh3_tx: mpsc::Sender<Ssh3ServerEvent>,
    pub ssh2_tx: mpsc::Sender<Ssh2ServerEvent>,
}

/// Running dual UDP + TCP OxSSH server handle.
pub struct DualServer {
    local_addr: SocketAddr,
    udp_addr: Option<SocketAddr>,
    tcp_addr: Option<SocketAddr>,
    ddos: DdosHandle,
    adaptive_socket: Option<Arc<AdaptiveRedundancySocket>>,
    quic_endpoint: Option<quinn::Endpoint>,
    ox_quic_server: Option<OxQuicServer>,
    mux_bridge: Option<MuxServerBridgeHandle>,
    stop_accept_tx: watch::Sender<bool>,
    force_disconnect_tx: watch::Sender<bool>,
    active_ssh2_count: Arc<AtomicUsize>,
    active_ssh2_rx: watch::Receiver<usize>,
    accept_tasks: Vec<JoinHandle<()>>,
    aux_tasks: Vec<JoinHandle<()>>,
}

impl DualServer {
    /// Start a [`DualServer`] and return its handle plus [`DualServerBackends`] receivers.
    pub async fn start(config: DualServerConfig) -> Result<(Self, DualServerBackends)> {
        let depth = config.event_queue_depth.max(32);
        let (ox_quic_tx, ox_quic_rx) = mpsc::channel(depth);
        let (ssh3_tx, ssh3_rx) = mpsc::channel(depth);
        let (ssh2_tx, ssh2_rx) = mpsc::channel(depth);

        let server = Self::start_with_senders(
            config,
            DualServerSenders {
                ox_quic_tx,
                ssh3_tx,
                ssh2_tx,
            },
        )
        .await?;

        Ok((
            server,
            DualServerBackends {
                ox_quic_rx,
                ssh3_rx,
                ssh2_rx,
            },
        ))
    }

    /// Start a [`DualServer`] delivering protocol events into caller-provided `mpsc::Sender`s.
    pub async fn start_with_senders(
        config: DualServerConfig,
        senders: DualServerSenders,
    ) -> Result<Self> {
        if !config.udp_enabled && !config.tcp_enabled {
            return Err(OxError::Config(
                "DualServer requires at least one of udp_enabled or tcp_enabled".into(),
            ));
        }

        let ddos = DdosHandle::spawn(config.ddos.clone());
        let (stop_accept_tx, _) = watch::channel(false);
        let (force_disconnect_tx, _) = watch::channel(false);
        let active_ssh2_count = Arc::new(AtomicUsize::new(0));
        let (active_ssh2_tx, active_ssh2_rx) = watch::channel(0usize);
        let mut accept_tasks = Vec::new();
        let mut aux_tasks = Vec::new();

        // Bind TCP and UDP onto the EXACT same port (even when listen_addr.port() == 0).
        let (tcp_listener, udp_socket, local_addr) =
            bind_shared_tcp_udp(config.listen_addr, config.tcp_enabled, config.udp_enabled)?;

        let tcp_addr = tcp_listener.as_ref().and_then(|l| l.local_addr().ok());
        let udp_addr = udp_socket.as_ref().and_then(|s| s.local_addr().ok());

        // ---- 1. UDP QUIC Endpoint + AdaptiveRedundancySocket + Persistent Stateless Reset Key ----
        let (quic_endpoint, ox_quic_server, mux_bridge) = if let Some(ref udp_sock) = udp_socket {
            let reset_key = match &config.stateless_reset_key_dir {
                Some(dir) => load_or_create_stateless_reset_key(dir)?,
                None => {
                    let mut key = [0u8; 64];
                    rand::rng().fill_bytes(&mut key);
                    key
                }
            };

            let mut ep_cfg = flaky_endpoint_config();
            ep_cfg.reset_key(Arc::new(hmac::Key::new(hmac::HMAC_SHA256, &reset_key)));

            let server_tls = build_server_tls_config_with_pq(
                &config.host_key,
                &ServerTlsOptions {
                    alpn_protocols: config.alpn_protocols.clone(),
                    server_names: config.tls_server_names.clone(),
                    enable_zero_rtt: true,
                },
                config.require_post_quantum,
            )?;
            let mut transport_cfg = flaky_transport_config(
                config.enable_bbr,
                config.quic_idle_timeout_secs,
                config.quic_keepalive_secs,
            );
            // Provide full bulk-sidecar datagram buffering (allocated lazily per connection).
            transport_cfg.datagram_receive_buffer_size(Some(quinn_bulk::BULK_DATAGRAM_BUFFER_BYTES));
            transport_cfg.datagram_send_buffer_size(quinn_bulk::BULK_DATAGRAM_BUFFER_BYTES);
            let transport = Arc::new(transport_cfg);
            let quic_server_cfg = build_server_config(server_tls, transport)?;

            let endpoint = quinn::Endpoint::new_with_abstract_socket(
                ep_cfg,
                Some(quic_server_cfg.clone()),
                Arc::clone(udp_sock) as Arc<dyn quinn::AsyncUdpSocket>,
                Arc::new(quinn::TokioRuntime),
            )?;

            let ox_server = config.ox_quic.clone().map(OxQuicServer::new);
            let ssh3_handler = config.ssh3.clone().map(Ssh3ServerHandler::new);

            let udp_task = spawn_udp_accept_loop(
                endpoint.clone(),
                quic_server_cfg,
                Arc::clone(udp_sock),
                ddos.clone(),
                ox_server.clone(),
                ssh3_handler,
                senders.ox_quic_tx.clone(),
                senders.ssh3_tx.clone(),
                config.quic_handshake_timeout,
                stop_accept_tx.subscribe(),
            );
            accept_tasks.push(udp_task);

            let bridge = if config.tcp_enabled {
                let target_udp = normalize_loopback_target(udp_addr.unwrap_or(local_addr));
                Some(MuxServerBridge::spawn(MuxServerConfig::new(target_udp)))
            } else {
                None
            };

            (Some(endpoint), ox_server, bridge)
        } else {
            (None, None, None)
        };

        // ---- 2. TCP Demultiplexing Listener ("SSH-" vs "QMUX" vs garbage) ----
        if let Some(listener) = tcp_listener {
            let (ssh2_server, permit_reg_tx) = if let Some(ssh2_cfg) = config.ssh2.clone() {
                let (internal_tx, internal_rx) = mpsc::channel(config.event_queue_depth.max(32));
                let (reg_tx, reg_rx) = mpsc::channel::<(ConnectionId, StartupPermit)>(256);
                let server = Ssh2Server::with_event_sender(ssh2_cfg, internal_tx)?;
                aux_tasks.push(spawn_ssh2_permit_tracker(
                    internal_rx,
                    reg_rx,
                    senders.ssh2_tx.clone(),
                    ddos.clone(),
                ));
                (Some(server), Some(reg_tx))
            } else {
                (None, None)
            };

            let tcp_task = spawn_tcp_accept_loop(
                listener,
                ddos.clone(),
                ssh2_server,
                permit_reg_tx,
                mux_bridge.clone(),
                config.tcp_peek_timeout,
                stop_accept_tx.subscribe(),
                force_disconnect_tx.subscribe(),
                Arc::clone(&active_ssh2_count),
                active_ssh2_tx.clone(),
            );
            accept_tasks.push(tcp_task);
        }

        info!(
            %local_addr,
            udp = ?udp_addr,
            tcp = ?tcp_addr,
            "DualServer listening"
        );

        Ok(Self {
            local_addr,
            udp_addr,
            tcp_addr,
            ddos,
            adaptive_socket: udp_socket,
            quic_endpoint,
            ox_quic_server,
            mux_bridge,
            stop_accept_tx,
            force_disconnect_tx,
            active_ssh2_count,
            active_ssh2_rx,
            accept_tasks,
            aux_tasks,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn udp_addr(&self) -> Option<SocketAddr> {
        self.udp_addr
    }

    pub fn tcp_addr(&self) -> Option<SocketAddr> {
        self.tcp_addr
    }

    pub fn ddos(&self) -> &DdosHandle {
        &self.ddos
    }

    pub fn adaptive_socket(&self) -> Option<&Arc<AdaptiveRedundancySocket>> {
        self.adaptive_socket.as_ref()
    }

    pub fn quic_endpoint(&self) -> Option<&quinn::Endpoint> {
        self.quic_endpoint.as_ref()
    }

    pub fn ox_quic_server(&self) -> Option<&OxQuicServer> {
        self.ox_quic_server.as_ref()
    }

    pub fn mux_bridge(&self) -> Option<&MuxServerBridgeHandle> {
        self.mux_bridge.as_ref()
    }

    /// Number of currently active TCP SSHv2 sessions owned by this listener.
    pub fn active_ssh2_connections(&self) -> usize {
        self.active_ssh2_count.load(Ordering::Acquire)
    }

    /// Lock-free watch receiver notified whenever the active SSHv2 session count changes.
    pub fn active_ssh2_rx(&self) -> watch::Receiver<usize> {
        self.active_ssh2_rx.clone()
    }

    /// Immediately stop accepting new TCP and UDP connections and release listening sockets so a
    /// successor `oxsshd` can bind the exact same port right away, WITHOUT disconnecting already
    /// active SSHv2 sessions.
    pub async fn stop_accepting(&mut self) {
        let _ = self.stop_accept_tx.send(true);
        if let Some(ep) = self.quic_endpoint.take() {
            ep.close(0u32.into(), b"server stopping listeners");
        }
        self.adaptive_socket = None;
        if let Some(bridge) = self.mux_bridge.take() {
            let _ = bridge.shutdown().await;
        }
        for t in self.accept_tasks.drain(..) {
            let _ = tokio::time::timeout(Duration::from_secs(2), t).await;
        }
    }

    /// Stop accepting new connections immediately (freeing listening ports), allow active SSHv2
    /// sessions up to `ssh2_drain_timeout` to finish cleanly without resetting their TCP streams,
    /// and then cleanly disconnect any remaining sessions and shut down.
    pub async fn shutdown_with_ssh2_drain(mut self, ssh2_drain_timeout: Duration) {
        self.stop_accepting().await;

        if !ssh2_drain_timeout.is_zero() && self.active_ssh2_connections() > 0 {
            let mut rx = self.active_ssh2_rx.clone();
            let _ = tokio::time::timeout(ssh2_drain_timeout, async {
                while *rx.borrow() > 0 {
                    if rx.changed().await.is_err() {
                        break;
                    }
                }
            })
            .await;
        }

        let _ = self.force_disconnect_tx.send(true);
        for t in self.aux_tasks.drain(..) {
            let _ = tokio::time::timeout(Duration::from_secs(2), t).await;
        }
        self.ddos.shutdown().await;
    }

    /// Gracefully shut down UDP/TCP listeners, QUIC endpoint, `MuxServerBridge`, and `DdosActor`.
    pub async fn shutdown(self) {
        self.shutdown_with_ssh2_drain(Duration::ZERO).await;
    }
}

impl Drop for DualServer {
    fn drop(&mut self) {
        let _ = self.stop_accept_tx.send(true);
        let _ = self.force_disconnect_tx.send(true);
        if let Some(ref ep) = self.quic_endpoint {
            ep.close(0u32.into(), b"server dropped");
        }
    }
}

// ============================================================================
// Shared TCP + UDP Binding (same port, dual-stack safe)
// ============================================================================

fn bind_tcp_socket(addr: SocketAddr) -> Result<TcpListener> {
    let sock = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    let _ = sock.set_reuse_address(true);
    if addr.is_ipv6()
        && let Err(e) = sock.set_only_v6(false)
    {
        debug!(%addr, error = %e, "unable to enable dual-stack on IPv6 TCP listener");
    }
    sock.bind(&addr.into())?;
    sock.listen(1024)?;
    sock.set_nonblocking(true)?;
    let std_listener: std::net::TcpListener = sock.into();
    Ok(TcpListener::from_std(std_listener)?)
}

fn bind_shared_tcp_udp(
    requested: SocketAddr,
    tcp_enabled: bool,
    udp_enabled: bool,
) -> Result<(
    Option<TcpListener>,
    Option<Arc<AdaptiveRedundancySocket>>,
    SocketAddr,
)> {
    if tcp_enabled && udp_enabled && requested.port() == 0 {
        let mut last_err = None;
        for _ in 0..16 {
            let tcp = bind_tcp_socket(requested)?;
            let bound_addr = tcp.local_addr()?;
            match AdaptiveRedundancySocket::bind(bound_addr, RedundancyConfig::server()) {
                Ok(udp) => return Ok((Some(tcp), Some(udp), bound_addr)),
                Err(e) => {
                    last_err = Some(OxError::Io(e));
                }
            }
        }
        return Err(last_err.unwrap_or_else(|| {
            OxError::Transport("failed to bind matching ephemeral TCP and UDP port".into())
        }));
    }

    let tcp = if tcp_enabled {
        Some(bind_tcp_socket(requested)?)
    } else {
        None
    };
    let udp = if udp_enabled {
        let udp_bind = tcp
            .as_ref()
            .and_then(|l| l.local_addr().ok())
            .unwrap_or(requested);
        Some(AdaptiveRedundancySocket::bind(
            udp_bind,
            RedundancyConfig::server(),
        )?)
    } else {
        None
    };

    let local_addr = tcp
        .as_ref()
        .and_then(|l| l.local_addr().ok())
        .or_else(|| udp.as_ref().and_then(|u| u.local_addr().ok()))
        .unwrap_or(requested);

    Ok((tcp, udp, local_addr))
}

fn normalize_loopback_target(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V4(v4) if v4.ip().is_unspecified() => {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), v4.port())
        }
        SocketAddr::V6(v6) if v6.ip().is_unspecified() => {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), v6.port())
        }
        other => other,
    }
}

// ============================================================================
// UDP QUIC Accept Loop (Stateless Retry under Flood + ALPN "oxssh/1" / "h3")
// ============================================================================

#[allow(clippy::too_many_arguments)]
fn spawn_udp_accept_loop(
    endpoint: quinn::Endpoint,
    server_config: quinn::ServerConfig,
    adaptive_socket: Arc<AdaptiveRedundancySocket>,
    ddos: DdosHandle,
    ox_server: Option<OxQuicServer>,
    ssh3_handler: Option<Ssh3ServerHandler>,
    ox_event_tx: mpsc::Sender<OxServerEvent>,
    ssh3_event_tx: mpsc::Sender<Ssh3ServerEvent>,
    handshake_timeout: Duration,
    mut shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                res = shutdown_rx.changed() => {
                    if res.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                maybe_incoming = endpoint.accept() => {
                    let Some(incoming) = maybe_incoming else {
                        break;
                    };
                    let peer_addr = incoming.remote_address();
                    let peer_ip = peer_addr.ip();

                    // 1. Drop penalized peers silently (zero amplification).
                    if matches!(ddos.is_blocked(peer_ip).await, Ok(Some(_))) {
                        incoming.ignore();
                        continue;
                    }

                    // 2. Under UDP flood pressure (> half of MaxStartups), enforce Quinn stateless
                    //    QUIC Retry address validation before allocating any connection state!
                    if ddos.should_require_quic_retry()
                        && !incoming.remote_address_validated()
                        && incoming.may_retry()
                    {
                        debug!(%peer_addr, "requiring QUIC stateless Retry under startup load");
                        let _ = incoming.retry();
                        continue;
                    }

                    // 3. Acquire pre-auth StartupPermit.
                    let permit = match ddos.try_acquire_startup(peer_ip).await {
                        Ok(p) => p,
                        Err(e) => {
                            debug!(%peer_addr, error = %e, "refusing UDP QUIC startup");
                            incoming.refuse();
                            continue;
                        }
                    };

                    let ddos_c = ddos.clone();
                    let ox_srv = ox_server.clone();
                    let ssh3_h = ssh3_handler.clone();
                    let ox_tx = ox_event_tx.clone();
                    let ssh3_tx = ssh3_event_tx.clone();
                    let udp_sock_c = Arc::clone(&adaptive_socket);
                    let mut cfg = server_config.clone();
                    let registration = crate::bulk_dcid::Registration::new(Some(udp_sock_c.clone()));
                    cfg.crypto = Arc::new(crate::bulk_dcid::Server(cfg.crypto, registration.clone()));

                    tokio::spawn(async move {
                        // Choose the bulk CC before Quinn consumes the Initial.
                        // Retry changes the wire CID but preserves orig_dst_cid.
                        let mut cc_bridge = None;
                        if let Some(srv) = &ox_srv
                            && let Some(profile) = srv.bulk_registry().profile(incoming.orig_dst_cid()).await
                        {
                            let (transport, bridge) = profile.build();
                            cfg.transport_config(Arc::new(transport));
                            cc_bridge = Some(bridge);
                        }
                        let connecting = match incoming.accept_with(Arc::new(cfg)) {
                            Ok(c) => c,
                            Err(e) => {
                                debug!(%peer_addr, error = %e, "QUIC incoming.accept failed");
                                drop(permit);
                                return;
                            }
                        };

                        let conn = match tokio::time::timeout(handshake_timeout, connecting).await {
                            Ok(Ok(c)) => c,
                            Ok(Err(e)) => {
                                debug!(%peer_addr, error = %e, "QUIC TLS handshake failed");
                                drop(permit);
                                return;
                            }
                            Err(_) => {
                                let _ = ddos_c.record_grace_timeout(peer_ip).await;
                                drop(permit);
                                return;
                            }
                        };

                        match negotiated_alpn(&conn).as_deref() {
                            Some(a) if a == ALPN_OXSSH_V1 => {
                                if let Some(srv) = ox_srv {
                                    if let Err(e) = srv
                                        .handle_connection_with_socket(
                                            conn,
                                            ddos_c,
                                            Some(permit),
                                            ox_tx,
                                            Some(udp_sock_c),
                                        )
                                        .await
                                    {
                                        debug!(%peer_addr, error = %e, "oxssh/1 connection ended");
                                    }
                                } else {
                                    conn.close(
                                        quinn::VarInt::from_u32(OXSSH_APP_ERR_PROTOCOL),
                                        b"oxssh/1 disabled",
                                    );
                                    drop(permit);
                                }
                            }
                            Some(a) if a == ALPN_OXSSH_BULK_V1 => {
                                if let Some(srv) = ox_srv {
                                    if let Err(e) = srv
                                        .handle_bulk_sidecar_connection(
                                            registration,
                                            cc_bridge,
                                            conn,
                                            ddos_c,
                                            Some(permit),
                                            ox_tx,
                                        )
                                        .await
                                    {
                                        debug!(%peer_addr, error = %e, "oxssh-bulk/1 sidecar ended");
                                    }
                                } else {
                                    conn.close(
                                        quinn::VarInt::from_u32(OXSSH_APP_ERR_PROTOCOL),
                                        b"oxssh-bulk/1 disabled",
                                    );
                                    drop(permit);
                                }
                            }
                            Some(a) if a == ALPN_HTTP3 => {
                                if let Some(handler) = ssh3_h {
                                    drive_ssh3_connection_with_permit(
                                        handler,
                                        conn,
                                        peer_ip,
                                        permit,
                                        ddos_c,
                                        ssh3_tx,
                                    )
                                    .await;
                                } else {
                                    conn.close(
                                        quinn::VarInt::from_u32(OXSSH_APP_ERR_PROTOCOL),
                                        b"h3 disabled",
                                    );
                                    drop(permit);
                                }
                            }
                            other => {
                                debug!(%peer_addr, ?other, "rejecting unknown QUIC ALPN");
                                let _ = ddos_c.record_no_auth(peer_ip).await;
                                conn.close(
                                    quinn::VarInt::from_u32(OXSSH_APP_ERR_PROTOCOL),
                                    b"unsupported ALPN",
                                );
                                drop(permit);
                            }
                        }
                    });
                }
            }
        }
    })
}

async fn drive_ssh3_connection_with_permit(
    handler: Ssh3ServerHandler,
    conn: quinn::Connection,
    peer_ip: IpAddr,
    permit: StartupPermit,
    ddos: DdosHandle,
    outer_tx: mpsc::Sender<Ssh3ServerEvent>,
) {
    let (inner_tx, mut inner_rx) = mpsc::channel::<Ssh3ServerEvent>(64);
    let forwarder = tokio::spawn(async move {
        let mut permit = Some(permit);
        let mut authed = false;
        while let Some(ev) = inner_rx.recv().await {
            if matches!(ev, Ssh3ServerEvent::ConversationEstablished(_)) {
                authed = true;
                if let Some(p) = permit.take() {
                    p.release();
                }
            }
            if outer_tx.send(ev).await.is_err() {
                break;
            }
        }
        (authed, permit)
    });

    let _ = handler.handle_connection(conn, inner_tx).await;
    if let Ok((authed, remaining_permit)) = forwarder.await {
        drop(remaining_permit);
        if !authed {
            let _ = ddos.record_no_auth(peer_ip).await;
        }
    }
}

// ============================================================================
// TCP Demultiplexing Accept Loop ("SSH-" -> Ssh2Server, "QMUX" -> MuxServerBridge)
// ============================================================================

struct ActiveSsh2Guard {
    count: Arc<AtomicUsize>,
    tx: watch::Sender<usize>,
}

impl ActiveSsh2Guard {
    fn enter(count: Arc<AtomicUsize>, tx: watch::Sender<usize>) -> Self {
        let next = count.fetch_add(1, Ordering::AcqRel).saturating_add(1);
        tx.send_replace(next);
        Self { count, tx }
    }
}

impl Drop for ActiveSsh2Guard {
    fn drop(&mut self) {
        let prev = self.count.fetch_sub(1, Ordering::AcqRel);
        self.tx.send_replace(prev.saturating_sub(1));
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_tcp_accept_loop(
    listener: TcpListener,
    ddos: DdosHandle,
    ssh2_server: Option<Ssh2Server>,
    permit_reg_tx: Option<mpsc::Sender<(ConnectionId, StartupPermit)>>,
    mux_bridge: Option<MuxServerBridgeHandle>,
    peek_timeout: Duration,
    mut stop_accept_rx: watch::Receiver<bool>,
    force_disconnect_rx: watch::Receiver<bool>,
    active_ssh2_count: Arc<AtomicUsize>,
    active_ssh2_tx: watch::Sender<usize>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                res = stop_accept_rx.changed() => {
                    if res.is_err() || *stop_accept_rx.borrow() {
                        break;
                    }
                }
                accepted = listener.accept() => {
                    let (mut stream, peer_addr) = match accepted {
                        Ok(pair) => pair,
                        Err(e) => {
                            warn!(error = %e, "DualServer TCP accept failed");
                            tokio::time::sleep(Duration::from_millis(50)).await;
                            continue;
                        }
                    };
                    let _ = stream.set_nodelay(true);
                    let peer_ip = peer_addr.ip();

                    let permit = match ddos.try_acquire_startup(peer_ip).await {
                        Ok(p) => p,
                        Err(e) => {
                            debug!(%peer_addr, error = %e, "refusing TCP startup");
                            continue;
                        }
                    };

                    let ddos_c = ddos.clone();
                    let ssh2_c = ssh2_server.clone();
                    let reg_c = permit_reg_tx.clone();
                    let mux_c = mux_bridge.clone();
                    let mut conn_disconnect = force_disconnect_rx.clone();
                    let ssh2_cnt = Arc::clone(&active_ssh2_count);
                    let ssh2_tx = active_ssh2_tx.clone();

                    tokio::spawn(async move {
                        let mut magic = [0u8; 4];
                        match tokio::time::timeout(peek_timeout, stream.read_exact(&mut magic)).await {
                            Ok(Ok(_)) => {}
                            Ok(Err(_)) => {
                                let _ = ddos_c.record_no_auth(peer_ip).await;
                                drop(permit);
                                return;
                            }
                            Err(_) => {
                                let _ = ddos_c.record_grace_timeout(peer_ip).await;
                                drop(permit);
                                return;
                            }
                        }

                        if &magic == TCP_MAGIC_SSH2 {
                            let Some(srv) = ssh2_c else {
                                let _ = ddos_c.record_no_auth(peer_ip).await;
                                drop(permit);
                                return;
                            };
                            match srv
                                .serve_prefixed_stream(
                                    Bytes::from_static(TCP_MAGIC_SSH2),
                                    stream,
                                    Some(peer_addr),
                                )
                                .await
                            {
                                Ok(session) => {
                                    let _active_guard = ActiveSsh2Guard::enter(ssh2_cnt, ssh2_tx);
                                    let conn_id = session.conn_id();
                                    let handle = session.handle();
                                    if let Some(ref reg_tx) = reg_c {
                                        let _ = reg_tx.send((conn_id, permit)).await;
                                    } else {
                                        drop(permit);
                                    }
                                    tokio::select! {
                                        res = session => {
                                            if let Err(e) = res {
                                                debug!(%peer_addr, error = %e, "SSH2 session ended");
                                            }
                                        }
                                        changed = conn_disconnect.changed() => {
                                            if changed.is_ok() && *conn_disconnect.borrow() {
                                                let _ = handle
                                                    .disconnect(
                                                        oxssh_ssh2::russh::Disconnect::ByApplication,
                                                        "server shutting down".into(),
                                                        "en".into(),
                                                    )
                                                    .await;
                                            }
                                        }
                                    }
                                }
                                Err(e) => {
                                    debug!(%peer_addr, error = %e, "SSH2 serve_prefixed_stream failed");
                                    let _ = ddos_c.record_no_auth(peer_ip).await;
                                    drop(permit);
                                }
                            }
                        } else if &magic == TCP_MAGIC_QMUX {
                            let Some(bridge) = mux_c else {
                                let _ = ddos_c.record_no_auth(peer_ip).await;
                                drop(permit);
                                return;
                            };
                            // Hand off QMUX link to MuxServerBridge; release TCP startup permit
                            // immediately so 20-link udpmux bundles do not starve MaxStartupsPerIp.
                            if let Err(e) = bridge.accept_after_magic(stream).await {
                                debug!(%peer_addr, error = %e, "QMUX accept_after_magic failed");
                                let _ = ddos_c.record_no_auth(peer_ip).await;
                            }
                            permit.release();
                        } else {
                            debug!(%peer_addr, ?magic, "unknown TCP prefix; penalizing noauth");
                            let _ = ddos_c.record_no_auth(peer_ip).await;
                            drop(permit);
                        }
                    });
                }
            }
        }
    })
}

/// Lock-free single-owner actor releasing pre-auth `StartupPermit`s as soon as SSHv2 connections
/// authenticate (and penalizing `noauth` if they disconnect without authenticating).
fn spawn_ssh2_permit_tracker(
    mut internal_rx: mpsc::Receiver<Ssh2ServerEvent>,
    mut reg_rx: mpsc::Receiver<(ConnectionId, StartupPermit)>,
    outer_tx: mpsc::Sender<Ssh2ServerEvent>,
    ddos: DdosHandle,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut permits: HashMap<ConnectionId, StartupPermit> = HashMap::new();
        let mut completed_early: HashSet<ConnectionId> = HashSet::new();
        let mut reg_closed = false;

        loop {
            tokio::select! {
                biased;
                maybe_reg = reg_rx.recv(), if !reg_closed => {
                    match maybe_reg {
                        Some((conn_id, permit)) => {
                            if completed_early.remove(&conn_id) {
                                permit.release();
                            } else {
                                permits.insert(conn_id, permit);
                            }
                        }
                        None => reg_closed = true,
                    }
                }
                maybe_ev = internal_rx.recv() => {
                    let Some(ev) = maybe_ev else { break; };
                    match &ev {
                        Ssh2ServerEvent::Authenticated { conn_id, .. } => {
                            if let Some(p) = permits.remove(conn_id) {
                                p.release();
                            } else if completed_early.len() < 4096 {
                                completed_early.insert(*conn_id);
                            }
                        }
                        Ssh2ServerEvent::Disconnected { conn_id, peer_addr, user } => {
                            let had_permit = permits.remove(conn_id).is_some();
                            if !had_permit && completed_early.len() < 4096 {
                                completed_early.insert(*conn_id);
                            }
                            if user.is_none()
                                && let Some(addr) = peer_addr
                            {
                                let _ = ddos.record_penalty(addr.ip(), PenaltyKind::NoAuth).await;
                            }
                        }
                        _ => {}
                    }
                    if outer_tx.send(ev).await.is_err() {
                        break;
                    }
                }
            }
        }
    })
}

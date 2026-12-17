//! Virtual UDP socket implementing [`quinn::AsyncUdpSocket`] over [`MuxPool`]
//! and server-side [`MuxServerBridge`] demultiplexing `"QMUX"` TCP bundles into
//! a local QUIC UDP listener.
//!
//! ## Lock-free `VirtualUdpSocket` design
//!
//! `quinn::AsyncUdpSocket::poll_recv(&self, ...)` takes `&self` and must register
//! a `Waker` cleanly across tasks. Rather than wrapping a receiver in a lock,
//! `VirtualUdpSocket` binds a private loopback UDP socket pair
//! `(local_bridge_a, local_bridge_b)`:
//! - Outbound (`try_send`): dispatches datagrams directly into `MuxPoolHandle`
//!   (lock-free bounded `mpsc::Sender::try_send`, dropping on congestion).
//! - Inbound (`poll_recv`): a lightweight Tokio pump task forwards `KIND_DATA`
//!   frames from `MuxPool`'s `mpsc::Receiver<Frame>` onto `local_bridge_b` ->
//!   `local_bridge_a`. `poll_recv(&self)` delegates directly to
//!   `tokio::net::UdpSocket` + `quinn_udp::UdpSocketState` on `local_bridge_a`
//!   with native OS readiness notifications, zero locks, zero `unsafe`, and full
//!   Linux/macOS/Windows portability.

use std::collections::HashMap;
use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use bytes::Bytes;
use oxssh_core::{OxError, Result};
use quinn::udp::{RecvMeta, Transmit, UdpSocketState};
use quinn::{AsyncUdpSocket, UdpPoller};
use tokio::io::Interest;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::{Instant, MissedTickBehavior};
use tracing::{debug, warn};

use crate::frame::{
    Frame, Hello, KIND_DATA, KIND_KEEPALIVE, KIND_SHUTDOWN, KIND_TELEMETRY, MAX_PAYLOAD,
    MuxTelemetry, SESSION_TOKEN_LEN, kind_of, read_hello, read_hello_after_magic,
};
use crate::pool::{BoxRead, BoxWrite, MuxPool, MuxPoolConfig, MuxPoolHandle, MuxStats};

/// Target loopback UDP socket buffer size (4 MiB) to absorb post-HOL TCP bursts.
pub const LOOPBACK_UDP_BUF_BYTES: usize = 4 * 1024 * 1024;

/// Bind a non-blocking loopback UDP socket requesting `SO_RCVBUF`/`SO_SNDBUF >= 4 MiB`
/// (best-effort so kernel `rmem_max`/`wmem_max` caps never fail socket creation).
fn bind_loopback_udp_std(addr: SocketAddr) -> io::Result<std::net::UdpSocket> {
    let sock = socket2::Socket::new(
        socket2::Domain::for_address(addr),
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )?;
    let _ = sock.set_recv_buffer_size(LOOPBACK_UDP_BUF_BYTES);
    let _ = sock.set_send_buffer_size(LOOPBACK_UDP_BUF_BYTES);
    sock.bind(&addr.into())?;
    sock.set_nonblocking(true)?;
    Ok(sock.into())
}

/// Default idle timeout before `MuxServerBridge` reaps an inactive client session.
pub const DEFAULT_SERVER_IDLE_TIMEOUT: Duration = Duration::from_secs(300);

/// Default timeout for reading the 24-byte `"QMUX"` handshake on accepted TCP links.
pub const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Default DoS ceiling on concurrent client sessions held by a single `MuxServerBridge`.
pub const DEFAULT_MAX_SESSIONS: usize = 1024;

/// Lock-free virtual UDP socket implementing [`quinn::AsyncUdpSocket`] over an
/// N-link [`MuxPool`].
pub struct VirtualUdpSocket {
    pool: MuxPoolHandle,
    io: UdpSocket,
    inner: UdpSocketState,
    local_addr: SocketAddr,
    bridge_peer_addr: SocketAddr,
    remote_peer: SocketAddr,
    port_idx: u8,
    allow_bulk: bool,
    pump_stop: watch::Sender<bool>,
}

impl fmt::Debug for VirtualUdpSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VirtualUdpSocket")
            .field("local_addr", &self.local_addr)
            .field("remote_peer", &self.remote_peer)
            .field("port_idx", &self.port_idx)
            .field("pool", &self.pool)
            .finish()
    }
}

impl VirtualUdpSocket {
    /// Create a new [`VirtualUdpSocket`] on `port_idx = 0` communicating with
    /// logical QUIC peer `remote_peer`.
    ///
    /// Pass the same `remote_peer` to `quinn::Endpoint::connect(remote_peer, server_name)`.
    pub async fn new(
        pool: MuxPoolHandle,
        inbound_rx: mpsc::Receiver<Frame>,
        remote_peer: SocketAddr,
    ) -> Result<Self> {
        Self::new_inner(pool, inbound_rx, remote_peer, 0, true).await
    }

    /// Create a new [`VirtualUdpSocket`] pinned to a specific mux `port_idx`.
    pub async fn new_with_port_idx(
        pool: MuxPoolHandle,
        inbound_rx: mpsc::Receiver<Frame>,
        remote_peer: SocketAddr,
        port_idx: u8,
    ) -> Result<Self> {
        Self::new_inner(pool, inbound_rx, remote_peer, port_idx, false).await
    }

    async fn new_inner(
        pool: MuxPoolHandle,
        inbound_rx: mpsc::Receiver<Frame>,
        remote_peer: SocketAddr,
        port_idx: u8,
        allow_bulk: bool,
    ) -> Result<Self> {
        let loopback_bind = if remote_peer.is_ipv6() {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0)
        } else {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
        };

        let std_a = bind_loopback_udp_std(loopback_bind)?;
        let inner = UdpSocketState::new((&std_a).into())?;
        let local_bridge_a = UdpSocket::from_std(std_a)?;
        let local_addr = local_bridge_a.local_addr()?;

        let std_b = bind_loopback_udp_std(loopback_bind)?;
        let local_bridge_b = UdpSocket::from_std(std_b)?;
        let bridge_peer_addr = local_bridge_b.local_addr()?;

        let (pump_stop, mut stop_rx) = watch::channel(false);
        let mut inbound_rx = crate::reorder::Reorder::new(inbound_rx);
        let sequence = pool.sequence();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    res = stop_rx.changed() => {
                        if res.is_err() || *stop_rx.borrow() {
                            break;
                        }
                    }
                    maybe_frame = inbound_rx.recv(&sequence, false) => {
                        let Some(frame) = maybe_frame else {
                            break;
                        };
                        if kind_of(frame.kind) != KIND_DATA || (frame.port_idx != port_idx && !(allow_bulk && frame.port_idx == 1)) {
                            continue;
                        }
                        if let Err(e) = local_bridge_b.send_to(&frame.payload, local_addr).await {
                            debug!(error = %e, "virtual udp loopback pump send_to failed");
                        }
                    }
                }
            }
        });

        Ok(Self {
            pool,
            io: local_bridge_a,
            inner,
            local_addr,
            bridge_peer_addr,
            remote_peer,
            port_idx,
            allow_bulk,
            pump_stop,
        })
    }

    /// Logical remote peer address stamped onto received datagrams for Quinn.
    #[inline]
    pub fn remote_peer(&self) -> SocketAddr {
        self.remote_peer
    }

    /// Access the underlying [`MuxPoolHandle`].
    #[inline]
    pub fn pool(&self) -> &MuxPoolHandle {
        &self.pool
    }

    /// Subscribe to live peer [`MuxTelemetry`] frames received on the underlying [`MuxPool`].
    #[inline]
    pub fn telemetry_rx(&self) -> watch::Receiver<MuxTelemetry> {
        self.pool.telemetry_rx()
    }

    /// Wrap this socket directly into a [`quinn::Endpoint`] using the Tokio runtime.
    pub fn into_quinn_endpoint(
        self: Arc<Self>,
        endpoint_config: quinn::EndpointConfig,
        server_config: Option<quinn::ServerConfig>,
    ) -> Result<quinn::Endpoint> {
        let runtime = Arc::new(quinn::TokioRuntime);
        quinn::Endpoint::new_with_abstract_socket(endpoint_config, server_config, self, runtime)
            .map_err(OxError::Io)
    }

    fn send_single_datagram(&self, payload: &[u8]) -> io::Result<()> {
        let frame = Frame::data(
            if self.allow_bulk { crate::bulk_dcid::queue_port(payload) } else { self.port_idx },
            Bytes::copy_from_slice(payload),
            self.remote_peer.is_ipv6(),
        );
        // Best-effort UDP semantics: if the underlying mux pool has already shut down
        // during teardown, drop the trailing datagram silently rather than returning an
        // I/O error that causes quinn's endpoint driver to log spurious ERROR lines to stderr.
        let _ = self.pool.try_send_frame(frame);
        Ok(())
    }
}

impl Drop for VirtualUdpSocket {
    fn drop(&mut self) {
        let _ = self.pump_stop.send(true);
    }
}

/// Lock-free [`quinn::UdpPoller`] for [`VirtualUdpSocket`].
///
/// Because [`VirtualUdpSocket::try_send`] uses non-blocking UDP drop semantics on
/// channel saturation or teardown (never returning `WouldBlock` or fatal socket errors),
/// the socket is always writable.
#[derive(Debug)]
struct PoolWritablePoller;

impl UdpPoller for PoolWritablePoller {
    fn poll_writable(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncUdpSocket for VirtualUdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(PoolWritablePoller)
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        let seg = transmit
            .segment_size
            .filter(|&s| s > 0 && s < transmit.contents.len());
        match seg {
            Some(seg_size) => {
                for chunk in transmit.contents.chunks(seg_size) {
                    self.send_single_datagram(chunk)?;
                }
            }
            None => {
                self.send_single_datagram(transmit.contents)?;
            }
        }
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        loop {
            ready!(self.io.poll_recv_ready(cx))?;
            match self.io.try_io(Interest::READABLE, || {
                self.inner.recv((&self.io).into(), bufs, meta)
            }) {
                Ok(count) => {
                    let mut valid = 0usize;
                    for i in 0..count {
                        // Reject any stray local packet not sent by our private loopback bridge.
                        if meta[i].addr != self.bridge_peer_addr {
                            continue;
                        }
                        if valid != i {
                            let len = meta[i].len;
                            let (left, right) = bufs.split_at_mut(i);
                            if len <= left[valid].len() && len <= right[0].len() {
                                left[valid][..len].copy_from_slice(&right[0][..len]);
                                meta[valid] = meta[i];
                            } else {
                                continue;
                            }
                        }
                        meta[valid].addr = self.remote_peer;
                        meta[valid].dst_ip = Some(self.local_addr.ip());
                        valid += 1;
                    }
                    if valid > 0 {
                        return Poll::Ready(Ok(valid));
                    }
                }
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local_addr)
    }

    fn max_transmit_segments(&self) -> usize {
        // Keep each QUIC Transmit as a single datagram for clean per-frame TCP muxing.
        1
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.gro_segments()
    }

    fn may_fragment(&self) -> bool {
        // Returning `true` disables loopback PMTUD inflation so Quinn remains near
        // the safe 1200-byte initial MTU that fits in single TCP segments.
        true
    }
}

/// Configuration for the server-side [`MuxServerBridge`].
#[derive(Debug, Clone)]
pub struct MuxServerConfig {
    /// Local UDP address of `oxsshd`'s QUIC endpoint listener.
    pub quic_udp_target: SocketAddr,
    /// Template configuration used when instantiating each client's `MuxPool`
    /// (`num_links` is set from the client's `Hello.total_slots`).
    pub pool_config: MuxPoolConfig,
    /// Idle duration after which an inactive client session is reaped.
    pub idle_timeout: Duration,
    /// Handshake timeout applied when reading `"QMUX"` `Hello` on accepted TCP connections.
    pub handshake_timeout: Duration,
    /// Hard DoS limit on concurrent active client sessions.
    pub max_sessions: usize,
}

impl MuxServerConfig {
    pub fn new(quic_udp_target: SocketAddr) -> Self {
        Self {
            quic_udp_target,
            pool_config: MuxPoolConfig {
                enable_keepalives: false,
                ..MuxPoolConfig::default()
            },
            idle_timeout: DEFAULT_SERVER_IDLE_TIMEOUT,
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
            max_sessions: DEFAULT_MAX_SESSIONS,
        }
    }
}

enum BridgeCmd {
    AttachLink {
        hello: Hello,
        reader: BoxRead,
        writer: BoxWrite,
        reply: oneshot::Sender<Result<()>>,
    },
    ActiveSessions(oneshot::Sender<usize>),
    SessionStats {
        token: [u8; SESSION_TOKEN_LEN],
        reply: oneshot::Sender<Option<MuxStats>>,
    },
    SessionUdpAddr {
        token: [u8; SESSION_TOKEN_LEN],
        reply: oneshot::Sender<Option<SocketAddr>>,
    },
    RemoveSession {
        token: [u8; SESSION_TOKEN_LEN],
        reply: oneshot::Sender<bool>,
    },
    Shutdown,
}

enum BridgeInternalEvent {
    ClientRequestedShutdown {
        token: [u8; SESSION_TOKEN_LEN],
        stopped: watch::Receiver<bool>,
    },
}

struct ServerClientSession {
    pool: MuxPoolHandle,
    total_slots: usize,
    udp_local_addr: SocketAddr,
    stop_tx: watch::Sender<bool>,
    last_rx_any: u64,
    last_activity: Instant,
}

impl ServerClientSession {
    async fn close(self) {
        let _ = self.stop_tx.send(true);
        let _ = self.pool.shutdown().await;
    }
}

/// Cloneable lock-free handle to a running server-side [`MuxServerBridge`] actor.
#[derive(Clone, Debug)]
pub struct MuxServerBridgeHandle {
    tx: mpsc::Sender<BridgeCmd>,
    handshake_timeout: Duration,
}

impl MuxServerBridgeHandle {
    /// Read a complete 24-byte `"QMUX"` [`Hello`] from `stream`, configure
    /// `TCP_NODELAY`, and attach the link to its `session_token`'s pool.
    pub async fn accept_stream(&self, mut stream: TcpStream) -> Result<()> {
        let hello = tokio::time::timeout(self.handshake_timeout, read_hello(&mut stream))
            .await
            .map_err(|_| OxError::Timeout("QMUX handshake timed out".into()))??;
        let _ = stream.set_nodelay(true);
        let (rd, wr) = stream.into_split();
        self.attach_link(hello, Box::new(rd), Box::new(wr)).await
    }

    /// Read the remaining 20-byte [`Hello`] body from `stream` after the leading
    /// 4-byte `"QMUX"` magic was already consumed by an upstream TCP demultiplexer.
    pub async fn accept_after_magic(&self, mut stream: TcpStream) -> Result<()> {
        let hello =
            tokio::time::timeout(self.handshake_timeout, read_hello_after_magic(&mut stream))
                .await
                .map_err(|_| OxError::Timeout("QMUX handshake body timed out".into()))??;
        let _ = stream.set_nodelay(true);
        let (rd, wr) = stream.into_split();
        self.attach_link(hello, Box::new(rd), Box::new(wr)).await
    }

    /// Attach an already-handshaked link pair to its `session_token`'s pool.
    pub async fn attach_link(
        &self,
        hello: Hello,
        reader: BoxRead,
        writer: BoxWrite,
    ) -> Result<()> {
        // Direct callers can construct Hello without going through the wire decoder.
        crate::frame::validate_slots(hello.slot_idx, hello.total_slots)?;
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(BridgeCmd::AttachLink {
                hello,
                reader,
                writer,
                reply,
            })
            .await
            .map_err(|_| OxError::ActorClosed("mux server bridge closed".into()))?;
        rx.await
            .map_err(|_| OxError::ActorClosed("mux server bridge dropped attach reply".into()))?
    }

    /// Spawn an accept loop on `listener` feeding every incoming `"QMUX"` connection
    /// into this bridge. Exits automatically when the bridge shuts down.
    pub fn serve_listener(&self, listener: TcpListener) -> JoinHandle<()> {
        let handle = self.clone();
        let handshakes = Arc::new(tokio::sync::Semaphore::new(handle.tx.max_capacity()));
        tokio::spawn(async move {
            loop {
                if handle.tx.is_closed() {
                    break;
                }
                tokio::select! {
                    biased;
                    _ = handle.tx.closed() => break,
                    res = listener.accept() => {
                        match res {
                            Ok((stream, peer)) => {
                                let Ok(permit) = handshakes.clone().try_acquire_owned() else {
                                    continue;
                                };
                                let h = handle.clone();
                                tokio::spawn(async move {
                                    let _permit = permit;
                                    if let Err(e) = h.accept_stream(stream).await {
                                        debug!(%peer, error = %e, "rejected QMUX link");
                                    }
                                });
                            }
                            Err(e) => {
                                warn!(error = %e, "QMUX TCP accept failed");
                                tokio::time::sleep(Duration::from_millis(50)).await;
                            }
                        }
                    }
                }
            }
        })
    }

    /// Return the current number of active client sessions.
    pub async fn active_sessions(&self) -> Result<usize> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(BridgeCmd::ActiveSessions(tx))
            .await
            .map_err(|_| OxError::ActorClosed("mux server bridge closed".into()))?;
        rx.await
            .map_err(|_| OxError::ActorClosed("mux server bridge dropped reply".into()))
    }

    /// Inspect live [`MuxStats`] for a given `session_token`, if present.
    pub async fn session_stats(&self, token: [u8; SESSION_TOKEN_LEN]) -> Result<Option<MuxStats>> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(BridgeCmd::SessionStats { token, reply })
            .await
            .map_err(|_| OxError::ActorClosed("mux server bridge closed".into()))?;
        rx.await
            .map_err(|_| OxError::ActorClosed("mux server bridge dropped reply".into()))
    }

    /// Inspect the dedicated ephemeral loopback UDP socket address allocated for `token`.
    pub async fn session_udp_addr(
        &self,
        token: [u8; SESSION_TOKEN_LEN],
    ) -> Result<Option<SocketAddr>> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(BridgeCmd::SessionUdpAddr { token, reply })
            .await
            .map_err(|_| OxError::ActorClosed("mux server bridge closed".into()))?;
        rx.await
            .map_err(|_| OxError::ActorClosed("mux server bridge dropped reply".into()))
    }

    /// Explicitly tear down and remove one client session by `session_token`.
    pub async fn remove_session(&self, token: [u8; SESSION_TOKEN_LEN]) -> Result<bool> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(BridgeCmd::RemoveSession { token, reply })
            .await
            .map_err(|_| OxError::ActorClosed("mux server bridge closed".into()))?;
        rx.await
            .map_err(|_| OxError::ActorClosed("mux server bridge dropped reply".into()))
    }

    /// Shut down the bridge actor and all active client sessions cleanly.
    pub async fn shutdown(&self) -> Result<()> {
        let _ = self.tx.send(BridgeCmd::Shutdown).await;
        Ok(())
    }
}

/// Server-side lock-free bridge accepting `"QMUX"` TCP link bundles, grouping
/// them by `session_token`, and forwarding datagrams bidirectionally to/from a
/// local QUIC UDP endpoint using a dedicated ephemeral loopback UDP socket per
/// client session.
pub struct MuxServerBridge;

impl MuxServerBridge {
    /// Spawn a [`MuxServerBridge`] actor task without binding a TCP listener
    /// (ideal when embedded inside `oxsshd`'s `"SSH-"` / `"QMUX"` TCP demultiplexer).
    pub fn spawn(config: MuxServerConfig) -> MuxServerBridgeHandle {
        let handshake_timeout = config.handshake_timeout;
        let (tx, rx) = mpsc::channel(256);
        let (ev_tx, ev_rx) = mpsc::channel(256);

        let actor = MuxServerBridgeActor {
            config,
            sessions: HashMap::new(),
            ev_tx,
        };
        tokio::spawn(actor.run(rx, ev_rx));

        MuxServerBridgeHandle {
            tx,
            handshake_timeout,
        }
    }

    /// Bind a standalone TCP listener on `bind_addr` and serve incoming `"QMUX"`
    /// link bundles directly.
    pub async fn listen(
        bind_addr: SocketAddr,
        config: MuxServerConfig,
    ) -> Result<(SocketAddr, MuxServerBridgeHandle, JoinHandle<()>)> {
        let listener = TcpListener::bind(bind_addr).await?;
        let local_addr = listener.local_addr()?;
        let handle = Self::spawn(config);
        let accept_task = handle.serve_listener(listener);
        Ok((local_addr, handle, accept_task))
    }
}

struct MuxServerBridgeActor {
    config: MuxServerConfig,
    sessions: HashMap<[u8; SESSION_TOKEN_LEN], ServerClientSession>,
    ev_tx: mpsc::Sender<BridgeInternalEvent>,
}

impl MuxServerBridgeActor {
    async fn run(
        mut self,
        mut cmd_rx: mpsc::Receiver<BridgeCmd>,
        mut ev_rx: mpsc::Receiver<BridgeInternalEvent>,
    ) {
        let sweep_period = (self.config.idle_timeout / 4)
            .clamp(Duration::from_millis(500), Duration::from_secs(30));
        let mut sweep_timer =
            tokio::time::interval_at(Instant::now() + sweep_period, sweep_period);
        sweep_timer.set_missed_tick_behavior(MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                maybe_cmd = cmd_rx.recv() => {
                    match maybe_cmd {
                        Some(BridgeCmd::Shutdown) | None => break,
                        Some(cmd) => self.handle_cmd(cmd).await,
                    }
                }

                Some(ev) = ev_rx.recv() => {
                    match ev {
                        BridgeInternalEvent::ClientRequestedShutdown { token, stopped } => {
                            // A token may have been reused after this session was removed.
                            if *stopped.borrow() {
                                continue;
                            }
                            if let Some(session) = self.sessions.remove(&token) {
                                debug!("client requested QMUX session shutdown");
                                session.close().await;
                            }
                        }
                    }
                }

                _ = sweep_timer.tick() => {
                    self.reap_idle_sessions().await;
                }
            }
        }

        for (_, session) in self.sessions.drain() {
            session.close().await;
        }
    }

    async fn handle_cmd(&mut self, cmd: BridgeCmd) {
        match cmd {
            BridgeCmd::AttachLink {
                hello,
                reader,
                writer,
                reply,
            } => {
                let res = self.attach_link(hello, reader, writer).await;
                let _ = reply.send(res);
            }
            BridgeCmd::ActiveSessions(reply) => {
                let _ = reply.send(self.sessions.len());
            }
            BridgeCmd::SessionStats { token, reply } => {
                let stats = match self.sessions.get(&token) {
                    Some(s) => s.pool.flush_stats().await.ok().or_else(|| Some(s.pool.stats())),
                    None => None,
                };
                let _ = reply.send(stats);
            }
            BridgeCmd::SessionUdpAddr { token, reply } => {
                let addr = self.sessions.get(&token).map(|s| s.udp_local_addr);
                let _ = reply.send(addr);
            }
            BridgeCmd::RemoveSession { token, reply } => {
                let removed = if let Some(session) = self.sessions.remove(&token) {
                    session.close().await;
                    true
                } else {
                    false
                };
                let _ = reply.send(removed);
            }
            BridgeCmd::Shutdown => {}
        }
    }

    async fn attach_link(
        &mut self,
        hello: Hello,
        reader: BoxRead,
        writer: BoxWrite,
    ) -> Result<()> {
        let token = hello.session_token;
        let total_slots = hello.total_slots as usize;
        let slot_idx = hello.slot_idx as usize;

        if let Some(session) = self.sessions.get_mut(&token) {
            if session.total_slots != total_slots {
                return Err(OxError::Protocol(format!(
                    "mismatched total_slots for existing QMUX session (got {total_slots}, expected {})",
                    session.total_slots
                )));
            }
            session.last_activity = Instant::now();
            let _down_rx = session.pool.install_link(slot_idx, reader, writer).await?;
            return Ok(());
        }

        if self.sessions.len() >= self.config.max_sessions {
            return Err(OxError::RateLimited(format!(
                "QMUX server bridge session limit ({}) reached",
                self.config.max_sessions
            )));
        }

        // Normalize target address for sending on loopback if the QUIC server bound unspecified.
        let target_send_addr = normalize_local_target(self.config.quic_udp_target);
        let loopback_bind = if target_send_addr.is_ipv6() {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0)
        } else {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
        };

        // Dedicated ephemeral loopback UDP socket for this client session so the
        // local QUIC endpoint sees each muxed client as a distinct UDP peer.
        let std_udp = bind_loopback_udp_std(loopback_bind)?;
        let udp_sock = Arc::new(UdpSocket::from_std(std_udp)?);
        let udp_local_addr = udp_sock.local_addr()?;

        let mut pool_cfg = self.config.pool_config.clone();
        pool_cfg.num_links = total_slots;
        let (pool, inbound_rx) = MuxPool::spawn(pool_cfg)?;
        let mut inbound_rx = crate::reorder::Reorder::new(inbound_rx);
        let sequence = pool.sequence();

        let (stop_tx, mut stop_rx_in) = watch::channel(false);
        let mut stop_rx_out = stop_tx.subscribe();

        // Task 1: Mux inbound frames -> local QUIC UDP listener.
        let udp_in = udp_sock.clone();
        let ev_tx = self.ev_tx.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    res = stop_rx_in.changed() => {
                        if res.is_err() || *stop_rx_in.borrow() {
                            break;
                        }
                    }
                    maybe_frame = inbound_rx.recv(&sequence, true) => {
                        let Some(frame) = maybe_frame else {
                            break;
                        };
                        match kind_of(frame.kind) {
                            KIND_DATA => {
                                if let Err(e) = udp_in.send_to(&frame.payload, target_send_addr).await {
                                    debug!(%target_send_addr, error = %e, "server bridge UDP send_to failed");
                                }
                            }
                            KIND_SHUTDOWN => {
                                let _ = ev_tx.send(BridgeInternalEvent::ClientRequestedShutdown {
                                    token,
                                    stopped: stop_rx_in,
                                }).await;
                                break;
                            }
                            KIND_KEEPALIVE | KIND_TELEMETRY => {}
                            _ => {}
                        }
                    }
                }
            }
        });

        // Task 2: Local QUIC UDP replies -> Mux pool outbound.
        let pool_out = pool.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; MAX_PAYLOAD];
            loop {
                tokio::select! {
                    biased;
                    res = stop_rx_out.changed() => {
                        if res.is_err() || *stop_rx_out.borrow() {
                            break;
                        }
                    }
                    recv_res = udp_sock.recv_from(&mut buf) => {
                        match recv_res {
                            Ok((n, from)) => {
                                if from != target_send_addr {
                                    continue;
                                }
                                let frame = Frame::data(
                                    crate::bulk_dcid::queue_port(&buf[..n]),
                                    Bytes::copy_from_slice(&buf[..n]),
                                    from.is_ipv6(),
                                );
                                if pool_out.try_send_frame(frame).is_err() {
                                    break;
                                }
                            }
                            Err(e) => {
                                debug!(error = %e, "server bridge UDP recv_from failed");
                                break;
                            }
                        }
                    }
                }
            }
        });

        let _down_rx = pool.install_link(slot_idx, reader, writer).await?;

        self.sessions.insert(
            token,
            ServerClientSession {
                pool,
                total_slots,
                udp_local_addr,
                stop_tx,
                last_rx_any: 0,
                last_activity: Instant::now(),
            },
        );
        Ok(())
    }

    async fn reap_idle_sessions(&mut self) {
        if self.config.idle_timeout.is_zero() {
            return;
        }
        let now = Instant::now();
        let mut expired = Vec::new();
        for (&token, session) in &mut self.sessions {
            let rx_any = session.pool.stats().rx_any;
            if rx_any != session.last_rx_any {
                session.last_rx_any = rx_any;
                session.last_activity = now;
            } else if now.duration_since(session.last_activity) >= self.config.idle_timeout {
                expired.push(token);
            }
        }
        for token in expired {
            if let Some(session) = self.sessions.remove(&token) {
                debug!("reaping idle QMUX client session");
                session.close().await;
            }
        }
    }
}

pub(crate) fn normalize_local_target(addr: SocketAddr) -> SocketAddr {
    if addr.ip().is_unspecified() {
        if addr.is_ipv6() {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), addr.port())
        } else {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), addr.port())
        }
    } else {
        addr
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::random_session_token;
    use crate::pool::{TcpLinkConnector, spawn_link_supervisors};
    use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};

    fn build_quinn_configs() -> (quinn::ServerConfig, quinn::ClientConfig) {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert_der = CertificateDer::from(cert.cert);
        let key_der = PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());

        let server_cfg =
            quinn::ServerConfig::with_single_cert(vec![cert_der.clone()], key_der.into()).unwrap();

        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert_der).unwrap();
        let client_cfg = quinn::ClientConfig::with_root_certificates(Arc::new(roots)).unwrap();

        (server_cfg, client_cfg)
    }

    #[tokio::test]
    async fn direct_attachment_validates_slots_before_allocating_a_session() {
        let bridge =
            MuxServerBridge::spawn(MuxServerConfig::new("127.0.0.1:1234".parse().unwrap()));
        let hello = Hello {
            session_token: random_session_token(),
            slot_idx: 1,
            total_slots: 1,
        };
        let result = bridge
            .attach_link(
                hello,
                Box::new(tokio::io::empty()),
                Box::new(tokio::io::sink()),
            )
            .await;
        assert!(result.is_err());
        assert_eq!(bridge.active_sessions().await.unwrap(), 0);
        bridge.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn end_to_end_quinn_quic_handshake_and_bi_stream_over_20_tcp_links() {
        const LINKS: usize = 20;
        let (server_cfg, client_cfg) = build_quinn_configs();

        // 1. Real Quinn server endpoint bound on loopback UDP.
        let server_endpoint =
            quinn::Endpoint::server(server_cfg, "127.0.0.1:0".parse().unwrap()).unwrap();
        let quic_udp_addr = server_endpoint.local_addr().unwrap();

        // Echo server task accepting one QUIC connection + bidirectional stream.
        let srv_ep_task = server_endpoint.clone();
        let server_task = tokio::spawn(async move {
            let incoming = srv_ep_task.accept().await.expect("incoming QUIC conn");
            let conn = incoming.await.expect("server QUIC handshake");
            let (mut send, mut recv) = conn.accept_bi().await.expect("accept bi stream");
            let data = recv.read_to_end(1024 * 1024).await.expect("read bi data");
            send.write_all(&data).await.expect("write bi echo");
            send.finish().expect("finish bi echo");
            // Keep connection alive briefly until client closes cleanly.
            let _ = conn.closed().await;
            data.len()
        });

        // 2. Server-side MuxServerBridge listening on TCP -> local Quinn UDP endpoint.
        let (bridge_tcp_addr, bridge_handle, bridge_accept_task) = MuxServerBridge::listen(
            "127.0.0.1:0".parse().unwrap(),
            MuxServerConfig::new(quic_udp_addr),
        )
        .await
        .unwrap();

        // 3. Client-side 20-link MuxPool + supervisors dialing the MuxServerBridge.
        let token = random_session_token();
        let (client_pool, client_inbound_rx) = MuxPool::spawn(MuxPoolConfig {
            num_links: LINKS,
            ..Default::default()
        })
        .unwrap();
        let connector = Arc::new(TcpLinkConnector::new(bridge_tcp_addr, token, LINKS as u16));
        let supervisors = spawn_link_supervisors(client_pool.clone(), connector, LINKS);

        assert_eq!(
            client_pool.wait_for_links(LINKS, Duration::from_secs(5)).await,
            LINKS
        );

        // 4. Wrap MuxPool in lock-free VirtualUdpSocket -> real Quinn Client Endpoint!
        // Use a synthetic logical peer address (doesn't even need to match quic_udp_addr!).
        let logical_remote: SocketAddr = "127.0.0.1:4433".parse().unwrap();
        let virtual_sock = Arc::new(
            VirtualUdpSocket::new(client_pool.clone(), client_inbound_rx, logical_remote)
                .await
                .unwrap(),
        );
        let mut client_endpoint = virtual_sock
            .into_quinn_endpoint(quinn::EndpointConfig::default(), None)
            .unwrap();
        client_endpoint.set_default_client_config(client_cfg);

        // 5. Full QUIC TLS 1.3 handshake + 256 KiB bidirectional stream roundtrip!
        let conn = tokio::time::timeout(
            Duration::from_secs(10),
            client_endpoint.connect(logical_remote, "localhost").unwrap(),
        )
        .await
        .expect("QUIC handshake timed out")
        .expect("QUIC handshake failed");

        let payload: Vec<u8> = (0..(256 * 1024))
            .map(|i| ((i * 31 + 17) & 0xff) as u8)
            .collect();

        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        let write_payload = payload.clone();
        let write_task = tokio::spawn(async move {
            send.write_all(&write_payload).await.unwrap();
            send.finish().unwrap();
        });

        let echoed = tokio::time::timeout(Duration::from_secs(10), recv.read_to_end(1024 * 1024))
            .await
            .expect("QUIC bi read timed out")
            .expect("QUIC bi read failed");
        write_task.await.unwrap();

        assert_eq!(echoed.len(), payload.len());
        assert_eq!(echoed, payload);

        // Verify bridge tracked the session and saw real bidirectional traffic.
        assert_eq!(bridge_handle.active_sessions().await.unwrap(), 1);
        let srv_stats = bridge_handle
            .session_stats(token)
            .await
            .unwrap()
            .expect("session stats present");
        assert_eq!(srv_stats.up_count, LINKS);
        assert!(srv_stats.sent > 0 && srv_stats.recv > 0);

        conn.close(0u32.into(), b"done");
        let server_echoed_len = tokio::time::timeout(Duration::from_secs(5), server_task)
            .await
            .expect("server task timed out")
            .unwrap();
        assert_eq!(server_echoed_len, payload.len());

        // Teardown cleanly.
        client_endpoint.close(0u32.into(), b"shutdown");
        server_endpoint.close(0u32.into(), b"shutdown");
        supervisors.shutdown().await;
        client_pool.shutdown().await.unwrap();
        bridge_handle.shutdown().await.unwrap();
        let _ = bridge_accept_task.await;
    }

    #[tokio::test]
    async fn server_bridge_isolates_multiple_clients_on_distinct_udp_peers() {
        let (server_cfg, client_cfg) = build_quinn_configs();
        let server_endpoint =
            quinn::Endpoint::server(server_cfg, "127.0.0.1:0".parse().unwrap()).unwrap();
        let quic_udp_addr = server_endpoint.local_addr().unwrap();

        let srv_ep = server_endpoint.clone();
        let server_task = tokio::spawn(async move {
            let mut peer_addrs = Vec::new();
            for _ in 0..2 {
                let incoming = srv_ep.accept().await.unwrap();
                let conn = incoming.await.unwrap();
                peer_addrs.push(conn.remote_address());
                let (mut s, mut r) = conn.accept_bi().await.unwrap();
                let msg = r.read_to_end(1024).await.unwrap();
                s.write_all(&msg).await.unwrap();
                s.finish().unwrap();
                let _ = conn.closed().await;
            }
            peer_addrs
        });

        let (bridge_tcp_addr, bridge_handle, bridge_accept_task) = MuxServerBridge::listen(
            "127.0.0.1:0".parse().unwrap(),
            MuxServerConfig::new(quic_udp_addr),
        )
        .await
        .unwrap();

        let mut cleanups = Vec::new();
        let mut tokens = Vec::new();

        for client_id in 0..2u8 {
            let token = random_session_token();
            tokens.push(token);
            let (pool, inbound_rx) = MuxPool::spawn(MuxPoolConfig {
                num_links: 4,
                enable_keepalives: false,
                ..Default::default()
            })
            .unwrap();
            let connector = Arc::new(TcpLinkConnector::new(bridge_tcp_addr, token, 4));
            let sup = spawn_link_supervisors(pool.clone(), connector, 4);
            assert_eq!(pool.wait_for_links(4, Duration::from_secs(5)).await, 4);

            let logical_remote: SocketAddr = "127.0.0.1:4434".parse().unwrap();
            let vsock = Arc::new(
                VirtualUdpSocket::new(pool.clone(), inbound_rx, logical_remote)
                    .await
                    .unwrap(),
            );
            let mut ep = vsock
                .into_quinn_endpoint(quinn::EndpointConfig::default(), None)
                .unwrap();
            ep.set_default_client_config(client_cfg.clone());

            let conn = ep.connect(logical_remote, "localhost").unwrap().await.unwrap();
            let (mut s, mut r) = conn.open_bi().await.unwrap();
            let msg = format!("hello-from-client-{client_id}");
            s.write_all(msg.as_bytes()).await.unwrap();
            s.finish().unwrap();
            let echoed = r.read_to_end(1024).await.unwrap();
            assert_eq!(echoed, msg.as_bytes());
            conn.close(0u32.into(), b"ok");
            cleanups.push((ep, sup, pool));
        }

        let peer_addrs = tokio::time::timeout(Duration::from_secs(5), server_task)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(peer_addrs.len(), 2);
        assert_ne!(
            peer_addrs[0], peer_addrs[1],
            "each muxed client session must appear as a distinct UDP peer to oxsshd"
        );

        let udp0 = bridge_handle.session_udp_addr(tokens[0]).await.unwrap().unwrap();
        let udp1 = bridge_handle.session_udp_addr(tokens[1]).await.unwrap().unwrap();
        assert_ne!(udp0, udp1);

        for (ep, sup, pool) in cleanups {
            ep.close(0u32.into(), b"done");
            sup.shutdown().await;
            pool.shutdown().await.unwrap();
        }
        server_endpoint.close(0u32.into(), b"done");
        bridge_handle.shutdown().await.unwrap();
        let _ = bridge_accept_task.await;
    }

    #[tokio::test]
    async fn accept_after_magic_and_client_shutdown_frame_work() {
        use crate::frame::{MAGIC, write_hello};
        use tokio::io::AsyncReadExt;

        let dummy_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target_addr = dummy_udp.local_addr().unwrap();

        let bridge = MuxServerBridge::spawn(MuxServerConfig::new(target_addr));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_addr = listener.local_addr().unwrap();
        let token = random_session_token();

        // Simulate oxsshd reading the 4-byte magic prefix before handing off to accept_after_magic.
        let bridge_accept = bridge.clone();
        let accept_task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut magic = [0u8; 4];
            stream.read_exact(&mut magic).await.unwrap();
            assert_eq!(&magic, MAGIC);
            bridge_accept.accept_after_magic(stream).await.unwrap();
        });

        let (client_pool, _rx) = MuxPool::spawn(MuxPoolConfig {
            num_links: 1,
            enable_keepalives: false,
            ..Default::default()
        })
        .unwrap();

        let mut stream = TcpStream::connect(tcp_addr).await.unwrap();
        write_hello(&mut stream, &Hello::new(token, 0, 1).unwrap())
            .await
            .unwrap();
        let _down = client_pool.install_tcp_link(0, stream).await.unwrap();
        accept_task.await.unwrap();

        assert_eq!(bridge.active_sessions().await.unwrap(), 1);

        // Send one UDP payload through the demuxed link and confirm arrival on dummy_udp.
        client_pool
            .send_frame(Frame::data(0, Bytes::from_static(b"demux-ok"), false))
            .await
            .unwrap();
        let mut buf = [0u8; 64];
        let (n, _) = tokio::time::timeout(Duration::from_secs(3), dummy_udp.recv_from(&mut buf))
            .await
            .expect("UDP delivery timed out")
            .unwrap();
        assert_eq!(&buf[..n], b"demux-ok");

        // Broadcast KIND_SHUTDOWN and confirm the server bridge reaps the session cleanly.
        assert_eq!(client_pool.broadcast(Frame::shutdown()).await.unwrap(), 1);
        tokio::time::timeout(Duration::from_secs(3), async {
            while bridge.active_sessions().await.unwrap() != 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("server bridge should reap session on KIND_SHUTDOWN");

        client_pool.shutdown().await.unwrap();
        bridge.shutdown().await.unwrap();
    }
}

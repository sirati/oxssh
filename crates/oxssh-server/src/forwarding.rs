//! Unified lock-free forwarding engine enforcing `EffectiveServerConfig` +
//! `AuthorizedPermissions` across QUIC (`oxssh/1`), SSHv2 (`SSH-2.0`), and SSH3 (`h3`).
//!
//! Supported forwarding mechanisms:
//! - Direct TCP & stdio forwarding (`-L`, `-D`, `-W`, QUIC->SSH2 ProxyJump)
//! - Reverse TCP listening & cancellation (`-R` TCP, honoring `GatewayPorts`)
//! - Direct UDP & QUIC->QUIC ProxyJump UDP relay (`-L udp:...`, `-J`)
//! - Reverse UDP listening & cancellation (`-R udp:...`)
//! - Local & remote Unix domain socket forwarding (`StreamLocalOpen`, `StreamLocalListen`
//!   with `StreamLocalBindMask` + `StreamLocalBindUnlink`, `StreamLocalCancel`)
//! - SSH agent forwarding (`AgentForwardListener` with `SO_PEERCRED` -> `AgentChannelOpen`)
//! - X11 forwarding (binds remote `DISPLAY` listener, runs `xauth add`, proxies -> `X11ChannelOpen`)
//! - TUN/TAP Layer 3/2 packet forwarding (`open_tunnel` + `TunnelPacket` bidirectional pump)
//!
//! Zero locks (`Mutex`/`RwLock`), zero `unsafe` code.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;

use oxssh_config::{EffectiveServerConfig, PermitTunnel, ServerGatewayPorts};
use oxssh_core::{OxError, Result, TunnelMode};
use oxssh_crypto::AuthorizedPermissions;
use oxssh_platform::{
    AgentForwardGuard, AgentForwardListener, X11_TCP_BASE_PORT, open_tunnel, xauth_add,
    xauth_remove,
};
use oxssh_proto::{OxMessage, read_message, write_message};
use oxssh_ssh2::{ChannelOpenAcceptor, ChannelOpenFailure, TcpipForwardReply};
use oxssh_ssh3::{AuthenticatedConversation, Ssh3TcpStream, Ssh3UdpChannel};
use oxssh_transport::{
    OxChannelResponder, OxControlReply, OxServerConnectionHandle, OxUdpChannelResponder,
    serve_direct_tcp_relay, serve_udp_relay,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, watch};
use tracing::{debug, warn};

/// Policy checker combining server [`EffectiveServerConfig`] and per-key/cert
/// [`AuthorizedPermissions`].
#[derive(Debug, Clone, Copy)]
pub struct ForwardingPolicy<'a> {
    pub eff: &'a EffectiveServerConfig,
    pub perms: &'a AuthorizedPermissions,
}

impl<'a> ForwardingPolicy<'a> {
    pub fn new(eff: &'a EffectiveServerConfig, perms: &'a AuthorizedPermissions) -> Self {
        Self { eff, perms }
    }

    pub fn check_local_tcp(&self, host: &str, port: u16) -> Result<()> {
        if self.eff.disable_forwarding || !self.eff.allow_tcp_forwarding.allows_local() {
            return Err(OxError::PermissionDenied(
                "local TCP forwarding is disabled by server policy".into(),
            ));
        }
        if !self.eff.is_open_permitted(host, port) {
            return Err(OxError::PermissionDenied(format!(
                "TCP forwarding to {host}:{port} denied by PermitOpen"
            )));
        }
        if !self.perms.is_open_permitted(host, port) {
            return Err(OxError::PermissionDenied(format!(
                "TCP forwarding to {host}:{port} denied by authorized_keys permissions"
            )));
        }
        Ok(())
    }

    pub fn check_remote_tcp(&self, bind_host: &str, bind_port: u16) -> Result<()> {
        if self.eff.disable_forwarding || !self.eff.allow_tcp_forwarding.allows_remote() {
            return Err(OxError::PermissionDenied(
                "remote TCP forwarding is disabled by server policy".into(),
            ));
        }
        let host_opt = if bind_host.is_empty() || bind_host == "*" {
            None
        } else {
            Some(bind_host)
        };
        if !self.eff.is_listen_permitted(host_opt, bind_port) {
            return Err(OxError::PermissionDenied(format!(
                "remote TCP listen on {bind_host}:{bind_port} denied by PermitListen"
            )));
        }
        if !self.perms.is_listen_permitted(host_opt.unwrap_or("*"), bind_port) {
            return Err(OxError::PermissionDenied(format!(
                "remote TCP listen on {bind_host}:{bind_port} denied by authorized_keys permissions"
            )));
        }
        Ok(())
    }

    pub fn check_local_udp(&self, host: &str, port: u16) -> Result<()> {
        if self.eff.disable_forwarding || !self.eff.allow_udp_forwarding.allows_local() {
            return Err(OxError::PermissionDenied(
                "local UDP forwarding is disabled by server policy".into(),
            ));
        }
        if !self.eff.is_open_permitted(host, port) {
            return Err(OxError::PermissionDenied(format!(
                "UDP forwarding to {host}:{port} denied by PermitOpen"
            )));
        }
        if !self.perms.is_open_permitted(host, port) {
            return Err(OxError::PermissionDenied(format!(
                "UDP forwarding to {host}:{port} denied by authorized_keys permissions"
            )));
        }
        Ok(())
    }

    pub fn check_remote_udp(&self, bind_host: &str, bind_port: u16) -> Result<()> {
        if self.eff.disable_forwarding || !self.eff.allow_udp_forwarding.allows_remote() {
            return Err(OxError::PermissionDenied(
                "remote UDP forwarding is disabled by server policy".into(),
            ));
        }
        let host_opt = if bind_host.is_empty() || bind_host == "*" {
            None
        } else {
            Some(bind_host)
        };
        if !self.eff.is_listen_permitted(host_opt, bind_port) {
            return Err(OxError::PermissionDenied(format!(
                "remote UDP listen on {bind_host}:{bind_port} denied by PermitListen"
            )));
        }
        if !self.perms.is_listen_permitted(host_opt.unwrap_or("*"), bind_port) {
            return Err(OxError::PermissionDenied(format!(
                "remote UDP listen on {bind_host}:{bind_port} denied by authorized_keys permissions"
            )));
        }
        Ok(())
    }

    pub fn check_local_streamlocal(&self) -> Result<()> {
        if self.eff.disable_forwarding
            || !self.eff.allow_stream_local_forwarding.allows_local()
            || !self.perms.allow_port_forwarding
        {
            return Err(OxError::PermissionDenied(
                "local streamlocal forwarding is disabled by policy".into(),
            ));
        }
        Ok(())
    }

    pub fn check_remote_streamlocal(&self) -> Result<()> {
        if self.eff.disable_forwarding
            || !self.eff.allow_stream_local_forwarding.allows_remote()
            || !self.perms.allow_port_forwarding
        {
            return Err(OxError::PermissionDenied(
                "remote streamlocal forwarding is disabled by policy".into(),
            ));
        }
        Ok(())
    }

    pub fn check_agent_forwarding(&self) -> Result<()> {
        if self.eff.disable_forwarding
            || !self.eff.allow_agent_forwarding
            || !self.perms.allow_agent_forwarding
        {
            return Err(OxError::PermissionDenied(
                "SSH agent forwarding is disabled by policy".into(),
            ));
        }
        Ok(())
    }

    pub fn check_x11_forwarding(&self) -> Result<()> {
        if self.eff.disable_forwarding
            || !self.eff.x11_forwarding
            || !self.perms.allow_x11_forwarding
        {
            return Err(OxError::PermissionDenied(
                "X11 forwarding is disabled by policy".into(),
            ));
        }
        Ok(())
    }

    pub fn check_tunnel(&self, mode: TunnelMode) -> Result<()> {
        if self.eff.disable_forwarding || !self.perms.allow_port_forwarding {
            return Err(OxError::PermissionDenied(
                "tunnel forwarding disabled by server or key policy".into(),
            ));
        }
        let allowed = matches!(
            (self.eff.permit_tunnel, mode),
            (PermitTunnel::Yes, _)
                | (PermitTunnel::PointToPoint, TunnelMode::PointToPoint)
                | (PermitTunnel::Ethernet, TunnelMode::Ethernet)
        );
        if !allowed {
            return Err(OxError::PermissionDenied(format!(
                "PermitTunnel={} denies {mode:?} tunnel",
                self.eff.permit_tunnel
            )));
        }
        Ok(())
    }

    /// Resolve effective local bind IP/host according to `GatewayPorts`.
    pub fn resolve_bind_host(&self, requested_host: &str) -> String {
        let trimmed = requested_host.trim();
        let wants_v6 = trimmed == "::" || trimmed == "::1" || trimmed.contains(':');
        match self.eff.gateway_ports {
            ServerGatewayPorts::No => {
                if wants_v6 {
                    "::1".to_owned()
                } else {
                    "127.0.0.1".to_owned()
                }
            }
            ServerGatewayPorts::Yes => {
                if wants_v6 {
                    "::".to_owned()
                } else {
                    "0.0.0.0".to_owned()
                }
            }
            ServerGatewayPorts::ClientSpecified => {
                if trimmed.is_empty() || trimmed == "*" {
                    "0.0.0.0".to_owned()
                } else {
                    trimmed.to_owned()
                }
            }
        }
    }
}

/// Drop guard stopping a remote Unix domain socket listener and unlinking its socket file.
pub struct StreamLocalListenerGuard {
    stop_tx: watch::Sender<bool>,
    #[cfg(unix)]
    socket_path: PathBuf,
    #[cfg(unix)]
    identity: (u64, u64),
}

#[cfg(unix)]
fn socket_identity(path: &std::path::Path) -> Option<(u64, u64)> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let meta = std::fs::symlink_metadata(path).ok()?;
    meta.file_type().is_socket().then(|| (meta.dev(), meta.ino()))
}

impl Drop for StreamLocalListenerGuard {
    fn drop(&mut self) {
        let _ = self.stop_tx.send(true);
        #[cfg(unix)]
        if socket_identity(&self.socket_path) == Some(self.identity) {
            let _ = std::fs::remove_file(&self.socket_path);
        }
    }
}

/// Drop guard stopping an X11 forwarding listener and cleaning up `xauth` best-effort.
pub struct X11ForwardGuard {
    pub display: String,
    pub bound_port: u16,
    stop_tx: watch::Sender<bool>,
}

impl Drop for X11ForwardGuard {
    fn drop(&mut self) {
        let _ = self.stop_tx.send(true);
        let disp = self.display.clone();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let _ = xauth_remove(None, &disp).await;
            });
        }
    }
}

/// Single-owner per-connection active forwarding registry (zero locks!).
///
/// Dropping `ConnectionForwardState` cleanly cancels every reverse TCP, reverse UDP,
/// streamlocal, agent, and X11 listener owned by the connection.
#[derive(Default)]
pub struct ConnectionForwardState {
    pub reverse_tcp: HashMap<(String, u16), watch::Sender<bool>>,
    pub reverse_udp: HashMap<u32, watch::Sender<bool>>,
    pub streamlocal: HashMap<String, StreamLocalListenerGuard>,
    pub agent: Option<AgentForwardGuard>,
    pub x11: Option<X11ForwardGuard>,
}

impl ConnectionForwardState {
    pub fn agent_socket_path(&self) -> Option<&std::path::Path> {
        self.agent.as_ref().map(AgentForwardGuard::socket_path)
    }

    pub fn x11_display(&self) -> Option<&str> {
        self.x11.as_ref().map(|x| x.display.as_str())
    }

    pub fn cancel_all(&mut self) {
        for (_, tx) in self.reverse_tcp.drain() {
            let _ = tx.send(true);
        }
        for (_, tx) in self.reverse_udp.drain() {
            let _ = tx.send(true);
        }
        self.streamlocal.clear();
        self.agent = None;
        self.x11 = None;
    }
}

impl Drop for ConnectionForwardState {
    fn drop(&mut self) {
        self.cancel_all();
    }
}

pub fn normalize_bind_key(host: &str) -> String {
    let trimmed = host.trim();
    if trimmed.is_empty() || trimmed == "*" || trimmed == "localhost" {
        "localhost".to_owned()
    } else {
        trimmed.to_ascii_lowercase()
    }
}

// ============================================================================
// Native `oxssh/1` QUIC Forwarding Handlers
// ============================================================================

/// Handle `OxServerEvent::DirectTcpOpen` and `OxServerEvent::StdioForwardOpen`.
pub fn spawn_ox_direct_tcp(
    policy: ForwardingPolicy<'_>,
    target_host: String,
    target_port: u16,
    recv: quinn::RecvStream,
    responder: OxChannelResponder,
) {
    if let Err(err) = policy.check_local_tcp(&target_host, target_port) {
        let msg = err.to_string();
        tokio::spawn(async move {
            responder.reject(msg).await;
        });
        return;
    }
    tokio::spawn(async move {
        if let Err(err) = serve_direct_tcp_relay(&target_host, target_port, recv, responder).await {
            debug!(%target_host, target_port, error = %err, "direct TCP relay ended");
        }
    });
}

/// Handle `OxServerEvent::ReverseTcpListen` (`-R` TCP).
pub async fn handle_ox_reverse_tcp_listen(
    policy: ForwardingPolicy<'_>,
    state: &mut ConnectionForwardState,
    conn: OxServerConnectionHandle,
    bind_host: String,
    bind_port: u16,
) -> OxControlReply {
    if let Err(err) = policy.check_remote_tcp(&bind_host, bind_port) {
        return OxControlReply::reject(err.to_string());
    }

    let resolved_host = policy.resolve_bind_host(&bind_host);
    let listener = match TcpListener::bind((resolved_host.as_str(), bind_port)).await {
        Ok(l) => l,
        Err(err) => {
            return OxControlReply::reject(format!(
                "failed to bind reverse TCP {resolved_host}:{bind_port}: {err}"
            ));
        }
    };
    let actual_port = listener
        .local_addr()
        .map(|a| a.port())
        .unwrap_or(bind_port);

    let key = (normalize_bind_key(&bind_host), actual_port);
    let (stop_tx, mut stop_rx) = watch::channel(false);
    if let Some(old) = state.reverse_tcp.insert(key, stop_tx) {
        let _ = old.send(true);
    }

    let advertised_host = bind_host;
    tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                changed = stop_rx.changed() => {
                    if changed.is_err() || *stop_rx.borrow() {
                        break;
                    }
                }
                accepted = listener.accept() => {
                    let (mut tcp, peer) = match accepted {
                        Ok(pair) => pair,
                        Err(err) => {
                            debug!(error = %err, "reverse TCP accept failed");
                            break;
                        }
                    };
                    let _ = tcp.set_nodelay(true);
                    let conn_c = conn.clone();
                    let host_c = advertised_host.clone();
                    tokio::spawn(async move {
                        match conn_c
                            .open_reverse_tcp_channel(
                                &host_c,
                                actual_port,
                                &peer.ip().to_string(),
                                peer.port(),
                            )
                            .await
                        {
                            Ok(mut ch) => {
                                let _ = tokio::io::copy_bidirectional(&mut tcp, &mut ch).await;
                            }
                            Err(err) => {
                                debug!(error = %err, "failed opening reverse TCP channel to client");
                            }
                        }
                    });
                }
            }
        }
    });

    OxControlReply::ok(Some(actual_port), "listening")
}

/// Handle `OxServerEvent::ReverseTcpCancel`.
pub fn handle_ox_reverse_tcp_cancel(
    state: &mut ConnectionForwardState,
    bind_host: &str,
    bind_port: u16,
) -> OxControlReply {
    let key = (normalize_bind_key(bind_host), bind_port);
    if let Some(tx) = state.reverse_tcp.remove(&key) {
        let _ = tx.send(true);
        OxControlReply::ok(None, "cancelled")
    } else {
        OxControlReply::reject("no matching reverse TCP listener")
    }
}

/// Handle `OxServerEvent::DirectUdpOpen` and `OxServerEvent::ProxyJumpUdpOpen`.
pub fn spawn_ox_direct_udp(
    policy: ForwardingPolicy<'_>,
    target_host: String,
    target_port: u16,
    responder: OxUdpChannelResponder,
) {
    if let Err(err) = policy.check_local_udp(&target_host, target_port) {
        let msg = err.to_string();
        tokio::spawn(async move {
            responder.reject(msg).await;
        });
        return;
    }
    tokio::spawn(async move {
        if let Err(err) = serve_udp_relay(&target_host, target_port, responder).await {
            debug!(%target_host, target_port, error = %err, "UDP relay ended");
        }
    });
}

/// Handle `OxServerEvent::ReverseUdpListen` (`-R udp:...`).
pub async fn handle_ox_reverse_udp_listen(
    policy: ForwardingPolicy<'_>,
    state: &mut ConnectionForwardState,
    channel_id: u32,
    bind_host: String,
    bind_port: u16,
    responder: OxUdpChannelResponder,
) {
    if let Err(err) = policy.check_remote_udp(&bind_host, bind_port) {
        responder.reject(err.to_string()).await;
        return;
    }

    let resolved_host = policy.resolve_bind_host(&bind_host);
    let sock = match UdpSocket::bind((resolved_host.as_str(), bind_port)).await {
        Ok(s) => s,
        Err(err) => {
            responder
                .reject(format!(
                    "failed to bind reverse UDP {resolved_host}:{bind_port}: {err}"
                ))
                .await;
            return;
        }
    };
    let actual_port = sock.local_addr().map(|a| a.port()).unwrap_or(bind_port);

    let udp_ch = match responder.accept(Some(actual_port), "listening").await {
        Ok(ch) => ch,
        Err(err) => {
            debug!(error = %err, "failed accepting reverse UDP channel");
            return;
        }
    };

    let (stop_tx, mut stop_rx) = watch::channel(false);
    if let Some(old) = state.reverse_udp.insert(channel_id, stop_tx) {
        let _ = old.send(true);
    }

    tokio::spawn(async move {
        let (udp_sender, mut udp_receiver) = udp_ch.split();
        let mut buf = vec![0u8; 65_535];
        let mut last_peer: Option<SocketAddr> = None;

        loop {
            tokio::select! {
                biased;
                changed = stop_rx.changed() => {
                    if changed.is_err() || *stop_rx.borrow() {
                        break;
                    }
                }
                recv_res = sock.recv_from(&mut buf) => {
                    match recv_res {
                        Ok((n, peer)) => {
                            last_peer = Some(peer);
                            if udp_sender.send(peer.to_string(), buf[..n].to_vec()).await.is_err() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                maybe_dgram = udp_receiver.recv() => {
                    let Some((peer_str, payload)) = maybe_dgram else {
                        break;
                    };
                    let target = peer_str
                        .parse::<SocketAddr>()
                        .ok()
                        .or(last_peer);
                    if let Some(addr) = target {
                        let _ = sock.send_to(&payload, addr).await;
                    }
                }
            }
        }
        udp_receiver.close();
    });
}

/// Handle `OxServerEvent::ReverseUdpCancel`.
pub fn handle_ox_reverse_udp_cancel(
    state: &mut ConnectionForwardState,
    channel_id: u32,
) -> OxControlReply {
    if let Some(tx) = state.reverse_udp.remove(&channel_id) {
        let _ = tx.send(true);
        OxControlReply::ok(None, "cancelled")
    } else {
        OxControlReply::reject("no matching reverse UDP listener")
    }
}

/// Handle `OxServerEvent::StreamLocalOpen` (direct Unix domain socket connect).
pub fn spawn_ox_streamlocal_open(
    policy: ForwardingPolicy<'_>,
    socket_path: String,
    recv: quinn::RecvStream,
    responder: OxChannelResponder,
) {
    if let Err(err) = policy.check_local_streamlocal() {
        let msg = err.to_string();
        tokio::spawn(async move {
            responder.reject(msg).await;
        });
        return;
    }

    #[cfg(unix)]
    {
        tokio::spawn(async move {
            match tokio::net::UnixStream::connect(&socket_path).await {
                Ok(mut uds) => {
                    if let Ok(send) = responder.accept(None, "connected").await {
                        let mut ch = oxssh_transport::OxByteStream::new(send, recv);
                        let _ = tokio::io::copy_bidirectional(&mut ch, &mut uds).await;
                    }
                }
                Err(err) => {
                    responder
                        .reject(format!("Unix connect to '{socket_path}' failed: {err}"))
                        .await;
                }
            }
        });
    }

    #[cfg(not(unix))]
    {
        let _ = (socket_path, recv);
        tokio::spawn(async move {
            responder
                .reject("Unix streamlocal forwarding is not supported on this platform")
                .await;
        });
    }
}

/// Handle `OxServerEvent::StreamLocalListen` (remote Unix domain socket bind with
/// `StreamLocalBindMask` + `StreamLocalBindUnlink`).
pub fn handle_ox_streamlocal_listen(
    policy: ForwardingPolicy<'_>,
    state: &mut ConnectionForwardState,
    conn: OxServerConnectionHandle,
    socket_path: String,
    bind_mask: u32,
    unlink: bool,
) -> OxControlReply {
    if let Err(err) = policy.check_remote_streamlocal() {
        return OxControlReply::reject(err.to_string());
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{FileTypeExt, PermissionsExt};

        let path = PathBuf::from(&socket_path);
        if path.exists() {
            if !unlink {
                return OxControlReply::reject(format!(
                    "socket path '{socket_path}' already exists and StreamLocalBindUnlink is disabled"
                ));
            }
            match std::fs::symlink_metadata(&path) {
                Ok(meta) if meta.file_type().is_socket() => {
                    if let Err(err) = std::fs::remove_file(&path) {
                        return OxControlReply::reject(format!(
                            "failed to unlink existing socket '{socket_path}': {err}"
                        ));
                    }
                }
                Ok(_) => {
                    return OxControlReply::reject(format!(
                        "refusing to unlink non-socket path '{socket_path}'"
                    ));
                }
                Err(err) => {
                    return OxControlReply::reject(format!(
                        "failed inspecting '{socket_path}': {err}"
                    ));
                }
            }
        }

        let listener = match tokio::net::UnixListener::bind(&path) {
            Ok(l) => l,
            Err(err) => {
                return OxControlReply::reject(format!(
                    "failed binding Unix socket '{socket_path}': {err}"
                ));
            }
        };

        // Apply OpenSSH StreamLocalBindMask (umask semantics over 0o666; default 0o177 -> 0o600).
        let effective_mask = if bind_mask == 0 { 0o177 } else { bind_mask & 0o777 };
        let perm_mode = 0o666 & !effective_mask;
        let Some(identity) = socket_identity(&path) else {
            return OxControlReply::reject("failed to identify bound Unix socket");
        };
        if std::fs::set_permissions(&path, std::fs::Permissions::from_mode(perm_mode)).is_err() {
            if socket_identity(&path) == Some(identity) {
                let _ = std::fs::remove_file(&path);
            }
            return OxControlReply::reject("failed to set Unix socket permissions");
        }

        let (stop_tx, mut stop_rx) = watch::channel(false);
        state.streamlocal.insert(
            socket_path.clone(),
            StreamLocalListenerGuard {
                stop_tx,
                socket_path: path,
                identity,
            },
        );

        let path_str = socket_path;
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    changed = stop_rx.changed() => {
                        if changed.is_err() || *stop_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        let (mut uds, _) = match accepted {
                            Ok(pair) => pair,
                            Err(_) => break,
                        };
                        let conn_c = conn.clone();
                        let sp = path_str.clone();
                        tokio::spawn(async move {
                            if let Ok(mut ch) = conn_c.open_streamlocal_channel(&sp).await {
                                let _ = tokio::io::copy_bidirectional(&mut uds, &mut ch).await;
                            }
                        });
                    }
                }
            }
        });

        OxControlReply::ok(None, "listening")
    }

    #[cfg(not(unix))]
    {
        let _ = (state, conn, socket_path, bind_mask, unlink);
        OxControlReply::reject("Unix streamlocal forwarding is not supported on this platform")
    }
}

/// Handle `OxServerEvent::StreamLocalCancel`.
pub fn handle_ox_streamlocal_cancel(
    state: &mut ConnectionForwardState,
    socket_path: &str,
) -> OxControlReply {
    if state.streamlocal.remove(socket_path).is_some() {
        OxControlReply::ok(None, "cancelled")
    } else {
        OxControlReply::reject("no matching streamlocal listener")
    }
}

/// Handle `OxServerEvent::AgentForwardRequest`.
///
/// Binds a private `0700` dir + `0600` socket (with `SO_PEERCRED` enforcement on Unix) via
/// [`AgentForwardListener`], stores its path in `state` for `SSH_AUTH_SOCK`, and proxies
/// every accepted local connection back to the client via `conn.open_agent_channel()`.
pub fn handle_ox_agent_forward(
    policy: ForwardingPolicy<'_>,
    state: &mut ConnectionForwardState,
    conn: OxServerConnectionHandle,
    expected_uid: u32,
) -> OxControlReply {
    if let Err(err) = policy.check_agent_forwarding() {
        return OxControlReply::reject(err.to_string());
    }

    let listener = match AgentForwardListener::bind(expected_uid) {
        Ok(l) => l,
        Err(err) => {
            return OxControlReply::reject(format!("failed creating agent listener: {err}"));
        }
    };
    let (sock_path, mut rx, guard) = listener.into_parts();
    state.agent = Some(guard);

    tokio::spawn(async move {
        while let Some(mut local_agent) = rx.recv().await {
            let conn_c = conn.clone();
            tokio::spawn(async move {
                match conn_c.open_agent_channel().await {
                    Ok(mut ch) => {
                        let _ = tokio::io::copy_bidirectional(&mut local_agent, &mut ch).await;
                    }
                    Err(err) => {
                        debug!(error = %err, "failed opening forwarded agent channel to client");
                    }
                }
            });
        }
    });

    OxControlReply::ok(None, sock_path.to_string_lossy().into_owned())
}

/// Handle `OxServerEvent::X11ForwardRequest`.
///
/// Allocates an available display port starting at `X11DisplayOffset`, runs `xauth add`
/// best-effort, stores `DISPLAY` in `state`, and proxies X11 connections back over
/// `conn.open_x11_channel()`.
pub async fn handle_ox_x11_forward(
    policy: ForwardingPolicy<'_>,
    state: &mut ConnectionForwardState,
    conn: OxServerConnectionHandle,
    single_connection: bool,
    auth_protocol: String,
    auth_cookie: String,
    screen_number: u32,
) -> OxControlReply {
    if let Err(err) = policy.check_x11_forwarding() {
        return OxControlReply::reject(err.to_string());
    }

    let (listener, display_num, bound_port) = match bind_x11_display_listener(
        policy.eff.x11_display_offset,
        policy.eff.x11_use_localhost,
    )
    .await
    {
        Ok(triple) => triple,
        Err(err) => return OxControlReply::reject(err.to_string()),
    };

    let display_str = format_remote_x11_display(
        policy.eff.x11_use_localhost,
        display_num,
        screen_number,
    );

    // Best-effort `xauth add` over stdin (do not fail if headless host lacks `xauth`).
    if let Err(err) = xauth_add(None, &display_str, &auth_protocol, &auth_cookie).await {
        debug!(display = %display_str, error = %err, "xauth add skipped or unavailable");
    }

    let (stop_tx, mut stop_rx) = watch::channel(false);
    state.x11 = Some(X11ForwardGuard {
        display: display_str.clone(),
        bound_port,
        stop_tx,
    });

    tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                changed = stop_rx.changed() => {
                    if changed.is_err() || *stop_rx.borrow() {
                        break;
                    }
                }
                accepted = listener.accept() => {
                    let (mut tcp, peer) = match accepted {
                        Ok(pair) => pair,
                        Err(_) => break,
                    };
                    let _ = tcp.set_nodelay(true);
                    let conn_c = conn.clone();
                    tokio::spawn(async move {
                        if let Ok(mut ch) = conn_c
                            .open_x11_channel(&peer.ip().to_string(), peer.port())
                            .await
                        {
                            let _ = tokio::io::copy_bidirectional(&mut tcp, &mut ch).await;
                        }
                    });
                    if single_connection {
                        break;
                    }
                }
            }
        }
    });

    OxControlReply::ok(Some(bound_port), display_str)
}

/// Handle `OxServerEvent::TunnelOpen` (`-w` TUN/TAP Layer 3/2 packet pump).
pub fn spawn_ox_tunnel_open(
    policy: ForwardingPolicy<'_>,
    mode: TunnelMode,
    unit: Option<u32>,
    mut recv: quinn::RecvStream,
    responder: OxChannelResponder,
) {
    if let Err(err) = policy.check_tunnel(mode) {
        let msg = err.to_string();
        tokio::spawn(async move {
            responder.reject(msg).await;
        });
        return;
    }

    tokio::spawn(async move {
        let mut tunnel = match open_tunnel(mode, unit) {
            Ok(t) => t,
            Err(err) => {
                responder.reject(err.to_string()).await;
                return;
            }
        };

        let mut send = match responder
            .accept(None, format!("tunnel {} opened", tunnel.name()))
            .await
        {
            Ok(s) => s,
            Err(_) => return,
        };

        // Dedicated reader task so `tunnel` remains single-owner with zero locks.
        let (in_tx, mut in_rx) = mpsc::channel::<Vec<u8>>(256);
        let reader_task = tokio::spawn(async move {
            while let Ok(OxMessage::TunnelPacket { payload }) = read_message(&mut recv).await {
                if in_tx.send(payload).await.is_err() {
                    break;
                }
            }
        });

        loop {
            tokio::select! {
                biased;
                maybe_in = in_rx.recv() => {
                    let Some(pkt) = maybe_in else { break; };
                    if let Err(err) = tunnel.write_packet(&pkt).await {
                        debug!(error = %err, "tunnel write_packet ended");
                        break;
                    }
                }
                pkt_res = tunnel.read_packet() => {
                    match pkt_res {
                        Ok(payload) => {
                            if write_message(&mut send, &OxMessage::TunnelPacket { payload }).await.is_err() {
                                break;
                            }
                        }
                        Err(err) => {
                            debug!(error = %err, "tunnel read_packet ended");
                            break;
                        }
                    }
                }
            }
        }

        reader_task.abort();
        let _ = send.finish();
    });
}

// ============================================================================
// SSHv2 (`russh`) Forwarding Handlers
// ============================================================================

pub fn spawn_ssh2_direct_tcp(
    policy: ForwardingPolicy<'_>,
    host_to_connect: String,
    port_to_connect: u16,
    channel: oxssh_ssh2::russh::Channel<oxssh_ssh2::russh::server::Msg>,
    acceptor: ChannelOpenAcceptor,
) {
    if let Err(err) = policy.check_local_tcp(&host_to_connect, port_to_connect) {
        debug!(error = %err, "SSH2 direct-tcpip denied by policy");
        tokio::spawn(async move {
            acceptor
                .reject(ChannelOpenFailure::AdministrativelyProhibited)
                .await;
        });
        return;
    }

    tokio::spawn(async move {
        match TcpStream::connect((host_to_connect.as_str(), port_to_connect)).await {
            Ok(mut tcp) => {
                let _ = tcp.set_nodelay(true);
                acceptor.accept().await;
                let mut stream = channel.into_stream();
                let _ = tokio::io::copy_bidirectional(&mut stream, &mut tcp).await;
            }
            Err(_) => {
                acceptor.reject(ChannelOpenFailure::ConnectFailed).await;
            }
        }
    });
}

pub fn spawn_ssh2_direct_streamlocal(
    policy: ForwardingPolicy<'_>,
    socket_path: String,
    channel: oxssh_ssh2::russh::Channel<oxssh_ssh2::russh::server::Msg>,
    acceptor: ChannelOpenAcceptor,
) {
    if let Err(err) = policy.check_local_streamlocal() {
        debug!(error = %err, "SSH2 direct-streamlocal denied by policy");
        tokio::spawn(async move {
            acceptor
                .reject(ChannelOpenFailure::AdministrativelyProhibited)
                .await;
        });
        return;
    }

    #[cfg(unix)]
    {
        tokio::spawn(async move {
            match tokio::net::UnixStream::connect(&socket_path).await {
                Ok(mut uds) => {
                    acceptor.accept().await;
                    let mut stream = channel.into_stream();
                    let _ = tokio::io::copy_bidirectional(&mut stream, &mut uds).await;
                }
                Err(_) => {
                    acceptor.reject(ChannelOpenFailure::ConnectFailed).await;
                }
            }
        });
    }

    #[cfg(not(unix))]
    {
        let _ = (socket_path, channel);
        tokio::spawn(async move {
            acceptor
                .reject(ChannelOpenFailure::UnknownChannelType)
                .await;
        });
    }
}

pub async fn handle_ssh2_reverse_tcp_listen(
    policy: ForwardingPolicy<'_>,
    state: &mut ConnectionForwardState,
    bind_host: String,
    bind_port: u16,
    session_handle: oxssh_ssh2::russh::server::Handle,
) -> TcpipForwardReply {
    if let Err(err) = policy.check_remote_tcp(&bind_host, bind_port) {
        debug!(error = %err, "SSH2 tcpip-forward denied");
        return TcpipForwardReply::Rejected;
    }

    let resolved_host = policy.resolve_bind_host(&bind_host);
    let listener = match TcpListener::bind((resolved_host.as_str(), bind_port)).await {
        Ok(l) => l,
        Err(err) => {
            warn!(%resolved_host, bind_port, error = %err, "SSH2 tcpip-forward bind failed");
            return TcpipForwardReply::Rejected;
        }
    };
    let actual_port = listener.local_addr().map(|a| a.port()).unwrap_or(bind_port);
    let key = (normalize_bind_key(&bind_host), actual_port);
    let (stop_tx, mut stop_rx) = watch::channel(false);
    if let Some(old) = state.reverse_tcp.insert(key, stop_tx) {
        let _ = old.send(true);
    }

    let advertised_addr = if bind_host.is_empty() {
        resolved_host
    } else {
        bind_host
    };

    tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                changed = stop_rx.changed() => {
                    if changed.is_err() || *stop_rx.borrow() {
                        break;
                    }
                }
                accepted = listener.accept() => {
                    let Ok((mut tcp, peer)) = accepted else { break; };
                    let _ = tcp.set_nodelay(true);
                    let sh = session_handle.clone();
                    let addr_c = advertised_addr.clone();
                    tokio::spawn(async move {
                        if let Ok(ch) = sh
                            .channel_open_forwarded_tcpip(
                                addr_c,
                                u32::from(actual_port),
                                peer.ip().to_string(),
                                u32::from(peer.port()),
                            )
                            .await
                        {
                            let mut s = ch.into_stream();
                            let _ = tokio::io::copy_bidirectional(&mut tcp, &mut s).await;
                        }
                    });
                }
            }
        }
    });

    TcpipForwardReply::Accepted {
        bound_port: actual_port,
    }
}

pub fn handle_ssh2_reverse_tcp_cancel(
    state: &mut ConnectionForwardState,
    address: &str,
    port: u16,
) -> bool {
    let key = (normalize_bind_key(address), port);
    state
        .reverse_tcp
        .remove(&key)
        .map(|tx| {
            let _ = tx.send(true);
        })
        .is_some()
}

pub fn handle_ssh2_streamlocal_listen(
    policy: ForwardingPolicy<'_>,
    state: &mut ConnectionForwardState,
    socket_path: String,
    session_handle: oxssh_ssh2::russh::server::Handle,
) -> bool {
    if policy.check_remote_streamlocal().is_err() {
        return false;
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        let path = PathBuf::from(&socket_path);
        if path.exists() {
            let is_sock = std::fs::symlink_metadata(&path)
                .map(|m| m.file_type().is_socket())
                .unwrap_or(false);
            if !is_sock || std::fs::remove_file(&path).is_err() {
                return false;
            }
        }
        let Ok(listener) = tokio::net::UnixListener::bind(&path) else {
            return false;
        };
        let Some(identity) = socket_identity(&path) else {
            return false;
        };
        let (stop_tx, mut stop_rx) = watch::channel(false);
        state.streamlocal.insert(
            socket_path.clone(),
            StreamLocalListenerGuard {
                stop_tx,
                socket_path: path,
                identity,
            },
        );
        let sp = socket_path;
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    changed = stop_rx.changed() => {
                        if changed.is_err() || *stop_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        let Ok((mut uds, _)) = accepted else { break; };
                        let sh = session_handle.clone();
                        let sp_c = sp.clone();
                        tokio::spawn(async move {
                            if let Ok(ch) = sh.channel_open_forwarded_streamlocal(sp_c).await {
                                let mut s = ch.into_stream();
                                let _ = tokio::io::copy_bidirectional(&mut uds, &mut s).await;
                            }
                        });
                    }
                }
            }
        });
        true
    }

    #[cfg(not(unix))]
    {
        let _ = (state, socket_path, session_handle);
        false
    }
}

pub fn handle_ssh2_streamlocal_cancel(
    state: &mut ConnectionForwardState,
    socket_path: &str,
) -> bool {
    state.streamlocal.remove(socket_path).is_some()
}

pub fn handle_ssh2_agent_forward(
    policy: ForwardingPolicy<'_>,
    state: &mut ConnectionForwardState,
    session_handle: oxssh_ssh2::russh::server::Handle,
    expected_uid: u32,
) -> bool {
    if policy.check_agent_forwarding().is_err() {
        return false;
    }
    let Ok(listener) = AgentForwardListener::bind(expected_uid) else {
        return false;
    };
    let (_sock_path, mut rx, guard) = listener.into_parts();
    state.agent = Some(guard);

    tokio::spawn(async move {
        while let Some(mut local_agent) = rx.recv().await {
            let sh = session_handle.clone();
            tokio::spawn(async move {
                if let Ok(ch) = sh.channel_open_agent().await {
                    let mut s = ch.into_stream();
                    let _ = tokio::io::copy_bidirectional(&mut local_agent, &mut s).await;
                }
            });
        }
    });
    true
}

pub async fn handle_ssh2_x11_forward(
    policy: ForwardingPolicy<'_>,
    state: &mut ConnectionForwardState,
    session_handle: oxssh_ssh2::russh::server::Handle,
    single_connection: bool,
    auth_protocol: String,
    auth_cookie: String,
    screen_number: u32,
) -> bool {
    if policy.check_x11_forwarding().is_err() {
        return false;
    }
    let Ok((listener, display_num, bound_port)) = bind_x11_display_listener(
        policy.eff.x11_display_offset,
        policy.eff.x11_use_localhost,
    )
    .await
    else {
        return false;
    };

    let display_str = format_remote_x11_display(
        policy.eff.x11_use_localhost,
        display_num,
        screen_number,
    );
    let _ = xauth_add(None, &display_str, &auth_protocol, &auth_cookie).await;

    let (stop_tx, mut stop_rx) = watch::channel(false);
    state.x11 = Some(X11ForwardGuard {
        display: display_str,
        bound_port,
        stop_tx,
    });

    tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                changed = stop_rx.changed() => {
                    if changed.is_err() || *stop_rx.borrow() {
                        break;
                    }
                }
                accepted = listener.accept() => {
                    let Ok((mut tcp, peer)) = accepted else { break; };
                    let _ = tcp.set_nodelay(true);
                    let sh = session_handle.clone();
                    tokio::spawn(async move {
                        if let Ok(ch) = sh
                            .channel_open_x11(peer.ip().to_string(), u32::from(peer.port()))
                            .await
                        {
                            let mut s = ch.into_stream();
                            let _ = tokio::io::copy_bidirectional(&mut tcp, &mut s).await;
                        }
                    });
                    if single_connection {
                        break;
                    }
                }
            }
        }
    });
    true
}

// ============================================================================
// SSH3 (`h3`) Forwarding Handlers
// ============================================================================

/// Bridge an [`Ssh3TcpStream`] bidirectionally with any `AsyncRead + AsyncWrite + Unpin` stream
/// without using `tokio::io::split` (zero locks!).
async fn bridge_ssh3_tcp_stream<S>(ssh3: Ssh3TcpStream, mut io: S)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (mut ssh3_writer, mut ssh3_reader) = ssh3.split();
    let (in_tx, mut in_rx) = mpsc::channel::<bytes::Bytes>(128);
    let reader_task = tokio::spawn(async move {
        while let Ok(Some(chunk)) = ssh3_reader.recv().await {
            if in_tx.send(chunk).await.is_err() {
                break;
            }
        }
    });

    let mut read_buf = vec![0u8; 16 * 1024];
    let mut ssh3_eof = false;

    loop {
        tokio::select! {
            n = io.read(&mut read_buf) => {
                match n {
                    Ok(0) | Err(_) => {
                        let _ = ssh3_writer.finish();
                        break;
                    }
                    Ok(n) => {
                        if ssh3_writer
                            .send(bytes::Bytes::copy_from_slice(&read_buf[..n]))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            }
            chunk = in_rx.recv(), if !ssh3_eof => {
                match chunk {
                    Some(data) => {
                        if io.write_all(&data).await.is_err() {
                            break;
                        }
                        let _ = io.flush().await;
                    }
                    None => {
                        ssh3_eof = true;
                        let _ = io.shutdown().await;
                    }
                }
            }
        }
    }

    reader_task.abort();
}

pub fn spawn_ssh3_direct_tcp(
    policy: ForwardingPolicy<'_>,
    target_host: String,
    target_port: u16,
    stream: Ssh3TcpStream,
) {
    if policy.check_local_tcp(&target_host, target_port).is_err() {
        return;
    }
    tokio::spawn(async move {
        if let Ok(tcp) = TcpStream::connect((target_host.as_str(), target_port)).await {
            let _ = tcp.set_nodelay(true);
            bridge_ssh3_tcp_stream(stream, tcp).await;
        }
    });
}

pub fn spawn_ssh3_direct_udp(
    policy: ForwardingPolicy<'_>,
    target_host: String,
    target_port: u16,
    mut channel: Ssh3UdpChannel,
) {
    if policy.check_local_udp(&target_host, target_port).is_err() {
        return;
    }
    tokio::spawn(async move {
        let target_addr: SocketAddr =
            match tokio::net::lookup_host((target_host.as_str(), target_port)).await {
                Ok(mut it) => match it.next() {
                    Some(a) => a,
                    None => return,
                },
                Err(_) => return,
            };
        let bind_ip = if target_addr.is_ipv6() {
            IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)
        } else {
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        };
        let Ok(sock) = UdpSocket::bind(SocketAddr::new(bind_ip, 0)).await else {
            return;
        };
        if sock.connect(target_addr).await.is_err() {
            return;
        }

        let mut buf = vec![0u8; 65_535];
        loop {
            tokio::select! {
                dgram = channel.recv() => {
                    match dgram {
                        Some(payload) => {
                            let _ = sock.send(&payload).await;
                        }
                        None => break,
                    }
                }
                res = sock.recv(&mut buf) => {
                    match res {
                        Ok(n) => {
                            if channel.send(&buf[..n]).is_err() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
            }
        }
    });
}

pub fn handle_ssh3_agent_forward(
    policy: ForwardingPolicy<'_>,
    state: &mut ConnectionForwardState,
    conv: AuthenticatedConversation,
    expected_uid: u32,
) -> bool {
    if policy.check_agent_forwarding().is_err() {
        return false;
    }
    let Ok(listener) = AgentForwardListener::bind(expected_uid) else {
        return false;
    };
    let (_sock_path, mut rx, guard) = listener.into_parts();
    state.agent = Some(guard);

    tokio::spawn(async move {
        while let Some(local_agent) = rx.recv().await {
            let conv_c = conv.clone();
            tokio::spawn(async move {
                if let Ok(ch) = conv_c.open_auth_agent_channel().await {
                    bridge_ssh3_tcp_stream(ch, local_agent).await;
                }
            });
        }
    });
    true
}

// ============================================================================
// X11 Display Allocation Helpers
// ============================================================================

async fn bind_x11_display_listener(
    offset: u32,
    use_localhost: bool,
) -> Result<(TcpListener, u16, u16)> {
    let bind_host = if use_localhost { "127.0.0.1" } else { "0.0.0.0" };
    let start = u16::try_from(offset).unwrap_or(10);
    for delta in 0..1000u16 {
        let Some(disp) = start.checked_add(delta) else {
            break;
        };
        let Some(port) = X11_TCP_BASE_PORT.checked_add(disp) else {
            break;
        };
        if let Ok(listener) = TcpListener::bind((bind_host, port)).await {
            return Ok((listener, disp, port));
        }
    }
    Err(OxError::Transport(
        "failed to allocate available X11 forwarding display port".into(),
    ))
}

fn format_remote_x11_display(use_localhost: bool, display_num: u16, screen_number: u32) -> String {
    if use_localhost {
        format!("localhost:{display_num}.{screen_number}")
    } else {
        let host = hostname::get()
            .ok()
            .and_then(|s| s.into_string().ok())
            .unwrap_or_else(|| "localhost".to_owned());
        format!("{host}:{display_num}.{screen_number}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use oxssh_config::{AllowForwarding, ServerConfig};
    use oxssh_ssh2::default_authorized_permissions;

    #[cfg(unix)]
    #[test]
    fn listener_cleanup_preserves_replacement_files() {
        let path = std::env::temp_dir().join(format!("oxssh-{}", rand::random::<u64>()));
        let _listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let guard = StreamLocalListenerGuard {
            stop_tx: watch::channel(false).0,
            socket_path: path.clone(),
            identity: socket_identity(&path).unwrap(),
        };
        std::fs::remove_file(&path).unwrap();
        std::fs::File::create_new(&path).unwrap();
        drop(guard);
        assert!(path.is_file());
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn forwarding_policy_enforces_server_and_key_restrictions() {
        let cfg = ServerConfig {
            allow_tcp_forwarding: AllowForwarding::Local,
            allow_udp_forwarding: AllowForwarding::Remote,
            permit_open: vec!["127.0.0.1:8080".into()],
            permit_listen: vec!["127.0.0.1:9000".into()],
            gateway_ports: ServerGatewayPorts::No,
            x11_forwarding: false,
            permit_tunnel: PermitTunnel::PointToPoint,
            ..Default::default()
        };

        let eff = cfg.resolve_for_login("alice", &[], IpAddr::V4(Ipv4Addr::LOCALHOST));
        let mut perms = default_authorized_permissions();
        let pol = ForwardingPolicy::new(&eff, &perms);

        assert!(pol.check_local_tcp("127.0.0.1", 8080).is_ok());
        assert!(pol.check_local_tcp("127.0.0.1", 9999).is_err());
        assert!(pol.check_remote_tcp("127.0.0.1", 9000).is_err());
        assert!(pol.check_local_udp("127.0.0.1", 8080).is_err());
        assert!(pol.check_remote_udp("127.0.0.1", 9000).is_ok());
        assert!(pol.check_x11_forwarding().is_err());
        assert!(pol.check_tunnel(TunnelMode::PointToPoint).is_ok());
        assert!(pol.check_tunnel(TunnelMode::Ethernet).is_err());
        assert_eq!(pol.resolve_bind_host("0.0.0.0"), "127.0.0.1");

        // Key-level restriction must further narrow permissions.
        perms.allow_port_forwarding = false;
        perms.allow_agent_forwarding = false;
        let pol2 = ForwardingPolicy::new(&eff, &perms);
        assert!(pol2.check_agent_forwarding().is_err());
        assert!(pol2.check_tunnel(TunnelMode::PointToPoint).is_err());
    }
}

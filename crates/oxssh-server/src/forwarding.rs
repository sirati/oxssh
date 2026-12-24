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

/// Drop guard stopping a remote Unix domain socket listener and unlinking its socket file.
pub struct StreamLocalListenerGuard {
    stop_tx: watch::Sender<bool>,
    #[cfg(unix)]
    socket_path: PathBuf,
    #[cfg(unix)]
    identity: (u64, u64),
}

/// Drop guard stopping an X11 forwarding listener and cleaning up `xauth` best-effort.
pub struct X11ForwardGuard {
    pub display: String,
    pub bound_port: u16,
    stop_tx: watch::Sender<bool>,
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

#[cfg(test)]
mod tests;

mod forwarding_policy;
mod legacy_api;
pub use legacy_api::*;
pub(crate) mod grants;
pub(crate) mod leases;

#[cfg(unix)]
fn socket_identity(path: &std::path::Path) -> Option<(u64, u64)> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let meta = std::fs::symlink_metadata(path).ok()?;
    meta.file_type()
        .is_socket()
        .then(|| (meta.dev(), meta.ino()))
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

mod ox_reverse_udp_listen;
pub use ox_reverse_udp_listen::*;
mod streamlocal;
pub use streamlocal::*;
mod streamlocal_access;
pub use streamlocal_access::*;
mod ox_x11_forward;
pub use ox_x11_forward::*;
mod ssh2;
pub use ssh2::*;
mod ssh3;
pub use ssh3::*;

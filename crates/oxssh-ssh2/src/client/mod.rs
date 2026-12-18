//! Lock-free, actor-backed SSHv2 client built on `russh 0.66` and `russh-sftp 4.0`.
//!
//! Features:
//! - Post-quantum hybrid KEX first (`mlkem768x25519-sha256`, `sntrup761x25519-sha512@openssh.com`)
//! - Connects over TCP (`connect_tcp`) or any pre-connected `AsyncRead + AsyncWrite` stream
//!   (`connect_stream` — used for ProxyJump over QUIC/SSH2 and `ProxyCommand`)
//! - Host key and OpenSSH host certificate verification via `oxssh_crypto::known_hosts`
//!   (plain, `[host]:port`, HMAC-SHA1 hashed, `@cert-authority`, `@revoked`, `HostKeyPolicy`)
//! - Full OpenSSH authentication sequence: `ssh-agent` (with `session-bind@openssh.com`),
//!   private key files (Ed25519, ECDSA, RSA >= 2048, ML-DSA, encrypted keys, OpenSSH user
//!   certificates), keyboard-interactive, and password
//! - Session channels (PTY, exec, shell, subsystem, env, window-change, signal, agent/X11 forward),
//!   `direct-tcpip`, `direct-streamlocal`, remote `-R` `tcpip-forward` & `streamlocal-forward`,
//!   and high-level SFTP (`russh_sftp::client::SftpSession`)
//! - [`Ssh2ParallelTcpConnector`] implementing [`oxssh_udpmux::LinkConnector`] by opening `N`
//!   independent TCP SSHv2 connections (avoiding TCP head-of-line collapse)

use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use futures::future::try_join_all;
use oxssh_config::{
    ForwardAgent, IdentityAgent, PubkeyAuthentication, ResolvedHostConfig, StrictHostKeyChecking,
};
use oxssh_core::{OxError, Result, WindowSize};
use oxssh_crypto::keys::{ssh_fingerprint_sha256, validate_certificate_keys, validate_private_key};
use oxssh_crypto::known_hosts::{
    HostKeyPolicy, HostPolicyDecision, HostVerifyResult, KnownHostMarker, KnownHostsStore,
    append_known_host,
};
use oxssh_udpmux::{BoxRead, BoxWrite, Hello, LinkConnector, SESSION_TOKEN_LEN, write_hello};
use russh::client::{self, KeyboardInteractiveAuthResponse, Prompt};
use russh::keys::agent::client::{AgentClient, AgentStream};
use russh::keys::agent::{AgentIdentity, AgentSessionBinding};
use russh::keys::{PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh::{
    Channel, ChannelId, ChannelMsg, ChannelOpenFailure, ChannelStream, Disconnect, MethodKind,
    Preferred, Pty, Sig, SshId,
};
use russh_sftp::client::SftpSession;
use ssh_key::public::KeyData;
use ssh_key::{Certificate, HashAlg, PrivateKey, PublicKey};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpStream, ToSocketAddrs};
use tokio::sync::{mpsc, oneshot, watch};
use tracing::{debug, warn};
use zeroize::Zeroizing;

use crate::kex::{NegotiatedAlgorithms, is_post_quantum_kex, preferred_algorithms};
use crate::stream::{map_russh_error, split_channel_boxed};

mod actor;
mod agent;
mod agent_identities;
mod authenticate;
mod callbacks;
mod channel;
mod config;
mod connect;
mod credentials;
mod forwarding;
mod handler;
mod operations;
mod parallel;
mod router;
mod security_key;

use actor::{ClientActor, ClientCmd};
use router::{InboundChannelEvent, InboundRouterActor, RouterCmd};

pub use agent::connect_agent_client;
pub use agent_identities::list_agent_identities;
pub use callbacks::*;
pub use channel::*;
pub use config::*;
pub use credentials::*;
pub use forwarding::*;
pub use parallel::*;
pub use security_key::security_key_pin_callback;

/// Connection handshake snapshot exposed by [`Ssh2Client::connection_info`].
#[derive(Debug, Clone)]
pub struct Ssh2ConnectionInfo {
    pub negotiated: NegotiatedAlgorithms,
    pub server_host_key: Option<PublicKey>,
    pub has_agent_session_binding: bool,
    pub remote_sshid: Option<String>,
    pub host_key_status: Option<String>,
}

#[derive(Debug, Clone)]
struct HandshakeInfo {
    negotiated: NegotiatedAlgorithms,
    server_host_key: Option<PublicKey>,
    remote_sshid: Option<String>,
    host_key_status: Option<String>,
}

/// Internal `russh::client::Handler` owned exclusively by the `russh` session task.
struct OxClientHandler {
    host: String,
    port: u16,
    host_key_policy: HostKeyPolicy,
    known_hosts: KnownHostsStore,
    known_hosts_write_path: Option<PathBuf>,
    hash_known_hosts: bool,
    host_key_prompt: Option<HostKeyPromptFn>,
    require_post_quantum: bool,
    allow_agent_forward: bool,
    allow_x11_forward: bool,
    verified_host_key: Option<PublicKey>,
    host_key_status: Option<String>,
    host_key_error_tx: Option<oneshot::Sender<OxError>>,
    handshake_tx: watch::Sender<Option<HandshakeInfo>>,
    banner_tx: watch::Sender<Option<String>>,
    disconnect_tx: watch::Sender<Option<String>>,
    inbound_tx: mpsc::Sender<InboundChannelEvent>,
}

impl OxClientHandler {
    fn record_host_key_error(&mut self, err: OxError) {
        if let Some(tx) = self.host_key_error_tx.take() {
            let _ = tx.send(err);
        }
    }
}

/// Lock-free, cheaply cloneable handle to an actor-backed SSHv2 client connection.
#[derive(Clone)]
pub struct Ssh2Client {
    cmd_tx: mpsc::Sender<ClientCmd>,
    router_tx: mpsc::Sender<RouterCmd>,
    handshake_rx: watch::Receiver<Option<HandshakeInfo>>,
    banner_rx: watch::Receiver<Option<String>>,
    disconnect_rx: watch::Receiver<Option<String>>,
    auth_summary_rx: watch::Receiver<Option<AuthSummary>>,
    peer_addr: Option<SocketAddr>,
    has_agent_session_binding: bool,
}

impl fmt::Debug for Ssh2Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ssh2Client")
            .field("closed", &self.is_closed())
            .field("peer_addr", &self.peer_addr)
            .field("has_agent_session_binding", &self.has_agent_session_binding)
            .finish()
    }
}

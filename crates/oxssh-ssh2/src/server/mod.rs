//! Lock-free, actor-backed SSHv2 server built on `russh 0.66`.
//!
//! Features:
//! - Post-quantum hybrid KEX first (`mlkem768x25519-sha256`, `sntrup761x25519-sha512@openssh.com`)
//! - Accepts both a [`TcpListener`] (`serve_listener` + `impl russh::server::Server`) and any
//!   already-peeked / prefixed `AsyncRead + AsyncWrite` stream (`serve_stream` /
//!   `serve_prefixed_stream` — enabling `oxsshd`'s dual TCP listener to peek 4 bytes and route
//!   `"SSH-"` to [`Ssh2Server`] vs `"QMUX"` to `MuxServerBridge`)
//! - Client public key and OpenSSH user certificate authentication via
//!   [`oxssh_crypto::authorized_keys::AuthorizedKeysVerifier`] (enforcing `RevokedKeys`, CA
//!   trust, validity windows, principals, critical options, and `authorized_keys` restrictions)
//!   plus optional password & keyboard-interactive callbacks
//! - Zero locks: all session, forwarding, PTY, exec, shell, subsystem (`"sftp"`), agent, and X11
//!   events flow through a typed `mpsc::Sender<Ssh2ServerEvent>` + `oneshot` replies to the
//!   single-owner backend actor

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use oxssh_config::{EffectiveServerConfig, PermitRootLogin, ServerConfig};
use oxssh_core::{OxError, Result, WindowSize};
use oxssh_crypto::authorized_keys::{AuthorizedKeysVerifier, AuthorizedPermissions};
use oxssh_crypto::keys::{
    HostKeyPair, validate_certificate_keys, validate_private_key, validate_public_key,
};
use russh::server::{
    self, Auth, ChannelOpenHandle, Handle as RusshServerHandle, PublicKeyOffer, RunningSession,
    Server as RusshServerTrait, VerifiedPublicKey,
};
use russh::{
    Channel, ChannelId, ChannelOpenFailure, Disconnect, MethodKind, MethodSet, Preferred, Pty, Sig,
    SshId,
};
use ssh_key::public::KeyData;
use ssh_key::{Algorithm, Certificate, PrivateKey, PublicKey};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot, watch};
use tracing::{debug, warn};
use zeroize::Zeroizing;

use crate::kex::{preferred_algorithms, validate_ssh2_sig_algorithm};
use crate::stream::{PrefixedStream, map_russh_error};

mod auth;
mod authorization;
mod config;
mod events;
mod factors;
mod handler;
mod listener;
mod login_grace;
mod policy;
#[cfg(test)]
mod tests;
mod user_groups;

pub use auth::*;
pub use config::*;
pub use events::*;
pub use listener::*;
pub use user_groups::UserGroupsResolver;
use user_groups::lookup_unix_user_groups;

/// Construct a deterministic Ed25519 host certificate used solely to detect whether an
/// [`AuthorizedKeysVerifier`] has global `TrustedUserCAKeys` configured.
fn build_ca_probe_certificate() -> Option<Certificate> {
    use ssh_key::certificate::{Builder, CertType};
    use ssh_key::private::{Ed25519Keypair, KeypairData};

    let subject_sk = PrivateKey::new(
        KeypairData::Ed25519(Ed25519Keypair::from_seed(&[0x5au8; 32])),
        "",
    )
    .ok()?;
    let ca_sk = PrivateKey::new(
        KeypairData::Ed25519(Ed25519Keypair::from_seed(&[0xa5u8; 32])),
        "",
    )
    .ok()?;
    let mut builder = Builder::new(
        [0u8; 32],
        subject_sk.public_key().key_data().clone(),
        0,
        u64::MAX,
    )
    .ok()?;
    builder.serial(1).ok()?;
    builder.cert_type(CertType::Host).ok()?;
    builder.key_id("oxssh-ca-probe").ok()?;
    builder.valid_principal("oxssh-ca-probe").ok()?;
    builder.sign(&ca_sk).ok()
}

/// Returns `true` if `verifier` (or `eff`) has any trusted user CA keys configured
/// (`cert-authority` lines in `authorized_keys` or global `TrustedUserCAKeys`).
fn verifier_has_user_cas(
    verifier: &AuthorizedKeysVerifier,
    eff: Option<&EffectiveServerConfig>,
    probe_cert: Option<&Certificate>,
) -> bool {
    if verifier.entries().iter().any(|e| e.options.cert_authority) {
        return true;
    }
    if eff.and_then(|e| e.trusted_user_ca_keys.as_ref()).is_some() {
        return true;
    }
    let Some(cert) = probe_cert else {
        return true;
    };
    // `AuthorizedKeysVerifier::authorize_certificate_at` only enters `validate_user_certificate`
    // (whose first check rejects `CertType::Host`) when `trusted_user_cas` is non-empty.
    matches!(
        verifier.authorize_certificate_at("", cert, IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        Err(OxError::AuthFailed(msg)) if msg.contains("got host certificate")
    )
}

/// Globally unique monotonically increasing server connection identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ConnectionId(pub u64);

impl fmt::Display for ConnectionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "conn-{}", self.0)
    }
}

/// Per-connection `russh::server::Handler` owned exclusively by its single connection task
/// (zero locks).
pub struct Ssh2ServerHandler {
    conn_id: ConnectionId,
    peer_addr: Option<SocketAddr>,
    auth: Arc<Ssh2ServerAuth>,
    account: Option<AccountVerifier>,
    factors: factors::Factors,
    offered_signature: Option<(KeyData, Algorithm)>,
    policy: Option<Arc<ServerConfig>>,
    live_server_policy: Option<watch::Receiver<Arc<ServerConfig>>>,
    user_groups_resolver: Option<UserGroupsResolver>,
    banner: Option<Arc<String>>,
    nologin_check: Option<Ssh2NologinCheck>,
    max_auth_attempts: usize,
    auth_rejection_time: Duration,
    auth_rejection_time_initial: Option<Duration>,
    failed_auth_attempts: usize,
    rejected_offers: u32,
    ca_probe_cert: Option<Arc<Certificate>>,
    event_tx: mpsc::Sender<Ssh2ServerEvent>,
    login_grace: Option<login_grace::LoginGrace>,
    authenticated_user: Option<String>,
    permissions: Option<AuthorizedPermissions>,
    effective_policy: Option<EffectiveServerConfig>,
    pending_session_channels: HashMap<ChannelId, Channel<server::Msg>>,
    stream_owned_channels: HashSet<ChannelId>,
}

impl Drop for Ssh2ServerHandler {
    fn drop(&mut self) {
        let ev = Ssh2ServerEvent::Disconnected {
            conn_id: self.conn_id,
            peer_addr: self.peer_addr,
            user: self.authenticated_user.take(),
        };
        if let Err(mpsc::error::TrySendError::Full(ev)) = self.event_tx.try_send(ev) {
            let tx = self.event_tx.clone();
            if let Ok(rt) = tokio::runtime::Handle::try_current() {
                rt.spawn(async move {
                    let _ = tx.send(ev).await;
                });
            }
        }
    }
}

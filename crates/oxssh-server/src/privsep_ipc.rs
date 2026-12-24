//! Two-process Unix privilege separation protocol, lock-free `PrivsepAuthHandle`
//! actor (shared identically by privsep IPC and in-process modes), parent-signed
//! TLS certificate builder, and detached `--session-holder` subprocess runner.
//!
//! Security boundary:
//! - The privileged parent holds host private keys, derived 0-RTT X25519 secrets,
//!   `/etc/shadow` / password verifier, user lookup, `StrictModes`, `AuthorizedKeysCommand`,
//!   and user session spawning (`drop_privileges` + `close_extra_fds` + `setsid()`).
//! - The unprivileged network parser child drops to `privsep_user` (`_oxssh` / `sshd` /
//!   `nobody`) BEFORE binding/processing untrusted packets, and requests ONLY:
//!   `GetHostPublicInfo`, `SignHostTranscript`, `UnsealZeroRtt`, `VerifyAuth`,
//!   `ResolveAuthorizedKeys`, `GetEffectivePolicy`, and `SpawnSession` over framed IPC.
//! - In `--single-user`, `--no-privsep`, Windows, or embedded test mode, the exact same
//!   `PrivsepAuthHandle` runs in-process without forking.
//!
//! Zero locks (`Mutex`/`RwLock`), zero `unsafe` code, zero `tokio::io::split`.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use oxssh_config::{EffectiveServerConfig, ServerConfig};
use oxssh_core::{
    DEFAULT_SESSION_RING_BYTES, HandshakeId, MAX_FRAME_BYTES, OxError, Result, ResumeSecret,
    SessionId, WindowSize, actor::ask,
};
use oxssh_crypto::{
    AuthorizedKeysVerifier, AuthorizedPermissions, HostKeyPair, OXSSH_HOST_KEY_EXT_OID,
    PermitTarget, ServerTlsOptions, TLS_CERT_BINDING_DOMAIN, dummy_ed25519_public_key,
    dummy_tls_binding_signature, dummy_zero_rtt_fresh_bound_signature, parse_openssh_pubkey,
    pq_crypto_provider, pq_only_crypto_provider, verify_tls_binding, verify_zero_rtt_fresh_bound,
};
use oxssh_platform::{
    PtyCommand, UserIdentity, close_extra_fds, current_euid, detach_daemon_session, drop_privileges,
};
use oxssh_proto::{ZeroRttEnvelope, ZeroRttPlaintext, open_zero_rtt};
use oxssh_session::{
    DirectSurvivalEndpoint, SessionCommand, SessionConfig, SessionHolderHandle,
    apply_linux_user_runtime_env, generate_resume_secret, generate_session_id,
};
use oxssh_transport::{GENERIC_AUTH_FAILED_MSG, GENERIC_ZERO_RTT_REJECTED_MSG, OxKbdStep};
use rcgen::{
    CertificateParams, CustomExtension, DistinguishedName, DnType, ExtendedKeyUsagePurpose,
    KeyPair, KeyUsagePurpose, PKCS_ED25519, PublicKeyData,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use ssh_encoding::Encode;
use ssh_key::HashAlg;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::process::Command;
use tokio::sync::{mpsc, oneshot, watch};
use zeroize::Zeroizing;

use crate::auth::{
    AuthorizedKeysBundle, ServerAuthOverrides, UserAccountSummary,
    enforce_root_forced_command_policy, resolve_authorized_keys_bundle,
    resolve_authorized_keys_verifier, resolve_effective_policy, verify_password,
};

const HOST_BINDING_MAGIC: &[u8; 6] = b"OXSSH1";
const SESSION_HOLDER_READY_TIMEOUT: Duration = Duration::from_secs(10);

/// Serializable mirror of [`oxssh_crypto::PermitTarget`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WirePermitTarget {
    pub host: Option<String>,
    pub port: Option<u16>,
}

/// Public host key identity returned by the privileged parent (never includes private material).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostPublicInfo {
    pub host_public_key_openssh: String,
    pub host_fingerprint_sha256: String,
    pub x25519_public_bytes: [u8; 32],
}

/// Parent-produced host key signature over an arbitrary domain-separated transcript.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedHostTranscript {
    pub signature_blob: Vec<u8>,
    pub host_public_key_openssh: String,
    pub host_fingerprint_sha256: String,
}

/// Keyboard-interactive challenge returned when further prompts are required.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivsepAuthChallenge {
    pub name: String,
    pub instruction: String,
    pub prompts: Vec<(String, bool)>,
}

/// Effective server policy paired with resolved OS user account metadata.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EffectivePolicyBundle {
    pub effective: EffectiveServerConfig,
    pub account: UserAccountSummary,
}

/// PTY parameters for a spawned session.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpawnPtySpec {
    pub term: String,
    pub size: WindowSize,
}

// These types carry password responses, exporter material, key options
// and client-provided command lines. Never dump a payload on an IPC error.
macro_rules! private_debug {
    ($($name:ty),+) => {
        $(impl std::fmt::Debug for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(concat!(stringify!($name), "([REDACTED])"))
            }
        })+
    };
}
private_debug!(PrivsepAuthMethod, PrivsepRequest, PrivsepResponse);

enum PrivsepActorCmd {
    Request {
        req: Box<PrivsepRequest>,
        reply: oneshot::Sender<Result<PrivsepResponse>>,
    },
    ResolveVerifierDirect {
        username: String,
        peer_ip: IpAddr,
        reply: oneshot::Sender<Result<(Arc<AuthorizedKeysVerifier>, EffectiveServerConfig)>>,
    },
}

/// Cloneable, zero-lock handle to the privilege-separated authentication, signing, and
/// session-spawning authority.
///
/// Runs identically whether backed by an in-process actor (`--single-user` / `--no-privsep` /
/// Windows) or an IPC multiplexer talking to the privileged parent (`--privsep-net-child`).
#[derive(Clone)]
pub struct PrivsepAuthHandle {
    authority: Option<Arc<InProcessPrivsepConfig>>,
    tx: mpsc::Sender<PrivsepActorCmd>,
}

enum PendingIpcWaiter {
    Raw(oneshot::Sender<Result<PrivsepResponse>>),
    Verifier(oneshot::Sender<Result<(Arc<AuthorizedKeysVerifier>, EffectiveServerConfig)>>),
}

// ============================================================================
// Privileged Parent Server Loop (Dispatches Child IPC Requests)
// ============================================================================

/// Privileged parent IPC server driving requests from the unprivileged network child.
pub struct PrivsepParentServer;

pub mod broker;
mod exec_grants;

#[cfg(test)]
mod tests;

// ============================================================================
// Wire-serializable Privsep IPC Types
// ============================================================================

/// Framed envelope carrying a request or response across the privsep IPC channel.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivsepFrame<T> {
    pub request_id: u64,
    pub payload: T,
}

impl From<&PermitTarget> for WirePermitTarget {
    fn from(p: &PermitTarget) -> Self {
        Self {
            host: p.host.clone(),
            port: p.port,
        }
    }
}

mod wire_authorized_permissions;
pub use wire_authorized_permissions::*;
mod spawn_session_request_types;
pub use spawn_session_request_types::*;
mod write_framed;
pub use write_framed::*;
mod privsep_auth_handle_in_process;

impl PendingIpcWaiter {
    fn complete(self, res: Result<PrivsepResponse>) -> Option<ResumeSecret> {
        match self {
            Self::Raw(tx) => match tx.send(res) {
                Err(Ok(PrivsepResponse::AuthVerified(out))) => out.exec_grant,
                _ => None,
            },
            Self::Verifier(tx) => {
                let mapped = res.and_then(|resp| match resp {
                    PrivsepResponse::AuthorizedKeys { bundle, effective } => {
                        let verifier = bundle.into_verifier()?;
                        Ok((Arc::new(verifier), *effective))
                    }
                    other => Err(OxError::Protocol(format!(
                        "unexpected privsep response to ResolveAuthorizedKeys: {other:?}"
                    ))),
                });
                let _ = tx.send(mapped);
                None
            }
        }
    }
}

mod execute_privileged_request;
mod privsep_parent_server;
use execute_privileged_request::*;
mod verify_auth_in_parent;
use verify_auth_in_parent::*;
mod session_holder_launch_spec_types;
pub use session_holder_launch_spec_types::*;
mod session_in_parent;
pub use session_in_parent::*;
mod session_holder_subprocess;
pub use session_holder_subprocess::*;
mod prebound_sockets;
pub use prebound_sockets::*;

fn encode_der_octet_string(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 6);
    out.push(0x04);
    let len = payload.len();
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let be = (len as u64).to_be_bytes();
        let first_nz = be.iter().position(|&b| b != 0).unwrap_or(be.len() - 1);
        let slice = &be[first_nz..];
        out.push(0x80 | (slice.len() as u8));
        out.extend_from_slice(slice);
    }
    out.extend_from_slice(payload);
    out
}

/// Convert configured `session_timeout_secs` into a [`SessionHolder`] idle timeout.
///
/// `0` explicitly disables detached session expiry (`Duration::ZERO` = infinite).
/// Non-zero finite values are clamped to at least 10 seconds so brief network blips
/// never kill a detached session prematurely.
fn effective_session_idle_timeout(secs: u64) -> Duration {
    if secs == 0 {
        Duration::ZERO
    } else {
        Duration::from_secs(secs.max(10))
    }
}

impl PrivsepAuthHandle {
    pub(crate) async fn resume_account_allowed(&self, user: &str, peer_ip: IpAddr) -> bool {
        matches!(self.send_request(PrivsepRequest::CheckResumeAccount {
            username: user.to_owned(),peer_ip
        }).await,Ok(PrivsepResponse::EffectivePolicy(policy)) if policy.effective.login_allowed)
    }
}

//! RAM-only `ForwardGrantStore` for zero-interaction forwarding reauthentication.
//!
//! Security guarantees:
//! - Strictly RAM-only: grants and secrets are NEVER written to disk.
//! - Secrets live in `Zeroizing<[u8; 32]>` and are zeroized immediately on revocation,
//!   idle expiry (24h TTL), eviction, or process drop.
//! - Zero locks: single-owner Tokio actor communicating over typed `mpsc`/`oneshot` channels.
//! - Constant-time secret verification (`ct_eq_sha256`) + username match + live policy
//!   (`login_allowed`, `!disable_forwarding`) and `/run/nologin` re-verification.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use oxssh_config::{
    AllowForwarding, EffectiveServerConfig, PermitTunnel, ServerGatewayPorts,
};
use oxssh_core::actor::ask;
use oxssh_core::{OxError, Result, ResumeSecret, SessionId};
use oxssh_crypto::{AuthorizedGrantConstraints, AuthorizedPermissions, ct_eq_sha256};
use oxssh_platform::check_nologin_in_paths;
use oxssh_transport::OxConnectionId;
use oxssh_transport::oxssh_quic::ForwardResumeAuthRequest;
use tokio::sync::{mpsc, oneshot};
use zeroize::Zeroizing;

use crate::auth::UserAccountSummary;
use crate::privsep_ipc::PrivsepAuthHandle;

/// Default idle TTL for RAM-only forwarding grants (24 hours).
pub(crate) const GRANT_IDLE_TTL: Duration = Duration::from_secs(24 * 60 * 60);
/// Hard absolute ceiling for any RAM-only forwarding grant regardless of activity (24 hours).
pub(crate) const GRANT_MAX_LIFETIME: Duration = Duration::from_secs(24 * 60 * 60);
/// Maximum concurrent RAM-only grants retained per user.
pub(crate) const MAX_GRANTS_PER_USER: usize = 64;
/// Maximum concurrent RAM-only grants retained across the entire daemon.
pub(crate) const MAX_TOTAL_GRANTS: usize = 2048;

/// Immutable forwarding authorization snapshot captured at grant mint time.
#[derive(Clone)]
pub(crate) struct ForwardGrantSnapshot {
    pub(crate) username: String,
    #[allow(dead_code)]
    pub(crate) account: UserAccountSummary,
    pub(crate) effective: EffectiveServerConfig,
    pub(crate) permissions: AuthorizedPermissions,
    pub(crate) auth_pubkey_openssh: Option<String>,
    pub(crate) constraints: AuthorizedGrantConstraints,
}

struct StoredGrant {
    secret: Zeroizing<[u8; 32]>,
    snapshot: ForwardGrantSnapshot,
    minted_at: Instant,
    last_used: Instant,
    minted_conn_id: Option<OxConnectionId>,
    attached_sessions: HashSet<SessionId>,
}

#[allow(clippy::large_enum_variant)]
enum GrantCmd {
    Mint {
        snapshot: ForwardGrantSnapshot,
        conn_id: Option<OxConnectionId>,
        sessions: Vec<SessionId>,
        reply: oneshot::Sender<Result<(SessionId, ResumeSecret)>>,
    },
    Verify {
        username: String,
        grant_id: SessionId,
        grant_secret: ResumeSecret,
        reply: oneshot::Sender<Option<ForwardGrantSnapshot>>,
    },
    Lookup {
        grant_id: SessionId,
        reply: oneshot::Sender<Option<ForwardGrantSnapshot>>,
    },
    Revoke {
        username: String,
        grant_id: SessionId,
        grant_secret: ResumeSecret,
        reply: oneshot::Sender<bool>,
    },
    AssociateSessionForConn {
        conn_id: OxConnectionId,
        session_id: SessionId,
        reply: oneshot::Sender<()>,
    },
    AssociateSessionForGrant {
        grant_id: SessionId,
        session_id: SessionId,
        reply: oneshot::Sender<()>,
    },
    OnSessionEnded {
        session_id: SessionId,
        reply: oneshot::Sender<Vec<SessionId>>,
    },
    #[cfg(test)]
    Count {
        reply: oneshot::Sender<usize>,
    },
}

/// Cheaply cloneable, zero-lock handle to the RAM-only forwarding grant actor.
#[derive(Clone)]
pub(crate) struct ForwardGrantStore {
    tx: mpsc::Sender<GrantCmd>,
}

impl ForwardGrantStore {
    pub(crate) fn spawn() -> Self {
        Self::spawn_with_ttls(
            GRANT_IDLE_TTL,
            GRANT_MAX_LIFETIME,
            MAX_GRANTS_PER_USER,
            MAX_TOTAL_GRANTS,
        )
    }

    #[cfg(test)]
    pub(crate) fn spawn_with_limits(
        idle_ttl: Duration,
        max_per_user: usize,
        max_total: usize,
    ) -> Self {
        Self::spawn_with_ttls(idle_ttl, GRANT_MAX_LIFETIME, max_per_user, max_total)
    }

    pub(crate) fn spawn_with_ttls(
        idle_ttl: Duration,
        max_lifetime: Duration,
        max_per_user: usize,
        max_total: usize,
    ) -> Self {
        let (tx, rx) = mpsc::channel::<GrantCmd>(256);
        tokio::spawn(store_actor::run_grant_actor(
            rx,
            idle_ttl,
            max_lifetime,
            max_per_user,
            max_total,
        ));
        Self { tx }
    }

    #[cfg(test)]
    pub(crate) async fn mint(
        &self,
        snapshot: ForwardGrantSnapshot,
    ) -> Result<(SessionId, ResumeSecret)> {
        self.mint_for_conn(snapshot, None, Vec::new()).await
    }

    pub(crate) async fn mint_for_conn(
        &self,
        snapshot: ForwardGrantSnapshot,
        conn_id: Option<OxConnectionId>,
        sessions: Vec<SessionId>,
    ) -> Result<(SessionId, ResumeSecret)> {
        ask(&self.tx, |reply| GrantCmd::Mint { snapshot, conn_id, sessions, reply }).await?
    }

    pub(crate) async fn verify(
        &self,
        username: &str,
        grant_id: SessionId,
        grant_secret: &ResumeSecret,
    ) -> Option<ForwardGrantSnapshot> {
        ask(&self.tx, |reply| GrantCmd::Verify {
            username: username.to_owned(),
            grant_id,
            grant_secret: grant_secret.clone(),
            reply,
        })
        .await
        .ok()
        .flatten()
    }

    pub(crate) async fn lookup(&self, grant_id: SessionId) -> Option<ForwardGrantSnapshot> {
        ask(&self.tx, |reply| GrantCmd::Lookup { grant_id, reply }).await.ok().flatten()
    }

    pub(crate) async fn revoke(
        &self,
        username: &str,
        grant_id: SessionId,
        grant_secret: &ResumeSecret,
    ) -> bool {
        ask(&self.tx, |reply| GrantCmd::Revoke {
            username: username.to_owned(),
            grant_id,
            grant_secret: grant_secret.clone(),
            reply,
        })
        .await
        .unwrap_or(false)
    }

    pub(crate) async fn associate_session_for_conn(
        &self,
        conn_id: OxConnectionId,
        session_id: SessionId,
    ) {
        let _ = ask(&self.tx, |reply| GrantCmd::AssociateSessionForConn {
            conn_id, session_id, reply,
        })
        .await;
    }

    pub(crate) async fn associate_session_for_grant(&self, grant_id: SessionId, session_id: SessionId) {
        let _ = ask(&self.tx, |reply| GrantCmd::AssociateSessionForGrant {
            grant_id, session_id, reply,
        })
        .await;
    }

    pub(crate) async fn on_session_ended(&self, session_id: SessionId) -> Vec<SessionId> {
        ask(&self.tx, |reply| GrantCmd::OnSessionEnded { session_id, reply })
            .await
            .unwrap_or_default()
    }

    #[cfg(test)]
    pub(crate) async fn count(&self) -> usize {
        ask(&self.tx, |reply| GrantCmd::Count { reply }).await.unwrap_or(0)
    }
}

mod policy;
mod store_actor;
pub(crate) use policy::{
    revalidate_grant_for_peer, spawn_forward_resume_verifier, strip_agent_x11_perms,
};
#[cfg(test)]
pub(crate) use policy::effective_with_grant;

#[cfg(test)]
mod tests;

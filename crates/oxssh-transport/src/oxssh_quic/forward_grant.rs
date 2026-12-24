//! RAM-only `ForwardGrant` transport plumbing (`FORWARD_RESUME_V1`, tags 79/80/81).
//! Keeps `OxServerEvent` and `OxMessage` backwards-compatible while enforcing strict
//! connection scoping (`FullAccount`, `SessionResume`, `ForwardGrant`).

use super::*;

/// Dedicated `attempt_idx` tagged by the warm TCP `QMUX` companion bonding task so both
/// client and server schedulers keep TCP `QMUX` strictly standby-only while UDP is healthy.
pub(crate) const TCP_COMPANION_ATTEMPT_IDX: u8 = 100;

/// Dedicated `attempt_idx` tagged by `TcpCompanionMode::Auto` on-demand failover once direct UDP
/// has already stalled for `FAILOVER_STALL` (~2s), instructing the server bond to activate
/// standby failover immediately without waiting for the first client data stripe.
pub(crate) const TCP_COMPANION_ACTIVE_FAILOVER_ATTEMPT_IDX: u8 = 101;

/// Authentication scope of an `oxssh/1` connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConnectionScope {
    /// Full account-authenticated connection (pubkey, password, keyboard-interactive).
    FullAccount,
    /// Session-scoped reconnect connection (`SessionResume` 0-RTT or 1-RTT).
    SessionResume(SessionId),
    /// Forwarding-only connection authenticated via `AuthFrame::ForwardResume`.
    ForwardGrant(SessionId),
}

/// Pre-auth verification request for `AuthFrame::ForwardResume` (tag 81).
pub struct ForwardResumeAuthRequest {
    pub username: String,
    pub peer_addr: SocketAddr,
    pub grant_id: SessionId,
    pub grant_secret: ResumeSecret,
    pub reply: oneshot::Sender<Option<AuthorizedPermissions>>,
}

/// Post-auth grant operation arriving on tag-79 (`Mint`/`Revoke`) or tag-80 (`Bind`) bi-streams.
#[non_exhaustive]
pub enum ForwardGrantOp {
    Mint,
    Revoke {
        grant_id: SessionId,
        grant_secret: ResumeSecret,
    },
    Bind {
        grant_id: SessionId,
        grant_secret: ResumeSecret,
    },
}

/// Post-auth grant RPC delivered to the server backend actor.
pub struct ForwardGrantStreamRequest {
    pub conn: OxServerConnectionHandle,
    pub op: ForwardGrantOp,
    pub reply: oneshot::Sender<ForwardGrantReply>,
}

#[derive(Clone)]
pub(super) enum LeaseHandlerState {
    Pending,
    Disabled,
    Enabled(mpsc::Sender<LeaseOpen>),
}

impl OxMultipathHub {
    /// Register a lock-free actor verifying pre-auth `AuthFrame::ForwardResume` requests.
    pub fn set_forward_resume_handler(&self, tx: mpsc::Sender<ForwardResumeAuthRequest>) {
        self.forward_resume_handler.send_replace(Some(tx));
    }

    /// Register a lock-free actor handling post-auth `ForwardGrantCtrl` / `ForwardGrantBind` RPCs.
    pub fn set_forward_grant_handler(&self, tx: mpsc::Sender<ForwardGrantStreamRequest>) {
        self.forward_grant_handler.send_replace(Some(tx));
    }
}

impl OxServerConnectionHandle {
    /// Return the connection's authentication scope.
    pub fn connection_scope(&self) -> ConnectionScope {
        if let Some(sid) = self.scoped_session_id {
            ConnectionScope::SessionResume(sid)
        } else if let Some(gid) = self.forward_grant_id {
            ConnectionScope::ForwardGrant(gid)
        } else {
            ConnectionScope::FullAccount
        }
    }

    /// Return the forwarding grant ID if this connection authenticated via `AuthFrame::ForwardResume`.
    pub fn forward_grant_id(&self) -> Option<SessionId> {
        self.forward_grant_id
    }

    /// Return `true` when this connection is strictly forwarding-only (`ConnectionScope::ForwardGrant`).
    pub fn is_forward_grant_only(&self) -> bool {
        self.forward_grant_id.is_some()
    }

    /// Return the OpenSSH public key or certificate string used to authenticate this connection.
    pub fn authed_pubkey_openssh(&self) -> Option<&str> {
        self.authed_pubkey_openssh.as_deref()
    }

    /// Clear any bound `ForwardGrant` key permissions installed on this connection handle.
    pub fn clear_bound_permissions(&self) {
        self.bound_permissions.send_replace(None);
    }

    /// Subscribe to the current per-binding cancellation signal (`true` once the bound
    /// `ForwardGrant` is revoked, replaced, or disconnected).
    pub fn subscribe_forward_cancel(&self) -> watch::Receiver<bool> {
        self.forward_cancel.borrow().subscribe()
    }

    /// Immediately cancel all active direct forwarding relays spawned under the current
    /// `ForwardGrant` binding on this connection.
    pub fn cancel_bound_forward_relays(&self) {
        let prev = self
            .forward_cancel
            .send_replace(Arc::new(watch::channel(false).0));
        let _ = prev.send(true);
    }

    /// Mark forwarding leases explicitly disabled on a bare `SessionResume` connection so
    /// unauthorized lease attempts reject immediately instead of waiting for timeout.
    pub fn disable_forward_leases(&self) {
        self.lease_handler
            .send_replace(LeaseHandlerState::Disabled);
    }

    /// Enable forwarding leases and install snapshotted key permissions after a verified
    /// `ForwardGrantBind` on a `SessionResume` connection (keeping `scoped_session_id` intact).
    pub fn enable_forward_leases_for_grant(
        &self,
        tx: mpsc::Sender<LeaseOpen>,
        permissions: AuthorizedPermissions,
    ) {
        self.bound_permissions.send_replace(Some(permissions));
        self.lease_handler
            .send_replace(LeaseHandlerState::Enabled(tx));
    }

    /// Clone this handle with `permissions` refreshed from any bound `ForwardGrant` snapshot.
    pub(super) fn with_effective_permissions(&self) -> Self {
        let mut cloned = self.clone();
        if let Some(bound) = self.bound_permissions.borrow().clone() {
            cloned.permissions = bound;
        }
        cloned
    }

    /// Wait until the backend has processed `Authenticated` and initialized connection state.
    pub(super) async fn wait_backend_ready(&self) -> bool {
        let mut rx = self.lease_handler.subscribe();
        tokio::time::timeout(
            Duration::from_secs(5),
            rx.wait_for(|state| !matches!(state, LeaseHandlerState::Pending)),
        )
        .await
        .is_ok_and(|res| res.is_ok())
    }
}

impl OxQuicServer {
    pub(super) async fn verify_forward_resume(
        &self,
        username: &str,
        peer_addr: SocketAddr,
        grant_id: SessionId,
        grant_secret: ResumeSecret,
    ) -> Option<AuthorizedPermissions> {
        let handler = self.multipath_hub.forward_resume_handler.borrow().clone()?;
        let (reply_tx, reply_rx) = oneshot::channel();
        if handler
            .send(ForwardResumeAuthRequest {
                username: username.to_owned(),
                peer_addr,
                grant_id,
                grant_secret,
                reply: reply_tx,
            })
            .await
            .is_err()
        {
            return None;
        }
        tokio::time::timeout(Duration::from_secs(5), reply_rx)
            .await
            .ok()
            .and_then(|r| r.ok())
            .flatten()
    }

    pub(super) async fn dispatch_forward_grant_op(
        &self,
        conn_h: &OxServerConnectionHandle,
        op: ForwardGrantOp,
    ) -> ForwardGrantReply {
        if !conn_h.wait_backend_ready().await {
            return ForwardGrantReply {
                ok: false,
                grant_id: None,
                grant_secret: None,
                message: "connection not ready".into(),
            };
        }
        let Some(handler) = self.multipath_hub.forward_grant_handler.borrow().clone() else {
            return ForwardGrantReply {
                ok: false,
                grant_id: None,
                grant_secret: None,
                message: "forwarding grants unavailable".into(),
            };
        };
        let (reply_tx, reply_rx) = oneshot::channel();
        if handler
            .send(ForwardGrantStreamRequest {
                conn: conn_h.clone(),
                op,
                reply: reply_tx,
            })
            .await
            .is_err()
        {
            return ForwardGrantReply {
                ok: false,
                grant_id: None,
                grant_secret: None,
                message: "forwarding grant backend unavailable".into(),
            };
        }
        tokio::time::timeout(Duration::from_secs(5), reply_rx)
            .await
            .ok()
            .and_then(|r| r.ok())
            .unwrap_or(ForwardGrantReply {
                ok: false,
                grant_id: None,
                grant_secret: None,
                message: "forwarding grant request timed out".into(),
            })
    }
}

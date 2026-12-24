//! Structured non-transient client notices and lock-free RAM-only `ForwardGrant` accessors.
use super::*;
use oxssh_core::{ResumeSecret, SessionId};
use tokio::sync::broadcast;

/// Severity level for structured client forwarding notices.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ClientNoticeSeverity {
    Info,
    Warning,
    Error,
}

/// Structured notice emitted ONLY for genuine unexpected/unrecoverable forwarding failures
/// (e.g. policy denial, explicit auth rejection after server restart, or permanently lost
/// reverse bind port). Never emitted for transient network instability or automatic retrying.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientNotice {
    pub title: String,
    pub message: String,
    pub severity: ClientNoticeSeverity,
}

impl ClientNotice {
    pub fn info(title: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            title: title.into(),
            message: message.into(),
            severity: ClientNoticeSeverity::Info,
        }
    }

    pub fn warning(title: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            title: title.into(),
            message: message.into(),
            severity: ClientNoticeSeverity::Warning,
        }
    }

    pub fn error(title: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            title: title.into(),
            message: message.into(),
            severity: ClientNoticeSeverity::Error,
        }
    }
}

impl ForwardRegistryHandle {
    /// Subscribe to structured non-transient forwarding notices (e.g. for TUI overlay / banner).
    pub fn subscribe_notices(&self) -> broadcast::Receiver<ClientNotice> {
        self.notice_tx.subscribe()
    }

    /// Return a cloneable sender for emitting structured [`ClientNotice`] events.
    pub fn notice_sender(&self) -> broadcast::Sender<ClientNotice> {
        self.notice_tx.clone()
    }

    /// Emit a structured [`ClientNotice`] to any subscribed UI/logger listeners.
    pub fn emit_notice(&self, notice: ClientNotice) {
        let _ = self.notice_tx.send(notice);
    }

    /// Return `true` if any active `-L`/`-R`/`-D` forward or `-w` tunnel is registered.
    pub(crate) fn has_forwards(&self) -> bool {
        !self.snapshot.borrow().is_empty() || self.tunnel.is_some()
    }

    /// Read the current in-memory RAM-only forwarding grant `(grant_id, grant_secret)`, if any.
    pub(crate) fn forward_grant(&self) -> Option<(SessionId, ResumeSecret)> {
        self.forward_grant.borrow().clone()
    }

    /// Update or clear the in-memory RAM-only forwarding grant.
    pub(crate) fn set_forward_grant(&self, grant: Option<(SessionId, ResumeSecret)>) {
        self.forward_grant.send_replace(grant);
    }

    /// Register the client's shared account/forwarding transport watch channel so a
    /// `ForwardGrantBind` on a reconnected shell connection updates ControlMaster, netmon,
    /// and `forward_recovery` atomically.
    pub(crate) fn set_account_transport_tx(&self, tx: watch::Sender<ClientTransport>) {
        self.account_tx.send_replace(Some(tx));
    }

    /// Publish a replacement transport onto the registered account watch channel, if any.
    pub(crate) fn publish_account_transport(&self, transport: ClientTransport) {
        if let Some(tx) = self.account_tx.borrow().as_ref() {
            tx.send_replace(transport);
        }
    }

    /// Return the currently active `OxQuicClient` from the forwarding connector, if any.
    pub(crate) fn current_ox_quic(&self) -> Option<OxQuicClient> {
        match &*self.link.borrow() {
            ForwardConnector::Transport(t) => t.as_ox_quic().cloned(),
            ForwardConnector::DirectLocal => None,
        }
    }
}

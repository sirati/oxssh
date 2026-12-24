use super::*;

pub(super) enum PreAuthOutcome {
    Primary(Box<PreAuthSuccess>),
    MultipathSibling {
        group_id: MultipathGroupId,
        path_id: PathId,
        standby: bool,
        failover_active: bool,
        ctrl_send: quinn::SendStream,
        ctrl_recv: quinn::RecvStream,
    },
}

pub(super) struct PrimaryServerMultipath {
    pub(super) group_id: MultipathGroupId,
    pub(super) path_id: PathId,
    pub(super) inbound_tx: mpsc::Sender<(PathId, StripeFrame)>,
    pub(super) outbound_pump: JoinHandle<()>,
    pub(super) metrics_task: JoinHandle<()>,
}

pub(super) struct FsZeroRttAuth {
    pub(super) handshake_id: HandshakeId,
    pub(super) attempt_idx: u8,
    pub(super) username: String,
    pub(super) capabilities: Capabilities,
    pub(super) permissions: AuthorizedPermissions,
    pub(super) zero_rtt_fresh: Option<ZeroRttFreshInfo>,
    pub(super) resumed_session: Option<SessionId>,
    pub(super) scoped_session_id: Option<SessionId>,
    pub(super) authed_pubkey_openssh: Option<String>,
    pub(super) authed_pubkey_fingerprint: Option<String>,
}

pub(super) enum FsZeroRttStep {
    Authenticated(Box<FsZeroRttAuth>),
    ContinueAuthLoop {
        handshake_id: HandshakeId,
        attempt_idx: u8,
        username: String,
        capabilities: Capabilities,
    },
    FallbackToClientHello,
}

pub(super) struct PreAuthSuccess {
    pub(super) handshake_id: HandshakeId,
    pub(super) attempt_idx: u8,
    pub(super) username: String,
    pub(super) capabilities: Capabilities,
    pub(super) permissions: AuthorizedPermissions,
    pub(super) ctrl_send: quinn::SendStream,
    pub(super) ctrl_recv: quinn::RecvStream,
    pub(super) zero_rtt_fresh: Option<ZeroRttFreshInfo>,
    pub(super) resumed_session: Option<SessionId>,
    pub(super) scoped_session_id: Option<SessionId>,
    pub(super) forward_grant_id: Option<SessionId>,
    pub(super) authed_pubkey_openssh: Option<String>,
    pub(super) authed_pubkey_fingerprint: Option<String>,
}

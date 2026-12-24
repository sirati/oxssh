use super::*;

/// Globally unique connection identifier assigned by [`OxQuicServer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct OxConnectionId(pub u64);

/// Dynamic per-user `authorized_keys` resolver for [`OxQuicServer`].
pub type OxAuthorizedKeysResolver = Arc<
    dyn Fn(
            String,
            IpAddr,
        ) -> Pin<Box<dyn Future<Output = Result<Arc<AuthorizedKeysVerifier>>> + Send>>
        + Send
        + Sync,
>;

/// Source of public key authorization for [`OxQuicServer`].
#[derive(Clone)]
pub enum OxPubkeyAuthSource {
    Disabled,
    Static(Arc<AuthorizedKeysVerifier>),
    Dynamic(OxAuthorizedKeysResolver),
}

// ============================================================================
// Server-Side Lock-Free Multipath Group & Bond Hub
// ============================================================================

pub(super) struct ServerGroupBondEntry {
    pub(super) group_secret: [u8; 32],
    pub(super) primary_conn_id: OxConnectionId,
    pub(super) bond: MultipathBondHandle,
    pub(super) inbound_tx: mpsc::Sender<(PathId, StripeFrame)>,
    pub(super) delivered_rx: Option<mpsc::Receiver<DeliveredFrame>>,
    pub(super) live_paths: usize,
}

pub(super) type EnsurePrimaryResult = Result<(
    MultipathGroupId,
    [u8; 32],
    PathId,
    MultipathBondHandle,
    mpsc::Sender<(PathId, StripeFrame)>,
    bool,
)>;

pub(super) enum ServerMultipathCmd {
    EnsurePrimaryGroup {
        handshake_id: HandshakeId,
        primary_conn_id: OxConnectionId,
        peer_addr: SocketAddr,
        attempt_idx: u8,
        exporter_secret: [u8; 32],
        initial_metrics: PathMetrics,
        primary_out_tx: mpsc::Sender<StripeFrame>,
        reply: oneshot::Sender<EnsurePrimaryResult>,
    },
    AttachSiblingBond {
        group_id: MultipathGroupId,
        path_id: PathId,
        metrics: PathMetrics,
        standby: bool,
        out_tx: mpsc::Sender<StripeFrame>,
        reply: oneshot::Sender<SiblingBondAttachResult>,
    },
    DetachPath {
        group_id: MultipathGroupId,
        path_id: PathId,
        reply: oneshot::Sender<()>,
    },
    GetBond {
        group_id: MultipathGroupId,
        reply: oneshot::Sender<Option<MultipathBondHandle>>,
    },
    TakeDeliveredRx {
        group_id: MultipathGroupId,
        reply: oneshot::Sender<Option<mpsc::Receiver<DeliveredFrame>>>,
    },
    GetGroupForConn {
        conn_id: OxConnectionId,
        reply: oneshot::Sender<Option<MultipathGroupId>>,
    },
}

/// Lock-free query asking the server backend which authentication methods are
/// currently permitted for `(username, peer_ip)` on `oxssh/1`.
pub struct AuthMethodsQueryRequest {
    pub username: String,
    pub peer_ip: IpAddr,
    pub reply: oneshot::Sender<Vec<String>>,
}

/// Cloneable, lock-free server-side multipath group registry and stripe bond coordinator.
///
/// Can be shared across multiple [`crate::dual_listener::DualServer`] / [`OxQuicServer`] listeners (for example,
/// simultaneous IPv4 + IPv6 or multi-interface listeners) so primary and sibling connections
/// arriving on different local addresses bond seamlessly into one logical multipath group.
#[derive(Clone)]
pub struct OxMultipathHub {
    pub(super) bulk_registry: BulkSidecarRegistry,
    pub(super) relay_registry: crate::trusted_relay::RelayRegistry,
    pub(super) next_conn_id: Arc<AtomicU64>,
    pub(super) groups: MultipathGroupHandle,
    pub(super) cmd_tx: mpsc::Sender<ServerMultipathCmd>,
    pub(super) auth_methods_handler: watch::Sender<Option<mpsc::Sender<AuthMethodsQueryRequest>>>,
    pub(super) forward_resume_handler:
        watch::Sender<Option<mpsc::Sender<ForwardResumeAuthRequest>>>,
    pub(super) forward_grant_handler:
        watch::Sender<Option<mpsc::Sender<ForwardGrantStreamRequest>>>,
}

/// Callback checking whether a username should be denied login due to `/run/nologin`
/// (returns `Some(message)` to notify and reject the user, or `None` to allow login).
pub type OxNologinCheck = Arc<dyn Fn(&str) -> Option<String> + Send + Sync>;

/// Metadata delivered when a client authenticated via 0-RTT `FreshConnect`.
#[derive(Debug, Clone)]
pub struct ZeroRttFreshInfo {
    pub public_key: PublicKey,
    pub initial_command: Option<String>,
    pub pty: Option<WindowSize>,
}

/// Server-side responder for sending `OxMessage::ChannelResponse` on a newly opened client stream.
///
/// Dropping without calling [`accept`](Self::accept) or [`reject`](Self::reject) resets the stream
/// cleanly so the peer never hangs.
pub struct OxChannelResponder {
    pub(super) send: Option<quinn::SendStream>,
}

/// Server-side responder for UDP channel opens (`DirectUdpOpen`, `ReverseUdpListen`, `ProxyJumpUdpOpen`).
///
/// Calling [`accept`](Self::accept) writes `ChannelResponse { ok: true, .. }` and constructs a
/// live bidirectional [`OxUdpChannel`] registered with the connection's QUIC datagram router.
pub struct OxUdpChannelResponder {
    pub(super) channel_id: u32,
    pub(super) conn: quinn::Connection,
    pub(super) demux: DatagramDemuxHandle,
    pub(super) send: Option<quinn::SendStream>,
    pub(super) recv: Option<quinn::RecvStream>,
    pub(super) adaptive_socket: Option<watch::Receiver<Option<Arc<AdaptiveRedundancySocket>>>>,
}

/// Reply payload for control-plane RPCs (`ReverseTcpListen`, `StreamLocalListen`, `Agent`, `X11`).
#[derive(Debug, Clone)]
pub struct OxControlReply {
    pub ok: bool,
    pub bound_port: Option<u16>,
    pub message: String,
}

/// Cloneable server-side handle for an authenticated `oxssh/1` connection.
#[derive(Clone)]
pub struct OxServerConnectionHandle {
    pub(super) lease_handler: watch::Sender<LeaseHandlerState>,
    pub(super) bound_permissions: watch::Sender<Option<AuthorizedPermissions>>,
    pub(super) forward_cancel: watch::Sender<Arc<watch::Sender<bool>>>,
    pub(crate) relay_bytes: Arc<AtomicU64>,
    pub(crate) relay_registry: crate::trusted_relay::RelayRegistry,
    pub conn_id: OxConnectionId,
    pub username: String,
    pub peer_addr: SocketAddr,
    pub capabilities: Capabilities,
    pub permissions: AuthorizedPermissions,
    /// When `Some(sid)`, this connection authenticated using a session-scoped credential
    /// (`SessionReconnect` 0-RTT or `SessionResume` 1-RTT/0-RTT) and is strictly restricted
    /// to resuming/managing ONLY `sid` (never opening new sessions or touching other sessions).
    pub scoped_session_id: Option<SessionId>,
    /// When `Some(grant_id)`, this connection authenticated via `AuthFrame::ForwardResume`
    /// and is strictly restricted to forwarding (cannot open/resume/list/end sessions or
    /// register 0-RTT challenges).
    pub(super) forward_grant_id: Option<SessionId>,
    pub(super) authed_pubkey_openssh: Option<String>,
    pub(super) auth_key_algorithm: Option<String>,
    pub(super) conn: quinn::Connection,
    pub(super) ctrl_out_tx: mpsc::Sender<OxMessage>,
    pub(super) multipath_hub: OxMultipathHub,
}

/// Lock-free native `"oxssh/1"` QUIC server handler.
#[derive(Clone)]
pub struct OxQuicServer {
    pub(super) config: Arc<OxQuicServerConfig>,
    pub(super) next_conn_id: Arc<AtomicU64>,
    pub(super) multipath_hub: OxMultipathHub,
    pub(super) bulk_registry: BulkSidecarRegistry,
    pub(super) relay_registry: crate::trusted_relay::RelayRegistry,
    pub(super) notice_tx: broadcast::Sender<SystemNoticeEvent>,
}

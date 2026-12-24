use super::*;

pub(super) type BondInboundTx = mpsc::Sender<(PathId, StripeFrame)>;
pub(super) type SiblingBondAttachResult = Result<(MultipathBondHandle, BondInboundTx)>;
pub(super) type ZeroRttChallengeReply = Result<(String, Vec<IssuedChallengeWire>)>;

pub(super) enum ClientControlCmd {
    Ping {
        reply: oneshot::Sender<Result<Duration>>,
    },
    SendRedundancyFeedback {
        raw_loss_ppm: u32,
        recommended_factor: u8,
    },
    SendKeystrokeChaff {
        padding: Vec<u8>,
    },
    ListSessions {
        reply: oneshot::Sender<Result<Vec<SessionSummary>>>,
    },
    EndSession {
        session_id: SessionId,
        reply: oneshot::Sender<Result<()>>,
    },
    ChannelRpc {
        msg: OxMessage,
        reply: oneshot::Sender<Result<(bool, Option<u16>, String)>>,
    },
    MigrateSocket {
        new_addr: SocketAddr,
        reply: oneshot::Sender<Result<SocketAddr>>,
    },
    RequestMultipathGroup {
        reply: oneshot::Sender<Result<(MultipathGroupId, [u8; 32], PathId)>>,
    },
    RegisterSiblingPath {
        path_id: PathId,
        metrics: PathMetrics,
        out_tx: mpsc::Sender<StripeFrame>,
        keep_alive: Arc<dyn Any + Send + Sync>,
        info: BondedPathInfo,
        endpoint: Option<quinn::Endpoint>,
        socket: Option<Arc<AdaptiveRedundancySocket>>,
        conn: quinn::Connection,
        reply: oneshot::Sender<SiblingBondAttachResult>,
    },
    SiblingClosed {
        path_id: PathId,
    },
    UpdateSiblingQmuxLinks {
        path_id: PathId,
        links: usize,
    },
    SetMultipathPolicy {
        policy: SplitPolicy,
        reply: oneshot::Sender<Result<()>>,
    },
    GetMultipathBond {
        reply: oneshot::Sender<Option<MultipathBondHandle>>,
    },
    TakeMultipathReceiver {
        reply: oneshot::Sender<Option<mpsc::Receiver<DeliveredFrame>>>,
    },
    RequestZeroRttChallenges {
        client_device_binding: [u8; 32],
        count: u8,
        reply: oneshot::Sender<ZeroRttChallengeReply>,
    },
    AttachKeepAlive {
        guard: Arc<dyn Any + Send + Sync>,
    },
    Shutdown,
}

pub(super) enum ClientInboundCmd {
    RegisterReverseTcp {
        bind_host: String,
        port: u16,
        tx: mpsc::Sender<OxReverseTcpStream>,
        ack: oneshot::Sender<()>,
    },
    UnregisterReverseTcp {
        bind_host: String,
        port: u16,
    },
    RegisterStreamLocal {
        socket_path: String,
        tx: mpsc::Sender<OxStreamLocalStream>,
        ack: oneshot::Sender<()>,
    },
    UnregisterStreamLocal {
        socket_path: String,
    },
    SetAgentSink {
        tx: mpsc::Sender<OxByteStream>,
        ack: oneshot::Sender<()>,
    },
    SetX11Sink {
        tx: mpsc::Sender<OxX11Channel>,
        ack: oneshot::Sender<()>,
    },
}

pub(super) enum PendingControlRpc {
    ListSessions(oneshot::Sender<Result<Vec<SessionSummary>>>),
    ChannelResponse(oneshot::Sender<Result<(bool, Option<u16>, String)>>),
    MultipathGroupGrant(oneshot::Sender<Result<(MultipathGroupId, [u8; 32], PathId)>>),
    ZeroRttChallengeReplenish(oneshot::Sender<ZeroRttChallengeReply>),
}

#[derive(Clone)]
pub(super) struct BondedPathSnapshot {
    pub(super) socket: Option<Arc<AdaptiveRedundancySocket>>,
    pub(super) endpoint: Option<quinn::Endpoint>,
    pub(super) info: BondedPathInfo,
    pub(super) conn: quinn::Connection,
}

pub(super) struct ActiveSibling {
    pub(super) _keep_alive: Arc<dyn Any + Send + Sync>,
    pub(super) snapshot: BondedPathSnapshot,
}

pub(super) struct ClientMultipathState {
    pub(super) group_id: MultipathGroupId,
    pub(super) group_secret: [u8; 32],
    pub(super) primary_path_id: PathId,
    pub(super) bond: MultipathBondHandle,
    pub(super) inbound_tx: mpsc::Sender<(PathId, StripeFrame)>,
    pub(super) delivered_rx: Option<mpsc::Receiver<DeliveredFrame>>,
    pub(super) primary_out_rx: mpsc::Receiver<StripeFrame>,
    pub(super) primary_metrics_task: JoinHandle<()>,
    pub(super) active_siblings: HashMap<PathId, ActiveSibling>,
}

// ============================================================================
// OxQuicClient
// ============================================================================

/// Lock-free, cheaply cloneable native `"oxssh/1"` QUIC client handle.
#[derive(Clone)]
pub struct OxQuicClient {
    pub(crate) trusted_route: Option<Arc<crate::trusted_relay::Route>>,
    pub(super) conn: quinn::Connection,
    pub(crate) endpoint: Option<quinn::Endpoint>,
    pub(super) transport_kind: OxTransportKind,
    pub(super) capabilities: Capabilities,
    pub(super) server_x25519_pub: Option<[u8; 32]>,
    pub(super) username: String,
    pub(super) handshake_id: HandshakeId,
    pub(super) attempt_idx: u8,
    pub(super) server_banner: Option<String>,
    pub(super) resumed_session: Option<SessionId>,
    pub(super) used_zero_rtt: bool,
    pub(super) auth_method: String,
    pub(super) auth_key_fingerprint: Option<String>,
    pub(super) qmux_links: Option<usize>,
    pub(super) host_key_status: Option<String>,
    pub(super) ctrl_tx: mpsc::Sender<ClientControlCmd>,
    pub(super) inbound_tx: mpsc::Sender<ClientInboundCmd>,
    pub(super) demux: DatagramDemuxHandle,
    pub(super) next_udp_channel_id: Arc<AtomicU32>,
    pub(super) next_sibling_path_id: Arc<AtomicU32>,
    pub(super) restart_rx: watch::Receiver<Option<u32>>,
    pub(super) system_notice_tx: broadcast::Sender<SystemNoticeEvent>,
    pub(super) handoff_rx: watch::Receiver<Option<SessionHandoffInfo>>,
    pub(super) handoffs_rx: watch::Receiver<Arc<HashMap<SessionId, SessionHandoffInfo>>>,
    pub(super) metrics_rx: watch::Receiver<FlakyMetrics>,
    pub(super) socket_rx: watch::Receiver<Option<Arc<AdaptiveRedundancySocket>>>,
    pub(super) bonded_paths_rx: watch::Receiver<usize>,
    pub(super) bonded_sibling_paths_rx: watch::Receiver<Vec<BondedPathSnapshot>>,
    pub(super) tcp_companion_rx: watch::Receiver<bool>,
    pub(super) multipath_policy_rx: watch::Receiver<SplitPolicy>,
    pub(super) multipath_group_rx: watch::Receiver<Option<MultipathGroupId>>,
    pub(super) shutdown_tx: watch::Sender<bool>,
}

pub(super) struct OxAuthOutcome {
    pub(super) server_x25519_pub: Option<[u8; 32]>,
    pub(super) method: String,
    pub(super) key_fingerprint: Option<String>,
}

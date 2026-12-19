use super::*;

pub(super) const MAX_RECENT_INPUT_ENTRIES: usize = 256;
pub(super) const MAX_RECENT_INPUT_BYTES: usize = 256 * 1024;
pub(super) const STDIN_READ_CHUNK_BYTES: usize = 256 * 1024;
/// Probe interval for background UDP path health checks (QUIC handles transient jitter natively).
pub(super) const UDP_HEALTH_PROBE_INTERVAL: Duration = Duration::from_secs(3);
pub(super) const UDP_HEALTH_STALL_MIN_TIMEOUT: Duration = Duration::from_secs(3);
pub(super) const UDP_HEALTH_STALL_MAX_TIMEOUT: Duration = Duration::from_secs(8);
/// Require multiple consecutive unanswered probes with zero UDP RX progress before failing over
/// to TCP `QMUX` so brief Wi-Fi/Tailscale jitter never tears down a healthy QUIC session.
pub(super) const UDP_HEALTH_STALL_CONSECUTIVE_MISSES: u32 = 3;
pub(super) const UDP_UPGRADE_INITIAL_INTERVAL: Duration = Duration::from_secs(10);
pub(super) const UDP_UPGRADE_MAX_INTERVAL: Duration = Duration::from_secs(60);
/// Bounded per-frame write timeout inside the dedicated `SessionWriter` task.
pub(super) const SESSION_WRITE_TIMEOUT: Duration = Duration::from_secs(15);
/// Bounded timeout for post-reconnect / post-upgrade setup RPCs (replay, agent/X11, resize).
pub(super) const POST_RECONNECT_SETUP_TIMEOUT: Duration = Duration::from_secs(5);
/// Maximum consecutive explicit `AuthFailed` errors during `SessionResume` reconnect before
/// concluding the remote session is permanently gone and tearing down cleanly.
pub(super) const MAX_SESSION_RESUME_AUTH_RETRIES: u32 = 3;

pub(super) type SessionChallengeReplenishItem = (String, [u8; 32], Vec<IssuedChallengeWire>);

#[allow(
    clippy::large_enum_variant,
    reason = "move the live transport directly during handoff"
)]
pub(super) enum ReconnectLoopOutcome {
    Connected(OxQuicClient, SessionResumedInfo, OxSessionStream),
    UserDisconnect,
    LocalDetached,
}

pub(super) enum SessionWriteCmd {
    Input {
        seq: u64,
        payload: Vec<u8>,
    },
    Ack(u64),
    WindowChange(WindowSize),
    ScreenDiffControl {
        enabled: bool,
        request_full_resync: bool,
    },
    ShellAssistConfig {
        enabled: bool,
        nested_passthrough: bool,
        max_history: u32,
    },
    ShellAssistPrefetch {
        prefix: String,
        is_filepath: bool,
        max_candidates: u16,
        max_depth: u8,
    },
    ShellAssistPayload {
        compressed_zstd: bool,
        payload: Vec<u8>,
    },
    Finish,
}

#[allow(
    clippy::large_enum_variant,
    reason = "move the live transport directly during handoff"
)]
pub(super) enum OxSessionEvent {
    RemoteMessage(Result<Option<OxMessage>>),
    WriteFailed(OxError),
    SignalDetach,
    SessionHandoff(SessionHandoffInfo),
    UdpStalled,
    UdpUpgrade(OxQuicClient),
    GracefulRestart(u32),
    SystemNotice(SystemNoticeEvent),
    FlakyMetrics(FlakyMetrics),
    ChaffFrame(ChaffFrame),
    AckTick,
    PendingTabTimeout(u64),
    OverlayCprTimeout(u64),
}

/// Bounded single-owner ring of recently sent `SessionInput` frames so keystrokes queued into a
/// blackholed UDP send buffer are seamlessly replayed (deduplicated by `seq`) on TCP `QMUX`
/// failover or `--session-holder` handoff with ZERO lost characters.
#[derive(Default)]
pub(super) struct RecentInputBuffer {
    pub(super) entries: VecDeque<(u64, Vec<u8>)>,
    pub(super) total_bytes: usize,
}

#[allow(
    clippy::large_enum_variant,
    reason = "move the live transport directly during handoff"
)]
pub(super) enum OxIoOutcome {
    Exited(i32),
    UserDisconnect,
    /// Local terminal detached (SIGHUP, SIGTERM, or revoked PTY on macOS reboot/quit):
    /// leave the remote persistent session running and preserve per-tab restore metadata!
    LocalDetached,
    ReconnectNeeded {
        retry_after: Option<Duration>,
        reason: Option<String>,
        prefer_tcp_qmux: bool,
    },
    /// Background UDP probe succeeded while running on TCP `QMUX`; upgrade seamlessly to Direct UDP!
    UpgradeTransport(OxQuicClient),
}

pub(super) struct InitialOxSession {
    pub(super) session_id: SessionId,
    pub(super) resume_secret: ResumeSecret,
    pub(super) session_stream: OxSessionStream,
    pub(super) is_resumed: bool,
    pub(super) initial_last_input_seq: u64,
    pub(super) rich_driver: Option<quinn_bulk::BulkSidecarDriver>,
    pub(super) sftp_driver: Option<quinn_bulk::BulkSidecarDriver>,
}

pub(super) struct ActiveOxSession {
    pub(super) client: OxQuicClient,
    pub(super) session_stream: OxSessionStream,
    pub(super) session_id: SessionId,
    pub(super) resume_secret: ResumeSecret,
    pub(super) server_x25519_pub: Option<[u8; 32]>,
    pub(super) host_key_fingerprint: Option<String>,
    pub(super) stdin_rx: Option<mpsc::Receiver<StdinChunk>>,
    pub(super) escape_ctrl: Option<Arc<StdinEscapeControl>>,
    pub(super) resize_rx: Option<mpsc::Receiver<WindowSize>>,
    pub(super) is_resumed: bool,
    pub(super) initial_size: WindowSize,
    pub(super) initial_last_input_seq: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ResumePath {
    Upgraded,
    UpgradeFallback,
    Reconnected,
}

pub(super) struct LiveSessionIo<'a> {
    pub(super) client: &'a OxQuicClient,
    pub(super) session_id: SessionId,
    pub(super) jump_specs: &'a [JumpConnectSpec],
    pub(super) opts: &'a PrimarySessionOptions,
    pub(super) forward_registry: &'a ForwardRegistryHandle,
    pub(super) enhance: &'a mut InteractiveEnhanceState,
    pub(super) escape_ctrl: Option<&'a Arc<StdinEscapeControl>>,
    pub(super) escape_proc: &'a mut EscapeProcessor,
    pub(super) last_acked_offset: &'a mut u64,
    pub(super) next_input_seq: &'a mut u64,
    pub(super) stdin_eof_sent: &'a mut bool,
    pub(super) recent_inputs: &'a mut RecentInputBuffer,
    pub(super) current_handoff: &'a mut Option<SessionHandoffInfo>,
    pub(super) handoff_watch_tx: &'a watch::Sender<Option<SessionHandoffInfo>>,
    pub(super) bytes_sent: &'a mut u64,
    pub(super) bytes_received: &'a mut u64,

    pub(super) writer_tx: &'a mpsc::Sender<SessionWriteCmd>,
    pub(super) event_tx: &'a mpsc::Sender<OxSessionEvent>,
    pub(super) pending_tab_gen: u64,
    pub(super) pending_writes: VecDeque<SessionWriteCmd>,
    pub(super) last_sent_ack: u64,
    pub(super) flaky_rx: watch::Receiver<FlakyMetrics>,
    pub(super) pending_keyboard: VecDeque<Vec<u8>>,
    pub(super) chaff_tx: Option<mpsc::Sender<Vec<u8>>>,
    pub(super) last_logged_redundancy: u8,
    pub(super) last_logged_high_loss: bool,
    pub(super) watch_auto_screen_diff: bool,
}

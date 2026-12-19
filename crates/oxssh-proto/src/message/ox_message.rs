use super::*;

/// All protocol control and stream header messages in `oxssh/1`.
/// Variant order determines wire tags. Keep short messages on one line so
/// related message pairs can be reviewed together.
#[rustfmt::skip]
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum OxMessage {
    // ---- Handshake & 0-RTT ----
    ClientHello {
        version: u16,
        handshake_id: HandshakeId,
        attempt_idx: u8,
        username: String,
        capabilities: Capabilities,
        zero_rtt: Option<ZeroRttEnvelope>,
    },
    ServerHello {
        version: u16,
        accepted: bool,
        duplicate_winner: bool,
        capabilities: Capabilities,
        server_time_ms: u64,
        banner: Option<String>,
        /// Session id + resume secret if 0-RTT resumed or authenticated immediately.
        resumed_session: Option<SessionId>,
    },

    // ---- Authentication ----
    AuthRequest { username: String, method: AuthMethodPayload },
    AuthChallenge {
        name: String,
        instruction: String,
        prompts: Vec<(String, bool)>, // (prompt, echo)
    },
    AuthResult {
        ok: bool,
        key_accepted_probe: bool,
        message: String,
        /// Server-issued 0-RTT ticket key material bound to this user for future 0-RTT reconnects.
        server_x25519_pub: Option<[u8; 32]>,
    },

    // ---- Session lifecycle & exact byte-replay persistence ----
    SessionOpen { name: Option<String>, persist: bool },
    SessionOpened { session_id: SessionId, resume_secret: ResumeSecret },
    SessionResume {
        session_id: SessionId,
        resume_secret: ResumeSecret,
        last_acked_offset: u64,
    },
    SessionResumed {
        session_id: SessionId,
        replay_from_offset: u64,
        truncated: bool,
        last_input_seq: u64,
    },
    SessionData {
        offset: u64,
        is_stderr: bool,
        compressed_zstd: bool,
        payload: Vec<u8>,
    },
    SessionInput { seq: u64, payload: Vec<u8> },
    SessionAck { acked_offset: u64 },
    SessionListRequest,
    SessionListResponse { sessions: Vec<SessionSummary> },
    SessionEnd { session_id: SessionId },

    // ---- Interactive terminal / exec / subsystems ----
    PtyRequest { term: String, size: WindowSize, modes: Vec<u8> },
    ShellRequest,
    ExecRequest { command: String },
    SubsystemRequest { name: String },
    EnvRequest { key: String, value: String },
    WindowChange { size: WindowSize },
    SignalRequest { signal: String },
    ExitStatus { code: i32 },
    ExitSignal { signal: String, core_dumped: bool, message: String },

    // ---- TCP / UDP / Unix / Agent / X11 / TUN / ProxyJump forwarding ----
    DirectTcpOpen {
        target_host: String,
        target_port: u16,
        origin_host: String,
        origin_port: u16,
    },
    ReverseTcpListen { bind_host: String, bind_port: u16 },
    ReverseTcpCancel { bind_host: String, bind_port: u16 },
    ReverseTcpAccepted {
        bound_host: String,
        bound_port: u16,
        peer_host: String,
        peer_port: u16,
    },
    DirectUdpOpen { channel_id: u32, target_host: String, target_port: u16 },
    ReverseUdpListen { channel_id: u32, bind_host: String, bind_port: u16 },
    ReverseUdpCancel { channel_id: u32 },
    UdpDatagram { channel_id: u32, peer_addr: String, payload: Vec<u8> },
    StreamLocalOpen { socket_path: String },
    StreamLocalListen { socket_path: String, bind_mask: u32, unlink: bool },
    StreamLocalCancel { socket_path: String },
    StreamLocalAccepted { socket_path: String },
    AgentForwardRequest,
    AgentChannelOpen,
    X11ForwardRequest {
        single_connection: bool,
        auth_protocol: String,
        auth_cookie: String,
        screen_number: u32,
    },
    X11ChannelOpen { origin_addr: String, origin_port: u16 },
    TunnelOpen { mode: TunnelMode, unit: Option<u32> },
    TunnelPacket { payload: Vec<u8> },
    ProxyJumpUdpOpen { channel_id: u32, target_host: String, target_port: u16 },
    StdioForwardOpen { target_host: String, target_port: u16 },

    // ---- Stream open acknowledgement ----
    ChannelResponse { ok: bool, bound_port: Option<u16>, message: String },

    // ---- Keepalive, timing protection, flakiness & restart notice ----
    Ping { id: u64, sent_ms: u64 },
    Pong { id: u64, sent_ms: u64 },
    KeystrokeChaff { padding: Vec<u8> },
    RedundancyFeedback { raw_loss_ppm: u32, recommended_factor: u8 },
    GracefulRestartNotice { retry_after_ms: u32 },
    ErrorNotice { code: u32, message: String },

    // ---- Double-sided terminal buffer & minimal ANSI diffs (opt-in on client) ----
    ScreenDiffFrame {
        offset: u64,
        generation: u64,
        full_resync: bool,
        compressed_zstd: bool,
        ansi_diff: Vec<u8>,
    },
    ScreenDiffControl { enabled: bool, request_full_resync: bool },

    // ---- Opt-in Bash/Zsh shell assist & nested OxSSH/tmux relay ----
    ShellAssistConfig { enabled: bool, nested_passthrough: bool, max_history: u32 },
    ShellAssistPayload { compressed_zstd: bool, payload: Vec<u8> },
    ShellAssistPrefetch {
        prefix: String,
        is_filepath: bool,
        max_candidates: u16,
        max_depth: u8,
    },

    // ---- Multipath group bonding & adaptive split-tunneling ----
    MultipathGroupRequest { handshake_id: HandshakeId },
    MultipathGroupGrant {
        group_id: [u8; 16],
        group_secret: [u8; 32],
        primary_path_id: u32,
    },
    MultipathJoin {
        handshake_id: HandshakeId,
        group_id: [u8; 16],
        path_id: u32,
        attempt_idx: u8,
        timestamp_ms: u64,
        join_mac: [u8; 32],
    },
    MultipathJoinAck {
        accepted: bool,
        group_id: [u8; 16],
        path_id: u32,
        active_paths: u16,
        message: String,
    },
    MultipathStripe {
        group_id: [u8; 16],
        stripe_seq: u64,
        stream_id: u32,
        flags: u8,
        payload: Vec<u8>,
    },
    MultipathStripeAck {
        group_id: [u8; 16],
        acked_seq: u64,
        missing_seqs: Vec<u64>,
        path_id: u32,
        observed_rtt_us: u64,
    },

    // ---- Single-use forward-secret 0-RTT challenge pool ----
    /// Client registers its host-scoped device binding key and requests a pool of single-use challenges.
    ZeroRttDeviceRegister { client_device_binding: [u8; 32], requested_count: u8 },
    /// Server replenishes the client's sealed single-use 0-RTT challenge pool.
    ZeroRttChallengeReplenish {
        host_key_fingerprint: String,
        challenges: Vec<IssuedChallengeWire>,
    },
    /// Single-packet forward-secret 0-RTT hello carrying an encoded `ForwardSecretZeroRttEnvelope`
    /// (`username` is encrypted inside the forward-secret inner body — never exposed in cleartext).
    ZeroRttChallengeHello {
        version: u16,
        capabilities: Capabilities,
        envelope: Vec<u8>,
    },

    // ---- Append-only protocol extensions (NEVER insert above this line; postcard uses positional tags) ----
    /// Server-originated system broadcast notice (shutdown, reboot, sleep, hibernate,
    /// resume, scheduled shutdown, wall, or `/run/nologin`).
    SystemNotice {
        kind: SystemNoticeKind,
        message: String,
        scheduled_unix_secs: Option<u64>,
    },
    /// Direct survival endpoint advertised by `oxsshd` for an attached persistent session so
    /// the client can stay seamlessly connected directly to the detached `--session-holder`
    /// (verified against pinned `holder_cert_sha256` and authenticated with `resume_secret`)
    /// even if `oxsshd` stops completely.
    SessionHandoff {
        session_id: SessionId,
        direct_udp_port: u16,
        direct_tcp_port: u16,
        holder_cert_sha256: [u8; 32],
    },
    /// Client requests fresh in-memory, session-scoped forward-secret 0-RTT reconnect
    /// challenges strictly bound to an active `session_id` (sent on a dedicated bi-stream
    /// for 100% backwards compatibility with older servers).
    ZeroRttSessionChallengeRequest {
        session_id: SessionId,
        resume_secret: ResumeSecret,
        client_device_binding: [u8; 32],
        requested_count: u8,
    },
    /// Server issues in-memory-only, session-scoped forward-secret 0-RTT reconnect challenges.
    ZeroRttSessionChallengeReplenish {
        session_id: SessionId,
        host_key_fingerprint: String,
        server_x25519_pub: [u8; 32],
        challenges: Vec<IssuedChallengeWire>,
    },
    /// Client advertises optional post-auth extension names on a dedicated bi-stream.
    /// Older servers without this variant reset only that bi-stream cleanly without
    /// breaking the primary session.
    ExtensionNegotiate { extensions: Vec<String> },
    /// Server responds with the intersection of supported extensions and, when
    /// `"bulk-transport/1"` is enabled, an authenticated sidecar grant.
    ExtensionNegotiateReply {
        supported: Vec<String>,
        bulk_grant: Option<BulkSidecarGrantWire>,
    },
    /// First control frame sent on an `oxssh-bulk/1` sidecar QUIC stream binding
    /// the sidecar to an already-authenticated primary `oxssh/1` session via
    /// `HMAC(exporter_main, exporter_sidecar)`.
    BulkSidecarAuth {
        /// Reliable TCP multiplexing already repairs loss on this path.
        is_qmux: bool,
        /// Shared by the sidecars carrying a single transfer on bonded paths.
        group_id: [u8; 16],
        max_rx_ram_bytes: u64,
        /// Offered over the pinned A-C connection only when a relay was requested.
        relay_secret: Option<[u8; 32]>,
        handshake_id: [u8; 16],
        grant_token: [u8; 32],
        binding_mac: [u8; 32],
    },
    /// Opt-in `TrustedProxyJump` custody relay open request sent to an explicitly
    /// trusted jump host (`PermitBulkRelay yes` required on relay).
    TrustedRelayOpen {
        transfer_id: u32,
        target_host: String,
        target_port: u16,
        ticket: Vec<u8>,
        custody_ram_bytes: u64,
    },
    /// Relay server acknowledgement for a `TrustedRelayOpen` request.
    TrustedRelayAck { accepted: bool, custody_ram_bytes: u64, message: String },
    /// Client opens an `OxAppTransport v1` rich application transport session
    /// (`mode = 1` server-side `SPLICE` into unmodified command stdin, `mode = 2`
    /// direct `Deliver` sideband socket/fd to remote rich-aware process).
    RichTransportOpen { mode: u8, max_rx_ram: u64 },
    /// Server acknowledgement for `RichTransportOpen`.
    RichTransportAck { accepted: bool, max_rx_ram: u64, message: String },
    // Appended wire tag. Only sent after explicit extension negotiation.
    ForwardLease { request: ForwardLease },
}

pub const FORWARD_LEASE_V1: &str = "forward-lease-v1@oxssh.dev";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum LeaseKind {
    Connect,
    Listen { mask: u32, unlink: bool },
    Accepted,
}

/// A capability is unique to one socket, including each accepted reverse flow.
/// Generation zero creates a lease. Later generations must never redial a target.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForwardLease {
    pub id: SessionId,
    pub secret: ResumeSecret,
    pub generation: u64,
    pub endpoint: oxssh_core::ForwardEndpoint,
    pub kind: LeaseKind,
}

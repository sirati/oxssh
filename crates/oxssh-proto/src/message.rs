//! Native `oxssh/1` wire messages covering authentication, persistent sessions,
//! interactive terminals, TCP/UDP/Unix/Agent/X11/TUN forwarding, ProxyJump UDP
//! relay, SFTP/subsystems, and adaptive flakiness telemetry.

use oxssh_core::{HandshakeId, ResumeSecret, SessionId, TunnelMode, WindowSize};
use serde::{Deserialize, Serialize};
use std::fmt;
use zeroize::Zeroize;

use crate::zero_rtt::ZeroRttEnvelope;

/// Negotiated protocol capabilities bitmap / flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Capabilities {
    pub zstd_compression: bool,
    pub adaptive_redundancy: bool,
    pub udp_forwarding: bool,
    pub session_persistence: bool,
    pub keystroke_chaff: bool,
    pub post_quantum_kex: bool,
    /// Double-sided virtual terminal screen diffs (server ALWAYS supports it; client OFF by default).
    pub screen_diff: bool,
    /// Opt-in Bash/Zsh server-side probing & local readline assist (server ALWAYS supports it; client OFF by default).
    pub shell_assist: bool,
    /// Opt-in nested OxSSH / tmux ANSI extension relay (requires BOTH outer and inner opt-in; client OFF by default).
    pub nested_passthrough: bool,
    /// Dual-stack IPv4+IPv6 / multi-target multipath group bonding & adaptive split-tunneling.
    pub multipath: bool,
}

impl Capabilities {
    /// Server-side capabilities: advertises support for all features including opt-in ones.
    pub fn all() -> Self {
        Self {
            zstd_compression: true,
            adaptive_redundancy: true,
            udp_forwarding: true,
            session_persistence: true,
            keystroke_chaff: true,
            post_quantum_kex: true,
            screen_diff: true,
            shell_assist: true,
            nested_passthrough: true,
            multipath: true,
        }
    }

    /// Client-side default capabilities: opt-in interactive features (`screen_diff`,
    /// `shell_assist`, `nested_passthrough`) are strictly OFF unless explicitly enabled.
    pub fn client_default() -> Self {
        Self {
            zstd_compression: true,
            adaptive_redundancy: true,
            udp_forwarding: true,
            session_persistence: true,
            keystroke_chaff: true,
            post_quantum_kex: true,
            screen_diff: false,
            shell_assist: false,
            nested_passthrough: false,
            multipath: true,
        }
    }

    /// Logical intersection of client and server capabilities.
    pub fn intersect(self, other: Self) -> Self {
        Self {
            zstd_compression: self.zstd_compression && other.zstd_compression,
            adaptive_redundancy: self.adaptive_redundancy && other.adaptive_redundancy,
            udp_forwarding: self.udp_forwarding && other.udp_forwarding,
            session_persistence: self.session_persistence && other.session_persistence,
            keystroke_chaff: self.keystroke_chaff && other.keystroke_chaff,
            post_quantum_kex: self.post_quantum_kex && other.post_quantum_kex,
            screen_diff: self.screen_diff && other.screen_diff,
            shell_assist: self.shell_assist && other.shell_assist,
            nested_passthrough: self.nested_passthrough && other.nested_passthrough,
            multipath: self.multipath && other.multipath,
        }
    }
}

/// Supported authentication methods on `oxssh/1`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuthMethodPayload {
    /// OpenSSH public key or OpenSSH user certificate signature bound to the TLS exporter secret.
    PublicKey {
        public_key_openssh: String,
        certificate_openssh: Option<String>,
        signature_blob: Vec<u8>,
    },
    /// Probe whether the server would accept a key before prompting FIDO2 touch / passphrase.
    PublicKeyProbe {
        public_key_openssh: String,
        certificate_openssh: Option<String>,
    },
    /// Password authentication (only when enabled on server).
    Password { password: String },
    /// Keyboard-interactive / PAM / TOTP response.
    KeyboardInteractiveResponse { responses: Vec<String> },
    /// Resume an existing persistent session via its 256-bit secret.
    SessionResume {
        session_id: SessionId,
        resume_secret: ResumeSecret,
    },
}

// Protocol error paths may log unexpected frames. Keep all contents private,
// including newly added fields on existing variants.
impl fmt::Debug for AuthMethodPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::PublicKey { .. } => "PublicKey",
            Self::PublicKeyProbe { .. } => "PublicKeyProbe",
            Self::Password { .. } => "Password",
            Self::KeyboardInteractiveResponse { .. } => "KeyboardInteractiveResponse",
            Self::SessionResume { .. } => "SessionResume",
        })
    }
}

/// Single-use forward-secret 0-RTT challenge issued by the server after full authentication.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssuedChallengeWire {
    pub challenge_id: [u8; 16],
    pub challenge_secret: [u8; 32],
    pub server_eph_x25519_pub: [u8; 32],
}

impl fmt::Debug for IssuedChallengeWire {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedChallengeWire")
            .field("challenge_id", &self.challenge_id)
            .field("challenge_secret", &"[REDACTED]")
            .field("server_eph_x25519_pub", &self.server_eph_x25519_pub)
            .finish()
    }
}

impl Drop for IssuedChallengeWire {
    fn drop(&mut self) {
        self.challenge_secret.zeroize();
    }
}

/// Summary metadata for a live detached session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionSummary {
    pub session_id: SessionId,
    pub name: Option<String>,
    pub attached: bool,
    pub idle_secs: u64,
    pub command: String,
}

/// Category of server-originated system broadcast notice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SystemNoticeKind {
    Shutdown,
    Reboot,
    Sleep,
    Hibernate,
    Resume,
    Wall,
    NoLogin,
    General,
}

impl SystemNoticeKind {
    /// Short lowercase display label used in client broadcast headers.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Shutdown => "shutdown",
            Self::Reboot => "reboot",
            Self::Sleep => "sleep",
            Self::Hibernate => "hibernate",
            Self::Resume => "resume",
            Self::Wall => "wall",
            Self::NoLogin => "nologin",
            Self::General => "notice",
        }
    }
}

impl fmt::Display for SystemNoticeKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured system broadcast event produced by OS power/shutdown/wall monitors
/// and delivered over `oxssh/1` and `SSH-2.0` connections.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemNoticeEvent {
    pub kind: SystemNoticeKind,
    pub message: String,
    pub scheduled_unix_secs: Option<u64>,
}

impl SystemNoticeEvent {
    /// Create an immediate system notice without a scheduled deadline.
    pub fn new(kind: SystemNoticeKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
            scheduled_unix_secs: None,
        }
    }

    /// Attach a scheduled Unix timestamp (in seconds since epoch).
    pub fn with_scheduled_unix_secs(mut self, unix_secs: u64) -> Self {
        self.scheduled_unix_secs = Some(unix_secs);
        self
    }
}

/// All protocol control and stream header messages in `oxssh/1`.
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
    AuthRequest {
        username: String,
        method: AuthMethodPayload,
    },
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
    SessionOpen {
        name: Option<String>,
        persist: bool,
    },
    SessionOpened {
        session_id: SessionId,
        resume_secret: ResumeSecret,
    },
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
    SessionInput {
        seq: u64,
        payload: Vec<u8>,
    },
    SessionAck {
        acked_offset: u64,
    },
    SessionListRequest,
    SessionListResponse {
        sessions: Vec<SessionSummary>,
    },
    SessionEnd {
        session_id: SessionId,
    },

    // ---- Interactive terminal / exec / subsystems ----
    PtyRequest {
        term: String,
        size: WindowSize,
        modes: Vec<u8>,
    },
    ShellRequest,
    ExecRequest {
        command: String,
    },
    SubsystemRequest {
        name: String,
    },
    EnvRequest {
        key: String,
        value: String,
    },
    WindowChange {
        size: WindowSize,
    },
    SignalRequest {
        signal: String,
    },
    ExitStatus {
        code: i32,
    },
    ExitSignal {
        signal: String,
        core_dumped: bool,
        message: String,
    },

    // ---- TCP / UDP / Unix / Agent / X11 / TUN / ProxyJump forwarding ----
    DirectTcpOpen {
        target_host: String,
        target_port: u16,
        origin_host: String,
        origin_port: u16,
    },
    ReverseTcpListen {
        bind_host: String,
        bind_port: u16,
    },
    ReverseTcpCancel {
        bind_host: String,
        bind_port: u16,
    },
    ReverseTcpAccepted {
        bound_host: String,
        bound_port: u16,
        peer_host: String,
        peer_port: u16,
    },
    DirectUdpOpen {
        channel_id: u32,
        target_host: String,
        target_port: u16,
    },
    ReverseUdpListen {
        channel_id: u32,
        bind_host: String,
        bind_port: u16,
    },
    ReverseUdpCancel {
        channel_id: u32,
    },
    UdpDatagram {
        channel_id: u32,
        peer_addr: String,
        payload: Vec<u8>,
    },
    StreamLocalOpen {
        socket_path: String,
    },
    StreamLocalListen {
        socket_path: String,
        bind_mask: u32,
        unlink: bool,
    },
    StreamLocalCancel {
        socket_path: String,
    },
    StreamLocalAccepted {
        socket_path: String,
    },
    AgentForwardRequest,
    AgentChannelOpen,
    X11ForwardRequest {
        single_connection: bool,
        auth_protocol: String,
        auth_cookie: String,
        screen_number: u32,
    },
    X11ChannelOpen {
        origin_addr: String,
        origin_port: u16,
    },
    TunnelOpen {
        mode: TunnelMode,
        unit: Option<u32>,
    },
    TunnelPacket {
        payload: Vec<u8>,
    },
    ProxyJumpUdpOpen {
        channel_id: u32,
        target_host: String,
        target_port: u16,
    },
    StdioForwardOpen {
        target_host: String,
        target_port: u16,
    },

    // ---- Stream open acknowledgement ----
    ChannelResponse {
        ok: bool,
        bound_port: Option<u16>,
        message: String,
    },

    // ---- Keepalive, timing protection, flakiness & restart notice ----
    Ping {
        id: u64,
        sent_ms: u64,
    },
    Pong {
        id: u64,
        sent_ms: u64,
    },
    KeystrokeChaff {
        padding: Vec<u8>,
    },
    RedundancyFeedback {
        raw_loss_ppm: u32,
        recommended_factor: u8,
    },
    GracefulRestartNotice {
        retry_after_ms: u32,
    },
    ErrorNotice {
        code: u32,
        message: String,
    },

    // ---- Double-sided terminal buffer & minimal ANSI diffs (opt-in on client) ----
    ScreenDiffFrame {
        offset: u64,
        generation: u64,
        full_resync: bool,
        compressed_zstd: bool,
        ansi_diff: Vec<u8>,
    },
    ScreenDiffControl {
        enabled: bool,
        request_full_resync: bool,
    },

    // ---- Opt-in Bash/Zsh shell assist & nested OxSSH/tmux relay ----
    ShellAssistConfig {
        enabled: bool,
        nested_passthrough: bool,
        max_history: u32,
    },
    ShellAssistPayload {
        compressed_zstd: bool,
        payload: Vec<u8>,
    },
    ShellAssistPrefetch {
        prefix: String,
        is_filepath: bool,
        max_candidates: u16,
        max_depth: u8,
    },

    // ---- Multipath group bonding & adaptive split-tunneling ----
    MultipathGroupRequest {
        handshake_id: HandshakeId,
    },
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
    ZeroRttDeviceRegister {
        client_device_binding: [u8; 32],
        requested_count: u8,
    },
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
    ExtensionNegotiate {
        extensions: Vec<String>,
    },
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
    TrustedRelayAck {
        accepted: bool,
        custody_ram_bytes: u64,
        message: String,
    },
    /// Client opens an `OxAppTransport v1` rich application transport session
    /// (`mode = 1` server-side `SPLICE` into unmodified command stdin, `mode = 2`
    /// direct `Deliver` sideband socket/fd to remote rich-aware process).
    RichTransportOpen {
        mode: u8,
        max_rx_ram: u64,
    },
    /// Server acknowledgement for `RichTransportOpen`.
    RichTransportAck {
        accepted: bool,
        max_rx_ram: u64,
        message: String,
    },
}

// Protocol error paths may log unexpected frames. Keep all contents private,
// including newly added fields on existing variants.
impl fmt::Debug for OxMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::ClientHello { .. } => "ClientHello",
            Self::ServerHello { .. } => "ServerHello",
            Self::AuthRequest { .. } => "AuthRequest",
            Self::AuthChallenge { .. } => "AuthChallenge",
            Self::AuthResult { .. } => "AuthResult",
            Self::SessionOpen { .. } => "SessionOpen",
            Self::SessionOpened { .. } => "SessionOpened",
            Self::SessionResume { .. } => "SessionResume",
            Self::SessionResumed { .. } => "SessionResumed",
            Self::SessionData { .. } => "SessionData",
            Self::SessionInput { .. } => "SessionInput",
            Self::SessionAck { .. } => "SessionAck",
            Self::SessionListRequest => "SessionListRequest",
            Self::SessionListResponse { .. } => "SessionListResponse",
            Self::SessionEnd { .. } => "SessionEnd",
            Self::PtyRequest { .. } => "PtyRequest",
            Self::ShellRequest => "ShellRequest",
            Self::ExecRequest { .. } => "ExecRequest",
            Self::SubsystemRequest { .. } => "SubsystemRequest",
            Self::EnvRequest { .. } => "EnvRequest",
            Self::WindowChange { .. } => "WindowChange",
            Self::SignalRequest { .. } => "SignalRequest",
            Self::ExitStatus { .. } => "ExitStatus",
            Self::ExitSignal { .. } => "ExitSignal",
            Self::DirectTcpOpen { .. } => "DirectTcpOpen",
            Self::ReverseTcpListen { .. } => "ReverseTcpListen",
            Self::ReverseTcpCancel { .. } => "ReverseTcpCancel",
            Self::ReverseTcpAccepted { .. } => "ReverseTcpAccepted",
            Self::DirectUdpOpen { .. } => "DirectUdpOpen",
            Self::ReverseUdpListen { .. } => "ReverseUdpListen",
            Self::ReverseUdpCancel { .. } => "ReverseUdpCancel",
            Self::UdpDatagram { .. } => "UdpDatagram",
            Self::StreamLocalOpen { .. } => "StreamLocalOpen",
            Self::StreamLocalListen { .. } => "StreamLocalListen",
            Self::StreamLocalCancel { .. } => "StreamLocalCancel",
            Self::StreamLocalAccepted { .. } => "StreamLocalAccepted",
            Self::AgentForwardRequest => "AgentForwardRequest",
            Self::AgentChannelOpen => "AgentChannelOpen",
            Self::X11ForwardRequest { .. } => "X11ForwardRequest",
            Self::X11ChannelOpen { .. } => "X11ChannelOpen",
            Self::TunnelOpen { .. } => "TunnelOpen",
            Self::TunnelPacket { .. } => "TunnelPacket",
            Self::ProxyJumpUdpOpen { .. } => "ProxyJumpUdpOpen",
            Self::StdioForwardOpen { .. } => "StdioForwardOpen",
            Self::ChannelResponse { .. } => "ChannelResponse",
            Self::Ping { .. } => "Ping",
            Self::Pong { .. } => "Pong",
            Self::KeystrokeChaff { .. } => "KeystrokeChaff",
            Self::RedundancyFeedback { .. } => "RedundancyFeedback",
            Self::GracefulRestartNotice { .. } => "GracefulRestartNotice",
            Self::ErrorNotice { .. } => "ErrorNotice",
            Self::ScreenDiffFrame { .. } => "ScreenDiffFrame",
            Self::ScreenDiffControl { .. } => "ScreenDiffControl",
            Self::ShellAssistConfig { .. } => "ShellAssistConfig",
            Self::ShellAssistPayload { .. } => "ShellAssistPayload",
            Self::ShellAssistPrefetch { .. } => "ShellAssistPrefetch",
            Self::MultipathGroupRequest { .. } => "MultipathGroupRequest",
            Self::MultipathGroupGrant { .. } => "MultipathGroupGrant",
            Self::MultipathJoin { .. } => "MultipathJoin",
            Self::MultipathJoinAck { .. } => "MultipathJoinAck",
            Self::MultipathStripe { .. } => "MultipathStripe",
            Self::MultipathStripeAck { .. } => "MultipathStripeAck",
            Self::ZeroRttDeviceRegister { .. } => "ZeroRttDeviceRegister",
            Self::ZeroRttChallengeReplenish { .. } => "ZeroRttChallengeReplenish",
            Self::ZeroRttChallengeHello { .. } => "ZeroRttChallengeHello",
            Self::SystemNotice { .. } => "SystemNotice",
            Self::SessionHandoff { .. } => "SessionHandoff",
            Self::ZeroRttSessionChallengeRequest { .. } => "ZeroRttSessionChallengeRequest",
            Self::ZeroRttSessionChallengeReplenish { .. } => "ZeroRttSessionChallengeReplenish",
            Self::ExtensionNegotiate { .. } => "ExtensionNegotiate",
            Self::ExtensionNegotiateReply { .. } => "ExtensionNegotiateReply",
            Self::BulkSidecarAuth { .. } => "BulkSidecarAuth",
            Self::TrustedRelayOpen { .. } => "TrustedRelayOpen",
            Self::TrustedRelayAck { .. } => "TrustedRelayAck",
            Self::RichTransportOpen { .. } => "RichTransportOpen",
            Self::RichTransportAck { .. } => "RichTransportAck",
        })
    }
}

/// Authenticated bulk sidecar grant returned inside [`OxMessage::ExtensionNegotiateReply`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BulkSidecarGrantWire {
    /// Primary session handshake identifier.
    pub handshake_id: [u8; 16],
    /// Single-use 256-bit sidecar grant token.
    pub grant_token: [u8; 32],
    /// Server's advertised bulk receive RAM budget in bytes.
    pub max_rx_ram_bytes: u64,
    /// Maximum bulk datagram payload size in bytes (`0` = negotiate from QUIC path MTU).
    pub max_datagram_bytes: u16,
}

// Protocol error paths may log unexpected frames. Keep all contents private,
// including newly added fields on existing variants.
impl fmt::Debug for BulkSidecarGrantWire {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BulkSidecarGrantWire").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod extension_wire_tests {
    use super::*;
    use crate::wire::{OXSSH_PROTO_VERSION, decode_payload, encode_payload};

    #[test]
    fn diagnostics_only_identify_the_message_kind() {
        let auth = AuthMethodPayload::Password { password: "sensitive".into() };
        assert_eq!(format!("{auth:?}"), "Password");
        let msg = OxMessage::AuthRequest { username: "alice".into(), method: auth };
        assert_eq!(format!("{msg:?}"), "AuthRequest");
        let grant = BulkSidecarGrantWire {
            handshake_id: [0;16], grant_token: [99;32], max_rx_ram_bytes: 4096,
            max_datagram_bytes: 1200,
        };
        assert!(!format!("{grant:?}").contains("99"));
    }

    #[test]
    fn append_only_extension_variants_roundtrip_and_preserve_existing_tags() {
        let hello = OxMessage::ClientHello {
            version: OXSSH_PROTO_VERSION,
            handshake_id: HandshakeId([0xAB; 16]),
            attempt_idx: 0,
            username: "alice".into(),
            capabilities: Capabilities::client_default(),
            zero_rtt: None,
        };
        let hello_bytes = encode_payload(&hello).expect("encode client hello");
        // Tag 0 must remain ClientHello for strict wire backwards compatibility.
        assert_eq!(hello_bytes[0], 0);
        assert_eq!(
            decode_payload::<OxMessage>(&hello_bytes).expect("decode client hello"),
            hello
        );

        let msgs = vec![
            OxMessage::ExtensionNegotiate {
                extensions: vec![
                    oxssh_core::EXT_BULK_TRANSPORT_V1.to_string(),
                    oxssh_core::EXT_APP_TRANSPORT_V1.to_string(),
                ],
            },
            OxMessage::ExtensionNegotiateReply {
                supported: vec![oxssh_core::EXT_BULK_TRANSPORT_V1.to_string()],
                bulk_grant: Some(BulkSidecarGrantWire {
                    handshake_id: [0x11; 16],
                    grant_token: [0x22; 32],
                    max_rx_ram_bytes: 16 * 1024 * 1024,
                    max_datagram_bytes: 1200,
                }),
            },
            OxMessage::BulkSidecarAuth {
                is_qmux: true,
                group_id: [0x22; 16],
                max_rx_ram_bytes: 16 * 1024 * 1024,
                relay_secret: None,
                handshake_id: [0x11; 16],
                grant_token: [0x22; 32],
                binding_mac: [0x33; 32],
            },
            OxMessage::TrustedRelayOpen {
                transfer_id: 42,
                target_host: "target.internal".into(),
                target_port: 2222,
                ticket: vec![1, 2, 3, 4],
                custody_ram_bytes: 16 * 1024 * 1024,
            },
            OxMessage::TrustedRelayAck {
                accepted: true,
                custody_ram_bytes: 8 * 1024 * 1024,
                message: "ok".into(),
            },
            OxMessage::RichTransportOpen {
                mode: 1,
                max_rx_ram: 16 * 1024 * 1024,
            },
            OxMessage::RichTransportAck {
                accepted: true,
                max_rx_ram: 16 * 1024 * 1024,
                message: String::new(),
            },
        ];

        for msg in msgs {
            let encoded = encode_payload(&msg).expect("encode extension msg");
            let decoded: OxMessage = decode_payload(&encoded).expect("decode extension msg");
            assert_eq!(decoded, msg);
        }
    }
}

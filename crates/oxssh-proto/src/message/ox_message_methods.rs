use super::*;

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
            Self::ForwardLease { .. } => "ForwardLease",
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
        f.debug_struct("BulkSidecarGrantWire")
            .finish_non_exhaustive()
    }
}

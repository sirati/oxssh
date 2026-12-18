use super::*;

// ============================================================================
// SSH3 Channel Header (`0xaf3627e6` signal + conversation ID + channel type)
// ============================================================================

/// SSH3 channel type and channel-type-specific addressing fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ssh3ChannelType {
    /// Interactive shell / exec / subsystem session (`"session"`).
    Session,
    /// Client-to-server TCP port forwarding (`"direct-tcpip"`).
    DirectTcpIp {
        target_host: String,
        target_port: u16,
        originator_host: String,
        originator_port: u16,
    },
    /// Client-to-server UDP port forwarding over QUIC datagrams (`"direct-udp"`).
    DirectUdp {
        target_host: String,
        target_port: u16,
        originator_host: String,
        originator_port: u16,
    },
    /// Server-to-client reverse TCP port forwarding (`"forwarded-tcpip"`).
    ForwardedTcpIp {
        connected_host: String,
        connected_port: u16,
        originator_host: String,
        originator_port: u16,
    },
    /// Server-to-client reverse UDP port forwarding over QUIC datagrams (`"forwarded-udp"`).
    ForwardedUdp {
        connected_host: String,
        connected_port: u16,
        originator_host: String,
        originator_port: u16,
    },
    /// OpenSSH agent forwarding channel (`"auth-agent@openssh.com"`).
    AuthAgent,
    /// Unrecognized channel type name.
    Other(String),
}

impl Ssh3ChannelType {
    /// Wire channel type string identifier.
    pub fn as_str(&self) -> &str {
        match self {
            Self::Session => CHANNEL_TYPE_SESSION,
            Self::DirectTcpIp { .. } => CHANNEL_TYPE_DIRECT_TCPIP,
            Self::DirectUdp { .. } => CHANNEL_TYPE_DIRECT_UDP,
            Self::ForwardedTcpIp { .. } => CHANNEL_TYPE_FORWARDED_TCPIP,
            Self::ForwardedUdp { .. } => CHANNEL_TYPE_FORWARDED_UDP,
            Self::AuthAgent => CHANNEL_TYPE_AUTH_AGENT,
            Self::Other(name) => name.as_str(),
        }
    }
}

/// Header written at the start of every SSH3 channel QUIC bidirectional stream.
///
/// Wire layout (`draft-michel-remote-terminal-http3`):
/// - `signal_value` (varint = `0xaf3627e6`)
/// - `conversation_control_stream_id` (varint)
/// - `channel_type` (varint-prefixed UTF-8 string)
/// - `max_packet_size` (varint)
/// - optional channel-type-specific addressing fields (`direct-tcpip`, `direct-udp`,
///   `forwarded-tcpip`, `forwarded-udp`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ssh3ChannelHeader {
    pub conversation_control_stream_id: u64,
    pub channel_type: Ssh3ChannelType,
    pub max_packet_size: u64,
}

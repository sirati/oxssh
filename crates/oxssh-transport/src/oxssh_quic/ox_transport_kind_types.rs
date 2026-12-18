use super::*;

// ============================================================================
// OxQuicClient Session, Forwarding, and Tunnel Handles
// ============================================================================

/// Underlying transport carrying an [`OxQuicClient`] QUIC connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OxTransportKind {
    /// Direct UDP QUIC datagrams.
    #[default]
    DirectUdp,
    /// QUIC tunneled over parallel TCP `"QMUX"` links (`oxssh-udpmux`).
    TcpQmux,
}

/// Live metadata for an active bonded multipath or companion sibling path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BondedPathInfo {
    pub path_id: PathId,
    pub transport_kind: OxTransportKind,
    pub remote_addr: SocketAddr,
    pub is_tcp_companion: bool,
    pub qmux_links: Option<usize>,
    pub rtt_ms: u64,
    pub lost_packets: u64,
    pub tx_datagrams: u64,
    pub rx_datagrams: u64,
}

/// Direct survival endpoint advertised by `oxsshd` for an attached persistent session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionHandoffInfo {
    pub session_id: SessionId,
    pub direct_udp_port: u16,
    pub direct_tcp_port: u16,
    pub holder_cert_sha256: [u8; 32],
}

/// Metadata returned when resuming a persistent server-side session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionResumedInfo {
    pub session_id: SessionId,
    pub replay_from_offset: u64,
    pub truncated: bool,
    pub last_input_seq: u64,
}

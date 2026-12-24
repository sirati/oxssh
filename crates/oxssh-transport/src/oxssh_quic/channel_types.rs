use super::*;

/// Lock-free bidirectional `AsyncRead + AsyncWrite + Unpin + Send` stream over a QUIC stream pair.
#[derive(Debug)]
pub struct OxByteStream {
    pub(super) send: quinn::SendStream,
    pub(super) recv: quinn::RecvStream,
}

// ============================================================================
// Shared Lock-Free QUIC Datagram Router & UDP Channel (with reliable fallback)
// ============================================================================

pub(super) enum DgramRouterCmd {
    Register {
        channel_id: u32,
        tx: mpsc::Sender<(String, Vec<u8>)>,
        ack: oneshot::Sender<()>,
    },
    Unregister {
        channel_id: u32,
    },
    Ping {
        reply: oneshot::Sender<Result<Duration>>,
    },
}

#[derive(Clone)]
pub(super) struct DatagramDemuxHandle {
    pub(super) cmd_tx: mpsc::Sender<DgramRouterCmd>,
}

/// Cloneable lock-free sender half of an [`OxUdpChannel`].
///
/// Sends `OxMessage::UdpDatagram` over unreliable QUIC datagrams whenever the encoded frame fits
/// within `conn.max_datagram_size()`, and transparently falls back to the channel's reliable
/// QUIC stream for larger packets (such as 1200+ byte inner QUIC Initial packets during ProxyJump).
#[derive(Clone)]
pub struct OxUdpSender {
    pub(super) channel_id: u32,
    pub(super) conn: quinn::Connection,
    pub(super) fallback_tx: mpsc::Sender<OxMessage>,
    pub(super) adaptive_socket: Option<watch::Receiver<Option<Arc<AdaptiveRedundancySocket>>>>,
}

/// Receiver half of an [`OxUdpChannel`].
pub struct OxUdpReceiver {
    pub(super) channel_id: u32,
    pub(super) rx: mpsc::Receiver<(String, Vec<u8>)>,
    pub(super) demux: DatagramDemuxHandle,
    pub(super) stop_tx: watch::Sender<bool>,
}

/// Bidirectional UDP forwarding / ProxyJump channel over QUIC datagrams with reliable stream fallback.
pub struct OxUdpChannel {
    pub(super) bound_port: Option<u16>,
    pub(super) sender: OxUdpSender,
    pub(super) receiver: OxUdpReceiver,
}

/// Complete client 0-RTT configuration targeting a known server static X25519 public key.
#[derive(Debug, Clone)]
pub struct ZeroRttClientSpec {
    pub server_x25519_pub: [u8; 32],
    pub intent: ZeroRttClientIntent,
}

/// Write half of a split [`OxSessionStream`].
pub struct OxSessionWriter {
    pub(super) send: quinn::SendStream,
}

/// Read half of a split [`OxSessionStream`].
pub struct OxSessionReader {
    pub(super) recv: quinn::RecvStream,
}

/// Full-duplex `oxssh/1` session stream (`StreamPriority::Shell`).
pub struct OxSessionStream {
    pub(super) writer: OxSessionWriter,
    pub(super) reader: OxSessionReader,
}

/// Active remote TCP forwarding listener registered on an [`OxQuicClient`].
pub struct OxReverseTcpListener {
    pub(super) client: OxQuicClient,
    pub(super) bind_host: String,
    pub(super) bound_port: u16,
    pub(super) rx: mpsc::Receiver<OxReverseTcpStream>,
}

/// Incoming reverse-forwarded Unix domain socket stream (`-R` streamlocal).
#[derive(Debug)]
pub struct OxStreamLocalStream {
    pub socket_path: String,
    pub stream: OxByteStream,
}

/// Active remote Unix domain socket listener registered on an [`OxQuicClient`].
pub struct OxReverseStreamLocalListener {
    pub(super) client: OxQuicClient,
    pub(super) socket_path: String,
    pub(super) rx: mpsc::Receiver<OxStreamLocalStream>,
}

/// Incoming server-initiated X11 forwarding channel.
#[derive(Debug)]
pub struct OxX11Channel {
    pub origin_addr: String,
    pub origin_port: u16,
    pub stream: OxByteStream,
}

/// Bidirectional TUN/TAP tunnel channel (`StreamPriority::Tunnel`).
pub struct OxTunnelChannel {
    pub(super) send: quinn::SendStream,
    pub(super) recv: quinn::RecvStream,
}

/// Local loopback UDP relay handle returned by [`OxQuicClient::open_proxy_jump_udp`].
///
/// Downstream QUIC / OxSSH / SSH3 clients dial [`local_addr`](Self::local_addr) directly and
/// their UDP datagrams are tunneled end-to-end through the bastion via QUIC datagrams (with
/// automatic reliable stream fallback for oversized packets such as 1200-byte QUIC Initials).
pub struct OxProxyJumpUdpRelay {
    pub(super) local_addr: SocketAddr,
    pub(super) channel_id: u32,
    pub(super) stop_tx: watch::Sender<bool>,
}

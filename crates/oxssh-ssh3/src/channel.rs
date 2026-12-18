//! Lock-free SSH3 stream & QUIC datagram channel primitives shared by
//! [`crate::client`] and [`crate::server`].
//!
//! All state is owned by single-owner Tokio actor tasks communicating over
//! `mpsc`, `oneshot`, and `watch` channels — zero locks.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

use bytes::Bytes;
use oxssh_core::{OxError, Result};
use tokio::sync::{mpsc, oneshot, watch};

/// Lock-free RAII lease notifying a single-owner server loop when a channel closes.
pub(crate) struct ChannelLease {
    closed_tx: mpsc::UnboundedSender<()>,
}

use crate::wire::{
    Ssh3ChannelMessage, decode_h3_ssh3_datagram, encode_h3_ssh3_datagram, varint_len,
};

/// Bounded per-UDP-channel receive queue capacity (prevents OOM under bursty UDP traffic).
const UDP_CHANNEL_QUEUE_CAPACITY: usize = 256;

/// Bounded pre-registration datagram buffer across the entire connection so datagrams
/// arriving slightly ahead of their `direct-udp` STREAM header are not lost in transit.
const MAX_PENDING_DATAGRAMS: usize = 32;

// ============================================================================
// Lock-Free QUIC Datagram Router Actor (RFC 9297 + SSH3 channel_id)
// ============================================================================

pub(crate) enum DatagramRouterCmd {
    Register {
        quarter_stream_id: u64,
        channel_id: u64,
        tx: mpsc::Sender<Bytes>,
        ack: oneshot::Sender<()>,
    },
    Unregister {
        quarter_stream_id: u64,
        channel_id: u64,
    },
}

#[derive(Clone)]
pub(crate) struct DatagramRouterHandle {
    cmd_tx: mpsc::Sender<DatagramRouterCmd>,
}

// ============================================================================
// SSH3 Stream-Backed Forwarding Channel (`direct-tcpip`, `forwarded-tcpip`, `auth-agent`)
// ============================================================================

/// Write half of an [`Ssh3TcpStream`].
pub struct Ssh3TcpWriter {
    channel_id: u64,
    send: quinn::SendStream,
    _lease: Option<Arc<ChannelLease>>,
}

/// Read half of an [`Ssh3TcpStream`].
pub struct Ssh3TcpReader {
    channel_id: u64,
    recv: quinn::RecvStream,
    _lease: Option<Arc<ChannelLease>>,
}

/// Bidirectional SSH3 stream channel used for `direct-tcpip`, `forwarded-tcpip`,
/// and `auth-agent@openssh.com` forwarding.
pub struct Ssh3TcpStream {
    writer: Ssh3TcpWriter,
    reader: Ssh3TcpReader,
}

// ============================================================================
// SSH3 QUIC-Datagram-Backed UDP Channel (`direct-udp`, `forwarded-udp`)
// ============================================================================

/// Cloneable lock-free sender half of an [`Ssh3UdpChannel`].
#[derive(Clone)]
pub struct Ssh3UdpSender {
    conn: quinn::Connection,
    quarter_stream_id: u64,
    channel_id: u64,
}

/// Receiver half of an [`Ssh3UdpChannel`].
pub struct Ssh3UdpReceiver {
    quarter_stream_id: u64,
    channel_id: u64,
    rx: mpsc::Receiver<Bytes>,
    router: DatagramRouterHandle,
    close_tx: watch::Sender<bool>,
}

/// Bidirectional SSH3 UDP forwarding channel transporting packets over QUIC DATAGRAM frames
/// tagged with `(quarter_stream_id, channel_id)`.
pub struct Ssh3UdpChannel {
    sender: Ssh3UdpSender,
    receiver: Ssh3UdpReceiver,
}

impl ChannelLease {
    pub(crate) fn new(closed_tx: mpsc::UnboundedSender<()>) -> Arc<Self> {
        Arc::new(Self { closed_tx })
    }
}

impl Drop for ChannelLease {
    fn drop(&mut self) {
        let _ = self.closed_tx.send(());
    }
}

mod datagram_router_handle;

impl Ssh3TcpWriter {
    pub fn channel_id(&self) -> u64 {
        self.channel_id
    }

    /// Send raw bytes framed as `SSH3_CHANNEL_DATA`.
    pub async fn send(&mut self, data: Bytes) -> Result<()> {
        let encoded = Ssh3ChannelMessage::Data(data).encode_to_bytes()?;
        self.send
            .write_all(&encoded)
            .await
            .map_err(|e| OxError::Transport(format!("SSH3 stream write failed: {e}")))
    }

    /// Gracefully finish the outbound direction (sends QUIC stream FIN).
    pub fn finish(&mut self) -> Result<()> {
        self.send
            .finish()
            .map_err(|e| OxError::Transport(format!("SSH3 stream finish failed: {e}")))
    }
}

impl Ssh3TcpReader {
    pub fn channel_id(&self) -> u64 {
        self.channel_id
    }

    /// Read the next `SSH3_CHANNEL_DATA` chunk, or `Ok(None)` on clean EOF.
    pub async fn recv(&mut self) -> Result<Option<Bytes>> {
        loop {
            match Ssh3ChannelMessage::read_async(&mut self.recv).await? {
                Some(Ssh3ChannelMessage::Data(bytes)) => return Ok(Some(bytes)),
                Some(Ssh3ChannelMessage::ExtendedData { data, .. }) => return Ok(Some(data)),
                Some(Ssh3ChannelMessage::Request { .. }) => {
                    // Ignore control requests on raw forwarding channels.
                    continue;
                }
                None => return Ok(None),
            }
        }
    }
}

mod ssh3_tcp_stream;

impl Ssh3UdpSender {
    pub fn channel_id(&self) -> u64 {
        self.channel_id
    }

    pub fn quarter_stream_id(&self) -> u64 {
        self.quarter_stream_id
    }

    /// Maximum UDP payload bytes that fit inside a single QUIC datagram for this channel.
    pub fn max_payload_size(&self) -> Option<usize> {
        let max_dgram = self.conn.max_datagram_size()?;
        let overhead =
            varint_len(self.quarter_stream_id).ok()? + varint_len(self.channel_id).ok()?;
        max_dgram.checked_sub(overhead)
    }

    /// Send a single UDP datagram tagged with `(quarter_stream_id, channel_id)` over QUIC DATAGRAM.
    pub fn send(&self, payload: &[u8]) -> Result<()> {
        let frame = encode_h3_ssh3_datagram(self.quarter_stream_id, self.channel_id, payload)?;
        self.conn
            .send_datagram(frame)
            .map_err(|e| OxError::Transport(format!("SSH3 QUIC datagram send failed: {e}")))
    }
}

impl Ssh3UdpReceiver {
    pub fn channel_id(&self) -> u64 {
        self.channel_id
    }

    /// Receive the next UDP datagram payload routed to this channel, or `None` when closed.
    pub async fn recv(&mut self) -> Option<Bytes> {
        self.rx.recv().await
    }

    /// Close this UDP channel and unregister its datagram route.
    pub fn close(self) {
        let _ = self.close_tx.send(true);
        self.router
            .unregister_best_effort(self.quarter_stream_id, self.channel_id);
    }
}

impl Drop for Ssh3UdpReceiver {
    fn drop(&mut self) {
        let _ = self.close_tx.send(true);
        self.router
            .unregister_best_effort(self.quarter_stream_id, self.channel_id);
    }
}

mod ssh3_udp_channel;

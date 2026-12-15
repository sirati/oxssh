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

impl DatagramRouterHandle {
    /// Spawn a single-owner QUIC datagram router actor for `conn`.
    pub(crate) fn spawn(
        conn: quinn::Connection,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> Self {
        let (cmd_tx, mut cmd_rx) = mpsc::channel::<DatagramRouterCmd>(128);

        tokio::spawn(async move {
            let mut routes: HashMap<(u64, u64), mpsc::Sender<Bytes>> = HashMap::new();
            let mut pending: VecDeque<(u64, u64, Bytes)> = VecDeque::new();

            loop {
                tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => break,
                    cmd = cmd_rx.recv() => {
                        let Some(cmd) = cmd else { break; };
                        match cmd {
                            DatagramRouterCmd::Register {
                                quarter_stream_id,
                                channel_id,
                                tx,
                                ack,
                            } => {
                                // Deliver any early datagrams buffered for this channel.
                                let mut remaining = VecDeque::with_capacity(pending.len());
                                while let Some((qsid, cid, payload)) = pending.pop_front() {
                                    if qsid == quarter_stream_id && cid == channel_id {
                                        let _ = tx.try_send(payload);
                                    } else {
                                        remaining.push_back((qsid, cid, payload));
                                    }
                                }
                                pending = remaining;
                                routes.insert((quarter_stream_id, channel_id), tx);
                                let _ = ack.send(());
                            }
                            DatagramRouterCmd::Unregister {
                                quarter_stream_id,
                                channel_id,
                            } => {
                                routes.remove(&(quarter_stream_id, channel_id));
                            }
                        }
                    }
                    dgram = conn.read_datagram() => {
                        let bytes = match dgram {
                            Ok(b) => b,
                            Err(_) => break,
                        };
                        let Ok((qsid, cid, payload)) = decode_h3_ssh3_datagram(&bytes) else {
                            tracing::trace!("dropping malformed HTTP/3 SSH3 datagram");
                            continue;
                        };
                        if let Some(tx) = routes.get(&(qsid, cid)) {
                            if let Err(mpsc::error::TrySendError::Closed(_)) = tx.try_send(payload) {
                                routes.remove(&(qsid, cid));
                            }
                        } else {
                            if pending.len() >= MAX_PENDING_DATAGRAMS {
                                pending.pop_front();
                            }
                            pending.push_back((qsid, cid, payload));
                        }
                    }
                }
            }
        });

        Self { cmd_tx }
    }

    pub(crate) async fn register(
        &self,
        quarter_stream_id: u64,
        channel_id: u64,
    ) -> Result<mpsc::Receiver<Bytes>> {
        let (tx, rx) = mpsc::channel(UDP_CHANNEL_QUEUE_CAPACITY);
        let (ack_tx, ack_rx) = oneshot::channel();
        self.cmd_tx
            .send(DatagramRouterCmd::Register {
                quarter_stream_id,
                channel_id,
                tx,
                ack: ack_tx,
            })
            .await
            .map_err(|_| OxError::ActorClosed("SSH3 datagram router closed".into()))?;
        ack_rx
            .await
            .map_err(|_| OxError::ActorClosed("SSH3 datagram router dropped ack".into()))?;
        Ok(rx)
    }

    pub(crate) fn unregister_best_effort(&self, quarter_stream_id: u64, channel_id: u64) {
        let _ = self.cmd_tx.try_send(DatagramRouterCmd::Unregister {
            quarter_stream_id,
            channel_id,
        });
    }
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

/// Read half of an [`Ssh3TcpStream`].
pub struct Ssh3TcpReader {
    channel_id: u64,
    recv: quinn::RecvStream,
    _lease: Option<Arc<ChannelLease>>,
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

/// Bidirectional SSH3 stream channel used for `direct-tcpip`, `forwarded-tcpip`,
/// and `auth-agent@openssh.com` forwarding.
pub struct Ssh3TcpStream {
    writer: Ssh3TcpWriter,
    reader: Ssh3TcpReader,
}

impl Ssh3TcpStream {
    pub(crate) fn new(channel_id: u64, send: quinn::SendStream, recv: quinn::RecvStream) -> Self {
        Self::with_lease(channel_id, send, recv, None)
    }

    pub(crate) fn with_lease(
        channel_id: u64,
        send: quinn::SendStream,
        recv: quinn::RecvStream,
        lease: Option<Arc<ChannelLease>>,
    ) -> Self {
        Self {
            writer: Ssh3TcpWriter {
                channel_id,
                send,
                _lease: lease.clone(),
            },
            reader: Ssh3TcpReader {
                channel_id,
                recv,
                _lease: lease,
            },
        }
    }

    pub fn channel_id(&self) -> u64 {
        self.writer.channel_id
    }

    /// Send payload bytes framed as `SSH3_CHANNEL_DATA`.
    pub async fn send(&mut self, data: Bytes) -> Result<()> {
        self.writer.send(data).await
    }

    /// Receive the next payload chunk, or `Ok(None)` on clean EOF.
    pub async fn recv(&mut self) -> Result<Option<Bytes>> {
        self.reader.recv().await
    }

    /// Gracefully finish the outbound stream (sends QUIC FIN).
    pub fn finish(&mut self) -> Result<()> {
        self.writer.finish()
    }

    /// Split into independent lock-free writer and reader halves for full-duplex proxying.
    pub fn split(self) -> (Ssh3TcpWriter, Ssh3TcpReader) {
        (self.writer, self.reader)
    }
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

/// Receiver half of an [`Ssh3UdpChannel`].
pub struct Ssh3UdpReceiver {
    quarter_stream_id: u64,
    channel_id: u64,
    rx: mpsc::Receiver<Bytes>,
    router: DatagramRouterHandle,
    close_tx: watch::Sender<bool>,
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

/// Bidirectional SSH3 UDP forwarding channel transporting packets over QUIC DATAGRAM frames
/// tagged with `(quarter_stream_id, channel_id)`.
pub struct Ssh3UdpChannel {
    sender: Ssh3UdpSender,
    receiver: Ssh3UdpReceiver,
}

impl Ssh3UdpChannel {
    pub(crate) async fn new(
        conn: quinn::Connection,
        quarter_stream_id: u64,
        channel_id: u64,
        control_send: quinn::SendStream,
        control_recv: quinn::RecvStream,
        router: DatagramRouterHandle,
    ) -> Result<Self> {
        Self::with_lease(
            conn,
            quarter_stream_id,
            channel_id,
            control_send,
            control_recv,
            router,
            None,
        )
        .await
    }

    pub(crate) async fn with_lease(
        conn: quinn::Connection,
        quarter_stream_id: u64,
        channel_id: u64,
        control_send: quinn::SendStream,
        mut control_recv: quinn::RecvStream,
        router: DatagramRouterHandle,
        lease: Option<Arc<ChannelLease>>,
    ) -> Result<Self> {
        let rx = router.register(quarter_stream_id, channel_id).await?;
        let (close_tx, mut close_rx) = watch::channel(false);

        // Keep the associated QUIC bidirectional stream open for the UDP channel lifetime.
        // If either the local side closes or the peer finishes/resets the stream, unregister.
        let router_cleanup = router.clone();
        tokio::spawn(async move {
            let _lease = lease;
            let mut send = control_send;
            let mut scratch = [0u8; 64];
            tokio::select! {
                _ = close_rx.changed() => {
                    let _ = send.finish();
                }
                _ = async {
                    while let Ok(Some(_)) = control_recv.read(&mut scratch).await {}
                } => {}
            }
            router_cleanup.unregister_best_effort(quarter_stream_id, channel_id);
        });

        Ok(Self {
            sender: Ssh3UdpSender {
                conn,
                quarter_stream_id,
                channel_id,
            },
            receiver: Ssh3UdpReceiver {
                quarter_stream_id,
                channel_id,
                rx,
                router,
                close_tx,
            },
        })
    }

    pub fn channel_id(&self) -> u64 {
        self.sender.channel_id
    }

    pub fn quarter_stream_id(&self) -> u64 {
        self.sender.quarter_stream_id
    }

    pub fn max_payload_size(&self) -> Option<usize> {
        self.sender.max_payload_size()
    }

    /// Send a UDP datagram over QUIC DATAGRAM tagged with this channel's ID.
    pub fn send(&self, payload: &[u8]) -> Result<()> {
        self.sender.send(payload)
    }

    /// Receive the next UDP datagram routed to this channel.
    pub async fn recv(&mut self) -> Option<Bytes> {
        self.receiver.recv().await
    }

    /// Split into independent lock-free sender and receiver halves.
    pub fn split(self) -> (Ssh3UdpSender, Ssh3UdpReceiver) {
        (self.sender, self.receiver)
    }

    /// Close this UDP channel cleanly.
    pub fn close(self) {
        self.receiver.close();
    }
}

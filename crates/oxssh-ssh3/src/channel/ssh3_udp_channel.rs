use super::*;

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

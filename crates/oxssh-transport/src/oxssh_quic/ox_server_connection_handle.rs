use super::*;

impl fmt::Debug for OxServerConnectionHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OxServerConnectionHandle")
            .field("conn_id", &self.conn_id)
            .field("username", &self.username)
            .field("peer_addr", &self.peer_addr)
            .field("scoped_session_id", &self.scoped_session_id)
            .finish()
    }
}

impl OxServerConnectionHandle {
    pub fn connection(&self) -> &quinn::Connection {
        &self.conn
    }

    /// Public key algorithm used to authenticate this connection, if any.
    pub fn auth_key_algorithm(&self) -> Option<&str> {
        self.auth_key_algorithm.as_deref()
    }

    /// Open a server-initiated reverse-TCP forwarded stream to the client (`StreamPriority::Forward`).
    pub async fn open_reverse_tcp_channel(
        &self,
        bound_host: &str,
        bound_port: u16,
        peer_host: &str,
        peer_port: u16,
    ) -> Result<OxByteStream> {
        let (mut send, recv) =
            self.conn.open_bi().await.map_err(|e| {
                OxError::Transport(format!("failed to open reverse TCP stream: {e}"))
            })?;
        set_stream_priority(&send, StreamPriority::Forward);
        write_message(
            &mut send,
            &OxMessage::ReverseTcpAccepted {
                bound_host: bound_host.to_owned(),
                bound_port,
                peer_host: peer_host.to_owned(),
                peer_port,
            },
        )
        .await?;
        Ok(OxByteStream::new(send, recv))
    }

    /// Open a server-initiated reverse Unix socket stream (`StreamPriority::Forward`).
    pub async fn open_streamlocal_channel(&self, socket_path: &str) -> Result<OxByteStream> {
        let (mut send, recv) =
            self.conn.open_bi().await.map_err(|e| {
                OxError::Transport(format!("failed to open streamlocal stream: {e}"))
            })?;
        set_stream_priority(&send, StreamPriority::Forward);
        write_message(
            &mut send,
            &OxMessage::StreamLocalAccepted {
                socket_path: socket_path.to_owned(),
            },
        )
        .await?;
        Ok(OxByteStream::new(send, recv))
    }

    /// Open a server-initiated SSH agent forwarding stream (`StreamPriority::Agent`).
    pub async fn open_agent_channel(&self) -> Result<OxByteStream> {
        let (mut send, recv) = self
            .conn
            .open_bi()
            .await
            .map_err(|e| OxError::Transport(format!("failed to open agent stream: {e}")))?;
        set_stream_priority(&send, StreamPriority::Agent);
        write_message(&mut send, &OxMessage::AgentChannelOpen).await?;
        Ok(OxByteStream::new(send, recv))
    }

    /// Open a server-initiated X11 forwarding stream (`StreamPriority::X11`).
    pub async fn open_x11_channel(
        &self,
        origin_addr: &str,
        origin_port: u16,
    ) -> Result<OxByteStream> {
        let (mut send, recv) = self
            .conn
            .open_bi()
            .await
            .map_err(|e| OxError::Transport(format!("failed to open X11 stream: {e}")))?;
        set_stream_priority(&send, StreamPriority::X11);
        write_message(
            &mut send,
            &OxMessage::X11ChannelOpen {
                origin_addr: origin_addr.to_owned(),
                origin_port,
            },
        )
        .await?;
        Ok(OxByteStream::new(send, recv))
    }

    /// Send a `GracefulRestartNotice` on the control stream.
    pub async fn send_graceful_restart(&self, retry_after_ms: u32) -> Result<()> {
        self.ctrl_out_tx
            .send(OxMessage::GracefulRestartNotice { retry_after_ms })
            .await
            .map_err(|_| OxError::ActorClosed("server control writer closed".into()))
    }

    /// Send a `SystemNotice` broadcast message on the control stream.
    pub async fn send_system_notice(
        &self,
        kind: SystemNoticeKind,
        message: impl Into<String>,
        scheduled_unix_secs: Option<u64>,
    ) -> Result<()> {
        self.ctrl_out_tx
            .send(OxMessage::SystemNotice {
                kind,
                message: message.into(),
                scheduled_unix_secs,
            })
            .await
            .map_err(|_| OxError::ActorClosed("server control writer closed".into()))
    }

    /// Advertise a detached `--session-holder`'s direct survival endpoint over the control stream.
    pub async fn send_session_handoff(
        &self,
        session_id: SessionId,
        direct_udp_port: u16,
        direct_tcp_port: u16,
        holder_cert_sha256: [u8; 32],
    ) -> Result<()> {
        self.ctrl_out_tx
            .send(OxMessage::SessionHandoff {
                session_id,
                direct_udp_port,
                direct_tcp_port,
                holder_cert_sha256,
            })
            .await
            .map_err(|_| OxError::ActorClosed("server control writer closed".into()))
    }

    /// Send a `RedundancyFeedback` hint on the control stream.
    pub async fn send_redundancy_feedback(
        &self,
        raw_loss_ppm: u32,
        recommended_factor: u8,
    ) -> Result<()> {
        self.ctrl_out_tx
            .send(OxMessage::RedundancyFeedback {
                raw_loss_ppm,
                recommended_factor,
            })
            .await
            .map_err(|_| OxError::ActorClosed("server control writer closed".into()))
    }

    /// Close this client connection cleanly.
    pub fn close(&self, reason: &[u8]) {
        self.conn
            .close(quinn::VarInt::from_u32(OXSSH_APP_ERR_OK), reason);
    }

    /// Returns `true` when the remote client explicitly closed this QUIC connection with a clean
    /// exit (`ApplicationClosed(0, OXSSH_CLOSE_REASON_CLIENT_EXIT)`).
    pub fn closed_by_clean_client_exit(&self) -> bool {
        is_clean_client_exit_close(self.conn.close_reason().as_ref())
    }

    /// Return the multipath group ID created by this connection, if any.
    pub async fn multipath_group_id(&self) -> Option<MultipathGroupId> {
        self.multipath_hub.group_for_connection(self.conn_id).await
    }

    /// Return the live server-side [`MultipathBondHandle`] for this connection's multipath group.
    pub async fn multipath_bond(&self) -> Option<MultipathBondHandle> {
        let gid = self.multipath_group_id().await?;
        self.multipath_hub.get_bond(gid).await
    }

    /// Take the ordered receiver of [`DeliveredFrame`]s arriving across this connection's bonded
    /// multipath paths.
    pub async fn take_multipath_receiver(&self) -> Option<mpsc::Receiver<DeliveredFrame>> {
        let gid = self.multipath_group_id().await?;
        self.multipath_hub.take_delivered_rx(gid).await
    }
}

use super::*;

impl fmt::Debug for AuthenticatedConversation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthenticatedConversation")
            .field(
                "conversation_control_stream_id",
                &self.conversation_control_stream_id,
            )
            .field("username", &self.username)
            .field("peer_addr", &self.peer_addr)
            .field("auth_method", &self.auth_method)
            .finish()
    }
}

impl AuthenticatedConversation {
    /// Open a server-initiated `"auth-agent@openssh.com"` channel to the client.
    pub async fn open_auth_agent_channel(&self) -> Result<Ssh3TcpStream> {
        let (send, recv, channel_id) = self.open_channel_stream(Ssh3ChannelType::AuthAgent).await?;
        Ok(Ssh3TcpStream::new(channel_id, send, recv))
    }

    /// Open a server-initiated `"forwarded-tcpip"` reverse TCP forwarding channel to the client.
    pub async fn open_forwarded_tcp(
        &self,
        connected_host: &str,
        connected_port: u16,
        originator_host: &str,
        originator_port: u16,
    ) -> Result<Ssh3TcpStream> {
        let (send, recv, channel_id) = self
            .open_channel_stream(Ssh3ChannelType::ForwardedTcpIp {
                connected_host: connected_host.to_owned(),
                connected_port,
                originator_host: originator_host.to_owned(),
                originator_port,
            })
            .await?;
        Ok(Ssh3TcpStream::new(channel_id, send, recv))
    }

    /// Open a server-initiated `"forwarded-udp"` reverse UDP forwarding channel to the client.
    pub async fn open_forwarded_udp(
        &self,
        connected_host: &str,
        connected_port: u16,
        originator_host: &str,
        originator_port: u16,
    ) -> Result<Ssh3UdpChannel> {
        let (send, recv, channel_id) = self
            .open_channel_stream(Ssh3ChannelType::ForwardedUdp {
                connected_host: connected_host.to_owned(),
                connected_port,
                originator_host: originator_host.to_owned(),
                originator_port,
            })
            .await?;
        Ssh3UdpChannel::new(
            self.conn.clone(),
            self.quarter_stream_id,
            channel_id,
            send,
            recv,
            self.datagram_router.clone(),
        )
        .await
    }

    pub(super) async fn open_channel_stream(
        &self,
        channel_type: Ssh3ChannelType,
    ) -> Result<(quinn::SendStream, quinn::RecvStream, u64)> {
        let (mut send, recv) =
            self.conn.open_bi().await.map_err(|e| {
                OxError::Transport(format!("failed to open server SSH3 channel: {e}"))
            })?;
        let channel_id = u64::from(send.id());
        let header = Ssh3ChannelHeader {
            conversation_control_stream_id: self.conversation_control_stream_id,
            channel_type,
            max_packet_size: SSH3_DEFAULT_MAX_PACKET_SIZE,
        };
        let encoded = header.encode_to_bytes()?;
        send.write_all(&encoded)
            .await
            .map_err(|e| OxError::Transport(format!("failed to write server SSH3 header: {e}")))?;
        Ok((send, recv, channel_id))
    }
}

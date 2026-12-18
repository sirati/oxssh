use super::*;

impl fmt::Debug for OxUdpChannelResponder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OxUdpChannelResponder")
            .field("channel_id", &self.channel_id)
            .finish()
    }
}

impl OxUdpChannelResponder {
    pub async fn accept(
        mut self,
        bound_port: Option<u16>,
        message: impl Into<String>,
    ) -> Result<OxUdpChannel> {
        let mut send = self
            .send
            .take()
            .ok_or_else(|| OxError::Protocol("UDP responder already consumed".into()))?;
        let recv = self
            .recv
            .take()
            .ok_or_else(|| OxError::Protocol("UDP responder already consumed".into()))?;
        write_message(
            &mut send,
            &OxMessage::ChannelResponse {
                ok: true,
                bound_port,
                message: message.into(),
            },
        )
        .await?;
        OxUdpChannel::spawn(
            self.channel_id,
            bound_port,
            self.conn.clone(),
            self.demux.clone(),
            send,
            recv,
            self.adaptive_socket.clone(),
        )
        .await
    }

    pub async fn reject(mut self, message: impl Into<String>) {
        if let Some(mut send) = self.send.take() {
            let _ = write_message(
                &mut send,
                &OxMessage::ChannelResponse {
                    ok: false,
                    bound_port: None,
                    message: message.into(),
                },
            )
            .await;
            let _ = send.finish();
        }
    }
}

impl Drop for OxUdpChannelResponder {
    fn drop(&mut self) {
        if let Some(mut send) = self.send.take() {
            let _ = send.reset(quinn::VarInt::from_u32(OXSSH_APP_ERR_PROTOCOL));
        }
    }
}

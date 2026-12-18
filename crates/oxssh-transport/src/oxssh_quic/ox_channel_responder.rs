use super::*;

impl fmt::Debug for OxChannelResponder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OxChannelResponder")
            .field("pending", &self.send.is_some())
            .finish()
    }
}

impl OxChannelResponder {
    pub(super) fn new(send: quinn::SendStream) -> Self {
        Self { send: Some(send) }
    }

    /// Accept the channel open request and return the `SendStream` ready for data transfer.
    pub async fn accept(
        mut self,
        bound_port: Option<u16>,
        message: impl Into<String>,
    ) -> Result<quinn::SendStream> {
        let mut send = self
            .send
            .take()
            .ok_or_else(|| OxError::Protocol("channel responder already consumed".into()))?;
        write_message(
            &mut send,
            &OxMessage::ChannelResponse {
                ok: true,
                bound_port,
                message: message.into(),
            },
        )
        .await?;
        Ok(send)
    }

    /// Reject the channel open request with an explanatory message and finish the stream.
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

impl Drop for OxChannelResponder {
    fn drop(&mut self) {
        if let Some(mut send) = self.send.take() {
            let _ = send.reset(quinn::VarInt::from_u32(OXSSH_APP_ERR_PROTOCOL));
        }
    }
}

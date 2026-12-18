use super::*;

impl Ssh3ServerSessionWriter {
    pub fn channel_id(&self) -> u64 {
        self.channel_id
    }

    /// Write stdout bytes (`SSH3_CHANNEL_DATA`).
    pub async fn send_stdout(&mut self, data: Bytes) -> Result<()> {
        let encoded = Ssh3ChannelMessage::Data(data).encode_to_bytes()?;
        self.send
            .write_all(&encoded)
            .await
            .map_err(|e| OxError::Transport(format!("SSH3 server stdout write failed: {e}")))
    }

    /// Write stderr bytes (`SSH3_CHANNEL_EXTENDED_DATA`, `data_type = 1`).
    pub async fn send_stderr(&mut self, data: Bytes) -> Result<()> {
        let encoded = Ssh3ChannelMessage::ExtendedData {
            data_type: SSH3_EXTENDED_DATA_STDERR,
            data,
        }
        .encode_to_bytes()?;
        self.send
            .write_all(&encoded)
            .await
            .map_err(|e| OxError::Transport(format!("SSH3 server stderr write failed: {e}")))
    }

    /// Send an `"exit-status"` channel request (`SSH3_CHANNEL_REQUEST`).
    pub async fn send_exit_status(&mut self, exit_status: u32) -> Result<()> {
        let encoded = Ssh3ChannelMessage::Request {
            want_reply: false,
            request: Ssh3ChannelRequest::ExitStatus { exit_status },
        }
        .encode_to_bytes()?;
        self.send
            .write_all(&encoded)
            .await
            .map_err(|e| OxError::Transport(format!("SSH3 server exit-status write failed: {e}")))
    }

    /// Send an `"exit-signal"` channel request (`SSH3_CHANNEL_REQUEST`).
    pub async fn send_exit_signal(
        &mut self,
        signal_name: &str,
        core_dumped: bool,
        error_message: &str,
        language_tag: &str,
    ) -> Result<()> {
        let encoded = Ssh3ChannelMessage::Request {
            want_reply: false,
            request: Ssh3ChannelRequest::ExitSignal {
                signal_name: signal_name.to_owned(),
                core_dumped,
                error_message: error_message.to_owned(),
                language_tag: language_tag.to_owned(),
            },
        }
        .encode_to_bytes()?;
        self.send
            .write_all(&encoded)
            .await
            .map_err(|e| OxError::Transport(format!("SSH3 server exit-signal write failed: {e}")))
    }

    /// Close the server-to-client stream gracefully (sends QUIC FIN).
    pub fn finish(&mut self) -> Result<()> {
        self.send
            .finish()
            .map_err(|e| OxError::Transport(format!("SSH3 server session finish failed: {e}")))
    }
}

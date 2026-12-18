use super::*;

impl Ssh3SessionWriter {
    pub fn channel_id(&self) -> u64 {
        self.channel_id
    }

    pub(super) async fn send_message(&self, msg: Ssh3ChannelMessage) -> Result<()> {
        let (ack_tx, ack_rx) = oneshot::channel();
        self.tx
            .send(SessionWriteCmd::Message { msg, ack: ack_tx })
            .await
            .map_err(|_| OxError::ActorClosed("SSH3 session writer closed".into()))?;
        ack_rx
            .await
            .map_err(|_| OxError::ActorClosed("SSH3 session writer dropped ack".into()))?
    }

    /// Request a remote PTY (`pty-req`).
    pub async fn request_pty(&self, term: &str, size: WindowSize, modes: Bytes) -> Result<()> {
        self.send_message(Ssh3ChannelMessage::Request {
            want_reply: true,
            request: Ssh3ChannelRequest::PtyReq {
                term: term.to_owned(),
                cols: size.cols,
                rows: size.rows,
                pixel_width: size.pixel_width,
                pixel_height: size.pixel_height,
                modes,
            },
        })
        .await
    }

    /// Request an interactive login shell (`shell`).
    pub async fn request_shell(&self) -> Result<()> {
        self.send_message(Ssh3ChannelMessage::Request {
            want_reply: true,
            request: Ssh3ChannelRequest::Shell,
        })
        .await
    }

    /// Request execution of a command (`exec`).
    pub async fn request_exec(&self, command: &str) -> Result<()> {
        self.send_message(Ssh3ChannelMessage::Request {
            want_reply: true,
            request: Ssh3ChannelRequest::Exec {
                command: command.to_owned(),
            },
        })
        .await
    }

    /// Request a named subsystem (`subsystem`, e.g. `"sftp"`).
    pub async fn request_subsystem(&self, name: &str) -> Result<()> {
        self.send_message(Ssh3ChannelMessage::Request {
            want_reply: true,
            request: Ssh3ChannelRequest::Subsystem {
                name: name.to_owned(),
            },
        })
        .await
    }

    /// Set a remote environment variable (`env`).
    pub async fn set_env(&self, name: &str, value: &str) -> Result<()> {
        self.send_message(Ssh3ChannelMessage::Request {
            want_reply: false,
            request: Ssh3ChannelRequest::Env {
                name: name.to_owned(),
                value: value.to_owned(),
            },
        })
        .await
    }

    /// Notify the remote PTY of a terminal resize (`window-change`).
    pub async fn window_change(&self, size: WindowSize) -> Result<()> {
        self.send_message(Ssh3ChannelMessage::Request {
            want_reply: false,
            request: Ssh3ChannelRequest::WindowChange {
                cols: size.cols,
                rows: size.rows,
                pixel_width: size.pixel_width,
                pixel_height: size.pixel_height,
            },
        })
        .await
    }

    /// Deliver a POSIX signal to the remote process (`signal`, e.g. `"INT"`, `"TERM"`).
    pub async fn send_signal(&self, signal_name: &str) -> Result<()> {
        self.send_message(Ssh3ChannelMessage::Request {
            want_reply: false,
            request: Ssh3ChannelRequest::Signal {
                signal_name: signal_name.to_owned(),
            },
        })
        .await
    }

    /// Request SSH agent forwarding on this session (`auth-agent-req@openssh.com`).
    pub async fn request_agent_forwarding(&self) -> Result<()> {
        self.send_message(Ssh3ChannelMessage::Request {
            want_reply: true,
            request: Ssh3ChannelRequest::AuthAgentReq,
        })
        .await
    }

    /// Write bytes to remote stdin (`SSH3_CHANNEL_DATA`).
    pub async fn send_stdin(&self, data: Bytes) -> Result<()> {
        self.send_message(Ssh3ChannelMessage::Data(data)).await
    }

    /// Close remote stdin by sending QUIC stream FIN.
    pub async fn send_eof(&self) -> Result<()> {
        let (ack_tx, ack_rx) = oneshot::channel();
        self.tx
            .send(SessionWriteCmd::Eof { ack: ack_tx })
            .await
            .map_err(|_| OxError::ActorClosed("SSH3 session writer closed".into()))?;
        ack_rx
            .await
            .map_err(|_| OxError::ActorClosed("SSH3 session writer dropped ack".into()))?
    }
}

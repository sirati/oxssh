use super::*;

/// Events yielded from an [`Ssh2SessionChannel`].
#[derive(Debug, Clone)]
pub enum SessionChannelEvent {
    Stdout(Bytes),
    Stderr(Bytes),
    ExtendedData {
        ext: u32,
        data: Bytes,
    },
    Eof,
    ExitStatus(u32),
    ExitSignal {
        signal: Sig,
        core_dumped: bool,
        error_message: String,
        lang_tag: String,
    },
    Success,
    Failure,
    WindowAdjusted(u32),
    Closed,
}

impl SessionChannelEvent {
    fn from_channel_msg(msg: ChannelMsg) -> Option<Self> {
        match msg {
            ChannelMsg::Data { data } => Some(Self::Stdout(data)),
            ChannelMsg::ExtendedData { data, ext: 1 } => Some(Self::Stderr(data)),
            ChannelMsg::ExtendedData { data, ext } => Some(Self::ExtendedData { ext, data }),
            ChannelMsg::Eof => Some(Self::Eof),
            ChannelMsg::ExitStatus { exit_status } => Some(Self::ExitStatus(exit_status)),
            ChannelMsg::ExitSignal {
                signal_name,
                core_dumped,
                error_message,
                lang_tag,
            } => Some(Self::ExitSignal {
                signal: signal_name,
                core_dumped,
                error_message,
                lang_tag,
            }),
            ChannelMsg::Success => Some(Self::Success),
            ChannelMsg::Failure => Some(Self::Failure),
            ChannelMsg::WindowAdjusted { new_size } => Some(Self::WindowAdjusted(new_size)),
            ChannelMsg::Close => Some(Self::Closed),
            _ => None,
        }
    }
}

/// Captured output from [`Ssh2Client::exec_capture`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecOutput {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub exit_status: Option<u32>,
    pub exit_signal: Option<String>,
}

/// Ergonomic wrapper around a client SSHv2 `"session"` channel.
pub struct Ssh2SessionChannel {
    pub(super) inner: Channel<client::Msg>,
}

impl fmt::Debug for Ssh2SessionChannel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ssh2SessionChannel")
            .field("id", &self.inner.id())
            .finish()
    }
}

impl Ssh2SessionChannel {
    pub fn id(&self) -> ChannelId {
        self.inner.id()
    }

    pub async fn request_pty(
        &self,
        term: &str,
        window: WindowSize,
        modes: &[(Pty, u32)],
        want_reply: bool,
    ) -> Result<()> {
        self.inner
            .request_pty(
                want_reply,
                term,
                window.cols,
                window.rows,
                window.pixel_width,
                window.pixel_height,
                modes,
            )
            .await
            .map_err(map_russh_error)
    }

    pub async fn set_env(&self, name: &str, value: &str, want_reply: bool) -> Result<()> {
        self.inner
            .set_env(want_reply, name, value)
            .await
            .map_err(map_russh_error)
    }

    pub async fn request_agent_forwarding(&self, want_reply: bool) -> Result<()> {
        self.inner
            .agent_forward(want_reply)
            .await
            .map_err(map_russh_error)
    }

    pub async fn request_x11_forwarding(
        &self,
        single_connection: bool,
        auth_protocol: &str,
        auth_cookie: &str,
        screen_number: u32,
        want_reply: bool,
    ) -> Result<()> {
        self.inner
            .request_x11(
                want_reply,
                single_connection,
                auth_protocol,
                auth_cookie,
                screen_number,
            )
            .await
            .map_err(map_russh_error)
    }

    pub async fn exec(&self, command: impl Into<Vec<u8>>, want_reply: bool) -> Result<()> {
        self.inner
            .exec(want_reply, command)
            .await
            .map_err(map_russh_error)
    }

    pub async fn request_shell(&self, want_reply: bool) -> Result<()> {
        self.inner
            .request_shell(want_reply)
            .await
            .map_err(map_russh_error)
    }

    pub async fn request_subsystem(&self, name: impl Into<String>, want_reply: bool) -> Result<()> {
        self.inner
            .request_subsystem(want_reply, name)
            .await
            .map_err(map_russh_error)
    }

    pub async fn window_change(&self, window: WindowSize) -> Result<()> {
        self.inner
            .window_change(
                window.cols,
                window.rows,
                window.pixel_width,
                window.pixel_height,
            )
            .await
            .map_err(map_russh_error)
    }

    pub async fn signal(&self, sig: Sig) -> Result<()> {
        self.inner.signal(sig).await.map_err(map_russh_error)
    }

    pub async fn write_stdin(&self, data: impl Into<Bytes>) -> Result<()> {
        self.inner.data_bytes(data).await.map_err(map_russh_error)
    }

    pub async fn eof(&self) -> Result<()> {
        self.inner.eof().await.map_err(map_russh_error)
    }

    pub async fn close(&self) -> Result<()> {
        self.inner.close().await.map_err(map_russh_error)
    }

    /// Receive the next session event (`Stdout`, `Stderr`, `ExitStatus`, `Eof`, `Closed`, etc.).
    pub async fn next_event(&mut self) -> Option<SessionChannelEvent> {
        loop {
            let msg = self.inner.wait().await?;
            if let Some(ev) = SessionChannelEvent::from_channel_msg(msg) {
                return Some(ev);
            }
        }
    }

    /// Split into independent reader and writer halves for lock-free concurrent I/O.
    pub fn split(self) -> (Ssh2SessionReader, Ssh2SessionWriter) {
        let (read_half, write_half) = self.inner.split();
        (
            Ssh2SessionReader { inner: read_half },
            Ssh2SessionWriter { inner: write_half },
        )
    }

    /// Convert into a bidirectional `AsyncRead + AsyncWrite` byte stream (e.g. for SFTP).
    pub fn into_stream(self) -> ChannelStream<client::Msg> {
        self.inner.into_stream()
    }

    /// Unwrap the underlying `russh::Channel`.
    pub fn into_inner(self) -> Channel<client::Msg> {
        self.inner
    }
}

/// Read half of a split [`Ssh2SessionChannel`].
pub struct Ssh2SessionReader {
    inner: russh::ChannelReadHalf,
}

impl Ssh2SessionReader {
    pub async fn next_event(&mut self) -> Option<SessionChannelEvent> {
        loop {
            let msg = self.inner.wait().await?;
            if let Some(ev) = SessionChannelEvent::from_channel_msg(msg) {
                return Some(ev);
            }
        }
    }
}

/// Write/control half of a split [`Ssh2SessionChannel`].
pub struct Ssh2SessionWriter {
    inner: russh::ChannelWriteHalf<client::Msg>,
}

impl Ssh2SessionWriter {
    pub fn id(&self) -> ChannelId {
        self.inner.id()
    }

    pub async fn write_stdin(&self, data: impl Into<Bytes>) -> Result<()> {
        self.inner.data_bytes(data).await.map_err(map_russh_error)
    }

    pub async fn window_change(&self, window: WindowSize) -> Result<()> {
        self.inner
            .window_change(
                window.cols,
                window.rows,
                window.pixel_width,
                window.pixel_height,
            )
            .await
            .map_err(map_russh_error)
    }

    pub async fn signal(&self, sig: Sig) -> Result<()> {
        self.inner.signal(sig).await.map_err(map_russh_error)
    }

    pub async fn eof(&self) -> Result<()> {
        self.inner.eof().await.map_err(map_russh_error)
    }

    pub async fn close(&self) -> Result<()> {
        self.inner.close().await.map_err(map_russh_error)
    }
}

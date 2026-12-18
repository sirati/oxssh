use super::*;

/// Reply sent by the backend actor in response to `ShellRequest`, `ExecRequest`,
/// or `SubsystemRequest`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionRequestReply {
    /// Accept the request; the backend took ownership of the `Channel<russh::server::Msg>`
    /// (e.g. for `russh_sftp::server::run(channel.into_stream(), ...)` or direct stream I/O).
    /// Suppresses duplicate `ChannelData`/`ChannelExtendedData` events for this channel.
    AcceptStream,
    /// Accept the request; stdin/EOF/close will be delivered via `Ssh2ServerEvent::Channel*`
    /// events and responses written via `session_handle`.
    AcceptEvents,
    /// Reject the request (sends `SSH_MSG_CHANNEL_FAILURE`).
    Reject,
}

/// Reply sent by the backend actor in response to `TcpipForward` (`-R`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpipForwardReply {
    /// Listening succeeded on `bound_port` (returned to client when requested port was `0`).
    Accepted { bound_port: u16 },
    /// Reject the `tcpip-forward` request.
    Rejected,
}

/// Wrapper over `russh::server::ChannelOpenHandle` allowing the backend actor (or a
/// spawned dial task) to asynchronously accept or reject an inbound channel open
/// without blocking the SSH session event loop.
///
/// Dropping without calling [`accept`](Self::accept) or [`reject`](Self::reject)
/// automatically sends `AdministrativelyProhibited`.
pub struct ChannelOpenAcceptor {
    inner: ChannelOpenHandle,
}

impl fmt::Debug for ChannelOpenAcceptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ChannelOpenAcceptor")
    }
}

impl ChannelOpenAcceptor {
    pub(super) fn new(inner: ChannelOpenHandle) -> Self {
        Self { inner }
    }

    /// Confirm channel opening (`SSH_MSG_CHANNEL_OPEN_CONFIRMATION`).
    pub async fn accept(self) {
        self.inner.accept().await;
    }

    /// Reject channel opening (`SSH_MSG_CHANNEL_OPEN_FAILURE`).
    pub async fn reject(self, reason: ChannelOpenFailure) {
        self.inner.reject(reason).await;
    }
}

/// Typed lock-free events emitted by [`Ssh2Server`] to its backend actor task.
pub enum Ssh2ServerEvent {
    /// A client successfully authenticated.
    Authenticated {
        conn_id: ConnectionId,
        user: String,
        peer_addr: Option<SocketAddr>,
        remote_sshid: String,
        permissions: AuthorizedPermissions,
        effective_policy: Option<Box<EffectiveServerConfig>>,
        auth_key_algorithm: Option<String>,
        session_handle: RusshServerHandle,
    },
    /// Client requested to open a `"session"` channel.
    SessionOpened {
        conn_id: ConnectionId,
        channel_id: ChannelId,
        session_handle: RusshServerHandle,
        reply: oneshot::Sender<std::result::Result<(), ChannelOpenFailure>>,
    },
    /// Client requested a PTY (`pty-req`).
    PtyRequest {
        conn_id: ConnectionId,
        channel_id: ChannelId,
        term: String,
        window: WindowSize,
        modes: Vec<(Pty, u32)>,
        reply: oneshot::Sender<bool>,
    },
    /// Client resized its PTY window (`window-change`).
    WindowChangeRequest {
        conn_id: ConnectionId,
        channel_id: ChannelId,
        window: WindowSize,
        reply: oneshot::Sender<bool>,
    },
    /// Client requested setting an environment variable (`env`).
    EnvRequest {
        conn_id: ConnectionId,
        channel_id: ChannelId,
        name: String,
        value: String,
        reply: oneshot::Sender<bool>,
    },
    /// Client requested OpenSSH agent forwarding (`auth-agent-req@openssh.com`).
    AgentRequest {
        conn_id: ConnectionId,
        channel_id: ChannelId,
        session_handle: RusshServerHandle,
        reply: oneshot::Sender<bool>,
    },
    /// Client requested X11 forwarding (`x11-req`).
    X11Request {
        conn_id: ConnectionId,
        channel_id: ChannelId,
        single_connection: bool,
        auth_protocol: String,
        auth_cookie: String,
        screen_number: u32,
        reply: oneshot::Sender<bool>,
    },
    /// Client requested an interactive shell (`shell`).
    ShellRequest {
        conn_id: ConnectionId,
        channel_id: ChannelId,
        session_handle: RusshServerHandle,
        channel: Option<Channel<server::Msg>>,
        reply: oneshot::Sender<SessionRequestReply>,
    },
    /// Client requested executing a command (`exec`).
    ExecRequest {
        conn_id: ConnectionId,
        channel_id: ChannelId,
        command: Bytes,
        session_handle: RusshServerHandle,
        channel: Option<Channel<server::Msg>>,
        reply: oneshot::Sender<SessionRequestReply>,
    },
    /// Client requested starting a subsystem (`subsystem`, e.g. `"sftp"`).
    SubsystemRequest {
        conn_id: ConnectionId,
        channel_id: ChannelId,
        name: String,
        session_handle: RusshServerHandle,
        channel: Option<Channel<server::Msg>>,
        reply: oneshot::Sender<SessionRequestReply>,
    },
    /// Client sent a POSIX signal (`signal`).
    Signal {
        conn_id: ConnectionId,
        channel_id: ChannelId,
        signal: Sig,
    },
    /// Stdin data received on an event-mode session channel.
    ChannelData {
        conn_id: ConnectionId,
        channel_id: ChannelId,
        data: Bytes,
    },
    /// Extended data received on an event-mode session channel.
    ChannelExtendedData {
        conn_id: ConnectionId,
        channel_id: ChannelId,
        ext: u32,
        data: Bytes,
    },
    /// Client sent EOF on an event-mode session channel.
    ChannelEof {
        conn_id: ConnectionId,
        channel_id: ChannelId,
    },
    /// Client closed a channel.
    ChannelClose {
        conn_id: ConnectionId,
        channel_id: ChannelId,
    },
    /// Client requested local TCP forwarding (`direct-tcpip`, `-L`/`-D`/`-W`/ProxyJump/`udpmux`).
    DirectTcpipOpen {
        conn_id: ConnectionId,
        channel_id: ChannelId,
        host_to_connect: String,
        port_to_connect: u16,
        originator_address: String,
        originator_port: u16,
        channel: Channel<server::Msg>,
        acceptor: ChannelOpenAcceptor,
    },
    /// Client requested local Unix socket forwarding (`direct-streamlocal@openssh.com`).
    DirectStreamLocalOpen {
        conn_id: ConnectionId,
        channel_id: ChannelId,
        socket_path: String,
        channel: Channel<server::Msg>,
        acceptor: ChannelOpenAcceptor,
    },
    /// Client requested remote TCP port forwarding (`tcpip-forward`, `-R`).
    TcpipForward {
        conn_id: ConnectionId,
        address: String,
        port: u16,
        session_handle: RusshServerHandle,
        reply: oneshot::Sender<TcpipForwardReply>,
    },
    /// Client cancelled remote TCP port forwarding (`cancel-tcpip-forward`).
    CancelTcpipForward {
        conn_id: ConnectionId,
        address: String,
        port: u16,
        reply: oneshot::Sender<bool>,
    },
    /// Client requested remote Unix domain socket forwarding (`streamlocal-forward@openssh.com`).
    StreamLocalForward {
        conn_id: ConnectionId,
        socket_path: String,
        session_handle: RusshServerHandle,
        reply: oneshot::Sender<bool>,
    },
    /// Client cancelled remote Unix socket forwarding (`cancel-streamlocal-forward@openssh.com`).
    CancelStreamLocalForward {
        conn_id: ConnectionId,
        socket_path: String,
        reply: oneshot::Sender<bool>,
    },
    /// Client connection ended (always emitted on handler drop for resource cleanup).
    Disconnected {
        conn_id: ConnectionId,
        peer_addr: Option<SocketAddr>,
        user: Option<String>,
    },
}

/// Handle to the backend actor receiver side paired with [`Ssh2Server`].
pub struct Ssh2ServerBackend {
    pub(super) rx: mpsc::Receiver<Ssh2ServerEvent>,
}

impl Ssh2ServerBackend {
    pub async fn next_event(&mut self) -> Option<Ssh2ServerEvent> {
        self.rx.recv().await
    }

    pub fn into_receiver(self) -> mpsc::Receiver<Ssh2ServerEvent> {
        self.rx
    }
}

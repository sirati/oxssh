use super::*;

/// Active running SSHv2 server session returned by [`Ssh2Server::serve_stream`].
///
/// Awaiting this future completes when the client disconnects.
pub struct Ssh2ServerSession {
    conn_id: ConnectionId,
    inner: RunningSession<Ssh2ServerHandler>,
}

impl Ssh2ServerSession {
    pub fn conn_id(&self) -> ConnectionId {
        self.conn_id
    }

    /// Return a cloneable `russh::server::Handle` for pushing channel data or opening
    /// server-initiated channels (`forwarded-tcpip`, `auth-agent@openssh.com`, `x11`).
    pub fn handle(&self) -> RusshServerHandle {
        self.inner.handle()
    }
}

impl Future for Ssh2ServerSession {
    type Output = Result<()>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match Pin::new(&mut self.inner).poll(cx) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            Poll::Ready(Err(e)) => Poll::Ready(Err(map_russh_error(e))),
            Poll::Pending => Poll::Pending,
        }
    }
}

/// Lock-free SSHv2 server capable of serving both a [`TcpListener`] and individual
/// pre-peeked / prefixed async streams (e.g. after `"SSH-"` vs `"QMUX"` TCP demuxing).
#[derive(Clone)]
pub struct Ssh2Server {
    russh_config: Arc<server::Config>,
    auth: Arc<Ssh2ServerAuth>,
    auth_factory: Option<ConnectionAuthFactory>,
    policy: Option<Arc<ServerConfig>>,
    live_server_policy: Option<watch::Receiver<Arc<ServerConfig>>>,
    user_groups_resolver: Option<UserGroupsResolver>,
    banner: Option<Arc<String>>,
    nologin_check: Option<Ssh2NologinCheck>,
    max_auth_attempts: usize,
    auth_rejection_time: Duration,
    auth_rejection_time_initial: Option<Duration>,
    ca_probe_cert: Option<Arc<Certificate>>,
    event_tx: mpsc::Sender<Ssh2ServerEvent>,
    next_conn_id: Arc<AtomicU64>,
}

impl fmt::Debug for Ssh2Server {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ssh2Server")
            .field("auth", &self.auth)
            .field("has_policy", &self.policy.is_some())
            .field("max_auth_attempts", &self.max_auth_attempts)
            .finish()
    }
}

impl Ssh2Server {
    /// Construct a new [`Ssh2Server`] and its paired lock-free [`Ssh2ServerBackend`] receiver.
    pub fn new(config: Ssh2ServerConfig) -> Result<(Self, Ssh2ServerBackend)> {
        let (event_tx, rx) = mpsc::channel(config.backend_queue_depth.max(16));
        let server = Self::with_event_sender(config, event_tx)?;
        Ok((server, Ssh2ServerBackend { rx }))
    }

    /// Construct an [`Ssh2Server`] sending events into a caller-provided `mpsc::Sender`.
    pub fn with_event_sender(
        config: Ssh2ServerConfig,
        event_tx: mpsc::Sender<Ssh2ServerEvent>,
    ) -> Result<Self> {
        let russh_config = config.build_russh_config()?;
        Ok(Self {
            russh_config,
            auth: Arc::new(config.auth),
            auth_factory: config.auth_factory,
            policy: config.server_policy,
            live_server_policy: config.live_server_policy,
            user_groups_resolver: config.user_groups_resolver,
            banner: config.banner.map(Arc::new),
            nologin_check: config.nologin_check,
            max_auth_attempts: config.max_auth_attempts,
            auth_rejection_time: config.auth_rejection_time,
            auth_rejection_time_initial: config.auth_rejection_time_initial,
            ca_probe_cert: build_ca_probe_certificate().map(Arc::new),
            event_tx,
            next_conn_id: Arc::new(AtomicU64::new(1)),
        })
    }

    /// Underlying `russh::server::Config` (useful when invoking `russh::server::Server` traits).
    pub fn russh_config(&self) -> Arc<server::Config> {
        Arc::clone(&self.russh_config)
    }

    pub(super) fn make_handler(&self, peer_addr: Option<SocketAddr>) -> Ssh2ServerHandler {
        let conn_id = ConnectionId(self.next_conn_id.fetch_add(1, Ordering::Relaxed));
        let policy = self
            .live_server_policy
            .as_ref()
            .map(|rx| rx.borrow().clone())
            .or_else(|| self.policy.clone());
        let (auth, account) = if let Some(factory) = &self.auth_factory {
            let callbacks = factory(conn_id, peer_addr);
            let mut auth = (*self.auth).clone();
            auth.password = callbacks.password;
            auth.kbd_interactive = callbacks.kbd_interactive;
            (Arc::new(auth), callbacks.account)
        } else {
            (Arc::clone(&self.auth), None)
        };
        Ssh2ServerHandler {
            conn_id,
            peer_addr,
            auth,
            account,
            factors: Default::default(),
            offered_signature: None,
            policy,
            live_server_policy: self.live_server_policy.clone(),
            user_groups_resolver: self.user_groups_resolver.clone(),
            banner: self.banner.clone(),
            nologin_check: self.nologin_check.clone(),
            max_auth_attempts: self.max_auth_attempts,
            auth_rejection_time: self.auth_rejection_time,
            auth_rejection_time_initial: self.auth_rejection_time_initial,
            failed_auth_attempts: 0,
            rejected_offers: 0,
            ca_probe_cert: self.ca_probe_cert.clone(),
            event_tx: self.event_tx.clone(),
            login_grace: None,
            authenticated_user: None,
            permissions: None,
            effective_policy: None,
            pending_session_channels: HashMap::new(),
            stream_owned_channels: HashSet::new(),
        }
    }

    /// Serve a single SSHv2 client over any `AsyncRead + AsyncWrite + Unpin + Send + 'static`
    /// stream (TCP socket, [`PrefixedStream`], duplex stream, etc.).
    pub async fn serve_stream<S>(
        &self,
        stream: S,
        peer_addr: Option<SocketAddr>,
    ) -> Result<Ssh2ServerSession>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        self.serve_stream_since(stream, peer_addr, tokio::time::Instant::now())
            .await
    }

    /// Keep a single login deadline when a shared TCP listener consumes a prefix.
    pub async fn serve_stream_since<S>(
        &self,
        stream: S,
        peer_addr: Option<SocketAddr>,
        accepted: tokio::time::Instant,
    ) -> Result<Ssh2ServerSession>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let mut handler = self.make_handler(peer_addr);
        let conn_id = handler.conn_id;
        let secs = handler
            .policy
            .as_ref()
            .map_or(0, |p| p.login_grace_time_secs);
        let (stream, grace) = login_grace::guard(stream, accepted, secs)?;
        handler.login_grace = grace;
        let running = server::run_stream(Arc::clone(&self.russh_config), stream, handler)
            .await
            .map_err(map_russh_error)?;
        Ok(Ssh2ServerSession {
            conn_id,
            inner: running,
        })
    }

    /// Serve a stream whose initial bytes (such as `b"SSH-"`) were already consumed by an
    /// upstream TCP protocol demultiplexer.
    pub async fn serve_prefixed_stream<S>(
        &self,
        prefix: impl Into<Bytes>,
        stream: S,
        peer_addr: Option<SocketAddr>,
    ) -> Result<Ssh2ServerSession>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        self.serve_stream(PrefixedStream::new(prefix, stream), peer_addr)
            .await
    }

    /// Accept TCP connections on `listener` until `shutdown_rx` becomes `true` (or is closed),
    /// spawning each accepted connection onto `serve_stream`.
    pub async fn serve_listener(
        &self,
        listener: TcpListener,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> Result<()> {
        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            tokio::select! {
                biased;

                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }

                accepted = listener.accept() => {
                    let (socket, peer_addr) = accepted?;
                    if self.russh_config.nodelay
                        && let Err(e) = socket.set_nodelay(true)
                    {
                        warn!(peer = %peer_addr, error = %e, "failed to set TCP_NODELAY");
                    }
                    let this = self.clone();
                    let mut conn_shutdown = shutdown_rx.clone();
                    tokio::spawn(async move {
                        let session = match this.serve_stream(socket, Some(peer_addr)).await {
                            Ok(s) => s,
                            Err(e) => {
                                debug!(peer = %peer_addr, error = %e, "SSH2 server handshake failed");
                                return;
                            }
                        };
                        let handle = session.handle();
                        tokio::select! {
                            res = session => {
                                if let Err(e) = res {
                                    debug!(peer = %peer_addr, error = %e, "SSH2 session ended with error");
                                }
                            }
                            changed = conn_shutdown.changed() => {
                                if changed.is_ok() && *conn_shutdown.borrow() {
                                    let _ = handle
                                        .disconnect(
                                            Disconnect::ByApplication,
                                            "server shutting down".into(),
                                            "en".into(),
                                        )
                                        .await;
                                }
                            }
                        }
                    });
                }
            }
        }
        Ok(())
    }
}

impl RusshServerTrait for Ssh2Server {
    type Handler = Ssh2ServerHandler;

    fn new_client(&mut self, peer_addr: Option<SocketAddr>) -> Self::Handler {
        self.make_handler(peer_addr)
    }

    fn handle_session_error(&mut self, error: russh::Error) {
        debug!(error = %error, "SSH2 server session error");
    }
}

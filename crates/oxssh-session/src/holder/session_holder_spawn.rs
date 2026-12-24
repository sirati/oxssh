use super::*;

impl SessionHolder {
    /// Spawn a new persistent session actor running `command`.
    pub fn spawn(config: SessionConfig, command: SessionCommand) -> Result<SessionHolderHandle> {
        let initial_pty_size = match &command {
            SessionCommand::Pty { size, .. } => Some(*size),
            SessionCommand::Piped { .. } | SessionCommand::PipedShell { .. } => None,
        };
        let bound_nested = bind_nested_socket(&config)?;
        let process = spawn_session_process(command)?;
        Self::spawn_inner(config, process, initial_pty_size, bound_nested)
    }

    /// Spawn a new persistent session actor owning an already-spawned [`SessionProcess`].
    pub fn spawn_with_process(
        config: SessionConfig,
        process: SessionProcess,
    ) -> Result<SessionHolderHandle> {
        let initial_pty_size = match &process {
            SessionProcess::Pty(_) => Some(WindowSize::default()),
            SessionProcess::Piped(_) => None,
        };
        let bound_nested = bind_nested_socket(&config)?;
        Self::spawn_inner(config, process, initial_pty_size, bound_nested)
    }

    /// Spawn a new persistent session actor owning an already-spawned [`SessionProcess`]
    /// with an explicit initial PTY [`WindowSize`] for its terminal mirror.
    pub fn spawn_with_process_size(
        config: SessionConfig,
        process: SessionProcess,
        pty_size: Option<WindowSize>,
    ) -> Result<SessionHolderHandle> {
        let bound_nested = bind_nested_socket(&config)?;
        Self::spawn_with_process_size_and_nested(config, process, pty_size, bound_nested)
    }

    /// Spawn a new persistent session actor with a pre-bound `OXSSH_NESTED_SOCK` listener
    /// (used when the child process must be spawned before creating the holder, e.g. PAM).
    pub fn spawn_with_process_size_and_nested(
        config: SessionConfig,
        process: SessionProcess,
        pty_size: Option<WindowSize>,
        bound_nested: Option<BoundNestedSocket>,
    ) -> Result<SessionHolderHandle> {
        let initial_pty_size = match &process {
            SessionProcess::Pty(_) => Some(pty_size.unwrap_or_default()),
            SessionProcess::Piped(_) => None,
        };
        Self::spawn_inner(config, process, initial_pty_size, bound_nested)
    }

    pub(super) fn spawn_inner(
        config: SessionConfig,
        process: SessionProcess,
        initial_pty_size: Option<WindowSize>,
        bound_nested: Option<BoundNestedSocket>,
    ) -> Result<SessionHolderHandle> {
        let proc_io = ProcessIo::from_process(process);

        let (cmd_tx, cmd_rx) = mpsc::channel::<HolderCmd>(256);
        let (ipc_shutdown_tx, ipc_shutdown_rx) = watch::channel(false);

        let ipc_path = if let Some(ref ipc_dir) = config.ipc_dir {
            create_private_dir(ipc_dir)?;
            let sock_path = session_ipc_path(ipc_dir, config.session_id);
            let listener = LocalIpcListener::bind(&sock_path, config.expected_peer_uid)?;

            #[cfg(windows)]
            {
                let marker = session_marker_path(ipc_dir, config.session_id);
                std::fs::write(&marker, sock_path.to_string_lossy().as_bytes())?;
            }

            let ipc_handle = SessionHolderHandle {
                session_id: config.session_id,
                tx: cmd_tx.clone(),
                ipc_path: Some(sock_path.clone()),
            };
            #[cfg(windows)]
            let marker_dir = ipc_dir.clone();
            let sid = config.session_id;

            let ipc_shutdown = ipc_shutdown_rx.clone();
            tokio::spawn(async move {
                run_ipc_server(listener, ipc_handle, ipc_shutdown).await;
                #[cfg(windows)]
                {
                    let _ = std::fs::remove_file(session_marker_path(&marker_dir, sid));
                }
                let _ = sid;
            });

            Some(sock_path)
        } else {
            None
        };

        let nested_sock_bound = bound_nested.is_some();
        if let Some(bound) = bound_nested {
            let nested_tx = cmd_tx.clone();
            let nested_shutdown = ipc_shutdown_rx.clone();
            tokio::spawn(run_nested_ipc_server(bound, nested_tx, nested_shutdown));
        }

        let (screen_engine, frame_coalescer) = match initial_pty_size {
            Some(size) => {
                let engine = ScreenDiffEngine::new(size);
                let rows = engine.mirror().rows();
                (Some(engine), Some(FrameCoalescer::new(rows)))
            }
            None => (None, None),
        };

        let session_id = config.session_id;
        let holder = Self {
            ring: OutputRingBuffer::new(config.ring_capacity),
            config,
            ipc_path: ipc_path.clone(),
            direct_endpoint: None,
            stderr_spans: VecDeque::new(),
            screen_engine,
            frame_coalescer,
            screen_diff_generation: 0,
            pending_frame_deadline: None,
            last_input_seq: None,
            next_client_id: 1,
            attached: HashMap::new(),
            detached_since: Some(Instant::now()),
            child_exit_code: None,
            output_eof: false,
            exit_announced: false,
            nested_conns: HashMap::new(),
            nested_hops: Vec::new(),
            nested_sock_bound,
        };

        tokio::spawn(holder.run(proc_io, cmd_rx, ipc_shutdown_tx));

        Ok(SessionHolderHandle {
            session_id,
            tx: cmd_tx,
            ipc_path,
        })
    }

    pub(super) async fn run(
        mut self,
        proc_io: ProcessIo,
        mut cmd_rx: mpsc::Receiver<HolderCmd>,
        ipc_shutdown_tx: watch::Sender<bool>,
    ) {
        let ProcessIo {
            stdin_tx,
            mut output_rx,
            exit_rx,
            control,
        } = proc_io;
        let mut exit_rx = Some(exit_rx);
        let mut post_exit_deadline: Option<tokio::time::Instant> = None;

        loop {
            // Compute nearest deadline across idle watchdog, post-exit drain, and coalesced frame timer.
            let idle_deadline = self.idle_deadline().map(tokio::time::Instant::from_std);
            let sleep_deadline = [
                idle_deadline,
                post_exit_deadline,
                self.pending_frame_deadline,
            ]
            .into_iter()
            .flatten()
            .min();

            tokio::select! {
                cmd = cmd_rx.recv() => {
                    let Some(cmd) = cmd else {
                        // All handles (including IPC server if any) dropped.
                        break;
                    };
                    if !self.handle_cmd(cmd, &stdin_tx, &control).await {
                        break;
                    }
                }
                output = output_rx.recv(), if !self.output_eof => {
                    match output {
                        Some((is_stderr, data)) => {
                            self.on_process_output(is_stderr, data, &stdin_tx);
                        }
                        None => {
                            self.output_eof = true;
                            if self.pending_frame_deadline.take().is_some() {
                                self.flush_pending_screen_diff(Instant::now());
                            }
                            if self.child_exit_code.is_some() && !self.exit_announced {
                                post_exit_deadline = None;
                                self.announce_exit();
                            }
                        }
                    }
                }
                exit_res = async {
                    match exit_rx.as_mut() {
                        Some(rx) => rx.await,
                        None => std::future::pending().await,
                    }
                }, if exit_rx.is_some() => {
                    exit_rx = None;
                    let code = exit_res.unwrap_or(-1);
                    self.child_exit_code = Some(code);
                    if self.output_eof && !self.exit_announced {
                        if self.pending_frame_deadline.take().is_some() {
                            self.flush_pending_screen_diff(Instant::now());
                        }
                        self.announce_exit();
                    } else if !self.exit_announced {
                        post_exit_deadline = Some(tokio::time::Instant::now() + POST_EXIT_DRAIN_GRACE);
                    }
                }
                _ = async {
                    match sleep_deadline {
                        Some(deadline) => tokio::time::sleep_until(deadline).await,
                        None => std::future::pending().await,
                    }
                }, if sleep_deadline.is_some() => {
                    let now = tokio::time::Instant::now();
                    if let Some(frame_dl) = self.pending_frame_deadline
                        && (sleep_deadline == Some(frame_dl) || now >= frame_dl)
                    {
                        self.pending_frame_deadline = None;
                        self.flush_pending_screen_diff(Instant::now());
                    }
                    if let Some(pe) = post_exit_deadline && now >= pe {
                        post_exit_deadline = None;
                        if self.pending_frame_deadline.take().is_some() {
                            self.flush_pending_screen_diff(Instant::now());
                        }
                        if !self.exit_announced && self.child_exit_code.is_some() {
                            self.announce_exit();
                        }
                    }
                    if let Some(idle_dl) = idle_deadline && now >= idle_dl {
                        tracing::info!(
                            session_id = %self.config.session_id,
                            "session holder idle timeout expired; terminating"
                        );
                        break;
                    }
                }
            }
        }

        // Notify any still-attached clients, shut down the process and IPC listener.
        for (_, client) in self.attached.drain() {
            let _ = client.events_tx.try_send(SessionEvent::Terminated);
        }
        let _ = control.shutdown().await;
        let _ = ipc_shutdown_tx.send(true);
    }

    pub(super) fn has_screen_diff_client(&self) -> bool {
        self.attached.values().any(|c| c.screen_diff)
    }

    pub(super) fn has_raw_client(&self) -> bool {
        self.attached.values().any(|c| !c.screen_diff)
    }

    pub(super) fn has_probe_suppressed_client(&self) -> bool {
        self.attached.values().any(|c| c.probe_suppressed)
    }

    pub(super) fn idle_deadline(&self) -> Option<Instant> {
        if !self.attached.is_empty() || self.config.idle_timeout.is_zero() {
            return None;
        }
        self.detached_since
            .map(|since| since + self.config.idle_timeout)
    }
}

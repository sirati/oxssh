use super::*;

impl<B: MuxBackend> ControlMasterActor<B> {
    /// Bind the IPC listener at `config.control_path` (creating new parent
    /// directories with `0700`, enforcing `0600` sockets, stale socket cleanup,
    /// and `peer_cred` UID enforcement on Unix) and return the actor paired
    /// with its lock-free `ControlMasterHandle`.
    pub async fn bind(
        config: ControlMasterConfig,
        backend: B,
    ) -> Result<(Self, ControlMasterHandle)> {
        let listener = IpcListener::bind(&config.control_path).await?;
        let (cmd_tx, cmd_rx) = mpsc::channel(config.cmd_channel_capacity.max(16));
        let (state_tx, state_rx) = watch::channel(MasterLifecycleState::Running);
        let (force_exit_tx, _force_exit_rx) = watch::channel(false);

        let handle = ControlMasterHandle {
            control_path: config.control_path.clone(),
            cmd_tx: cmd_tx.clone(),
            state_rx,
        };

        let primary_attached = config.primary_attached;
        let actor = Self {
            config,
            backend,
            listener: Some(listener),
            cmd_tx,
            cmd_rx,
            state_tx,
            force_exit_tx,
            master_pid: std::process::id(),
            primary_attached,
            had_any_session: primary_attached,
            stopping: false,
            exiting: false,
            next_session_id: 1,
            next_forward_id: 1,
            active_sessions: HashSet::new(),
            active_forwards: HashMap::new(),
            forward_snapshot: None,
            pending_forwards: 0,
        };

        Ok((actor, handle))
    }

    /// Bind the control socket and spawn the actor onto the current Tokio runtime.
    ///
    /// Because binding completes before spawning, the returned handle's socket is
    /// immediately connectable as soon as this future resolves.
    pub async fn spawn(
        config: ControlMasterConfig,
        backend: B,
    ) -> Result<(
        ControlMasterHandle,
        tokio::task::JoinHandle<MasterExitReason>,
    )> {
        let (actor, handle) = Self::bind(config, backend).await?;
        let join = tokio::spawn(actor.run());
        Ok((handle, join))
    }

    /// Include initial CLI forwards and live updates made outside the mux in status replies.
    pub fn with_forward_snapshot(
        mut self,
        snapshot: impl Fn() -> Vec<ActiveForwardInfo>
        + Send
        + Sync
        + RefUnwindSafe
        + UnwindSafe
        + 'static,
    ) -> Self {
        self.forward_snapshot = Some(Box::new(snapshot));
        self
    }

    /// Run the single-owner actor event loop until shutdown.
    pub async fn run(mut self) -> MasterExitReason {
        let idle_sleep = tokio::time::sleep(Duration::from_secs(3600));
        tokio::pin!(idle_sleep);
        let mut idle_armed = false;

        let backend_for_close = self.backend.clone();
        let backend_closed = backend_for_close.closed();
        tokio::pin!(backend_closed);

        self.sync_idle_timer(&mut idle_sleep, &mut idle_armed);

        let mut pending_ack: Option<oneshot::Receiver<()>> = None;

        let mut inventory = Some(oxssh_platform::inventory::Registration::track(
            oxssh_platform::current_euid(),
            format!(
                "outgoing ControlMaster {}",
                self.config.control_path.display()
            ),
            false,
        ));
        let reason = loop {
            if self.listener.is_none() {
                inventory = None;
            }
            if let Some(reason) = self.check_immediate_exit() {
                break reason;
            }

            tokio::select! {
                () = async {
                    if let Some(reg)=&mut inventory { reg.cancelled().await; }
                    else { std::future::pending::<()>().await; }
                } => {
                    // Same semantics as -O stop. Attached sessions may finish.
                    self.stopping = true;
                    self.listener = None;
                }
                () = &mut backend_closed => {
                    tracing::info!(
                        control_path = %self.config.control_path.display(),
                        "mux backend closed; terminating control master"
                    );
                    break MasterExitReason::BackendClosed;
                }
                () = &mut idle_sleep, if idle_armed => {
                    tracing::info!(
                        control_path = %self.config.control_path.display(),
                        "ControlPersist idle timeout expired; terminating control master"
                    );
                    break MasterExitReason::PersistTimeout;
                }
                accept_res = accept_if_open(&mut self.listener) => {
                    match accept_res {
                        Ok(stream) => {
                            let actor_tx = self.cmd_tx.clone();
                            let backend = self.backend.clone();
                            let force_exit_rx = self.force_exit_tx.subscribe();
                            tokio::spawn(handle_ipc_client(
                                stream,
                                actor_tx,
                                backend,
                                force_exit_rx,
                            ));
                        }
                        Err(err) => {
                            tracing::warn!(
                                error = %err,
                                control_path = %self.config.control_path.display(),
                                "error accepting control socket client"
                            );
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                    }
                }
                maybe_cmd = self.cmd_rx.recv() => {
                    let Some(cmd) = maybe_cmd else {
                        break MasterExitReason::BackendClosed;
                    };

                    if let Some((reason, ack_rx)) = self.handle_cmd(cmd) {
                        pending_ack = ack_rx;
                        break reason;
                    }

                    self.sync_idle_timer(&mut idle_sleep, &mut idle_armed);
                }
            }
        };

        self.shutdown_cleanup(reason, pending_ack).await;
        reason
    }

    pub(super) fn is_idle_for_persist(&self) -> bool {
        !self.primary_attached
            && self.active_sessions.is_empty()
            && self.active_forwards.is_empty()
            && self.pending_forwards == 0
    }

    pub(super) fn sync_idle_timer(
        &self,
        idle_sleep: &mut std::pin::Pin<&mut tokio::time::Sleep>,
        idle_armed: &mut bool,
    ) {
        if let ControlPersist::Seconds(secs) = self.config.persist {
            if self.is_idle_for_persist() && !self.stopping && !self.exiting {
                if !*idle_armed {
                    idle_sleep
                        .as_mut()
                        .reset(tokio::time::Instant::now() + Duration::from_secs(secs));
                    *idle_armed = true;
                }
            } else if *idle_armed {
                *idle_armed = false;
            }
        }
    }

    pub(super) fn check_immediate_exit(&self) -> Option<MasterExitReason> {
        if self.exiting {
            return Some(MasterExitReason::ExitCommand);
        }
        if self.stopping && !self.primary_attached && self.active_sessions.is_empty() {
            return Some(MasterExitReason::StopCommand);
        }
        if matches!(self.config.persist, ControlPersist::No)
            && self.had_any_session
            && !self.primary_attached
            && self.active_sessions.is_empty()
        {
            return Some(MasterExitReason::AllSessionsClosed);
        }
        None
    }
}

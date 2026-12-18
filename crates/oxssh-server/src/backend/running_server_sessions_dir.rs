use super::*;

impl RunningServer {
    /// Directory where detached session-holder IPC sockets live.
    pub fn sessions_dir(&self) -> &Path {
        &self.sessions_dir
    }

    /// Live-reload server configuration (used on Unix `SIGHUP`) via `watch::Sender<Arc<ServerConfig>>`
    /// with zero locks and without dropping active sessions.
    pub fn reload_config(&self, new_config: ServerConfig) -> Result<()> {
        new_config.validate()?;
        if new_config.use_pam != self.config_tx.borrow().use_pam {
            return Err(OxError::Config("changing UsePAM requires a restart".into()));
        }
        self.config_tx.send_replace(Arc::new(new_config));
        info!("live-reloaded oxsshd ServerConfig without dropping active sessions");
        Ok(())
    }

    /// Broadcast `OxMessage::GracefulRestartNotice { retry_after_ms }` to all active QUIC clients.
    pub async fn broadcast_graceful_restart(&self, retry_after_ms: u32) -> Result<usize> {
        ask(&self.runtime_ctrl_tx, |reply| {
            RuntimeControlCmd::BroadcastGracefulRestart {
                retry_after_ms,
                reply,
            }
        })
        .await
    }

    /// Broadcast a system notice (shutdown, reboot, sleep, hibernate, resume, wall, nologin, general)
    /// to every active `oxssh/1` QUIC client and every active `SSH-2.0` session channel.
    pub async fn broadcast_system_notice(
        &self,
        kind: SystemNoticeKind,
        message: impl Into<String>,
        scheduled_unix_secs: Option<u64>,
    ) -> Result<usize> {
        self.broadcast_system_notice_event(SystemNoticeEvent {
            kind,
            message: message.into(),
            scheduled_unix_secs,
        })
        .await
    }

    /// Broadcast a pre-built [`SystemNoticeEvent`] to all active clients.
    pub async fn broadcast_system_notice_event(&self, notice: SystemNoticeEvent) -> Result<usize> {
        ask(&self.runtime_ctrl_tx, |reply| {
            RuntimeControlCmd::BroadcastSystemNotice { notice, reply }
        })
        .await
    }

    /// Count currently connected `oxssh/1` QUIC clients.
    pub async fn active_quic_connections(&self) -> Result<usize> {
        ask(&self.runtime_ctrl_tx, |reply| {
            RuntimeControlCmd::ActiveOxConnCount { reply }
        })
        .await
    }

    /// Count currently active legacy TCP SSHv2 sessions across all bound listeners.
    pub fn active_ssh2_connections(&self) -> usize {
        self.dual_servers
            .iter()
            .map(DualServer::active_ssh2_connections)
            .sum()
    }

    /// Immediately stop accepting new TCP and UDP connections and release listening sockets so a
    /// successor `oxsshd` can bind the exact same port immediately, while existing SSHv2 sessions
    /// remain uninterrupted until drained or shut down.
    pub async fn stop_accepting(&mut self) {
        for srv in &mut self.dual_servers {
            srv.stop_accepting().await;
        }
    }

    /// Perform a graceful restart shutdown:
    /// 1. Re-send `SessionHandoff` (direct `--session-holder` endpoints) + broadcast
    ///    `GracefulRestartNotice { retry_after_ms }` to every connected QUIC client.
    /// 2. Allow a brief flush window so clients receive the notice before transport close.
    /// 3. Shut down all `DualServer` listeners and the backend actor WITHOUT killing detached
    ///    persistent `SessionHolder` sessions so a successor `oxsshd` rediscovers and resumes them!
    pub async fn graceful_restart(self, retry_after_ms: u32) -> Result<()> {
        self.graceful_restart_with_drain(retry_after_ms, Duration::ZERO)
            .await
    }

    /// Perform a graceful restart shutdown with non-disruptive SSHv2 drain:
    /// 1. Broadcast `SessionHandoff` + `GracefulRestartNotice { retry_after_ms }` to QUIC clients.
    /// 2. Immediately drop listening TCP/UDP sockets (`stop_accepting`) so a new `oxsshd` can
    ///    bind the same port right away.
    /// 3. Keep the backend runtime serving already-active TCP SSHv2 sessions for up to
    ///    `ssh2_drain_timeout` (returning immediately once all SSHv2 connections close).
    /// 4. Cleanly shut down remaining listeners and backend actor while detached persistent
    ///    `--session-holder` processes keep running!
    pub async fn graceful_restart_with_drain(
        mut self,
        retry_after_ms: u32,
        ssh2_drain_timeout: Duration,
    ) -> Result<()> {
        let notified = self
            .broadcast_graceful_restart(retry_after_ms)
            .await
            .unwrap_or(0);
        if notified > 0 {
            info!(
                notified,
                retry_after_ms,
                "broadcasted SessionHandoff + GracefulRestartNotice to active QUIC clients"
            );
            tokio::time::sleep(Duration::from_millis(80)).await;
        }

        self.stop_accepting().await;

        if !ssh2_drain_timeout.is_zero() && self.active_ssh2_connections() > 0 {
            let active = self.active_ssh2_connections();
            info!(
                active_ssh2 = active,
                drain_secs = ssh2_drain_timeout.as_secs(),
                "listening sockets released; draining active SSHv2 connections"
            );
            let deadline = tokio::time::Instant::now() + ssh2_drain_timeout;
            let mut watchers: Vec<watch::Receiver<usize>> = self
                .dual_servers
                .iter()
                .map(DualServer::active_ssh2_rx)
                .collect();
            while self.active_ssh2_connections() > 0 {
                let now = tokio::time::Instant::now();
                if now >= deadline {
                    break;
                }
                let remaining = deadline.saturating_duration_since(now);
                let step = remaining.min(Duration::from_millis(100));
                if let Some(first) = watchers.first_mut() {
                    let _ = tokio::time::timeout(step, first.changed()).await;
                } else {
                    tokio::time::sleep(step).await;
                }
            }
        }

        self.shutdown().await;
        Ok(())
    }

    /// Shut down listeners and backend runtime cleanly (persistent detached sessions survive).
    pub async fn shutdown(mut self) {
        let _ = self.runtime_ctrl_tx.send(RuntimeControlCmd::Shutdown).await;
        for srv in self.dual_servers.drain(..) {
            srv.shutdown().await;
        }
        if let Some(task) = self.runtime_task.take() {
            let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
        }
        let _ = self.challenge_pool.shutdown().await;
    }
}

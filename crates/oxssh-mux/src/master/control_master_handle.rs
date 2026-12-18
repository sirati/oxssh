use super::*;

impl ControlMasterHandle {
    pub fn control_path(&self) -> &Path {
        &self.control_path
    }

    pub fn is_running(&self) -> bool {
        matches!(*self.state_rx.borrow(), MasterLifecycleState::Running)
    }

    pub async fn status(&self) -> Result<MasterStatus> {
        ask(&self.cmd_tx, |reply| MasterCmd::Status { reply }).await
    }

    /// Mark the primary (foreground) session as attached.
    pub async fn attach_primary(&self) -> Result<()> {
        ask(&self.cmd_tx, |reply| MasterCmd::AttachPrimary { reply }).await?
    }

    /// Mark the primary (foreground) session as detached.
    pub async fn detach_primary(&self) -> Result<()> {
        ask(&self.cmd_tx, |reply| MasterCmd::DetachPrimary { reply }).await
    }

    /// Request the master to establish a new port/socket forward (e.g. from `~C`).
    pub async fn add_forward(&self, spec: ForwardSpec) -> Result<ActiveForwardInfo> {
        ask(&self.cmd_tx, |reply| MasterCmd::AddForward { spec, reply }).await?
    }

    /// Request the master to cancel an active port/socket forward.
    pub async fn cancel_forward(&self, spec: ForwardSpec) -> Result<()> {
        ask(&self.cmd_tx, |reply| MasterCmd::CancelForward {
            spec,
            reply,
        })
        .await?
    }

    /// Retrieve all currently active forwards managed by the master.
    pub async fn list_forwards(&self) -> Result<Vec<ActiveForwardInfo>> {
        ask(&self.cmd_tx, |reply| MasterCmd::ListForwards { reply }).await
    }

    /// Equivalent to `-O stop`: stop accepting new clients and exit once active sessions finish.
    pub async fn stop(&self) -> Result<()> {
        ask(&self.cmd_tx, |reply| MasterCmd::Stop {
            ack_rx: None,
            reply,
        })
        .await?
    }

    /// Equivalent to `-O exit`: immediately terminate master and all active sessions.
    pub async fn exit(&self) -> Result<()> {
        ask(&self.cmd_tx, |reply| MasterCmd::Exit {
            ack_rx: None,
            reply,
        })
        .await?
    }

    /// Wait until the `ControlMasterActor` exits and return the exit reason.
    pub async fn wait_exit(&mut self) -> MasterExitReason {
        loop {
            if let MasterLifecycleState::Exited(reason) = *self.state_rx.borrow() {
                return reason;
            }
            if self.state_rx.changed().await.is_err() {
                return match *self.state_rx.borrow() {
                    MasterLifecycleState::Exited(reason) => reason,
                    MasterLifecycleState::Running => MasterExitReason::BackendClosed,
                };
            }
        }
    }
}

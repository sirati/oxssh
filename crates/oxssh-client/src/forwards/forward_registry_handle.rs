use super::*;

impl ForwardRegistryHandle {
    /// Establish and register a new local, remote, UDP, Unix, or SOCKS forward live.
    pub async fn add_forward(&self, spec: ForwardSpec) -> Result<ActiveForwardEntry> {
        // The first ~C after a shell-only reconnect may be the first demand
        // for an account connection. Never probe or bind against a dead link.
        let connected = |link: &ForwardConnector| match link {
            ForwardConnector::Transport(t) => t
                .as_ox_quic()
                .is_none_or(|c| c.connection().close_reason().is_none()),
            ForwardConnector::DirectLocal => true,
        };
        let mut link = self.link.clone();
        if !connected(&link.borrow()) {
            self.demand.notify_one();
            tokio::time::timeout(Duration::from_secs(15), link.wait_for(connected))
                .await
                .map_err(|_| OxError::Timeout("waiting for forwarding transport".into()))?
                .map_err(|_| OxError::Transport("forwarding stopped".into()))?;
        }
        ask(&self.cmd_tx, |reply| RegistryCmd::AddForward {
            spec,
            reply,
        })
        .await?
    }

    /// Cancel an active forward by exact [`ForwardSpec`].
    pub async fn cancel_forward(&self, spec: &ForwardSpec) -> Result<()> {
        let spec = spec.clone();
        ask(&self.cmd_tx, |reply| RegistryCmd::CancelForward {
            spec,
            reply,
        })
        .await?
    }

    /// Cancel an active forward by `~C` [`CancelTarget`] (exact spec OR bind endpoint only).
    pub async fn cancel_by_target(&self, target: &CancelTarget) -> Result<ForwardSpec> {
        let target = target.clone();
        ask(&self.cmd_tx, |reply| RegistryCmd::CancelByTarget {
            target,
            reply,
        })
        .await?
    }

    /// List all currently active forwards and their live connection counts (`~#`).
    pub async fn list_forwards(&self) -> Result<Vec<ActiveForwardEntry>> {
        ask(&self.cmd_tx, |reply| RegistryCmd::ListForwards { reply }).await
    }

    /// Atomically replace the active [`ClientTransport`] after seamless `OxQuic` auto-reconnect,
    /// updating all local listeners in-place and re-establishing active remote (`-R`) listeners.
    pub async fn replace_transport(&self, transport: ClientTransport) -> Result<()> {
        ask(&self.cmd_tx, |reply| RegistryCmd::ReplaceTransport {
            transport,
            reply,
        })
        .await?
    }

    /// Stop all active listeners and shut down the registry actor cleanly.
    pub async fn shutdown(&self) -> Result<()> {
        ask(&self.cmd_tx, |reply| RegistryCmd::Shutdown { reply }).await
    }
}

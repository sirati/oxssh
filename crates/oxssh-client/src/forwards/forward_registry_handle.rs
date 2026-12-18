use super::*;

impl ForwardRegistryHandle {
    /// Establish and register a new local, remote, UDP, Unix, or SOCKS forward live.
    pub async fn add_forward(&self, spec: ForwardSpec) -> Result<ActiveForwardEntry> {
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

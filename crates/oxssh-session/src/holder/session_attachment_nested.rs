use super::*;

impl SessionAttachment {
    /// Returns `true` when historical `OutputRingBuffer` replay chunks remain queued
    /// ahead of live events (so callers can strip stale APC frames without replying).
    #[must_use]
    pub fn has_pending_replay(&self) -> bool {
        !self.replay_queue.is_empty()
    }

    /// Returns `true` when this session has an authenticated `OXSSH_NESTED_SOCK` bound.
    #[must_use]
    pub const fn has_nested_socket(&self) -> bool {
        self.nested_sock_bound
    }

    /// Retrieve the persisted active nested hop stack owned by the [`SessionHolder`].
    pub async fn get_nested_state(&self) -> Result<Vec<NestedHopEntry>> {
        match &self.backend {
            AttachmentBackend::Local { tx, .. } => {
                actor::ask(tx, |reply| HolderCmd::GetNestedState { reply }).await
            }
            AttachmentBackend::Ipc { cmd_tx } => {
                actor::ask(cmd_tx, |reply| IpcAttachmentCmd::GetNestedState { reply }).await?
            }
        }
    }

    /// Persist the current active nested hop stack inside [`SessionHolder`] so
    /// reconnect, `--persist`, and `--attach` immediately resync without replaying stale APCs.
    pub async fn set_nested_state(&self, hops: Vec<NestedHopEntry>) -> Result<()> {
        match &self.backend {
            AttachmentBackend::Local { tx, .. } => {
                actor::ask(tx, |reply| HolderCmd::SetNestedState { hops, reply }).await
            }
            AttachmentBackend::Ipc { cmd_tx } => {
                actor::ask(cmd_tx, |reply| IpcAttachmentCmd::SetNestedState {
                    hops,
                    reply,
                })
                .await?
            }
        }
    }

    /// Send a JSON-encoded nested coordination reply directly over `OXSSH_NESTED_SOCK`
    /// to inner connection `conn_id` (bypassing PTY stdin completely).
    pub async fn send_nested_reply(&self, conn_id: u64, payload: Vec<u8>) -> Result<()> {
        match &self.backend {
            AttachmentBackend::Local { tx, .. } => {
                actor::ask(tx, |reply| HolderCmd::SendNestedReply {
                    conn_id,
                    payload,
                    reply,
                })
                .await?
            }
            AttachmentBackend::Ipc { cmd_tx } => {
                actor::ask(cmd_tx, |reply| IpcAttachmentCmd::SendNestedReply {
                    conn_id,
                    payload,
                    reply,
                })
                .await?
            }
        }
    }

    /// Re-deliver any un-acknowledged live `OXSSH_NESTED_SOCK` `ClientBeacon` frames to this
    /// attachment (for example when outer coordination activates live or resumes after detach).
    pub async fn replay_unacked_nested_beacons(&self) -> Result<()> {
        match &self.backend {
            AttachmentBackend::Local { client_id, tx } => {
                actor::ask(tx, |reply| HolderCmd::ReplayUnackedNestedBeacons {
                    client_id: *client_id,
                    reply,
                })
                .await
            }
            AttachmentBackend::Ipc { cmd_tx } => {
                actor::ask(cmd_tx, |reply| {
                    IpcAttachmentCmd::ReplayUnackedNestedBeacons { reply }
                })
                .await?
            }
        }
    }
}

use super::*;

/// Reason an exclusive SFTP bulk handle lease was revoked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SftpBulkRevokeReason {
    /// Client explicitly released the lease via `oxssh-bulk@oxssh.dev`.
    Released,
    /// Client closed the file handle via `SSH_FXP_CLOSE`.
    HandleClosed,
    /// The SFTP session disconnected while the lease was active.
    SessionDisconnected,
}

/// Validated bulk lease request delivered to an external bulk sidecar coordinator via [`SftpBulkLeaseHook`].
#[derive(Debug, Clone)]
pub struct SftpBulkLeaseRequest {
    pub handle: String,
    /// Perform I/O on this descriptor, never by reopening the name.
    pub file: Arc<std::fs::File>,
    /// Informational name only. The directory entry may already have changed.
    pub canonical_path: PathBuf,
    /// Client-facing validated virtual path (safe to send back over the wire).
    pub virtual_path: String,
    pub file_size: u64,
    pub expected_size: u64,
    pub direction: SftpBulkDirection,
    /// Lock-free cancellation watch that flips to `true` immediately when the lease is revoked.
    pub revoked_rx: watch::Receiver<bool>,
}

/// Event sent to a registered [`SftpBulkLeaseHook`] actor.
pub enum SftpBulkLeaseEvent {
    /// Acquire a bulk transfer token for a validated, exclusively leased handle.
    Acquire {
        request: SftpBulkLeaseRequest,
        reply: oneshot::Sender<std::result::Result<[u8; SFTP_BULK_TOKEN_LEN], SftpErr>>,
    },
    /// Notification that an active bulk lease was revoked on release, `SSH_FXP_CLOSE`, or disconnect.
    Revoke {
        transfer_token: [u8; SFTP_BULK_TOKEN_LEN],
        handle: String,
        canonical_path: PathBuf,
        reason: SftpBulkRevokeReason,
    },
}

impl std::fmt::Debug for SftpBulkLeaseEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Acquire { request, .. } => f.debug_tuple("Acquire").field(request).finish(),
            Self::Revoke {
                handle,
                canonical_path,
                reason,
                ..
            } => f
                .debug_struct("Revoke")
                .field("handle", handle)
                .field("canonical_path", canonical_path)
                .field("reason", reason)
                .finish_non_exhaustive(),
        }
    }
}

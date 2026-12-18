use super::*;

/// Direction of an `oxssh-bulk@oxssh.dev` sidecar file transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SftpBulkDirection {
    /// Client downloads file bytes from server (`SSH_FXF_READ` required).
    Download = 0,
    /// Client uploads file bytes to server (`SSH_FXF_WRITE` required, blocked in `read_only` mode).
    Upload = 1,
}

impl SftpBulkDirection {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub fn from_u8(v: u8) -> std::result::Result<Self, SftpErr> {
        match v {
            0 => Ok(Self::Download),
            1 => Ok(Self::Upload),
            other => Err(SftpErr::bad_message(format!(
                "invalid oxssh-bulk direction byte {other}"
            ))),
        }
    }
}

/// Wire request body for `SSH_FXP_EXTENDED("oxssh-bulk@oxssh.dev")` (following `ext_name`).
#[derive(Clone, PartialEq, Eq)]
pub enum SftpBulkExtRequest {
    /// Acquire an exclusive bulk lease for an open `handle` and/or `path`.
    Acquire {
        /// Existing open SFTP file handle, or empty string to open + lease `path` directly.
        handle: String,
        /// Optional target path (if non-empty, validated through `resolve_path` and matched to `handle`).
        path: String,
        direction: SftpBulkDirection,
        expected_size: u64,
    },
    /// Release a previously acquired bulk lease so normal SFTP I/O can resume on `handle`.
    Release {
        handle: String,
        transfer_token: [u8; SFTP_BULK_TOKEN_LEN],
    },
}

impl std::fmt::Debug for SftpBulkExtRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Acquire {
                handle,
                path,
                direction,
                expected_size,
            } => f
                .debug_struct("Acquire")
                .field("handle", handle)
                .field("path", path)
                .field("direction", direction)
                .field("expected_size", expected_size)
                .finish(),
            Self::Release { handle, .. } => f
                .debug_struct("Release")
                .field("handle", handle)
                .finish_non_exhaustive(),
        }
    }
}

impl SftpBulkExtRequest {
    /// Encode the extension payload (after `id` and `"oxssh-bulk@oxssh.dev"`).
    pub fn encode(&self, out: &mut BytesMut) {
        match self {
            Self::Acquire {
                handle,
                path,
                direction,
                expected_size,
            } => {
                out.put_u8(SFTP_BULK_OP_ACQUIRE);
                put_bytes(out, handle.as_bytes());
                put_bytes(out, path.as_bytes());
                out.put_u8(direction.as_u8());
                out.put_u64(*expected_size);
            }
            Self::Release {
                handle,
                transfer_token,
            } => {
                out.put_u8(SFTP_BULK_OP_RELEASE);
                put_bytes(out, handle.as_bytes());
                put_bytes(out, transfer_token);
            }
        }
    }

    /// Decode the extension payload (after `id` and `"oxssh-bulk@oxssh.dev"`).
    pub fn decode(cur: &mut WireReader<'_>) -> std::result::Result<Self, SftpErr> {
        let op = cur.read_u8()?;
        match op {
            SFTP_BULK_OP_ACQUIRE => {
                let handle = cur.read_string()?;
                let path = cur.read_string()?;
                let direction = SftpBulkDirection::from_u8(cur.read_u8()?)?;
                let expected_size = cur.read_u64()?;
                Ok(Self::Acquire {
                    handle,
                    path,
                    direction,
                    expected_size,
                })
            }
            SFTP_BULK_OP_RELEASE => {
                let handle = cur.read_string()?;
                let token_slice = cur.read_bytes()?;
                if token_slice.len() != SFTP_BULK_TOKEN_LEN {
                    return Err(SftpErr::bad_message(format!(
                        "invalid bulk transfer token length {} (expected {SFTP_BULK_TOKEN_LEN})",
                        token_slice.len()
                    )));
                }
                let mut transfer_token = [0u8; SFTP_BULK_TOKEN_LEN];
                transfer_token.copy_from_slice(token_slice);
                Ok(Self::Release {
                    handle,
                    transfer_token,
                })
            }
            other => Err(SftpErr::bad_message(format!(
                "unknown oxssh-bulk operation {other}"
            ))),
        }
    }
}

/// Serialized reply returned inside `SSH_FXP_EXTENDED_REPLY` for an `oxssh-bulk@oxssh.dev` acquire.
#[derive(Clone, PartialEq, Eq)]
pub struct SftpBulkLeaseReply {
    pub transfer_token: [u8; SFTP_BULK_TOKEN_LEN],
    pub handle: String,
    /// Validated canonical path (virtual jailed path when `root_jail` is configured, never leaking host paths).
    pub canonical_path: String,
    pub file_size: u64,
    pub direction: SftpBulkDirection,
}

impl std::fmt::Debug for SftpBulkLeaseReply {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SftpBulkLeaseReply")
            .field("handle", &self.handle)
            .field("canonical_path", &self.canonical_path)
            .field("file_size", &self.file_size)
            .field("direction", &self.direction)
            .finish_non_exhaustive()
    }
}

impl SftpBulkLeaseReply {
    pub fn encode(&self, out: &mut BytesMut) {
        put_bytes(out, &self.transfer_token);
        put_bytes(out, self.handle.as_bytes());
        put_bytes(out, self.canonical_path.as_bytes());
        out.put_u64(self.file_size);
        out.put_u8(self.direction.as_u8());
    }

    pub fn decode(cur: &mut WireReader<'_>) -> std::result::Result<Self, SftpErr> {
        let token_slice = cur.read_bytes()?;
        if token_slice.len() != SFTP_BULK_TOKEN_LEN {
            return Err(SftpErr::bad_message(format!(
                "invalid bulk lease token length {} (expected {SFTP_BULK_TOKEN_LEN})",
                token_slice.len()
            )));
        }
        let mut transfer_token = [0u8; SFTP_BULK_TOKEN_LEN];
        transfer_token.copy_from_slice(token_slice);
        let handle = cur.read_string()?;
        let canonical_path = cur.read_string()?;
        let file_size = cur.read_u64()?;
        let direction = SftpBulkDirection::from_u8(cur.read_u8()?)?;
        Ok(Self {
            transfer_token,
            handle,
            canonical_path,
            file_size,
            direction,
        })
    }
}

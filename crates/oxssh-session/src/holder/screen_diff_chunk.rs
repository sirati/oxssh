use super::*;

impl SessionDataChunk {
    /// Convert into an `oxssh/1` [`OxMessage::SessionData`], optionally
    /// compressing payloads `>= min_compress_len` with zstd.
    pub fn to_ox_message(&self, enable_zstd: bool, min_compress_len: usize) -> OxMessage {
        let (compressed_zstd, payload) = if enable_zstd {
            maybe_compress_output(&self.payload, min_compress_len)
        } else {
            (false, self.payload.clone())
        };
        OxMessage::SessionData {
            offset: self.offset,
            is_stderr: self.is_stderr,
            compressed_zstd,
            payload,
        }
    }

    /// Extract and (if needed) bounded-decompress a [`SessionDataChunk`] from an
    /// [`OxMessage::SessionData`].
    pub fn from_ox_message(msg: &OxMessage, max_decompressed: usize) -> Result<Option<Self>> {
        match msg {
            OxMessage::SessionData {
                offset,
                is_stderr,
                compressed_zstd,
                payload,
            } => {
                let raw = if *compressed_zstd {
                    decompress_output(payload, max_decompressed)?
                } else {
                    payload.clone()
                };
                Ok(Some(Self {
                    offset: *offset,
                    is_stderr: *is_stderr,
                    payload: raw,
                }))
            }
            _ => Ok(None),
        }
    }
}

/// A 2D motion-compensated terminal diff frame emitted by an opt-in
/// `screen_diff` PTY session, carrying binary [`oxssh_term::MotionDiffFrame`] bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScreenDiffChunk {
    pub offset: u64,
    pub generation: u64,
    pub full_resync: bool,
    pub payload: Vec<u8>,
}

impl ScreenDiffChunk {
    /// Convert into an `oxssh/1` [`OxMessage::ScreenDiffFrame`], optionally
    /// compressing payloads `>= min_compress_len` with zstd.
    pub fn to_ox_message(&self, enable_zstd: bool, min_compress_len: usize) -> OxMessage {
        let (compressed_zstd, ansi_diff) = if enable_zstd {
            maybe_compress_output(&self.payload, min_compress_len)
        } else {
            (false, self.payload.clone())
        };
        OxMessage::ScreenDiffFrame {
            offset: self.offset,
            generation: self.generation,
            full_resync: self.full_resync,
            compressed_zstd,
            ansi_diff,
        }
    }

    /// Extract and (if needed) bounded-decompress a [`ScreenDiffChunk`] from an
    /// [`OxMessage::ScreenDiffFrame`].
    pub fn from_ox_message(msg: &OxMessage, max_decompressed: usize) -> Result<Option<Self>> {
        match msg {
            OxMessage::ScreenDiffFrame {
                offset,
                generation,
                full_resync,
                compressed_zstd,
                ansi_diff,
            } => {
                let raw = if *compressed_zstd {
                    decompress_output(ansi_diff, max_decompressed)?
                } else {
                    ansi_diff.clone()
                };
                Ok(Some(Self {
                    offset: *offset,
                    generation: *generation,
                    full_resync: *full_resync,
                    payload: raw,
                }))
            }
            _ => Ok(None),
        }
    }
}

/// Asynchronous events streamed from a [`SessionHolder`] to each attached client.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SessionEvent {
    /// Live or replayed output bytes at an exact monotonic byte offset.
    Data(SessionDataChunk),
    /// Double-sided 2D motion-compensated screen diff frame (opt-in `screen_diff` mode only).
    ScreenDiff(ScreenDiffChunk),
    /// Raw PTY bytes tapped for server-side `ShellAssist` while probe output suppression is active.
    /// Never forwarded directly to the remote user's terminal.
    ProbePtyBytes(Vec<u8>),
    /// Inbound JSON-encoded `AnsiExtMessage` delivered from a local nested inner `oxssh`
    /// over this session's `0600` `OXSSH_NESTED_SOCK` Unix socket.
    NestedSocketMsg { conn_id: u64, payload: Vec<u8> },
    /// Local nested inner `oxssh` closed or dropped its `OXSSH_NESTED_SOCK` connection.
    NestedSocketClosed { conn_id: u64 },
    /// Child process exited cleanly with `code` (delivered strictly after output drains).
    ExitStatus(i32),
    /// Client fell behind the live event buffer and was detached so it can resync via ring replay.
    BackpressureDetached,
    /// Session was explicitly terminated or expired.
    Terminated,
}

impl ProcessOutputRx {
    pub(super) async fn recv(&mut self) -> Option<(bool, Vec<u8>)> {
        match self {
            Self::Pty(rx) => rx.recv().await.map(|bytes| (false, bytes)),
            Self::Piped(rx) => rx.recv().await,
        }
    }
}

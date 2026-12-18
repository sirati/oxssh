use super::*;

// ============================================================================
// SSH3 Channel Messages (`DATA = 0`, `REQUEST = 1`, `EXTENDED_DATA = 3`)
// ============================================================================

/// Structured SSH3 channel request (`SSH3_CHANNEL_REQUEST = 1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ssh3ChannelRequest {
    PtyReq {
        term: String,
        cols: u32,
        rows: u32,
        pixel_width: u32,
        pixel_height: u32,
        modes: Bytes,
    },
    Shell,
    Exec {
        command: String,
    },
    Subsystem {
        name: String,
    },
    Env {
        name: String,
        value: String,
    },
    WindowChange {
        cols: u32,
        rows: u32,
        pixel_width: u32,
        pixel_height: u32,
    },
    Signal {
        signal_name: String,
    },
    ExitStatus {
        exit_status: u32,
    },
    ExitSignal {
        signal_name: String,
        core_dumped: bool,
        error_message: String,
        language_tag: String,
    },
    AuthAgentReq,
}

impl Ssh3ChannelRequest {
    /// Wire request type identifier string.
    pub fn request_type(&self) -> &'static str {
        match self {
            Self::PtyReq { .. } => REQ_PTY,
            Self::Shell => REQ_SHELL,
            Self::Exec { .. } => REQ_EXEC,
            Self::Subsystem { .. } => REQ_SUBSYSTEM,
            Self::Env { .. } => REQ_ENV,
            Self::WindowChange { .. } => REQ_WINDOW_CHANGE,
            Self::Signal { .. } => REQ_SIGNAL,
            Self::ExitStatus { .. } => REQ_EXIT_STATUS,
            Self::ExitSignal { .. } => REQ_EXIT_SIGNAL,
            Self::AuthAgentReq => REQ_AUTH_AGENT,
        }
    }

    pub(super) fn encode_payload(&self, dst: &mut BytesMut) -> Result<()> {
        match self {
            Self::PtyReq {
                term,
                cols,
                rows,
                pixel_width,
                pixel_height,
                modes,
            } => {
                encode_string(term, dst)?;
                encode_varint(u64::from(*cols), dst)?;
                encode_varint(u64::from(*rows), dst)?;
                encode_varint(u64::from(*pixel_width), dst)?;
                encode_varint(u64::from(*pixel_height), dst)?;
                encode_bytes(modes, MAX_WIRE_STRING_BYTES, dst)?;
            }
            Self::Shell | Self::AuthAgentReq => {}
            Self::Exec { command } => {
                encode_string(command, dst)?;
            }
            Self::Subsystem { name } => {
                encode_string(name, dst)?;
            }
            Self::Env { name, value } => {
                encode_string(name, dst)?;
                encode_string(value, dst)?;
            }
            Self::WindowChange {
                cols,
                rows,
                pixel_width,
                pixel_height,
            } => {
                encode_varint(u64::from(*cols), dst)?;
                encode_varint(u64::from(*rows), dst)?;
                encode_varint(u64::from(*pixel_width), dst)?;
                encode_varint(u64::from(*pixel_height), dst)?;
            }
            Self::Signal { signal_name } => {
                encode_string(signal_name, dst)?;
            }
            Self::ExitStatus { exit_status } => {
                encode_varint(u64::from(*exit_status), dst)?;
            }
            Self::ExitSignal {
                signal_name,
                core_dumped,
                error_message,
                language_tag,
            } => {
                encode_string(signal_name, dst)?;
                dst.put_u8(u8::from(*core_dumped));
                encode_string(error_message, dst)?;
                encode_string(language_tag, dst)?;
            }
        }
        Ok(())
    }

    pub(super) fn decode_payload(request_type: &str, src: &mut &[u8]) -> Result<Self> {
        match request_type {
            REQ_PTY => Ok(Self::PtyReq {
                term: decode_string(src)?,
                cols: decode_u32_varint(src, "pty-req cols")?,
                rows: decode_u32_varint(src, "pty-req rows")?,
                pixel_width: decode_u32_varint(src, "pty-req pixel_width")?,
                pixel_height: decode_u32_varint(src, "pty-req pixel_height")?,
                modes: decode_bytes(src, MAX_WIRE_STRING_BYTES)?,
            }),
            REQ_SHELL => Ok(Self::Shell),
            REQ_EXEC => Ok(Self::Exec {
                command: decode_string(src)?,
            }),
            REQ_SUBSYSTEM => Ok(Self::Subsystem {
                name: decode_string(src)?,
            }),
            REQ_ENV => Ok(Self::Env {
                name: decode_string(src)?,
                value: decode_string(src)?,
            }),
            REQ_WINDOW_CHANGE => Ok(Self::WindowChange {
                cols: decode_u32_varint(src, "window-change cols")?,
                rows: decode_u32_varint(src, "window-change rows")?,
                pixel_width: decode_u32_varint(src, "window-change pixel_width")?,
                pixel_height: decode_u32_varint(src, "window-change pixel_height")?,
            }),
            REQ_SIGNAL => Ok(Self::Signal {
                signal_name: decode_string(src)?,
            }),
            REQ_EXIT_STATUS => Ok(Self::ExitStatus {
                exit_status: decode_u32_varint(src, "exit-status")?,
            }),
            REQ_EXIT_SIGNAL => Ok(Self::ExitSignal {
                signal_name: decode_string(src)?,
                core_dumped: decode_bool(src, "exit-signal core_dumped")?,
                error_message: decode_string(src)?,
                language_tag: decode_string(src)?,
            }),
            REQ_AUTH_AGENT => Ok(Self::AuthAgentReq),
            other => Err(OxError::Protocol(format!(
                "unsupported SSH3 channel request type: {other:?}"
            ))),
        }
    }

    pub(super) async fn read_payload_async<R: AsyncRead + Unpin>(
        request_type: &str,
        reader: &mut R,
    ) -> Result<Self> {
        match request_type {
            REQ_PTY => Ok(Self::PtyReq {
                term: read_string_async(reader).await?,
                cols: read_u32_varint_async(reader, "pty-req cols").await?,
                rows: read_u32_varint_async(reader, "pty-req rows").await?,
                pixel_width: read_u32_varint_async(reader, "pty-req pixel_width").await?,
                pixel_height: read_u32_varint_async(reader, "pty-req pixel_height").await?,
                modes: read_bytes_async(reader, MAX_WIRE_STRING_BYTES).await?,
            }),
            REQ_SHELL => Ok(Self::Shell),
            REQ_EXEC => Ok(Self::Exec {
                command: read_string_async(reader).await?,
            }),
            REQ_SUBSYSTEM => Ok(Self::Subsystem {
                name: read_string_async(reader).await?,
            }),
            REQ_ENV => Ok(Self::Env {
                name: read_string_async(reader).await?,
                value: read_string_async(reader).await?,
            }),
            REQ_WINDOW_CHANGE => Ok(Self::WindowChange {
                cols: read_u32_varint_async(reader, "window-change cols").await?,
                rows: read_u32_varint_async(reader, "window-change rows").await?,
                pixel_width: read_u32_varint_async(reader, "window-change pixel_width").await?,
                pixel_height: read_u32_varint_async(reader, "window-change pixel_height").await?,
            }),
            REQ_SIGNAL => Ok(Self::Signal {
                signal_name: read_string_async(reader).await?,
            }),
            REQ_EXIT_STATUS => Ok(Self::ExitStatus {
                exit_status: read_u32_varint_async(reader, "exit-status").await?,
            }),
            REQ_EXIT_SIGNAL => Ok(Self::ExitSignal {
                signal_name: read_string_async(reader).await?,
                core_dumped: read_bool_async(reader, "exit-signal core_dumped").await?,
                error_message: read_string_async(reader).await?,
                language_tag: read_string_async(reader).await?,
            }),
            REQ_AUTH_AGENT => Ok(Self::AuthAgentReq),
            other => Err(OxError::Protocol(format!(
                "unsupported SSH3 channel request type: {other:?}"
            ))),
        }
    }
}

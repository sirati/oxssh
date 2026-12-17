//! Framed IPC control and session-streaming protocol for `oxssh-mux`.
//!
//! Control RPC messages (`MuxRequest`, `MuxResponse`) use 4-byte big-endian
//! length-prefixed JSON bounded strictly to `MAX_FRAME_BYTES`.
//!
//! Once a multiplexed session is opened (`MuxResponse::SessionOpened`), the IPC
//! connection switches to full-duplex compact binary framing (`MuxClientFrame`
//! and `MuxServerFrame`) bounded strictly to `MAX_FRAME_BYTES` so raw binary
//! stdin/stdout/stderr transfers incur zero JSON encoding overhead.

use bytes::{BufMut, BytesMut};
use oxssh_core::{ForwardSpec, MAX_FRAME_BYTES, OxError, Result, WindowSize};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// 4-byte big-endian length prefix shared by all IPC frames.
pub const FRAME_HEADER_LEN: usize = 4;

/// Unique identifier assigned by `ControlMasterActor` to an active forward.
pub type ForwardId = u64;

/// PTY allocation parameters requested when opening a multiplexed session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PtySpec {
    pub term: String,
    pub size: WindowSize,
    #[serde(default)]
    pub modes: Vec<u8>,
}

impl PtySpec {
    pub fn new(term: impl Into<String>, size: WindowSize) -> Self {
        Self {
            term: term.into(),
            size,
            modes: Vec::new(),
        }
    }
}

impl Default for PtySpec {
    fn default() -> Self {
        Self {
            term: "xterm-256color".into(),
            size: WindowSize::default(),
            modes: Vec::new(),
        }
    }
}

/// Metadata describing an active port or socket forward managed by the master.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveForwardInfo {
    pub id: ForwardId,
    pub spec: ForwardSpec,
    /// Actual bound address or socket path reported by the backend.
    pub bound_addr: String,
}

/// Control request sent from a `ControlClient` to `ControlMasterActor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MuxRequest {
    /// `-O check`: verify master liveness and retrieve active counts.
    Check,
    /// `-O exit`: immediately terminate master and all active sessions/forwards.
    Exit,
    /// `-O stop`: stop accepting new clients; exit cleanly once active sessions finish.
    Stop,
    /// `-O forward` or `~C -L/-R/-D`: establish a new port/socket forward.
    AddForward(ForwardSpec),
    /// `-O cancel` or `~C -KL/-KR/-KD`: cancel an active port/socket forward.
    CancelForward(ForwardSpec),
    /// `~#`: list all active forwards managed by the master.
    ListForwards,
    /// Open a multiplexed shell, exec, or subsystem session over this IPC stream.
    OpenSession {
        /// `None` requests an interactive shell; `Some(cmd)` executes a command.
        command: Option<String>,
        /// Optional PTY specification.
        pty: Option<PtySpec>,
        /// Environment variables (`(key, value)`) requested on the remote session.
        #[serde(default)]
        env: Vec<(String, String)>,
        /// Whether to enable SSH agent forwarding for this session.
        #[serde(default)]
        forward_agent: bool,
        /// Optional SSH subsystem name (e.g. `"sftp"`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        subsystem: Option<String>,
        /// Optional local Unix socket path for `OxAppTransport v1` rich sideband attachment.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        app_transport_sock: Option<String>,
        #[serde(default)]
        sftp_bulk: bool,
        #[serde(default)]
        sftp_bulk_auto: bool,
    },
}

/// Control response sent from `ControlMasterActor` to `ControlClient`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MuxResponse {
    /// Reply to `MuxRequest::Check`.
    Alive {
        master_pid: u32,
        active_sessions: usize,
        forwards: usize,
        /// Older masters ignore the subsystem field and would start a shell instead.
        #[serde(default)]
        supports_subsystems: bool,
    },
    /// Acknowledgement for `MuxRequest::Exit` or `MuxRequest::Stop`.
    Ack,
    /// Reply to `MuxRequest::AddForward`.
    ForwardAdded {
        id: ForwardId,
        bound_addr: String,
    },
    /// Reply to `MuxRequest::CancelForward`.
    ForwardCancelled,
    /// Reply to `MuxRequest::ListForwards`.
    ForwardsList(Vec<ActiveForwardInfo>),
    /// Reply to `MuxRequest::OpenSession`: connection now switches to
    /// bidirectional `MuxClientFrame` / `MuxServerFrame` streaming.
    SessionOpened {
        session_id: u64,
        /// Whether the master accepted and attached the requested `app_transport_sock`.
        #[serde(default)]
        rich_accepted: bool,
    },
    /// Error reply for a rejected or failed control request.
    Error {
        message: String,
    },
}

/// Session stream frame sent from a slave `ControlClient` to `ControlMasterActor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MuxClientFrame {
    /// Raw stdin bytes.
    Stdin(Vec<u8>),
    /// Slave finished sending stdin (remote stdin EOF, stdout may still arrive).
    StdinEof,
    /// Terminal window resize notification (SIGWINCH).
    Resize(WindowSize),
    /// Signal delivery request (e.g. `"INT"`, `"TERM"`, `"HUP"`, `"KILL"`).
    Signal(String),
    /// Explicit slave detach / close.
    Close,
}

/// Session stream frame sent from `ControlMasterActor` to a slave `ControlClient`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MuxServerFrame {
    /// Raw stdout bytes.
    Stdout(Vec<u8>),
    /// Raw stderr bytes.
    Stderr(Vec<u8>),
    /// Remote process exit status code.
    ExitStatus { code: i32 },
    /// Remote process terminated by a signal.
    ExitSignal {
        signal: String,
        core_dumped: bool,
        message: String,
    },
    /// Remote session output stream reached EOF.
    Eof,
    /// Mid-session transport or master error.
    Error { message: String },
}

// Binary tags for compact session frames.
const TAG_CLIENT_STDIN: u8 = 0x01;
const TAG_CLIENT_STDIN_EOF: u8 = 0x02;
const TAG_CLIENT_RESIZE: u8 = 0x03;
const TAG_CLIENT_SIGNAL: u8 = 0x04;
const TAG_CLIENT_CLOSE: u8 = 0x05;

const TAG_SERVER_STDOUT: u8 = 0x11;
const TAG_SERVER_STDERR: u8 = 0x12;
const TAG_SERVER_EXIT_STATUS: u8 = 0x13;
const TAG_SERVER_EXIT_SIGNAL: u8 = 0x14;
const TAG_SERVER_EOF: u8 = 0x15;
const TAG_SERVER_ERROR: u8 = 0x16;

#[derive(Serialize, Deserialize)]
struct ExitSignalPayload {
    signal: String,
    core_dumped: bool,
    message: String,
}

// ---------------------------------------------------------------------------
// Bounded raw framing helpers
// ---------------------------------------------------------------------------

fn wrap_length_prefixed(payload: &[u8]) -> Result<Vec<u8>> {
    if payload.is_empty() || payload.len() > MAX_FRAME_BYTES {
        return Err(OxError::FrameTooLarge {
            actual: payload.len(),
            max: MAX_FRAME_BYTES,
        });
    }
    let mut out = BytesMut::with_capacity(FRAME_HEADER_LEN + payload.len());
    out.put_u32(payload.len() as u32);
    out.put_slice(payload);
    Ok(out.to_vec())
}

async fn write_raw_frame<W: AsyncWrite + Unpin>(writer: &mut W, payload: &[u8]) -> Result<()> {
    if payload.is_empty() || payload.len() > MAX_FRAME_BYTES {
        return Err(OxError::FrameTooLarge {
            actual: payload.len(),
            max: MAX_FRAME_BYTES,
        });
    }
    let hdr = (payload.len() as u32).to_be_bytes();
    writer.write_all(&hdr).await?;
    writer.write_all(payload).await?;
    writer.flush().await?;
    Ok(())
}

/// Reads a single length-prefixed payload bounded strictly to `MAX_FRAME_BYTES`.
/// Returns `Ok(None)` on clean EOF at a frame boundary (0 bytes read).
async fn read_raw_frame_opt<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Option<Vec<u8>>> {
    let mut hdr = [0u8; FRAME_HEADER_LEN];
    let mut filled = 0usize;
    while filled < FRAME_HEADER_LEN {
        let n = reader.read(&mut hdr[filled..]).await?;
        if n == 0 {
            if filled == 0 {
                return Ok(None);
            }
            return Err(OxError::Protocol(
                "unexpected EOF while reading mux frame header".into(),
            ));
        }
        filled += n;
    }

    let len = u32::from_be_bytes(hdr) as usize;
    if len == 0 || len > MAX_FRAME_BYTES {
        return Err(OxError::FrameTooLarge {
            actual: len,
            max: MAX_FRAME_BYTES,
        });
    }

    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload).await?;
    Ok(Some(payload))
}

// ---------------------------------------------------------------------------
// JSON control message framing
// ---------------------------------------------------------------------------

/// Encode a JSON control message into a length-prefixed frame bounded to `MAX_FRAME_BYTES`.
pub fn encode_json_frame<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    let payload = serde_json::to_vec(value)
        .map_err(|e| OxError::Protocol(format!("mux JSON encode failed: {e}")))?;
    wrap_length_prefixed(&payload)
}

/// Decode a JSON control message payload (without the 4-byte length prefix).
pub fn decode_json_frame<T: DeserializeOwned>(payload: &[u8]) -> Result<T> {
    if payload.is_empty() || payload.len() > MAX_FRAME_BYTES {
        return Err(OxError::FrameTooLarge {
            actual: payload.len(),
            max: MAX_FRAME_BYTES,
        });
    }
    serde_json::from_slice(payload)
        .map_err(|e| OxError::Protocol(format!("mux JSON decode failed: {e}")))
}

/// Write a length-prefixed JSON control message and flush.
pub async fn write_json_frame<W: AsyncWrite + Unpin, T: Serialize>(
    writer: &mut W,
    value: &T,
) -> Result<()> {
    let payload = serde_json::to_vec(value)
        .map_err(|e| OxError::Protocol(format!("mux JSON encode failed: {e}")))?;
    write_raw_frame(writer, &payload).await
}

/// Read a length-prefixed JSON control message, returning `Ok(None)` on clean EOF.
pub async fn read_json_frame_opt<R: AsyncRead + Unpin, T: DeserializeOwned>(
    reader: &mut R,
) -> Result<Option<T>> {
    let Some(payload) = read_raw_frame_opt(reader).await? else {
        return Ok(None);
    };
    decode_json_frame(&payload).map(Some)
}

/// Read a required length-prefixed JSON control message, returning a protocol error on EOF.
pub async fn read_json_frame<R: AsyncRead + Unpin, T: DeserializeOwned>(
    reader: &mut R,
) -> Result<T> {
    read_json_frame_opt(reader)
        .await?
        .ok_or_else(|| OxError::Protocol("unexpected EOF waiting for mux control message".into()))
}

pub async fn write_request<W: AsyncWrite + Unpin>(writer: &mut W, req: &MuxRequest) -> Result<()> {
    write_json_frame(writer, req).await
}

pub async fn read_request<R: AsyncRead + Unpin>(reader: &mut R) -> Result<MuxRequest> {
    read_json_frame(reader).await
}

pub async fn read_request_opt<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Option<MuxRequest>> {
    read_json_frame_opt(reader).await
}

pub async fn write_response<W: AsyncWrite + Unpin>(
    writer: &mut W,
    resp: &MuxResponse,
) -> Result<()> {
    write_json_frame(writer, resp).await
}

pub async fn read_response<R: AsyncRead + Unpin>(reader: &mut R) -> Result<MuxResponse> {
    read_json_frame(reader).await
}

// ---------------------------------------------------------------------------
// Compact binary session stream framing
// ---------------------------------------------------------------------------

/// Encode a `MuxClientFrame` payload (excluding the 4-byte frame length header).
pub fn encode_client_frame(frame: &MuxClientFrame) -> Result<Vec<u8>> {
    let payload = match frame {
        MuxClientFrame::Stdin(data) => {
            let total = 1usize.saturating_add(data.len());
            if total > MAX_FRAME_BYTES {
                return Err(OxError::FrameTooLarge {
                    actual: total,
                    max: MAX_FRAME_BYTES,
                });
            }
            let mut out = Vec::with_capacity(total);
            out.push(TAG_CLIENT_STDIN);
            out.extend_from_slice(data);
            out
        }
        MuxClientFrame::StdinEof => vec![TAG_CLIENT_STDIN_EOF],
        MuxClientFrame::Resize(size) => {
            let mut out = BytesMut::with_capacity(1 + 16);
            out.put_u8(TAG_CLIENT_RESIZE);
            out.put_u32(size.cols);
            out.put_u32(size.rows);
            out.put_u32(size.pixel_width);
            out.put_u32(size.pixel_height);
            out.to_vec()
        }
        MuxClientFrame::Signal(sig) => {
            let total = 1usize.saturating_add(sig.len());
            if total > MAX_FRAME_BYTES {
                return Err(OxError::FrameTooLarge {
                    actual: total,
                    max: MAX_FRAME_BYTES,
                });
            }
            let mut out = Vec::with_capacity(total);
            out.push(TAG_CLIENT_SIGNAL);
            out.extend_from_slice(sig.as_bytes());
            out
        }
        MuxClientFrame::Close => vec![TAG_CLIENT_CLOSE],
    };
    Ok(payload)
}

/// Decode a `MuxClientFrame` from its tagged binary payload.
pub fn decode_client_frame(payload: &[u8]) -> Result<MuxClientFrame> {
    if payload.is_empty() || payload.len() > MAX_FRAME_BYTES {
        return Err(OxError::FrameTooLarge {
            actual: payload.len(),
            max: MAX_FRAME_BYTES,
        });
    }
    let tag = payload[0];
    let body = &payload[1..];
    match tag {
        TAG_CLIENT_STDIN => Ok(MuxClientFrame::Stdin(body.to_vec())),
        TAG_CLIENT_STDIN_EOF => {
            if !body.is_empty() {
                return Err(OxError::Protocol(
                    "unexpected trailing bytes in StdinEof frame".into(),
                ));
            }
            Ok(MuxClientFrame::StdinEof)
        }
        TAG_CLIENT_RESIZE => {
            if body.len() != 16 {
                return Err(OxError::Protocol(format!(
                    "invalid Resize frame length: {} (expected 16)",
                    body.len()
                )));
            }
            let cols = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
            let rows = u32::from_be_bytes([body[4], body[5], body[6], body[7]]);
            let pixel_width = u32::from_be_bytes([body[8], body[9], body[10], body[11]]);
            let pixel_height = u32::from_be_bytes([body[12], body[13], body[14], body[15]]);
            Ok(MuxClientFrame::Resize(WindowSize {
                cols,
                rows,
                pixel_width,
                pixel_height,
            }))
        }
        TAG_CLIENT_SIGNAL => {
            let sig = std::str::from_utf8(body)
                .map_err(|e| OxError::Protocol(format!("invalid UTF-8 signal name: {e}")))?;
            Ok(MuxClientFrame::Signal(sig.to_owned()))
        }
        TAG_CLIENT_CLOSE => {
            if !body.is_empty() {
                return Err(OxError::Protocol(
                    "unexpected trailing bytes in Close frame".into(),
                ));
            }
            Ok(MuxClientFrame::Close)
        }
        other => Err(OxError::Protocol(format!(
            "unknown mux client frame tag: 0x{other:02x}"
        ))),
    }
}

pub async fn write_client_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &MuxClientFrame,
) -> Result<()> {
    let payload = encode_client_frame(frame)?;
    write_raw_frame(writer, &payload).await
}

pub async fn read_client_frame_opt<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Option<MuxClientFrame>> {
    let Some(payload) = read_raw_frame_opt(reader).await? else {
        return Ok(None);
    };
    decode_client_frame(&payload).map(Some)
}

/// Encode a `MuxServerFrame` payload (excluding the 4-byte frame length header).
pub fn encode_server_frame(frame: &MuxServerFrame) -> Result<Vec<u8>> {
    let payload = match frame {
        MuxServerFrame::Stdout(data) => {
            let total = 1usize.saturating_add(data.len());
            if total > MAX_FRAME_BYTES {
                return Err(OxError::FrameTooLarge {
                    actual: total,
                    max: MAX_FRAME_BYTES,
                });
            }
            let mut out = Vec::with_capacity(total);
            out.push(TAG_SERVER_STDOUT);
            out.extend_from_slice(data);
            out
        }
        MuxServerFrame::Stderr(data) => {
            let total = 1usize.saturating_add(data.len());
            if total > MAX_FRAME_BYTES {
                return Err(OxError::FrameTooLarge {
                    actual: total,
                    max: MAX_FRAME_BYTES,
                });
            }
            let mut out = Vec::with_capacity(total);
            out.push(TAG_SERVER_STDERR);
            out.extend_from_slice(data);
            out
        }
        MuxServerFrame::ExitStatus { code } => {
            let mut out = Vec::with_capacity(5);
            out.push(TAG_SERVER_EXIT_STATUS);
            out.extend_from_slice(&code.to_be_bytes());
            out
        }
        MuxServerFrame::ExitSignal {
            signal,
            core_dumped,
            message,
        } => {
            let body = serde_json::to_vec(&ExitSignalPayload {
                signal: signal.clone(),
                core_dumped: *core_dumped,
                message: message.clone(),
            })
            .map_err(|e| OxError::Protocol(format!("exit signal encode failed: {e}")))?;
            let total = 1usize.saturating_add(body.len());
            if total > MAX_FRAME_BYTES {
                return Err(OxError::FrameTooLarge {
                    actual: total,
                    max: MAX_FRAME_BYTES,
                });
            }
            let mut out = Vec::with_capacity(total);
            out.push(TAG_SERVER_EXIT_SIGNAL);
            out.extend_from_slice(&body);
            out
        }
        MuxServerFrame::Eof => vec![TAG_SERVER_EOF],
        MuxServerFrame::Error { message } => {
            let total = 1usize.saturating_add(message.len());
            if total > MAX_FRAME_BYTES {
                return Err(OxError::FrameTooLarge {
                    actual: total,
                    max: MAX_FRAME_BYTES,
                });
            }
            let mut out = Vec::with_capacity(total);
            out.push(TAG_SERVER_ERROR);
            out.extend_from_slice(message.as_bytes());
            out
        }
    };
    Ok(payload)
}

/// Decode a `MuxServerFrame` from its tagged binary payload.
pub fn decode_server_frame(payload: &[u8]) -> Result<MuxServerFrame> {
    if payload.is_empty() || payload.len() > MAX_FRAME_BYTES {
        return Err(OxError::FrameTooLarge {
            actual: payload.len(),
            max: MAX_FRAME_BYTES,
        });
    }
    let tag = payload[0];
    let body = &payload[1..];
    match tag {
        TAG_SERVER_STDOUT => Ok(MuxServerFrame::Stdout(body.to_vec())),
        TAG_SERVER_STDERR => Ok(MuxServerFrame::Stderr(body.to_vec())),
        TAG_SERVER_EXIT_STATUS => {
            if body.len() != 4 {
                return Err(OxError::Protocol(format!(
                    "invalid ExitStatus frame length: {} (expected 4)",
                    body.len()
                )));
            }
            let code = i32::from_be_bytes([body[0], body[1], body[2], body[3]]);
            Ok(MuxServerFrame::ExitStatus { code })
        }
        TAG_SERVER_EXIT_SIGNAL => {
            let parsed: ExitSignalPayload = serde_json::from_slice(body)
                .map_err(|e| OxError::Protocol(format!("invalid ExitSignal payload: {e}")))?;
            Ok(MuxServerFrame::ExitSignal {
                signal: parsed.signal,
                core_dumped: parsed.core_dumped,
                message: parsed.message,
            })
        }
        TAG_SERVER_EOF => {
            if !body.is_empty() {
                return Err(OxError::Protocol(
                    "unexpected trailing bytes in Eof frame".into(),
                ));
            }
            Ok(MuxServerFrame::Eof)
        }
        TAG_SERVER_ERROR => {
            let message = std::str::from_utf8(body)
                .map_err(|e| OxError::Protocol(format!("invalid UTF-8 error message: {e}")))?;
            Ok(MuxServerFrame::Error {
                message: message.to_owned(),
            })
        }
        other => Err(OxError::Protocol(format!(
            "unknown mux server frame tag: 0x{other:02x}"
        ))),
    }
}

pub async fn write_server_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &MuxServerFrame,
) -> Result<()> {
    let payload = encode_server_frame(frame)?;
    write_raw_frame(writer, &payload).await
}

pub async fn read_server_frame_opt<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Option<MuxServerFrame>> {
    let Some(payload) = read_raw_frame_opt(reader).await? else {
        return Ok(None);
    };
    decode_server_frame(&payload).map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;
    use oxssh_core::ForwardEndpoint;

    #[tokio::test]
    async fn control_requests_and_responses_roundtrip() {
        let requests = vec![
            MuxRequest::Check,
            MuxRequest::Exit,
            MuxRequest::Stop,
            MuxRequest::AddForward(ForwardSpec::Local {
                bind: ForwardEndpoint::Tcp {
                    host: "127.0.0.1".into(),
                    port: 8080,
                },
                target: ForwardEndpoint::Tcp {
                    host: "10.0.0.1".into(),
                    port: 80,
                },
            }),
            MuxRequest::CancelForward(ForwardSpec::DynamicSocks {
                bind_host: "127.0.0.1".into(),
                bind_port: 1080,
            }),
            MuxRequest::ListForwards,
            MuxRequest::OpenSession {
                command: Some("ls -la".into()),
                pty: Some(PtySpec::new(
                    "xterm-256color",
                    WindowSize {
                        cols: 120,
                        rows: 40,
                        pixel_width: 960,
                        pixel_height: 640,
                    },
                )),
                env: vec![("LANG".into(), "C.UTF-8".into())],
                forward_agent: true,
                subsystem: Some("sftp".into()),
                app_transport_sock: Some("/tmp/oxssh-app.sock".into()),
                sftp_bulk: true,
                sftp_bulk_auto: false,
            },
        ];

        let (mut a, mut b) = tokio::io::duplex(64 * 1024);
        for req in &requests {
            write_request(&mut a, req).await.unwrap();
            let got = read_request(&mut b).await.unwrap();
            assert_eq!(&got, req);
        }

        let responses = vec![
            MuxResponse::Alive {
                master_pid: 4242,
                active_sessions: 3,
                forwards: 2,
                supports_subsystems: true,
            },
            MuxResponse::Ack,
            MuxResponse::ForwardAdded {
                id: 7,
                bound_addr: "127.0.0.1:8080".into(),
            },
            MuxResponse::ForwardCancelled,
            MuxResponse::ForwardsList(vec![ActiveForwardInfo {
                id: 7,
                spec: ForwardSpec::DynamicSocks {
                    bind_host: "127.0.0.1".into(),
                    bind_port: 1080,
                },
                bound_addr: "127.0.0.1:1080".into(),
            }]),
            MuxResponse::SessionOpened {
                session_id: 99,
                rich_accepted: true,
            },
            MuxResponse::Error {
                message: "nope".into(),
            },
        ];

        for resp in &responses {
            write_response(&mut a, resp).await.unwrap();
            let got = read_response(&mut b).await.unwrap();
            assert_eq!(&got, resp);
        }
    }

    #[tokio::test]
    async fn session_binary_frames_roundtrip() {
        let client_frames = vec![
            MuxClientFrame::Stdin(vec![0x00, 0xff, 0xfe, b'a', b'\n']),
            MuxClientFrame::Stdin(vec![]),
            MuxClientFrame::StdinEof,
            MuxClientFrame::Resize(WindowSize {
                cols: 200,
                rows: 50,
                pixel_width: 1600,
                pixel_height: 900,
            }),
            MuxClientFrame::Signal("INT".into()),
            MuxClientFrame::Close,
        ];

        let (mut a, mut b) = tokio::io::duplex(64 * 1024);
        for frame in &client_frames {
            write_client_frame(&mut a, frame).await.unwrap();
            let got = read_client_frame_opt(&mut b).await.unwrap().unwrap();
            assert_eq!(&got, frame);
        }

        let server_frames = vec![
            MuxServerFrame::Stdout(vec![0xde, 0xad, 0xbe, 0xef]),
            MuxServerFrame::Stderr(b"warning: something\n".to_vec()),
            MuxServerFrame::ExitStatus { code: 137 },
            MuxServerFrame::ExitSignal {
                signal: "TERM".into(),
                core_dumped: false,
                message: "terminated".into(),
            },
            MuxServerFrame::Eof,
            MuxServerFrame::Error {
                message: "broken pipe".into(),
            },
        ];

        for frame in &server_frames {
            write_server_frame(&mut a, frame).await.unwrap();
            let got = read_server_frame_opt(&mut b).await.unwrap().unwrap();
            assert_eq!(&got, frame);
        }
    }

    #[tokio::test]
    async fn rejects_zero_and_oversized_frames_before_allocation() {
        // Zero-length frame header.
        let mut zero_hdr: &[u8] = &[0, 0, 0, 0];
        let err = read_request(&mut zero_hdr).await.unwrap_err();
        assert!(matches!(err, OxError::FrameTooLarge { actual: 0, .. }));

        // Oversized header (> MAX_FRAME_BYTES) without backing bytes — proves no huge allocation!
        let oversized = ((MAX_FRAME_BYTES as u32) + 1).to_be_bytes();
        let mut over_hdr: &[u8] = &oversized;
        let err = read_request(&mut over_hdr).await.unwrap_err();
        assert!(matches!(
            err,
            OxError::FrameTooLarge { actual, max }
            if actual == MAX_FRAME_BYTES + 1 && max == MAX_FRAME_BYTES
        ));

        // Oversized binary encode.
        let err = encode_client_frame(&MuxClientFrame::Stdin(vec![0u8; MAX_FRAME_BYTES]))
            .unwrap_err();
        assert!(matches!(err, OxError::FrameTooLarge { .. }));
    }

    #[tokio::test]
    async fn clean_eof_and_truncated_header_handled_distinctly() {
        let mut empty: &[u8] = &[];
        assert!(read_request_opt(&mut empty).await.unwrap().is_none());
        assert!(read_client_frame_opt(&mut empty).await.unwrap().is_none());
        assert!(read_server_frame_opt(&mut empty).await.unwrap().is_none());

        let mut truncated: &[u8] = &[0x00, 0x01];
        let err = read_request_opt(&mut truncated).await.unwrap_err();
        assert!(matches!(err, OxError::Protocol(_)));
    }

    #[test]
    fn backwards_compatible_json_deserialization_without_new_fields() {
        // Pre-upgrade MuxRequest::OpenSession JSON without `subsystem` or `app_transport_sock`.
        let old_req_json = br#"{"OpenSession":{"command":"uname -a","pty":null,"env":[["TERM","xterm"]],"forward_agent":false}}"#;
        let decoded_req: MuxRequest = decode_json_frame(old_req_json).unwrap();
        assert_eq!(
            decoded_req,
            MuxRequest::OpenSession {
                command: Some("uname -a".into()),
                pty: None,
                env: vec![("TERM".into(), "xterm".into())],
                forward_agent: false,
                subsystem: None,
                app_transport_sock: None,
                sftp_bulk: false,
                sftp_bulk_auto: false,
            }
        );

        // Even older minimal OpenSession without `env` / `forward_agent`.
        let minimal_req_json = br#"{"OpenSession":{"command":null,"pty":null}}"#;
        let decoded_min: MuxRequest = decode_json_frame(minimal_req_json).unwrap();
        assert_eq!(
            decoded_min,
            MuxRequest::OpenSession {
                command: None,
                pty: None,
                env: Vec::new(),
                forward_agent: false,
                subsystem: None,
                app_transport_sock: None,
                sftp_bulk: false,
                sftp_bulk_auto: false,
            }
        );

        let old_alive = br#"{"Alive":{"master_pid":42,"active_sessions":1,"forwards":0}}"#;
        assert!(matches!(
            decode_json_frame::<MuxResponse>(old_alive).unwrap(),
            MuxResponse::Alive { supports_subsystems: false, .. }
        ));

        // Pre-upgrade MuxResponse::SessionOpened JSON without `rich_accepted`.
        let old_resp_json = br#"{"SessionOpened":{"session_id":42}}"#;
        let decoded_resp: MuxResponse = decode_json_frame(old_resp_json).unwrap();
        assert_eq!(
            decoded_resp,
            MuxResponse::SessionOpened {
                session_id: 42,
                rich_accepted: false,
            }
        );
    }
}

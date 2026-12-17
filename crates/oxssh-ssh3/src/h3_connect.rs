//! Compact, lock-free RFC 9114 (HTTP/3) + RFC 9220 (Extended CONNECT) +
//! RFC 9204 (QPACK static/literal) + RFC 7541 (Huffman) + RFC 9297 (H3 Datagrams)
//! framing layer over `quinn` streams for SSH3 (`:protocol = ssh3`).
//!
//! Why this module exists: `h3` 0.0.9 restricts `h3::ext::Protocol` to four hardcoded
//! enum variants (`webtransport`, `connect-udp`, `connect-ip`, `websocket`) and cannot
//! encode or parse `:protocol = ssh3`. Implementing RFC 9114 control + SETTINGS +
//! QPACK HEADERS directly over `quinn` streams keeps OxSSH 100% lock-free, avoids any
//! vendoring hacks, and guarantees wire compatibility with `francoismichel/ssh3`,
//! `draft-michel-remote-terminal-http3`, and `h4sh5/sshoq`.

use bytes::{BufMut, Bytes, BytesMut};
use http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use oxssh_core::{MAX_WIRE_STRING_BYTES, OxError, Result};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::sync::watch;

use crate::wire::{
    check_wire_len, encode_varint, read_varint_async, read_varint_required,
};

// ============================================================================
// RFC 9114 / RFC 9220 / RFC 9297 Constants
// ============================================================================

/// HTTP/3 unidirectional stream types (RFC 9114 Section 6.2 & RFC 9204 Section 4.2).
pub const H3_STREAM_TYPE_CONTROL: u64 = 0x00;
pub const H3_STREAM_TYPE_PUSH: u64 = 0x01;
pub const H3_STREAM_TYPE_QPACK_ENCODER: u64 = 0x02;
pub const H3_STREAM_TYPE_QPACK_DECODER: u64 = 0x03;

/// HTTP/3 frame types (RFC 9114 Section 7.2).
pub const H3_FRAME_DATA: u64 = 0x00;
pub const H3_FRAME_HEADERS: u64 = 0x01;
pub const H3_FRAME_CANCEL_PUSH: u64 = 0x03;
pub const H3_FRAME_SETTINGS: u64 = 0x04;
pub const H3_FRAME_PUSH_PROMISE: u64 = 0x05;
pub const H3_FRAME_GOAWAY: u64 = 0x07;
pub const H3_FRAME_MAX_PUSH_ID: u64 = 0x0d;

/// HTTP/3 SETTINGS identifiers.
pub const SETTINGS_QPACK_MAX_TABLE_CAPACITY: u64 = 0x01;
pub const SETTINGS_MAX_FIELD_SECTION_SIZE: u64 = 0x06;
pub const SETTINGS_QPACK_BLOCKED_STREAMS: u64 = 0x07;
/// RFC 9220 Section 3: Bootstrapping WebSockets / Extended CONNECT with HTTP/3.
pub const SETTINGS_ENABLE_CONNECT_PROTOCOL: u64 = 0x08;
/// RFC 9297 Section 2.1.1: HTTP Datagrams.
pub const SETTINGS_H3_DATAGRAM: u64 = 0x33;
/// Legacy draft-ietf-masque-h3-datagram setting accepted for interop.
pub const SETTINGS_H3_DATAGRAM_DRAFT: u64 = 0x00ff_d277;

/// HTTP/3 application error codes (RFC 9114 Section 8.1).
pub const H3_NO_ERROR: u32 = 0x0100;
pub const H3_GENERAL_PROTOCOL_ERROR: u32 = 0x0101;
pub const H3_INTERNAL_ERROR: u32 = 0x0102;
pub const H3_STREAM_CREATION_ERROR: u32 = 0x0103;
pub const H3_CLOSED_CRITICAL_STREAM: u32 = 0x0104;
pub const H3_FRAME_UNEXPECTED: u32 = 0x0105;
pub const H3_FRAME_ERROR: u32 = 0x0106;
pub const H3_SETTINGS_ERROR: u32 = 0x0109;
pub const H3_MISSING_SETTINGS: u32 = 0x010a;
pub const H3_REQUEST_REJECTED: u32 = 0x010b;
pub const H3_MESSAGE_ERROR: u32 = 0x010e;

/// Default maximum HTTP/3 header block size accepted (64 KiB).
pub const DEFAULT_MAX_FIELD_SECTION_SIZE: usize = 64 * 1024;

/// Maximum unknown/GREASE frame payload skipped while scanning for HEADERS.
const MAX_SKIP_FRAME_BYTES: usize = 64 * 1024;

/// Returns `true` if `id` is an RFC 9114 reserved GREASE identifier (`0x1f * N + 0x21`).
pub const fn is_grease_id(id: u64) -> bool {
    id >= 0x21 && (id - 0x21).is_multiple_of(0x1f)
}

// ============================================================================
// HTTP/3 SETTINGS & Control Stream Management
// ============================================================================

/// Local HTTP/3 SETTINGS advertised on our outbound control stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalH3Settings {
    pub enable_connect_protocol: bool,
    pub h3_datagram: bool,
    pub max_field_section_size: u64,
}

impl Default for LocalH3Settings {
    fn default() -> Self {
        Self {
            enable_connect_protocol: true,
            h3_datagram: true,
            max_field_section_size: DEFAULT_MAX_FIELD_SECTION_SIZE as u64,
        }
    }
}

/// Parsed HTTP/3 SETTINGS received from the remote peer's control stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PeerH3Settings {
    pub enable_connect_protocol: bool,
    pub h3_datagram: bool,
    pub qpack_max_table_capacity: u64,
    pub qpack_blocked_streams: u64,
    pub max_field_section_size: Option<u64>,
}

/// Encode the initial bytes of an HTTP/3 control unidirectional stream:
/// `[H3_STREAM_TYPE_CONTROL = 0x00][H3_FRAME_SETTINGS = 0x04][len][setting pairs...]`.
pub fn encode_control_stream_init(settings: &LocalH3Settings) -> Result<Bytes> {
    let mut payload = BytesMut::with_capacity(32);
    encode_varint(SETTINGS_QPACK_MAX_TABLE_CAPACITY, &mut payload)?;
    encode_varint(0, &mut payload)?;
    encode_varint(SETTINGS_QPACK_BLOCKED_STREAMS, &mut payload)?;
    encode_varint(0, &mut payload)?;
    encode_varint(SETTINGS_MAX_FIELD_SECTION_SIZE, &mut payload)?;
    encode_varint(settings.max_field_section_size, &mut payload)?;
    if settings.enable_connect_protocol {
        encode_varint(SETTINGS_ENABLE_CONNECT_PROTOCOL, &mut payload)?;
        encode_varint(1, &mut payload)?;
    }
    if settings.h3_datagram {
        encode_varint(SETTINGS_H3_DATAGRAM, &mut payload)?;
        encode_varint(1, &mut payload)?;
    }

    let mut out = BytesMut::with_capacity(payload.len() + 8);
    encode_varint(H3_STREAM_TYPE_CONTROL, &mut out)?;
    encode_varint(H3_FRAME_SETTINGS, &mut out)?;
    encode_varint(payload.len() as u64, &mut out)?;
    out.extend_from_slice(&payload);
    Ok(out.freeze())
}

/// Decode an HTTP/3 SETTINGS frame payload into [`PeerH3Settings`].
pub fn decode_settings_payload(mut payload: &[u8]) -> Result<PeerH3Settings> {
    let mut settings = PeerH3Settings::default();
    while !payload.is_empty() {
        let id = crate::wire::decode_varint(&mut payload)?;
        let val = crate::wire::decode_varint(&mut payload)?;
        match id {
            SETTINGS_QPACK_MAX_TABLE_CAPACITY => settings.qpack_max_table_capacity = val,
            SETTINGS_QPACK_BLOCKED_STREAMS => settings.qpack_blocked_streams = val,
            SETTINGS_MAX_FIELD_SECTION_SIZE => settings.max_field_section_size = Some(val),
            SETTINGS_ENABLE_CONNECT_PROTOCOL => {
                if val > 1 {
                    return Err(OxError::Protocol(format!(
                        "invalid SETTINGS_ENABLE_CONNECT_PROTOCOL value: {val}"
                    )));
                }
                settings.enable_connect_protocol = val == 1;
            }
            SETTINGS_H3_DATAGRAM | SETTINGS_H3_DATAGRAM_DRAFT => {
                if val > 1 {
                    return Err(OxError::Protocol(format!(
                        "invalid SETTINGS_H3_DATAGRAM value: {val}"
                    )));
                }
                if val == 1 {
                    settings.h3_datagram = true;
                }
            }
            // RFC 9114 Section 7.2.4: unknown / GREASE settings MUST be ignored.
            _ => {}
        }
    }
    Ok(settings)
}

/// Handle to the lock-free HTTP/3 control tasks for a QUIC connection.
pub struct H3ControlHandle {
    pub peer_settings_rx: watch::Receiver<Option<PeerH3Settings>>,
    shutdown_tx: watch::Sender<bool>,
}

impl H3ControlHandle {
    /// Signal the background control stream tasks to terminate gracefully.
    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }
}

impl Drop for H3ControlHandle {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
    }
}

/// Open the outbound HTTP/3 control stream (sending `SETTINGS` and keeping the stream open)
/// and spawn the inbound unidirectional stream acceptor that parses the peer's `SETTINGS`.
pub async fn start_h3_control(
    conn: &quinn::Connection,
    local_settings: LocalH3Settings,
) -> Result<H3ControlHandle> {
    let init_bytes = encode_control_stream_init(&local_settings)?;
    let mut ctrl_send = conn
        .open_uni()
        .await
        .map_err(|e| OxError::Transport(format!("failed to open HTTP/3 control stream: {e}")))?;
    ctrl_send
        .write_all(&init_bytes)
        .await
        .map_err(|e| OxError::Transport(format!("failed to send HTTP/3 SETTINGS: {e}")))?;

    let (shutdown_tx, mut shutdown_rx_out) = watch::channel(false);
    let mut shutdown_rx_in = shutdown_tx.subscribe();
    let (settings_tx, peer_settings_rx) = watch::channel(None);

    // Keep the outbound HTTP/3 control stream open for the lifetime of the connection
    // (RFC 9114 Section 6.2.1: closing it triggers H3_CLOSED_CRITICAL_STREAM).
    let conn_out = conn.clone();
    tokio::spawn(async move {
        let _keep_open = ctrl_send;
        tokio::select! {
            _ = conn_out.closed() => {}
            _ = shutdown_rx_out.changed() => {}
        }
    });

    // Accept inbound unidirectional HTTP/3 streams (control, QPACK encoder/decoder, GREASE).
    let conn_in = conn.clone();
    tokio::spawn(async move {
        let mut saw_control = false;
        loop {
            let mut recv = tokio::select! {
                _ = shutdown_rx_in.changed() => break,
                res = conn_in.accept_uni() => match res {
                    Ok(s) => s,
                    Err(_) => break,
                },
            };

            let Ok(Some(stream_type)) = read_varint_async(&mut recv).await else {
                continue;
            };

            match stream_type {
                H3_STREAM_TYPE_CONTROL => {
                    if saw_control {
                        conn_in.close(
                            quinn::VarInt::from_u32(H3_STREAM_CREATION_ERROR),
                            b"duplicate control stream",
                        );
                        break;
                    }
                    saw_control = true;
                    let tx = settings_tx.clone();
                    let conn_ctrl = conn_in.clone();
                    let mut stop_ctrl = shutdown_rx_in.clone();
                    tokio::spawn(async move {
                        if let Err(err) =
                            drive_inbound_control_stream(&mut recv, &tx, &mut stop_ctrl).await
                        {
                            tracing::debug!(error = %err, "HTTP/3 inbound control stream ended");
                            conn_ctrl.close(
                                quinn::VarInt::from_u32(H3_SETTINGS_ERROR),
                                b"invalid control stream",
                            );
                        }
                    });
                }
                H3_STREAM_TYPE_QPACK_ENCODER | H3_STREAM_TYPE_QPACK_DECODER => {
                    // RFC 9204 Section 4.2: keep QPACK streams open; drain any harmless traffic.
                    let mut stop_qpack = shutdown_rx_in.clone();
                    tokio::spawn(async move {
                        let mut scratch = [0u8; 256];
                        loop {
                            tokio::select! {
                                _ = stop_qpack.changed() => break,
                                res = recv.read(&mut scratch) => match res {
                                    Ok(Some(0)) | Ok(None) | Err(_) => break,
                                    Ok(Some(_)) => {}
                                }
                            }
                        }
                    });
                }
                _ => {
                    // Ignore unknown/GREASE unidirectional streams (RFC 9114 Section 6.2).
                    let _ = recv.stop(quinn::VarInt::from_u32(H3_NO_ERROR));
                }
            }
        }
    });

    Ok(H3ControlHandle {
        peer_settings_rx,
        shutdown_tx,
    })
}

async fn drive_inbound_control_stream(
    recv: &mut quinn::RecvStream,
    settings_tx: &watch::Sender<Option<PeerH3Settings>>,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> Result<()> {
    let first_type = tokio::select! {
        _ = shutdown_rx.changed() => return Ok(()),
        r = read_varint_required(recv) => r?,
    };
    if first_type != H3_FRAME_SETTINGS {
        return Err(OxError::Protocol(format!(
            "expected HTTP/3 SETTINGS frame (0x04) first on control stream, got 0x{first_type:x}"
        )));
    }
    let raw_len = read_varint_required(recv).await?;
    let len = check_wire_len(raw_len, MAX_SKIP_FRAME_BYTES)?;
    let mut payload = vec![0u8; len];
    recv.read_exact(&mut payload)
        .await
        .map_err(|e| OxError::Protocol(format!("truncated HTTP/3 SETTINGS payload: {e}")))?;

    let settings = decode_settings_payload(&payload)?;
    let _ = settings_tx.send(Some(settings));

    // Keep reading subsequent frames on the control stream until EOF or shutdown.
    loop {
        let frame_type = tokio::select! {
            _ = shutdown_rx.changed() => return Ok(()),
            r = read_varint_async(recv) => match r? {
                Some(ft) => ft,
                None => return Ok(()),
            },
        };
        let frame_len = read_varint_required(recv).await?;
        let skip_len = check_wire_len(frame_len, MAX_SKIP_FRAME_BYTES)?;
        let mut buf = vec![0u8; skip_len];
        recv.read_exact(&mut buf)
            .await
            .map_err(|e| OxError::Protocol(format!("truncated HTTP/3 control frame: {e}")))?;

        if frame_type == H3_FRAME_GOAWAY {
            tracing::debug!("received HTTP/3 GOAWAY on control stream");
        }
    }
}

// ============================================================================
// HTTP/3 Request / Response Frame Helpers (HEADERS & DATA)
// ============================================================================

/// Parsed HTTP/3 Extended CONNECT request.
#[derive(Clone)]
pub struct ExtendedConnectRequest {
    pub method: String,
    pub protocol: Option<String>,
    pub scheme: Option<String>,
    pub authority: String,
    pub path: String,
    pub headers: HeaderMap,
}

impl std::fmt::Debug for ExtendedConnectRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExtendedConnectRequest")
            .field("method", &self.method)
            .field("protocol", &self.protocol)
            .field("path", &"[REDACTED]")
            .field("header_count", &self.headers.len())
            .finish_non_exhaustive()
    }
}

impl ExtendedConnectRequest {
    /// Convert into an ordered list of HTTP/3 header fields (pseudo-headers first).
    pub fn to_header_fields(&self) -> Vec<(String, String)> {
        let mut fields = Vec::with_capacity(5 + self.headers.len());
        fields.push((":method".to_owned(), self.method.clone()));
        if let Some(ref proto) = self.protocol {
            fields.push((":protocol".to_owned(), proto.clone()));
        }
        if let Some(ref scheme) = self.scheme {
            fields.push((":scheme".to_owned(), scheme.clone()));
        }
        fields.push((":authority".to_owned(), self.authority.clone()));
        fields.push((":path".to_owned(), self.path.clone()));

        for (name, val) in &self.headers {
            if let Ok(s) = val.to_str() {
                fields.push((name.as_str().to_owned(), s.to_owned()));
            }
        }
        fields
    }

    /// Reconstruct an [`ExtendedConnectRequest`] from decoded HTTP/3 header fields.
    pub fn from_header_fields(fields: Vec<(String, String)>) -> Result<Self> {
        let mut method: Option<String> = None;
        let mut protocol: Option<String> = None;
        let mut scheme: Option<String> = None;
        let mut authority: Option<String> = None;
        let mut path: Option<String> = None;
        let mut headers = HeaderMap::new();
        let mut saw_regular = false;

        for (name, value) in fields {
            if name.starts_with(':') {
                if saw_regular {
                    return Err(OxError::Protocol(
                        "HTTP/3 pseudo-header appeared after regular header".into(),
                    ));
                }
                match name.as_str() {
                    ":method" => {
                        if method.replace(value).is_some() {
                            return Err(OxError::Protocol("duplicate :method pseudo-header".into()));
                        }
                    }
                    ":protocol" => {
                        if protocol.replace(value).is_some() {
                            return Err(OxError::Protocol(
                                "duplicate :protocol pseudo-header".into(),
                            ));
                        }
                    }
                    ":scheme" => {
                        if scheme.replace(value).is_some() {
                            return Err(OxError::Protocol("duplicate :scheme pseudo-header".into()));
                        }
                    }
                    ":authority" => {
                        if authority.replace(value).is_some() {
                            return Err(OxError::Protocol(
                                "duplicate :authority pseudo-header".into(),
                            ));
                        }
                    }
                    ":path" => {
                        if path.replace(value).is_some() {
                            return Err(OxError::Protocol("duplicate :path pseudo-header".into()));
                        }
                    }
                    other => {
                        return Err(OxError::Protocol(format!(
                            "unknown HTTP/3 request pseudo-header: {other:?}"
                        )));
                    }
                }
            } else {
                saw_regular = true;
                let hdr_name = HeaderName::from_bytes(name.as_bytes()).map_err(|_| {
                    OxError::Protocol(format!("invalid HTTP/3 header name: {name:?}"))
                })?;
                let mut hdr_val = HeaderValue::from_str(&value).map_err(|_| {
                    OxError::Protocol(format!("invalid HTTP/3 header value for {name:?}"))
                })?;
                if hdr_name == "authorization" {
                    if headers.contains_key(&hdr_name) {
                        return Err(OxError::Protocol("duplicate Authorization header".into()));
                    }
                    hdr_val.set_sensitive(true);
                }
                headers.append(hdr_name, hdr_val);
            }
        }

        let method = method
            .ok_or_else(|| OxError::Protocol("missing :method pseudo-header".into()))?;
        let authority = authority.unwrap_or_default();
        let path = path.unwrap_or_default();

        Ok(Self {
            method,
            protocol,
            scheme,
            authority,
            path,
            headers,
        })
    }
}

/// Parsed HTTP/3 response header block.
#[derive(Debug, Clone)]
pub struct ExtendedConnectResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
}

impl ExtendedConnectResponse {
    pub fn new(status: StatusCode) -> Self {
        Self {
            status,
            headers: HeaderMap::new(),
        }
    }

    pub fn to_header_fields(&self) -> Vec<(String, String)> {
        let mut fields = Vec::with_capacity(1 + self.headers.len());
        fields.push((":status".to_owned(), self.status.as_u16().to_string()));
        for (name, val) in &self.headers {
            if let Ok(s) = val.to_str() {
                fields.push((name.as_str().to_owned(), s.to_owned()));
            }
        }
        fields
    }

    pub fn from_header_fields(fields: Vec<(String, String)>) -> Result<Self> {
        let mut status: Option<StatusCode> = None;
        let mut headers = HeaderMap::new();
        let mut saw_regular = false;

        for (name, value) in fields {
            if name.starts_with(':') {
                if saw_regular {
                    return Err(OxError::Protocol(
                        "HTTP/3 response pseudo-header after regular header".into(),
                    ));
                }
                if name == ":status" {
                    let code: u16 = value.parse().map_err(|_| {
                        OxError::Protocol(format!("invalid :status pseudo-header: {value:?}"))
                    })?;
                    let sc = StatusCode::from_u16(code).map_err(|_| {
                        OxError::Protocol(format!("invalid HTTP status code: {code}"))
                    })?;
                    if status.replace(sc).is_some() {
                        return Err(OxError::Protocol("duplicate :status pseudo-header".into()));
                    }
                } else {
                    return Err(OxError::Protocol(format!(
                        "unexpected HTTP/3 response pseudo-header: {name:?}"
                    )));
                }
            } else {
                saw_regular = true;
                let hdr_name = HeaderName::from_bytes(name.as_bytes()).map_err(|_| {
                    OxError::Protocol(format!("invalid HTTP/3 header name: {name:?}"))
                })?;
                let hdr_val = HeaderValue::from_str(&value).map_err(|_| {
                    OxError::Protocol(format!("invalid HTTP/3 header value for {name:?}"))
                })?;
                headers.append(hdr_name, hdr_val);
            }
        }

        let status = status
            .ok_or_else(|| OxError::Protocol("missing :status pseudo-header in response".into()))?;
        Ok(Self { status, headers })
    }
}

/// Write an HTTP/3 `HEADERS` frame (`0x01`) encoded with static/literal QPACK to `send`.
pub async fn write_h3_headers_frame(
    send: &mut quinn::SendStream,
    fields: &[(String, String)],
) -> Result<()> {
    let encoded_block = qpack_encode_headers(fields)?;
    let mut frame = BytesMut::with_capacity(encoded_block.len() + 10);
    encode_varint(H3_FRAME_HEADERS, &mut frame)?;
    encode_varint(encoded_block.len() as u64, &mut frame)?;
    frame.extend_from_slice(&encoded_block);

    send.write_all(&frame)
        .await
        .map_err(|e| OxError::Transport(format!("failed to write HTTP/3 HEADERS frame: {e}")))?;
    Ok(())
}

/// Write an HTTP/3 `DATA` frame (`0x00`) to `send`.
pub async fn write_h3_data_frame(send: &mut quinn::SendStream, payload: &[u8]) -> Result<()> {
    let mut frame = BytesMut::with_capacity(payload.len() + 10);
    encode_varint(H3_FRAME_DATA, &mut frame)?;
    encode_varint(payload.len() as u64, &mut frame)?;
    frame.extend_from_slice(payload);
    send.write_all(&frame)
        .await
        .map_err(|e| OxError::Transport(format!("failed to write HTTP/3 DATA frame: {e}")))?;
    Ok(())
}

/// Read an HTTP/3 `HEADERS` frame from `recv`, skipping any preceding GREASE/unknown frames.
pub async fn read_h3_headers_frame<R: AsyncRead + Unpin>(
    recv: &mut R,
    max_header_bytes: usize,
) -> Result<Vec<(String, String)>> {
    loop {
        let frame_type = read_varint_required(recv).await?;
        if frame_type == H3_FRAME_HEADERS {
            return read_h3_headers_frame_after_type(recv, max_header_bytes).await;
        }
        if is_grease_id(frame_type) {
            skip_h3_frame_payload(recv, MAX_SKIP_FRAME_BYTES).await?;
            continue;
        }
        return Err(OxError::Protocol(format!(
            "expected HTTP/3 HEADERS frame (0x01), got frame type 0x{frame_type:x}"
        )));
    }
}

/// Read an HTTP/3 `HEADERS` frame body after the leading `0x01` frame type varint was consumed.
pub async fn read_h3_headers_frame_after_type<R: AsyncRead + Unpin>(
    recv: &mut R,
    max_header_bytes: usize,
) -> Result<Vec<(String, String)>> {
    let cap = max_header_bytes.min(MAX_WIRE_STRING_BYTES);
    let raw_len = read_varint_required(recv).await?;
    let len = check_wire_len(raw_len, cap)?;
    let mut block = vec![0u8; len];
    recv.read_exact(&mut block)
        .await
        .map_err(|e| OxError::Protocol(format!("truncated HTTP/3 HEADERS frame: {e}")))?;
    qpack_decode_headers(&block, cap)
}

/// Skip the length-prefixed payload of an unknown/GREASE HTTP/3 frame (bounded).
pub async fn skip_h3_frame_payload<R: AsyncRead + Unpin>(
    recv: &mut R,
    max_skip_bytes: usize,
) -> Result<()> {
    let raw_len = read_varint_required(recv).await?;
    let len = check_wire_len(raw_len, max_skip_bytes)?;
    let mut remaining = len;
    let mut scratch = [0u8; 1024];
    while remaining > 0 {
        let chunk = remaining.min(scratch.len());
        recv.read_exact(&mut scratch[..chunk])
            .await
            .map_err(|e| OxError::Protocol(format!("truncated HTTP/3 skipped frame: {e}")))?;
        remaining -= chunk;
    }
    Ok(())
}

// ============================================================================
// RFC 9204 QPACK Static + Literal Encoder & Decoder
// ============================================================================

/// Encode HTTP/3 headers using RFC 9204 static-only QPACK (`RIC = 0, Delta Base = 0`).
pub fn qpack_encode_headers(fields: &[(String, String)]) -> Result<Bytes> {
    let mut out = BytesMut::with_capacity(256);
    // Encoded Field Section Prefix: Required Insert Count = 0, S = 0, Delta Base = 0.
    out.put_u8(0x00);
    out.put_u8(0x00);

    for (name, value) in fields {
        let lower_name = name.to_ascii_lowercase();
        let name_bytes = lower_name.as_bytes();
        let val_bytes = value.as_bytes();
        let sensitive = matches!(lower_name.as_str(), "authorization" | "cookie" | ":path");

        if !sensitive && let Some(exact_idx) = qpack_static_find_exact(name_bytes, val_bytes) {
            // Indexed Field Line (static): 1 1 <6-bit index>
            encode_prefix_int(exact_idx as u64, 6, 0b1100_0000, &mut out);
        } else if let Some(name_idx) = qpack_static_find_name(name_bytes) {
            // Literal Field Line With Name Reference (static): 0 1 N 1 <4-bit index>
            let flags = if sensitive {
                0b0111_0000
            } else {
                0b0101_0000
            };
            encode_prefix_int(name_idx as u64, 4, flags, &mut out);
            // Value string: H = 0, 7-bit length prefix.
            encode_prefix_int(val_bytes.len() as u64, 7, 0x00, &mut out);
            out.extend_from_slice(val_bytes);
        } else {
            // Literal Field Line With Literal Name: 0 0 1 N H <3-bit name length>
            let flags = if sensitive {
                0b0011_0000
            } else {
                0b0010_0000
            };
            encode_prefix_int(name_bytes.len() as u64, 3, flags, &mut out);
            out.extend_from_slice(name_bytes);
            encode_prefix_int(val_bytes.len() as u64, 7, 0x00, &mut out);
            out.extend_from_slice(val_bytes);
        }
    }

    Ok(out.freeze())
}

/// Decode an RFC 9204 QPACK header block (static table + literal + RFC 7541 Huffman).
pub fn qpack_decode_headers(mut block: &[u8], max_decoded_bytes: usize) -> Result<Vec<(String, String)>> {
    if block.len() < 2 {
        return Err(OxError::Protocol("truncated QPACK field section prefix".into()));
    }

    let req_insert_count = decode_prefix_int(&mut block, 8)?;
    if req_insert_count != 0 {
        return Err(OxError::Protocol(format!(
            "QPACK dynamic table references not supported (required_insert_count={req_insert_count})"
        )));
    }
    if block.is_empty() {
        return Err(OxError::Protocol("truncated QPACK delta base".into()));
    }
    let _delta_base = decode_prefix_int(&mut block, 7)?;

    let mut fields = Vec::new();
    let mut total_decoded = 0usize;

    while !block.is_empty() {
        let first = block[0];
        let (name, value) = if (first & 0x80) != 0 {
            // 1 T <6-bit index> — Indexed Field Line
            let is_static = (first & 0x40) != 0;
            if !is_static {
                return Err(OxError::Protocol(
                    "QPACK dynamic indexed field line rejected (max_table_capacity=0)".into(),
                ));
            }
            let idx = decode_prefix_int(&mut block, 6)? as usize;
            let (n, v) = QPACK_STATIC_TABLE.get(idx).ok_or_else(|| {
                OxError::Protocol(format!("QPACK static table index out of bounds: {idx}"))
            })?;
            ((*n).to_owned(), (*v).to_owned())
        } else if (first & 0xc0) == 0x40 {
            // 0 1 N T <4-bit index> — Literal Field Line With Name Reference
            let is_static = (first & 0x10) != 0;
            if !is_static {
                return Err(OxError::Protocol(
                    "QPACK dynamic name reference rejected (max_table_capacity=0)".into(),
                ));
            }
            let idx = decode_prefix_int(&mut block, 4)? as usize;
            let (n, _) = QPACK_STATIC_TABLE.get(idx).ok_or_else(|| {
                OxError::Protocol(format!("QPACK static name index out of bounds: {idx}"))
            })?;
            let val_bytes = decode_qpack_string(&mut block, 7, max_decoded_bytes)?;
            let val = String::from_utf8(val_bytes)
                .map_err(|_| OxError::Protocol("non-UTF8 QPACK header value".into()))?;
            ((*n).to_owned(), val)
        } else if (first & 0xe0) == 0x20 {
            // 0 0 1 N H <3-bit name len> — Literal Field Line With Literal Name
            let name_bytes = decode_qpack_string(&mut block, 3, max_decoded_bytes)?;
            let val_bytes = decode_qpack_string(&mut block, 7, max_decoded_bytes)?;
            let name = String::from_utf8(name_bytes)
                .map_err(|_| OxError::Protocol("non-UTF8 QPACK header name".into()))?;
            let val = String::from_utf8(val_bytes)
                .map_err(|_| OxError::Protocol("non-UTF8 QPACK header value".into()))?;
            (name, val)
        } else {
            return Err(OxError::Protocol(format!(
                "unsupported QPACK dynamic/post-base field line opcode: 0x{first:02x}"
            )));
        };

        total_decoded = total_decoded
            .saturating_add(name.len())
            .saturating_add(value.len())
            .saturating_add(32);
        if total_decoded > max_decoded_bytes {
            return Err(OxError::FrameTooLarge {
                actual: total_decoded,
                max: max_decoded_bytes,
            });
        }
        fields.push((name, value));
    }

    Ok(fields)
}

fn encode_prefix_int(value: u64, prefix_bits: u8, upper_flags: u8, dst: &mut BytesMut) {
    let max_prefix = (1u64 << prefix_bits) - 1;
    if value < max_prefix {
        dst.put_u8(upper_flags | (value as u8));
    } else {
        dst.put_u8(upper_flags | (max_prefix as u8));
        let mut rem = value - max_prefix;
        while rem >= 128 {
            dst.put_u8(((rem & 0x7f) as u8) | 0x80);
            rem >>= 7;
        }
        dst.put_u8(rem as u8);
    }
}

fn decode_prefix_int(src: &mut &[u8], prefix_bits: u8) -> Result<u64> {
    if src.is_empty() {
        return Err(OxError::Protocol("truncated QPACK prefix integer".into()));
    }
    let mask = ((1u16 << prefix_bits) - 1) as u8;
    let mut val = u64::from(src[0] & mask);
    *src = &src[1..];
    if val < u64::from(mask) {
        return Ok(val);
    }

    let mut shift = 0u32;
    loop {
        if src.is_empty() {
            return Err(OxError::Protocol(
                "truncated QPACK prefix integer continuation".into(),
            ));
        }
        let b = src[0];
        *src = &src[1..];
        if shift >= 63 {
            return Err(OxError::Protocol("QPACK prefix integer overflow".into()));
        }
        let add = u64::from(b & 0x7f)
            .checked_shl(shift)
            .ok_or_else(|| OxError::Protocol("QPACK prefix integer shift overflow".into()))?;
        val = val
            .checked_add(add)
            .ok_or_else(|| OxError::Protocol("QPACK prefix integer add overflow".into()))?;
        if (b & 0x80) == 0 {
            return Ok(val);
        }
        shift += 7;
    }
}

fn decode_qpack_string(
    src: &mut &[u8],
    len_prefix_bits: u8,
    max_decoded_bytes: usize,
) -> Result<Vec<u8>> {
    if src.is_empty() {
        return Err(OxError::Protocol("truncated QPACK string".into()));
    }
    let huffman_bit = 1u8 << len_prefix_bits;
    let is_huffman = (src[0] & huffman_bit) != 0;
    let raw_len = decode_prefix_int(src, len_prefix_bits)?;
    let len = check_wire_len(raw_len, max_decoded_bytes)?;
    if src.len() < len {
        return Err(OxError::Protocol(format!(
            "truncated QPACK string bytes: need {len}, got {}",
            src.len()
        )));
    }
    let raw = &src[..len];
    *src = &src[len..];

    if is_huffman {
        huffman_decode(raw, max_decoded_bytes)
    } else {
        Ok(raw.to_vec())
    }
}

// ============================================================================
// RFC 9204 Appendix A: Static Table (99 entries, indices 0..=98)
// ============================================================================

const QPACK_STATIC_TABLE: [(&str, &str); 99] = [
    (":authority", ""),
    (":path", "/"),
    ("age", "0"),
    ("content-disposition", ""),
    ("content-length", "0"),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("referer", ""),
    ("set-cookie", ""),
    (":method", "CONNECT"),
    (":method", "DELETE"),
    (":method", "GET"),
    (":method", "HEAD"),
    (":method", "OPTIONS"),
    (":method", "POST"),
    (":method", "PUT"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "103"),
    (":status", "200"),
    (":status", "304"),
    (":status", "404"),
    (":status", "503"),
    ("accept", "*/*"),
    ("accept", "application/dns-message"),
    ("accept-encoding", "gzip, deflate, br"),
    ("accept-ranges", "bytes"),
    ("access-control-allow-headers", "cache-control"),
    ("access-control-allow-headers", "content-type"),
    ("access-control-allow-origin", "*"),
    ("cache-control", "max-age=0"),
    ("cache-control", "max-age=2592000"),
    ("cache-control", "max-age=604800"),
    ("cache-control", "no-cache"),
    ("cache-control", "no-store"),
    ("cache-control", "public, max-age=31536000"),
    ("content-encoding", "br"),
    ("content-encoding", "gzip"),
    ("content-type", "application/dns-message"),
    ("content-type", "application/javascript"),
    ("content-type", "application/json"),
    ("content-type", "application/x-www-form-urlencoded"),
    ("content-type", "image/gif"),
    ("content-type", "image/jpeg"),
    ("content-type", "image/png"),
    ("content-type", "text/css"),
    ("content-type", "text/html; charset=utf-8"),
    ("content-type", "text/plain"),
    ("content-type", "text/plain;charset=utf-8"),
    ("range", "bytes=0-"),
    ("strict-transport-security", "max-age=31536000"),
    (
        "strict-transport-security",
        "max-age=31536000; includesubdomains",
    ),
    (
        "strict-transport-security",
        "max-age=31536000; includesubdomains; preload",
    ),
    ("vary", "accept-encoding"),
    ("vary", "origin"),
    ("x-content-type-options", "nosniff"),
    ("x-xss-protection", "1; mode=block"),
    (":status", "100"),
    (":status", "204"),
    (":status", "206"),
    (":status", "302"),
    (":status", "400"),
    (":status", "403"),
    (":status", "421"),
    (":status", "425"),
    (":status", "500"),
    ("accept-language", ""),
    ("access-control-allow-credentials", "FALSE"),
    ("access-control-allow-credentials", "TRUE"),
    ("access-control-allow-headers", "*"),
    ("access-control-allow-methods", "get"),
    ("access-control-allow-methods", "get, post, options"),
    ("access-control-allow-methods", "options"),
    ("access-control-expose-headers", "content-length"),
    ("access-control-request-headers", "content-type"),
    ("access-control-request-method", "get"),
    ("access-control-request-method", "post"),
    ("alt-svc", "clear"),
    ("authorization", ""),
    (
        "content-security-policy",
        "script-src 'none'; object-src 'none'; base-uri 'none'",
    ),
    ("early-data", "1"),
    ("expect-ct", ""),
    ("forwarded", ""),
    ("if-range", ""),
    ("origin", ""),
    ("purpose", "prefetch"),
    ("server", ""),
    ("timing-allow-origin", "*"),
    ("upgrade-insecure-requests", "1"),
    ("user-agent", ""),
    ("x-forwarded-for", ""),
    ("x-frame-options", "deny"),
    ("x-frame-options", "sameorigin"),
];

fn qpack_static_find_exact(name: &[u8], value: &[u8]) -> Option<usize> {
    QPACK_STATIC_TABLE
        .iter()
        .position(|(n, v)| n.as_bytes() == name && v.as_bytes() == value)
}

fn qpack_static_find_name(name: &[u8]) -> Option<usize> {
    QPACK_STATIC_TABLE
        .iter()
        .position(|(n, _)| n.as_bytes() == name)
}

// ============================================================================
// RFC 7541 Appendix B Canonical Huffman Codec (Zero-Allocation Const Table)
// ============================================================================

/// Exact RFC 7541 Appendix B Huffman code bit lengths for symbols `0..=255`.
const RFC7541_HUFFMAN_BIT_LENS: [u8; 256] = [
    13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 30, 28,
    28, 28, 28, 28, 28, 28, 28, 28, 6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6, 5, 5,
    5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10, 13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
    7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6, 15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6,
    6, 5, 6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28, 20, 22, 20, 20, 22, 22, 22, 23, 22,
    23, 23, 23, 23, 23, 24, 23, 24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24, 22,
    21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23, 21, 21, 22, 21, 23, 22, 23, 23, 20,
    22, 22, 22, 23, 22, 22, 23, 26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25, 19,
    21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27, 20, 24, 20, 21, 22, 21, 21, 23, 22,
    22, 25, 25, 24, 24, 26, 23, 26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26,
];

struct CanonicalHuffmanTable {
    counts: [u16; 31],
    first_code: [u32; 31],
    first_sym_idx: [u16; 31],
    symbols: [u8; 256],
    codes: [u32; 256],
}

const fn build_rfc7541_huffman_table() -> CanonicalHuffmanTable {
    let mut counts = [0u16; 31];
    let mut i = 0usize;
    while i < 256 {
        counts[RFC7541_HUFFMAN_BIT_LENS[i] as usize] += 1;
        i += 1;
    }

    let mut first_code = [0u32; 31];
    let mut first_sym_idx = [0u16; 31];
    let mut code = 0u32;
    let mut sym_idx = 0u16;
    let mut len = 1usize;
    while len <= 30 {
        code <<= 1;
        first_code[len] = code;
        first_sym_idx[len] = sym_idx;
        code += counts[len] as u32;
        sym_idx += counts[len];
        len += 1;
    }

    let mut symbols = [0u8; 256];
    let mut codes = [0u32; 256];
    let mut next_offset = first_sym_idx;
    let mut next_code = first_code;
    let mut sym = 0usize;
    while sym < 256 {
        let bit_len = RFC7541_HUFFMAN_BIT_LENS[sym] as usize;
        let idx = next_offset[bit_len] as usize;
        symbols[idx] = sym as u8;
        codes[sym] = next_code[bit_len];
        next_offset[bit_len] += 1;
        next_code[bit_len] += 1;
        sym += 1;
    }

    CanonicalHuffmanTable {
        counts,
        first_code,
        first_sym_idx,
        symbols,
        codes,
    }
}

const HUFFMAN_TABLE: CanonicalHuffmanTable = build_rfc7541_huffman_table();

/// Decode an RFC 7541 Appendix B Huffman-encoded byte slice with strict padding/EOS checks
/// and a hard `max_decoded_bytes` cap to prevent expansion DoS.
pub fn huffman_decode(encoded: &[u8], max_decoded_bytes: usize) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(encoded.len().min(max_decoded_bytes));
    let mut code: u32 = 0;
    let mut bits: usize = 0;

    for &byte in encoded {
        for shift in (0..8).rev() {
            let bit = u32::from((byte >> shift) & 1);
            code = (code << 1) | bit;
            bits += 1;
            if bits > 30 {
                return Err(OxError::Protocol(
                    "invalid RFC 7541 Huffman code (exceeded 30 bits or encountered EOS)".into(),
                ));
            }
            let count = HUFFMAN_TABLE.counts[bits];
            if count > 0 {
                let start = HUFFMAN_TABLE.first_code[bits];
                if code >= start && (code - start) < u32::from(count) {
                    if out.len() >= max_decoded_bytes {
                        return Err(OxError::FrameTooLarge {
                            actual: out.len() + 1,
                            max: max_decoded_bytes,
                        });
                    }
                    let offset = (code - start) as usize;
                    let sym = HUFFMAN_TABLE.symbols[HUFFMAN_TABLE.first_sym_idx[bits] as usize + offset];
                    out.push(sym);
                    code = 0;
                    bits = 0;
                }
            }
        }
    }

    if bits > 7 {
        return Err(OxError::Protocol(
            "invalid RFC 7541 Huffman trailing padding (>7 bits)".into(),
        ));
    }
    if bits > 0 {
        let expected_padding = (1u32 << bits) - 1;
        if code != expected_padding {
            return Err(OxError::Protocol(
                "invalid RFC 7541 Huffman trailing padding (non-1 bits)".into(),
            ));
        }
    }

    Ok(out)
}

/// Encode bytes using RFC 7541 Appendix B Huffman coding (used in tests and interop checks).
pub fn huffman_encode(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut acc: u64 = 0;
    let mut bits: u32 = 0;

    for &b in input {
        let code = u64::from(HUFFMAN_TABLE.codes[b as usize]);
        let len = u32::from(RFC7541_HUFFMAN_BIT_LENS[b as usize]);
        acc = (acc << len) | code;
        bits += len;
        while bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
        }
    }
    if bits > 0 {
        let pad = 8 - bits;
        let last = ((acc << pad) | ((1u64 << pad) - 1)) & 0xff;
        out.push(last as u8);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc7541_huffman_kraft_inequality_and_official_vectors() {
        // Exact Kraft sum across 256 symbols + 30-bit EOS MUST equal 2^30.
        let mut kraft_sum: u64 = 1; // 30-bit EOS symbol contributes 2^(30-30) = 1.
        for &len in &RFC7541_HUFFMAN_BIT_LENS {
            kraft_sum += 1u64 << (30 - u32::from(len));
        }
        assert_eq!(kraft_sum, 1u64 << 30);

        // RFC 7541 Appendix C.4 / C.6 official test vectors.
        let vectors: &[(&str, &str)] = &[
            ("www.example.com", "f1e3c2e5f23a6ba0ab90f4ff"),
            ("no-cache", "a8eb10649cbf"),
            ("custom-key", "25a849e95ba97d7f"),
            ("custom-value", "25a849e95bb8e8b4bf"),
            ("302", "6402"),
            ("private", "aec3771a4b"),
            (
                "Mon, 21 Oct 2013 20:13:21 GMT",
                "d07abe941054d444a8200595040b8166e082a62d1bff",
            ),
            (
                "https://www.example.com",
                "9d29ad171863c78f0b97c8e9ae82ae43d3",
            ),
        ];

        for &(plain, hex_encoded) in vectors {
            let expected_bytes = hex::decode(hex_encoded).unwrap();
            assert_eq!(huffman_encode(plain.as_bytes()), expected_bytes);
            assert_eq!(
                huffman_decode(&expected_bytes, 1024).unwrap(),
                plain.as_bytes()
            );
        }

        // All 256 byte values roundtrip cleanly.
        let all_bytes: Vec<u8> = (0u8..=255).collect();
        let encoded = huffman_encode(&all_bytes);
        assert_eq!(huffman_decode(&encoded, 1024).unwrap(), all_bytes);

        // Invalid trailing padding rejected.
        assert!(huffman_decode(&[0x00], 64).is_err());
    }

    #[test]
    fn qpack_never_indexes_secret_request_fields() {
        for name in [":path", "authorization", "cookie"] {
            let encoded = qpack_encode_headers(&[(name.into(), "secret".into())]).unwrap();
            // After the two-byte prefix, expect a static name reference with N set.
            assert_eq!(encoded[2] & 0xf0, 0x70);
        }
    }

    #[test]
    fn qpack_extended_connect_ssh3_roundtrip_and_huffman_interop() {
        let mut headers = HeaderMap::new();
        headers.insert(
            HeaderName::from_static("authorization"),
            HeaderValue::from_static("Bearer eyJhbGciOiJFZERTQSJ9.payload.sig"),
        );
        headers.insert(
            HeaderName::from_static("user-agent"),
            HeaderValue::from_static("SSH 3.0 oxssh/0.1"),
        );

        let req = ExtendedConnectRequest {
            method: "CONNECT".into(),
            protocol: Some("ssh3".into()),
            scheme: Some("https".into()),
            authority: "ssh3.example.com:443".into(),
            path: "/secret-ssh3-endpoint".into(),
            headers,
        };

        let encoded = qpack_encode_headers(&req.to_header_fields()).unwrap();
        let decoded_fields = qpack_decode_headers(&encoded, 65_536).unwrap();
        let decoded = ExtendedConnectRequest::from_header_fields(decoded_fields).unwrap();

        assert!(decoded.headers["authorization"].is_sensitive());
        for request in [&req, &decoded] {
            let debug = format!("{request:?}");
            assert!(!debug.contains("secret-ssh3-endpoint"));
            assert!(!debug.contains("payload.sig"));
        }
        let mut duplicate = req.to_header_fields();
        duplicate.push(("Authorization".into(), "Basic dTpw".into()));
        assert!(ExtendedConnectRequest::from_header_fields(duplicate).is_err());

        assert_eq!(decoded.method, "CONNECT");
        assert_eq!(decoded.protocol.as_deref(), Some("ssh3"));
        assert_eq!(decoded.scheme.as_deref(), Some("https"));
        assert_eq!(decoded.authority, "ssh3.example.com:443");
        assert_eq!(decoded.path, "/secret-ssh3-endpoint");
        assert_eq!(
            decoded.headers.get("authorization").unwrap(),
            "Bearer eyJhbGciOiJFZERTQSJ9.payload.sig"
        );
        assert_eq!(
            decoded.headers.get("user-agent").unwrap(),
            "SSH 3.0 oxssh/0.1"
        );

        // Manually construct a Huffman-encoded `:protocol = ssh3` QPACK block (like quic-go/http3).
        let mut huff_block = BytesMut::from(&[0x00u8, 0x00u8][..]);
        // Indexed static :method = CONNECT (idx 15 -> 0xc0 | 15 = 0xcf)
        huff_block.put_u8(0xc0 | 15);
        // Indexed static :scheme = https (idx 23 -> 0xc0 | 23 = 0xd7)
        huff_block.put_u8(0xc0 | 23);
        // Literal name `:protocol` (Huffman) + value `ssh3` (Huffman)
        let proto_name_huff = huffman_encode(b":protocol");
        let proto_val_huff = huffman_encode(b"ssh3");
        encode_prefix_int(proto_name_huff.len() as u64, 3, 0b0010_1000, &mut huff_block);
        huff_block.extend_from_slice(&proto_name_huff);
        encode_prefix_int(proto_val_huff.len() as u64, 7, 0x80, &mut huff_block);
        huff_block.extend_from_slice(&proto_val_huff);

        let parsed = qpack_decode_headers(&huff_block, 4096).unwrap();
        let req2 = ExtendedConnectRequest::from_header_fields(parsed).unwrap();
        assert_eq!(req2.method, "CONNECT");
        assert_eq!(req2.protocol.as_deref(), Some("ssh3"));
        assert_eq!(req2.scheme.as_deref(), Some("https"));
    }

    #[test]
    fn settings_encode_and_decode_roundtrip() {
        let local = LocalH3Settings::default();
        let bytes = encode_control_stream_init(&local).unwrap();
        let mut slice = bytes.as_ref();
        assert_eq!(
            crate::wire::decode_varint(&mut slice).unwrap(),
            H3_STREAM_TYPE_CONTROL
        );
        assert_eq!(
            crate::wire::decode_varint(&mut slice).unwrap(),
            H3_FRAME_SETTINGS
        );
        let len = crate::wire::decode_varint(&mut slice).unwrap() as usize;
        assert_eq!(slice.len(), len);
        let parsed = decode_settings_payload(slice).unwrap();
        assert!(parsed.enable_connect_protocol);
        assert!(parsed.h3_datagram);
        assert_eq!(parsed.qpack_max_table_capacity, 0);
        assert_eq!(parsed.qpack_blocked_streams, 0);
        assert_eq!(
            parsed.max_field_section_size,
            Some(DEFAULT_MAX_FIELD_SECTION_SIZE as u64)
        );
    }

    #[test]
    fn qpack_rejects_dynamic_table_and_oversized_huffman() {
        // Non-zero Required Insert Count rejected when max_table_capacity = 0.
        assert!(qpack_decode_headers(&[0x01, 0x00], 4096).is_err());

        // Huffman decoding respects max_decoded_bytes cap strictly.
        let encoded = huffman_encode(b"00000000000000000000"); // 20 bytes of 5-bit symbol '0'
        let err = huffman_decode(&encoded, 10).unwrap_err();
        assert!(matches!(err, OxError::FrameTooLarge { .. }));
    }
}

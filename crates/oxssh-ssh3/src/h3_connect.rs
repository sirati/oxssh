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

use crate::wire::{check_wire_len, encode_varint, read_varint_async, read_varint_required};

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

/// Handle to the lock-free HTTP/3 control tasks for a QUIC connection.
pub struct H3ControlHandle {
    pub peer_settings_rx: watch::Receiver<Option<PeerH3Settings>>,
    shutdown_tx: watch::Sender<bool>,
}

/// Parsed HTTP/3 response header block.
#[derive(Debug, Clone)]
pub struct ExtendedConnectResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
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

const HUFFMAN_TABLE: CanonicalHuffmanTable = build_rfc7541_huffman_table();

#[cfg(test)]
mod tests;

mod decode_settings_payload;
pub use decode_settings_payload::*;
mod start_h3_control;
pub use start_h3_control::*;
mod extended_connect_request;
mod qpack_decode_headers;
pub use qpack_decode_headers::*;
mod huffman_decode;
pub use huffman_decode::*;

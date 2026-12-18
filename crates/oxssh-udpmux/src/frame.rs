//! Binary wire framing for carrying UDP/QUIC datagrams across N parallel TCP or
//! SSH2 `direct-tcpip` streams.
//!
//! Each stream begins with a fixed 24-byte handshake (`Hello`):
//! - `magic: [u8; 4]` = `b"QMUX"`
//! - `session_token: [u8; 16]`
//! - `slot_idx: u16` (big-endian)
//! - `total_slots: u16` (big-endian)
//!
//! Every subsequent datagram or control message is carried in a self-delimited
//! frame:
//! - `len: u16` (big-endian payload length)
//! - `port_idx: u8`
//! - `kind: u8` (`KIND_*` in low 7 bits, `FLAG_SRC_V6` in bit 7)
//! - `payload: [u8; len]`
//!
//! A datagram is never split across multiple links because ordering is only
//! preserved within a single stream.

use bytes::{BufMut, Bytes, BytesMut};
use oxssh_core::{MAX_UDP_DATAGRAM_BYTES, OxError, Result, TCP_MAGIC_QMUX};
use rand::RngCore;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// 4-byte stream magic prefix identifying a `oxssh-udpmux` stream.
pub const MAGIC: &[u8; 4] = TCP_MAGIC_QMUX;

/// Length of a mux session token in bytes (128-bit random identifier).
pub const SESSION_TOKEN_LEN: usize = 16;

/// Total wire size of the stream handshake (`b"QMUX"` + token + slot_idx + total_slots).
pub const HELLO_LEN: usize = 4 + SESSION_TOKEN_LEN + 2 + 2;

/// Wire size of the handshake body after the 4-byte magic prefix.
pub const HELLO_BODY_LEN: usize = SESSION_TOKEN_LEN + 2 + 2;

/// Hard DoS cap on the number of parallel slots a peer may request.
pub const MAX_SLOTS: u16 = 256;

/// Size of the fixed datagram frame header (`len: u16 | port_idx: u8 | kind: u8`).
pub const HEADER_LEN: usize = 4;

/// Maximum datagram payload size accepted on the wire (IPv4/IPv6 UDP payload max).
pub const MAX_PAYLOAD: usize = MAX_UDP_DATAGRAM_BYTES;

/// Maximum payload size permitted for `KIND_TELEMETRY` control frames.
pub const MAX_TELEMETRY_PAYLOAD: usize = 4096;

/// Fixed wire payload size (bytes) for compact [`MuxTelemetry`] (`KIND_TELEMETRY = 3`) frames.
pub const TELEMETRY_PAYLOAD_LEN: usize = 14;

/// Frame kind: UDP/QUIC datagram payload.
pub const KIND_DATA: u8 = 0;
/// Dedicated custody link with an eight-byte packet order prefix.
pub(crate) const KIND_SEQUENCED: u8 = 4;

/// Frame kind: per-link liveness beat (0-byte payload).
pub const KIND_KEEPALIVE: u8 = 1;

/// Frame kind: deliberate session teardown signal (0-byte payload).
pub const KIND_SHUTDOWN: u8 = 2;

/// Frame kind: optional tunnel health telemetry payload.
pub const KIND_TELEMETRY: u8 = 3;

/// High bit of `kind`: set when the source UDP peer used IPv6.
pub const FLAG_SRC_V6: u8 = 0x80;

/// Stream handshake sent once at the start of every parallel TCP / `direct-tcpip` link.
/// The token is a bearer capability sent in cleartext on plain TCP. Protect the
/// outer connection where link membership or raw UDP traffic requires authentication.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Hello {
    pub session_token: [u8; SESSION_TOKEN_LEN],
    pub slot_idx: u16,
    pub total_slots: u16,
}

/// A single datagram or control frame carried over a mux link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub port_idx: u8,
    pub kind: u8,
    pub payload: Bytes,
}

/// Compact 14-byte tunnel health telemetry carried inside `KIND_TELEMETRY = 3` frames.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MuxTelemetry {
    pub dropped_full: u64,
    pub stalled_slots: u16,
    pub max_queue_depth: u16,
    pub active_links: u16,
}

#[cfg(test)]
mod tests;

mod hello;
pub use hello::*;
mod encoding;
mod read_frame_bounded;
pub use read_frame_bounded::*;

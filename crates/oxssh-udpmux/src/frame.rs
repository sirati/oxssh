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

/// Extract the base frame kind with `FLAG_SRC_V6` cleared.
#[inline]
pub const fn kind_of(kind: u8) -> u8 {
    kind & !FLAG_SRC_V6
}

/// Return true if `FLAG_SRC_V6` is set in `kind`.
#[inline]
pub const fn is_v6(kind: u8) -> bool {
    (kind & FLAG_SRC_V6) != 0
}

/// Generate a cryptographically random 128-bit session token.
pub fn random_session_token() -> [u8; SESSION_TOKEN_LEN] {
    let mut token = [0u8; SESSION_TOKEN_LEN];
    rand::rng().fill_bytes(&mut token);
    token
}

/// Stream handshake sent once at the start of every parallel TCP / `direct-tcpip` link.
/// The token is a bearer capability sent in cleartext on plain TCP. Protect the
/// outer connection where link membership or raw UDP traffic requires authentication.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Hello {
    pub session_token: [u8; SESSION_TOKEN_LEN],
    pub slot_idx: u16,
    pub total_slots: u16,
}

impl std::fmt::Debug for Hello {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hello")
            .field("slot_idx", &self.slot_idx)
            .field("total_slots", &self.total_slots)
            .finish_non_exhaustive()
    }
}

impl Hello {
    /// Construct and validate a stream handshake.
    pub fn new(
        session_token: [u8; SESSION_TOKEN_LEN],
        slot_idx: u16,
        total_slots: u16,
    ) -> Result<Self> {
        validate_slots(slot_idx, total_slots)?;
        Ok(Self {
            session_token,
            slot_idx,
            total_slots,
        })
    }

    /// Encode this handshake into its fixed 24-byte wire representation.
    pub fn encode(&self) -> Result<[u8; HELLO_LEN]> {
        validate_slots(self.slot_idx, self.total_slots)?;
        let mut buf = [0u8; HELLO_LEN];
        buf[0..4].copy_from_slice(MAGIC);
        buf[4..4 + SESSION_TOKEN_LEN].copy_from_slice(&self.session_token);
        buf[20..22].copy_from_slice(&self.slot_idx.to_be_bytes());
        buf[22..24].copy_from_slice(&self.total_slots.to_be_bytes());
        Ok(buf)
    }

    /// Decode and validate a complete 24-byte handshake including the `"QMUX"` magic.
    pub fn decode(buf: &[u8; HELLO_LEN]) -> Result<Self> {
        if &buf[0..4] != MAGIC {
            return Err(OxError::Protocol(format!(
                "invalid QMUX magic: {:02x?}",
                &buf[0..4]
            )));
        }
        let mut body = [0u8; HELLO_BODY_LEN];
        body.copy_from_slice(&buf[4..]);
        Self::decode_after_magic(&body)
    }

    /// Decode and validate the 20-byte handshake body when the 4-byte `"QMUX"` magic
    /// has already been consumed by an upstream TCP protocol demultiplexer.
    pub fn decode_after_magic(buf: &[u8; HELLO_BODY_LEN]) -> Result<Self> {
        let mut session_token = [0u8; SESSION_TOKEN_LEN];
        session_token.copy_from_slice(&buf[0..SESSION_TOKEN_LEN]);
        let slot_idx = u16::from_be_bytes([buf[16], buf[17]]);
        let total_slots = u16::from_be_bytes([buf[18], buf[19]]);
        Self::new(session_token, slot_idx, total_slots)
    }
}

pub(crate) fn validate_slots(slot_idx: u16, total_slots: u16) -> Result<()> {
    if total_slots == 0 || total_slots > MAX_SLOTS {
        return Err(OxError::Protocol(format!(
            "invalid total_slots {total_slots} (must be in 1..={MAX_SLOTS})"
        )));
    }
    if slot_idx >= total_slots {
        return Err(OxError::Protocol(format!(
            "invalid slot_idx {slot_idx} for total_slots {total_slots}"
        )));
    }
    Ok(())
}

/// A single datagram or control frame carried over a mux link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub port_idx: u8,
    pub kind: u8,
    pub payload: Bytes,
}

impl Frame {
    /// Create a data frame carrying a UDP/QUIC datagram.
    pub fn data(port_idx: u8, payload: impl Into<Bytes>, from_v6: bool) -> Self {
        Self {
            port_idx,
            kind: KIND_DATA | if from_v6 { FLAG_SRC_V6 } else { 0 },
            payload: payload.into(),
        }
    }

    /// Create a zero-payload per-link keepalive frame.
    pub fn keepalive() -> Self {
        Self {
            port_idx: 0,
            kind: KIND_KEEPALIVE,
            payload: Bytes::new(),
        }
    }

    /// Create a zero-payload deliberate shutdown frame.
    pub fn shutdown() -> Self {
        Self {
            port_idx: 0,
            kind: KIND_SHUTDOWN,
            payload: Bytes::new(),
        }
    }

    /// Create a telemetry frame.
    pub fn telemetry(payload: impl Into<Bytes>) -> Self {
        Self {
            port_idx: 0,
            kind: KIND_TELEMETRY,
            payload: payload.into(),
        }
    }

    /// Return the base frame kind (`KIND_*`) without the `FLAG_SRC_V6` bit.
    #[inline]
    pub const fn kind_base(&self) -> u8 {
        kind_of(self.kind)
    }

    /// Return true if this frame originated from an IPv6 peer.
    #[inline]
    pub const fn is_v6(&self) -> bool {
        is_v6(self.kind)
    }

    /// Return the total encoded wire length in bytes (`HEADER_LEN + payload.len()`).
    #[inline]
    pub fn encoded_len(&self) -> usize {
        HEADER_LEN + self.payload.len()
    }

    /// Encode this frame into a contiguous wire buffer.
    pub fn encode(&self) -> Result<Bytes> {
        let len = self.payload.len();
        if len > MAX_PAYLOAD {
            return Err(OxError::FrameTooLarge {
                actual: len,
                max: MAX_PAYLOAD,
            });
        }
        let mut buf = BytesMut::with_capacity(HEADER_LEN + len);
        buf.put_u16(len as u16);
        buf.put_u8(self.port_idx);
        buf.put_u8(self.kind);
        buf.put_slice(&self.payload);
        Ok(buf.freeze())
    }
}

/// Compact 14-byte tunnel health telemetry carried inside `KIND_TELEMETRY = 3` frames.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MuxTelemetry {
    pub dropped_full: u64,
    pub stalled_slots: u16,
    pub max_queue_depth: u16,
    pub active_links: u16,
}

impl MuxTelemetry {
    /// Encode into its compact 14-byte big-endian wire representation.
    pub fn encode(&self) -> [u8; TELEMETRY_PAYLOAD_LEN] {
        let mut buf = [0u8; TELEMETRY_PAYLOAD_LEN];
        buf[0..8].copy_from_slice(&self.dropped_full.to_be_bytes());
        buf[8..10].copy_from_slice(&self.stalled_slots.to_be_bytes());
        buf[10..12].copy_from_slice(&self.max_queue_depth.to_be_bytes());
        buf[12..14].copy_from_slice(&self.active_links.to_be_bytes());
        buf
    }

    /// Decode from a 14-byte big-endian wire payload.
    pub fn decode(buf: &[u8]) -> Result<Self> {
        if buf.len() != TELEMETRY_PAYLOAD_LEN {
            return Err(OxError::Protocol(format!(
                "invalid MuxTelemetry payload length: {} (expected {TELEMETRY_PAYLOAD_LEN})",
                buf.len()
            )));
        }
        Ok(Self {
            dropped_full: u64::from_be_bytes([
                buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7],
            ]),
            stalled_slots: u16::from_be_bytes([buf[8], buf[9]]),
            max_queue_depth: u16::from_be_bytes([buf[10], buf[11]]),
            active_links: u16::from_be_bytes([buf[12], buf[13]]),
        })
    }

    /// Wrap this telemetry snapshot into a `KIND_TELEMETRY` [`Frame`].
    pub fn to_frame(&self) -> Frame {
        Frame::telemetry(Bytes::copy_from_slice(&self.encode()))
    }
}

/// Write a validated 24-byte `Hello` handshake and flush the stream.
pub async fn write_hello<W: AsyncWrite + Unpin>(w: &mut W, hello: &Hello) -> Result<()> {
    let encoded = hello.encode()?;
    w.write_all(&encoded).await?;
    w.flush().await?;
    Ok(())
}

/// Read and validate a full 24-byte `Hello` handshake (starting with `b"QMUX"`).
pub async fn read_hello<R: AsyncRead + Unpin>(r: &mut R) -> Result<Hello> {
    let mut buf = [0u8; HELLO_LEN];
    r.read_exact(&mut buf).await?;
    Hello::decode(&buf)
}

/// Read and validate the remaining 20 bytes of a `Hello` handshake after `b"QMUX"`
/// has already been consumed by a TCP protocol demultiplexer.
pub async fn read_hello_after_magic<R: AsyncRead + Unpin>(r: &mut R) -> Result<Hello> {
    let mut buf = [0u8; HELLO_BODY_LEN];
    r.read_exact(&mut buf).await?;
    Hello::decode_after_magic(&buf)
}

/// Encode and write a single `Frame` to `w`, then flush.
pub async fn write_frame<W: AsyncWrite + Unpin>(w: &mut W, frame: &Frame) -> Result<()> {
    let encoded = frame.encode()?;
    w.write_all(&encoded).await?;
    w.flush().await?;
    Ok(())
}

/// Read a single `Frame` bounded to `MAX_PAYLOAD` (65,507 bytes).
pub async fn read_frame<R: AsyncRead + Unpin>(r: &mut R) -> Result<Frame> {
    read_frame_bounded(r, MAX_PAYLOAD).await
}

/// Read a single `Frame` with an explicit payload ceiling (`<= MAX_PAYLOAD`).
///
/// Validates frame kind and payload length bounds *before* allocating the payload
/// buffer to guarantee bounded memory use against hostile peers.
pub async fn read_frame_bounded<R: AsyncRead + Unpin>(
    r: &mut R,
    max_payload: usize,
) -> Result<Frame> {
    let mut hdr = [0u8; HEADER_LEN];
    r.read_exact(&mut hdr).await?;
    let len = u16::from_be_bytes([hdr[0], hdr[1]]) as usize;
    let port_idx = hdr[2];
    let kind = hdr[3];

    let effective_max = max_payload.min(MAX_PAYLOAD);
    match kind_of(kind) {
        KIND_SEQUENCED => {
            if !(9..=effective_max.min(crate::reorder::MAX_BODY + 8)).contains(&len) {
                return Err(OxError::Protocol(
                    "invalid sequenced QMUX payload size".into(),
                ));
            }
        }
        KIND_DATA => {
            if len > effective_max {
                return Err(OxError::FrameTooLarge {
                    actual: len,
                    max: effective_max,
                });
            }
        }
        KIND_KEEPALIVE | KIND_SHUTDOWN => {
            if len != 0 {
                return Err(OxError::Protocol(format!(
                    "control frame kind {} must have 0-byte payload, got {len}",
                    kind_of(kind)
                )));
            }
        }
        KIND_TELEMETRY => {
            let max_tel = effective_max.min(MAX_TELEMETRY_PAYLOAD);
            if len > max_tel {
                return Err(OxError::FrameTooLarge {
                    actual: len,
                    max: max_tel,
                });
            }
        }
        other => {
            return Err(OxError::Protocol(format!("unknown QMUX frame kind {other}")));
        }
    }

    if len == 0 {
        return Ok(Frame {
            port_idx,
            kind,
            payload: Bytes::new(),
        });
    }

    let mut payload = BytesMut::zeroed(len);
    r.read_exact(&mut payload).await?;
    Ok(Frame {
        port_idx,
        kind,
        payload: payload.freeze(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn hello_roundtrip_and_after_magic() {
        let token = random_session_token();
        let hello = Hello::new(token, 7, 20).expect("valid hello");

        let (mut client, mut server) = tokio::io::duplex(128);
        write_hello(&mut client, &hello).await.unwrap();

        let decoded = read_hello(&mut server).await.unwrap();
        assert_eq!(decoded, hello);

        // Now verify read_hello_after_magic after manually reading 4-byte magic.
        write_hello(&mut client, &hello).await.unwrap();
        let mut magic = [0u8; 4];
        server.read_exact(&mut magic).await.unwrap();
        assert_eq!(&magic, MAGIC);
        let decoded2 = read_hello_after_magic(&mut server).await.unwrap();
        assert_eq!(decoded2, hello);
    }

    #[tokio::test]
    async fn hello_rejects_bad_magic_and_out_of_range_slots() {
        assert!(Hello::new([1u8; 16], 0, 0).is_err());
        assert!(Hello::new([1u8; 16], 20, 20).is_err());
        assert!(Hello::new([1u8; 16], 0, MAX_SLOTS + 1).is_err());

        let mut bad = Hello::new([2u8; 16], 0, 20).unwrap().encode().unwrap();
        bad[0] = b'X';
        assert!(matches!(Hello::decode(&bad), Err(OxError::Protocol(_))));
    }

    #[tokio::test]
    async fn frame_roundtrip_all_kinds() {
        let (mut w, mut r) = tokio::io::duplex(8192);

        let frames = vec![
            Frame::data(3, Bytes::from_static(b"hello quic"), false),
            Frame::data(9, Bytes::from_static(b"ipv6 payload"), true),
            Frame::keepalive(),
            Frame::telemetry(Bytes::from_static(b"stats-blob")),
            Frame::shutdown(),
        ];

        for f in &frames {
            write_frame(&mut w, f).await.unwrap();
        }

        for expected in &frames {
            let got = read_frame(&mut r).await.unwrap();
            assert_eq!(&got, expected);
            assert_eq!(got.kind_base(), expected.kind_base());
            assert_eq!(got.is_v6(), expected.is_v6());
        }
    }

    #[tokio::test]
    async fn read_frame_enforces_bounds_before_allocating() {
        let (mut w, mut r) = tokio::io::duplex(256);
        // Claim 5000 bytes in header without sending body; cap at 1200.
        let hdr = [
            (5000u16 >> 8) as u8,
            (5000u16 & 0xff) as u8,
            0,
            KIND_DATA,
        ];
        w.write_all(&hdr).await.unwrap();

        let err = read_frame_bounded(&mut r, 1200).await.unwrap_err();
        assert!(matches!(
            err,
            OxError::FrameTooLarge {
                actual: 5000,
                max: 1200
            }
        ));
    }

    #[tokio::test]
    async fn read_frame_rejects_nonzero_keepalive_and_unknown_kind() {
        let (mut w, mut r) = tokio::io::duplex(64);
        w.write_all(&[0, 4, 0, KIND_KEEPALIVE]).await.unwrap();
        assert!(matches!(read_frame(&mut r).await, Err(OxError::Protocol(_))));

        let (mut w2, mut r2) = tokio::io::duplex(64);
        w2.write_all(&[0, 0, 0, 99]).await.unwrap();
        assert!(matches!(
            read_frame(&mut r2).await,
            Err(OxError::Protocol(_))
        ));
    }

    #[tokio::test]
    async fn mux_telemetry_encode_decode_roundtrip_and_bounds() {
        let tel = MuxTelemetry {
            dropped_full: 0x0102_0304_0506_0708,
            stalled_slots: 3,
            max_queue_depth: 29,
            active_links: 20,
        };
        let encoded = tel.encode();
        assert_eq!(encoded.len(), TELEMETRY_PAYLOAD_LEN);
        assert_eq!(MuxTelemetry::decode(&encoded).unwrap(), tel);

        // Full frame wire roundtrip.
        let (mut w, mut r) = tokio::io::duplex(128);
        write_frame(&mut w, &tel.to_frame()).await.unwrap();
        let frame = read_frame(&mut r).await.unwrap();
        assert_eq!(frame.kind_base(), KIND_TELEMETRY);
        assert_eq!(MuxTelemetry::decode(&frame.payload).unwrap(), tel);

        // Wrong lengths fail cleanly.
        assert!(matches!(
            MuxTelemetry::decode(&encoded[..13]),
            Err(OxError::Protocol(_))
        ));
        assert!(matches!(
            MuxTelemetry::decode(&[0u8; 15]),
            Err(OxError::Protocol(_))
        ));
    }
}

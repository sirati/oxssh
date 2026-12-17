//! SSH3 binary wire framing, QUIC variable-length integers (RFC 9000),
//! bounded allocation readers, QUIC datagram channel tagging, TLS 1.3 exporter
//! conversation binding (`EXPORTER-SSH3`), and conversation-bound JWT
//! (`EdDSA` / `RS256` / `ES256` / `ES384` / `ES512`) + HTTP Basic / OIDC Bearer auth.

use std::fmt;
use std::net::IpAddr;
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::{
    KeyPair as AwsRsaKeyPair, KeyPairComponents as AwsRsaKeyPairComponents,
    PublicKeyComponents as AwsRsaPublicKeyComponents,
};
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED, ECDSA_P256_SHA256_FIXED_SIGNING, ECDSA_P384_SHA384_FIXED,
    ECDSA_P384_SHA384_FIXED_SIGNING, ECDSA_P521_SHA512_FIXED, ECDSA_P521_SHA512_FIXED_SIGNING,
    ED25519, EcdsaKeyPair as AwsEcdsaKeyPair, Ed25519KeyPair as AwsEd25519KeyPair,
    RSA_PKCS1_2048_8192_SHA256, RSA_PKCS1_SHA256, UnparsedPublicKey,
};
use base64::Engine;
use base64::engine::general_purpose::{
    STANDARD as BASE64_STANDARD, STANDARD_NO_PAD as BASE64_STANDARD_NO_PAD,
    URL_SAFE_NO_PAD as BASE64URL_NO_PAD,
};
use bytes::{BufMut, Bytes, BytesMut};
use oxssh_core::{
    ALPN_HTTP3, MAX_FRAME_BYTES, MAX_UDP_DATAGRAM_BYTES, MAX_WIRE_STRING_BYTES, OxError, Result,
};
use oxssh_crypto::{
    AuthorizedKeysVerifier, AuthorizedPermissions, ct_eq_sha256, dummy_ed25519_public_key,
    validate_private_key, validate_public_key,
};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use ssh_key::private::{EcdsaKeypair, KeypairData};
use ssh_key::public::{EcdsaPublicKey, KeyData};
use ssh_key::{PrivateKey, PublicKey};
use tokio::io::{AsyncRead, AsyncReadExt};
use zeroize::Zeroizing;

/// ALPN protocol identifier for SSH3 over HTTP/3 (`"h3"`).
pub const SSH3_ALPN: &[u8] = ALPN_HTTP3;

/// HTTP/3 Extended CONNECT `:protocol` pseudo-header value for SSH3.
pub const SSH3_PROTOCOL: &str = "ssh3";

/// Default `User-Agent` header sent by OxSSH's SSH3 client.
pub const SSH3_USER_AGENT: &str = "SSH 3.0 oxssh/0.1";

/// RFC 8446 / RFC 5705 TLS 1.3 exporter label for SSH3 conversation IDs.
pub const SSH3_EXPORTER_LABEL: &[u8] = b"EXPORTER-SSH3";

/// Exported SSH3 conversation ID length in bytes (256-bit).
pub const SSH3_CONVERSATION_ID_LEN: usize = 32;

/// Signal value varint prefixing every SSH3 channel stream (`draft-michel-remote-terminal-http3`).
pub const SSH3_CHANNEL_SIGNAL_VALUE: u64 = 0xaf36_27e6;

/// Default maximum packet payload size advertised in SSH3 channel headers.
pub const SSH3_DEFAULT_MAX_PACKET_SIZE: u64 = 32_768;

/// Maximum QUIC variable-length integer value (2^62 - 1, RFC 9000 Section 16).
pub const MAX_QUIC_VARINT: u64 = (1u64 << 62) - 1;

/// Default JWT clock skew tolerance (seconds).
pub const DEFAULT_JWT_CLOCK_SKEW_SECS: u64 = 30;

/// Default maximum accepted JWT lifetime `exp - iat` (seconds).
pub const DEFAULT_JWT_MAX_LIFETIME_SECS: u64 = 300;

/// Default JWT TTL issued by the SSH3 client (seconds).
pub const DEFAULT_JWT_TTL_SECS: u64 = 60;

// SSH3 channel message type codes (`draft-michel-remote-terminal-http3` / `francoismichel/ssh3`).
pub const SSH3_CHANNEL_DATA: u64 = 0;
pub const SSH3_CHANNEL_REQUEST: u64 = 1;
pub const SSH3_CHANNEL_EXTENDED_DATA: u64 = 3;

/// Standard SSH extended data type code for stderr (`SSH_EXTENDED_DATA_STDERR`).
pub const SSH3_EXTENDED_DATA_STDERR: u64 = 1;

// Standard SSH3 channel type identifiers.
pub const CHANNEL_TYPE_SESSION: &str = "session";
pub const CHANNEL_TYPE_DIRECT_TCPIP: &str = "direct-tcpip";
pub const CHANNEL_TYPE_DIRECT_UDP: &str = "direct-udp";
pub const CHANNEL_TYPE_FORWARDED_TCPIP: &str = "forwarded-tcpip";
pub const CHANNEL_TYPE_FORWARDED_UDP: &str = "forwarded-udp";
pub const CHANNEL_TYPE_AUTH_AGENT: &str = "auth-agent@openssh.com";

// Standard SSH3 channel request identifiers.
pub const REQ_PTY: &str = "pty-req";
pub const REQ_SHELL: &str = "shell";
pub const REQ_EXEC: &str = "exec";
pub const REQ_SUBSYSTEM: &str = "subsystem";
pub const REQ_ENV: &str = "env";
pub const REQ_WINDOW_CHANGE: &str = "window-change";
pub const REQ_SIGNAL: &str = "signal";
pub const REQ_EXIT_STATUS: &str = "exit-status";
pub const REQ_EXIT_SIGNAL: &str = "exit-signal";
pub const REQ_AUTH_AGENT: &str = "auth-agent-req@openssh.com";

// ============================================================================
// QUIC Variable-Length Integer Codec (RFC 9000 Section 16)
// ============================================================================

/// Returns the encoded byte length (1, 2, 4, or 8) of a QUIC varint.
pub fn varint_len(value: u64) -> Result<usize> {
    if value < (1 << 6) {
        Ok(1)
    } else if value < (1 << 14) {
        Ok(2)
    } else if value < (1 << 30) {
        Ok(4)
    } else if value <= MAX_QUIC_VARINT {
        Ok(8)
    } else {
        Err(OxError::Protocol(format!(
            "QUIC varint value {value} exceeds maximum {MAX_QUIC_VARINT}"
        )))
    }
}

/// Encode `value` as an RFC 9000 QUIC variable-length integer into `dst`.
pub fn encode_varint(value: u64, dst: &mut BytesMut) -> Result<()> {
    if value < (1 << 6) {
        dst.put_u8(value as u8);
    } else if value < (1 << 14) {
        dst.put_u16((value as u16) | 0x4000);
    } else if value < (1 << 30) {
        dst.put_u32((value as u32) | 0x8000_0000);
    } else if value <= MAX_QUIC_VARINT {
        dst.put_u64(value | 0xc000_0000_0000_0000);
    } else {
        return Err(OxError::Protocol(format!(
            "QUIC varint value {value} exceeds maximum {MAX_QUIC_VARINT}"
        )));
    }
    Ok(())
}

/// Decode an RFC 9000 QUIC variable-length integer from `src`, advancing the slice.
pub fn decode_varint(src: &mut &[u8]) -> Result<u64> {
    if src.is_empty() {
        return Err(OxError::Protocol("unexpected EOF reading QUIC varint".into()));
    }
    let first = src[0];
    let len = 1usize << (first >> 6);
    if src.len() < len {
        return Err(OxError::Protocol(format!(
            "truncated QUIC varint: need {len} bytes, got {}",
            src.len()
        )));
    }
    let mut val = u64::from(first & 0x3f);
    for &b in &src[1..len] {
        val = (val << 8) | u64::from(b);
    }
    *src = &src[len..];
    Ok(val)
}

/// Asynchronously read an RFC 9000 QUIC variable-length integer.
///
/// Returns `Ok(None)` on clean EOF at the first byte, or `Err` on a truncated varint.
pub async fn read_varint_async<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Option<u64>> {
    let mut first = [0u8; 1];
    match reader.read(&mut first).await? {
        0 => return Ok(None),
        1 => {}
        _ => unreachable!(),
    }
    let len = 1usize << (first[0] >> 6);
    let mut val = u64::from(first[0] & 0x3f);
    if len > 1 {
        let mut rest = [0u8; 7];
        reader
            .read_exact(&mut rest[..len - 1])
            .await
            .map_err(|e| OxError::Protocol(format!("truncated QUIC varint on stream: {e}")))?;
        for &b in &rest[..len - 1] {
            val = (val << 8) | u64::from(b);
        }
    }
    Ok(Some(val))
}

/// Asynchronously read a required QUIC varint, returning a protocol error on EOF.
pub async fn read_varint_required<R: AsyncRead + Unpin>(reader: &mut R) -> Result<u64> {
    read_varint_async(reader)
        .await?
        .ok_or_else(|| OxError::Protocol("unexpected EOF reading QUIC varint".into()))
}

// ============================================================================
// Bounded Wire String / Byte Slice Helpers (DoS / OOM Protection)
// ============================================================================

/// Validate that a peer-supplied wire length fits in `usize` and does not exceed `max_len`.
///
/// MUST be called before allocating any buffer of size `raw_len`.
pub fn check_wire_len(raw_len: u64, max_len: usize) -> Result<usize> {
    let max_u64 = u64::try_from(max_len).unwrap_or(u64::MAX);
    if raw_len > max_u64 {
        let actual = usize::try_from(raw_len).unwrap_or(usize::MAX);
        return Err(OxError::FrameTooLarge {
            actual,
            max: max_len,
        });
    }
    usize::try_from(raw_len).map_err(|_| OxError::FrameTooLarge {
        actual: usize::MAX,
        max: max_len,
    })
}

/// Encode a varint-length-prefixed byte slice capped at `max_len`.
pub fn encode_bytes(data: &[u8], max_len: usize, dst: &mut BytesMut) -> Result<()> {
    if data.len() > max_len {
        return Err(OxError::FrameTooLarge {
            actual: data.len(),
            max: max_len,
        });
    }
    encode_varint(data.len() as u64, dst)?;
    dst.extend_from_slice(data);
    Ok(())
}

/// Decode a varint-length-prefixed byte slice capped at `max_len`.
pub fn decode_bytes(src: &mut &[u8], max_len: usize) -> Result<Bytes> {
    let raw_len = decode_varint(src)?;
    let len = check_wire_len(raw_len, max_len)?;
    if src.len() < len {
        return Err(OxError::Protocol(format!(
            "truncated wire bytes: need {len}, got {}",
            src.len()
        )));
    }
    let out = Bytes::copy_from_slice(&src[..len]);
    *src = &src[len..];
    Ok(out)
}

/// Asynchronously read a varint-length-prefixed byte slice capped at `max_len`.
pub async fn read_bytes_async<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_len: usize,
) -> Result<Bytes> {
    let raw_len = read_varint_required(reader).await?;
    let len = check_wire_len(raw_len, max_len)?;
    if len == 0 {
        return Ok(Bytes::new());
    }
    let mut buf = vec![0u8; len];
    reader
        .read_exact(&mut buf)
        .await
        .map_err(|e| OxError::Protocol(format!("truncated SSH3 wire payload: {e}")))?;
    Ok(Bytes::from(buf))
}

/// Encode a varint-length-prefixed UTF-8 string capped at [`MAX_WIRE_STRING_BYTES`].
pub fn encode_string(s: &str, dst: &mut BytesMut) -> Result<()> {
    encode_bytes(s.as_bytes(), MAX_WIRE_STRING_BYTES, dst)
}

/// Decode a varint-length-prefixed UTF-8 string capped at [`MAX_WIRE_STRING_BYTES`].
pub fn decode_string(src: &mut &[u8]) -> Result<String> {
    let bytes = decode_bytes(src, MAX_WIRE_STRING_BYTES)?;
    String::from_utf8(bytes.to_vec())
        .map_err(|_| OxError::Protocol("invalid UTF-8 in SSH3 wire string".into()))
}

/// Asynchronously read a varint-length-prefixed UTF-8 string capped at [`MAX_WIRE_STRING_BYTES`].
pub async fn read_string_async<R: AsyncRead + Unpin>(reader: &mut R) -> Result<String> {
    let bytes = read_bytes_async(reader, MAX_WIRE_STRING_BYTES).await?;
    String::from_utf8(bytes.to_vec())
        .map_err(|_| OxError::Protocol("invalid UTF-8 in SSH3 wire string".into()))
}

/// Encode a standard SSH RFC 4251 uint32-length-prefixed byte string (bounded).
pub fn encode_ssh_u32_bytes(data: &[u8], max_len: usize, dst: &mut BytesMut) -> Result<()> {
    if data.len() > max_len {
        return Err(OxError::FrameTooLarge {
            actual: data.len(),
            max: max_len,
        });
    }
    let len = u32::try_from(data.len()).map_err(|_| OxError::FrameTooLarge {
        actual: data.len(),
        max: max_len,
    })?;
    dst.put_u32(len);
    dst.extend_from_slice(data);
    Ok(())
}

/// Decode a standard SSH RFC 4251 uint32-length-prefixed byte string (bounded).
pub fn decode_ssh_u32_bytes(src: &mut &[u8], max_len: usize) -> Result<Bytes> {
    if src.len() < 4 {
        return Err(OxError::Protocol("truncated SSH u32 string length".into()));
    }
    let raw_len = u32::from_be_bytes([src[0], src[1], src[2], src[3]]);
    let len = check_wire_len(u64::from(raw_len), max_len)?;
    *src = &src[4..];
    if src.len() < len {
        return Err(OxError::Protocol(format!(
            "truncated SSH u32 string payload: need {len}, got {}",
            src.len()
        )));
    }
    let out = Bytes::copy_from_slice(&src[..len]);
    *src = &src[len..];
    Ok(out)
}

fn decode_u32_varint(src: &mut &[u8], field: &str) -> Result<u32> {
    let v = decode_varint(src)?;
    u32::try_from(v).map_err(|_| OxError::Protocol(format!("SSH3 {field} exceeds u32::MAX: {v}")))
}

async fn read_u32_varint_async<R: AsyncRead + Unpin>(reader: &mut R, field: &str) -> Result<u32> {
    let v = read_varint_required(reader).await?;
    u32::try_from(v).map_err(|_| OxError::Protocol(format!("SSH3 {field} exceeds u32::MAX: {v}")))
}

fn decode_u16_varint(src: &mut &[u8], field: &str) -> Result<u16> {
    let v = decode_varint(src)?;
    u16::try_from(v).map_err(|_| OxError::Protocol(format!("SSH3 {field} exceeds u16::MAX: {v}")))
}

async fn read_u16_varint_async<R: AsyncRead + Unpin>(reader: &mut R, field: &str) -> Result<u16> {
    let v = read_varint_required(reader).await?;
    u16::try_from(v).map_err(|_| OxError::Protocol(format!("SSH3 {field} exceeds u16::MAX: {v}")))
}

fn decode_bool(src: &mut &[u8], field: &str) -> Result<bool> {
    if src.is_empty() {
        return Err(OxError::Protocol(format!("truncated SSH3 bool ({field})")));
    }
    let b = src[0];
    *src = &src[1..];
    match b {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(OxError::Protocol(format!(
            "invalid SSH3 bool byte {b} for {field}"
        ))),
    }
}

async fn read_bool_async<R: AsyncRead + Unpin>(reader: &mut R, field: &str) -> Result<bool> {
    let mut b = [0u8; 1];
    reader
        .read_exact(&mut b)
        .await
        .map_err(|e| OxError::Protocol(format!("truncated SSH3 bool ({field}): {e}")))?;
    match b[0] {
        0 => Ok(false),
        1 => Ok(true),
        other => Err(OxError::Protocol(format!(
            "invalid SSH3 bool byte {other} for {field}"
        ))),
    }
}

// ============================================================================
// SSH3 Channel Header (`0xaf3627e6` signal + conversation ID + channel type)
// ============================================================================

/// SSH3 channel type and channel-type-specific addressing fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ssh3ChannelType {
    /// Interactive shell / exec / subsystem session (`"session"`).
    Session,
    /// Client-to-server TCP port forwarding (`"direct-tcpip"`).
    DirectTcpIp {
        target_host: String,
        target_port: u16,
        originator_host: String,
        originator_port: u16,
    },
    /// Client-to-server UDP port forwarding over QUIC datagrams (`"direct-udp"`).
    DirectUdp {
        target_host: String,
        target_port: u16,
        originator_host: String,
        originator_port: u16,
    },
    /// Server-to-client reverse TCP port forwarding (`"forwarded-tcpip"`).
    ForwardedTcpIp {
        connected_host: String,
        connected_port: u16,
        originator_host: String,
        originator_port: u16,
    },
    /// Server-to-client reverse UDP port forwarding over QUIC datagrams (`"forwarded-udp"`).
    ForwardedUdp {
        connected_host: String,
        connected_port: u16,
        originator_host: String,
        originator_port: u16,
    },
    /// OpenSSH agent forwarding channel (`"auth-agent@openssh.com"`).
    AuthAgent,
    /// Unrecognized channel type name.
    Other(String),
}

impl Ssh3ChannelType {
    /// Wire channel type string identifier.
    pub fn as_str(&self) -> &str {
        match self {
            Self::Session => CHANNEL_TYPE_SESSION,
            Self::DirectTcpIp { .. } => CHANNEL_TYPE_DIRECT_TCPIP,
            Self::DirectUdp { .. } => CHANNEL_TYPE_DIRECT_UDP,
            Self::ForwardedTcpIp { .. } => CHANNEL_TYPE_FORWARDED_TCPIP,
            Self::ForwardedUdp { .. } => CHANNEL_TYPE_FORWARDED_UDP,
            Self::AuthAgent => CHANNEL_TYPE_AUTH_AGENT,
            Self::Other(name) => name.as_str(),
        }
    }
}

/// Header written at the start of every SSH3 channel QUIC bidirectional stream.
///
/// Wire layout (`draft-michel-remote-terminal-http3`):
/// - `signal_value` (varint = `0xaf3627e6`)
/// - `conversation_control_stream_id` (varint)
/// - `channel_type` (varint-prefixed UTF-8 string)
/// - `max_packet_size` (varint)
/// - optional channel-type-specific addressing fields (`direct-tcpip`, `direct-udp`,
///   `forwarded-tcpip`, `forwarded-udp`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ssh3ChannelHeader {
    pub conversation_control_stream_id: u64,
    pub channel_type: Ssh3ChannelType,
    pub max_packet_size: u64,
}

impl Ssh3ChannelHeader {
    /// Encode the full SSH3 channel header (including leading `0xaf3627e6` signal value).
    pub fn encode(&self, dst: &mut BytesMut) -> Result<()> {
        encode_varint(SSH3_CHANNEL_SIGNAL_VALUE, dst)?;
        encode_varint(self.conversation_control_stream_id, dst)?;
        encode_string(self.channel_type.as_str(), dst)?;
        encode_varint(self.max_packet_size, dst)?;

        match &self.channel_type {
            Ssh3ChannelType::DirectTcpIp {
                target_host,
                target_port,
                originator_host,
                originator_port,
            }
            | Ssh3ChannelType::DirectUdp {
                target_host,
                target_port,
                originator_host,
                originator_port,
            } => {
                encode_string(target_host, dst)?;
                encode_varint(u64::from(*target_port), dst)?;
                encode_string(originator_host, dst)?;
                encode_varint(u64::from(*originator_port), dst)?;
            }
            Ssh3ChannelType::ForwardedTcpIp {
                connected_host,
                connected_port,
                originator_host,
                originator_port,
            }
            | Ssh3ChannelType::ForwardedUdp {
                connected_host,
                connected_port,
                originator_host,
                originator_port,
            } => {
                encode_string(connected_host, dst)?;
                encode_varint(u64::from(*connected_port), dst)?;
                encode_string(originator_host, dst)?;
                encode_varint(u64::from(*originator_port), dst)?;
            }
            Ssh3ChannelType::Session | Ssh3ChannelType::AuthAgent | Ssh3ChannelType::Other(_) => {}
        }
        Ok(())
    }

    /// Encode this channel header into an owned [`Bytes`] buffer.
    pub fn encode_to_bytes(&self) -> Result<Bytes> {
        let mut buf = BytesMut::with_capacity(64);
        self.encode(&mut buf)?;
        Ok(buf.freeze())
    }

    /// Decode a full SSH3 channel header starting with the `0xaf3627e6` signal value.
    pub fn decode(src: &mut &[u8]) -> Result<Self> {
        let signal = decode_varint(src)?;
        if signal != SSH3_CHANNEL_SIGNAL_VALUE {
            return Err(OxError::Protocol(format!(
                "invalid SSH3 channel signal value: expected 0x{SSH3_CHANNEL_SIGNAL_VALUE:x}, got 0x{signal:x}"
            )));
        }
        Self::decode_after_signal(src)
    }

    /// Decode an SSH3 channel header after the leading `0xaf3627e6` signal value was already consumed.
    pub fn decode_after_signal(src: &mut &[u8]) -> Result<Self> {
        let conversation_control_stream_id = decode_varint(src)?;
        let type_name = decode_string(src)?;
        let max_packet_size = decode_varint(src)?;

        let channel_type = match type_name.as_str() {
            CHANNEL_TYPE_SESSION => Ssh3ChannelType::Session,
            CHANNEL_TYPE_AUTH_AGENT => Ssh3ChannelType::AuthAgent,
            CHANNEL_TYPE_DIRECT_TCPIP => {
                let target_host = decode_string(src)?;
                let target_port = decode_u16_varint(src, "direct-tcpip target_port")?;
                let originator_host = decode_string(src)?;
                let originator_port = decode_u16_varint(src, "direct-tcpip originator_port")?;
                Ssh3ChannelType::DirectTcpIp {
                    target_host,
                    target_port,
                    originator_host,
                    originator_port,
                }
            }
            CHANNEL_TYPE_DIRECT_UDP => {
                let target_host = decode_string(src)?;
                let target_port = decode_u16_varint(src, "direct-udp target_port")?;
                let originator_host = decode_string(src)?;
                let originator_port = decode_u16_varint(src, "direct-udp originator_port")?;
                Ssh3ChannelType::DirectUdp {
                    target_host,
                    target_port,
                    originator_host,
                    originator_port,
                }
            }
            CHANNEL_TYPE_FORWARDED_TCPIP => {
                let connected_host = decode_string(src)?;
                let connected_port = decode_u16_varint(src, "forwarded-tcpip connected_port")?;
                let originator_host = decode_string(src)?;
                let originator_port = decode_u16_varint(src, "forwarded-tcpip originator_port")?;
                Ssh3ChannelType::ForwardedTcpIp {
                    connected_host,
                    connected_port,
                    originator_host,
                    originator_port,
                }
            }
            CHANNEL_TYPE_FORWARDED_UDP => {
                let connected_host = decode_string(src)?;
                let connected_port = decode_u16_varint(src, "forwarded-udp connected_port")?;
                let originator_host = decode_string(src)?;
                let originator_port = decode_u16_varint(src, "forwarded-udp originator_port")?;
                Ssh3ChannelType::ForwardedUdp {
                    connected_host,
                    connected_port,
                    originator_host,
                    originator_port,
                }
            }
            _ => Ssh3ChannelType::Other(type_name),
        };

        Ok(Self {
            conversation_control_stream_id,
            channel_type,
            max_packet_size,
        })
    }

    /// Asynchronously read an SSH3 channel header including the leading `0xaf3627e6` signal value.
    pub async fn read_async<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Self> {
        let signal = read_varint_required(reader).await?;
        if signal != SSH3_CHANNEL_SIGNAL_VALUE {
            return Err(OxError::Protocol(format!(
                "invalid SSH3 channel signal value: expected 0x{SSH3_CHANNEL_SIGNAL_VALUE:x}, got 0x{signal:x}"
            )));
        }
        Self::read_after_signal_async(reader).await
    }

    /// Asynchronously read an SSH3 channel header after `0xaf3627e6` has already been consumed.
    pub async fn read_after_signal_async<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Self> {
        let conversation_control_stream_id = read_varint_required(reader).await?;
        let type_name = read_string_async(reader).await?;
        let max_packet_size = read_varint_required(reader).await?;

        let channel_type = match type_name.as_str() {
            CHANNEL_TYPE_SESSION => Ssh3ChannelType::Session,
            CHANNEL_TYPE_AUTH_AGENT => Ssh3ChannelType::AuthAgent,
            CHANNEL_TYPE_DIRECT_TCPIP => {
                let target_host = read_string_async(reader).await?;
                let target_port = read_u16_varint_async(reader, "direct-tcpip target_port").await?;
                let originator_host = read_string_async(reader).await?;
                let originator_port =
                    read_u16_varint_async(reader, "direct-tcpip originator_port").await?;
                Ssh3ChannelType::DirectTcpIp {
                    target_host,
                    target_port,
                    originator_host,
                    originator_port,
                }
            }
            CHANNEL_TYPE_DIRECT_UDP => {
                let target_host = read_string_async(reader).await?;
                let target_port = read_u16_varint_async(reader, "direct-udp target_port").await?;
                let originator_host = read_string_async(reader).await?;
                let originator_port =
                    read_u16_varint_async(reader, "direct-udp originator_port").await?;
                Ssh3ChannelType::DirectUdp {
                    target_host,
                    target_port,
                    originator_host,
                    originator_port,
                }
            }
            CHANNEL_TYPE_FORWARDED_TCPIP => {
                let connected_host = read_string_async(reader).await?;
                let connected_port =
                    read_u16_varint_async(reader, "forwarded-tcpip connected_port").await?;
                let originator_host = read_string_async(reader).await?;
                let originator_port =
                    read_u16_varint_async(reader, "forwarded-tcpip originator_port").await?;
                Ssh3ChannelType::ForwardedTcpIp {
                    connected_host,
                    connected_port,
                    originator_host,
                    originator_port,
                }
            }
            CHANNEL_TYPE_FORWARDED_UDP => {
                let connected_host = read_string_async(reader).await?;
                let connected_port =
                    read_u16_varint_async(reader, "forwarded-udp connected_port").await?;
                let originator_host = read_string_async(reader).await?;
                let originator_port =
                    read_u16_varint_async(reader, "forwarded-udp originator_port").await?;
                Ssh3ChannelType::ForwardedUdp {
                    connected_host,
                    connected_port,
                    originator_host,
                    originator_port,
                }
            }
            _ => Ssh3ChannelType::Other(type_name),
        };

        Ok(Self {
            conversation_control_stream_id,
            channel_type,
            max_packet_size,
        })
    }
}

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

    fn encode_payload(&self, dst: &mut BytesMut) -> Result<()> {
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

    fn decode_payload(request_type: &str, src: &mut &[u8]) -> Result<Self> {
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

    async fn read_payload_async<R: AsyncRead + Unpin>(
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

/// Wire message exchanged on an established SSH3 channel stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ssh3ChannelMessage {
    /// `SSH3_CHANNEL_DATA = 0`: channel payload (stdout / stdin / forwarded TCP data).
    Data(Bytes),
    /// `SSH3_CHANNEL_REQUEST = 1`: typed SSH3 channel control request.
    Request {
        want_reply: bool,
        request: Ssh3ChannelRequest,
    },
    /// `SSH3_CHANNEL_EXTENDED_DATA = 3`: extended data (e.g., `data_type = 1` for stderr).
    ExtendedData { data_type: u64, data: Bytes },
}

impl Ssh3ChannelMessage {
    /// Encode this SSH3 channel message into `dst`.
    pub fn encode(&self, dst: &mut BytesMut) -> Result<()> {
        match self {
            Self::Data(data) => {
                encode_varint(SSH3_CHANNEL_DATA, dst)?;
                encode_bytes(data, MAX_FRAME_BYTES, dst)?;
            }
            Self::Request {
                want_reply,
                request,
            } => {
                encode_varint(SSH3_CHANNEL_REQUEST, dst)?;
                encode_string(request.request_type(), dst)?;
                dst.put_u8(u8::from(*want_reply));
                request.encode_payload(dst)?;
            }
            Self::ExtendedData { data_type, data } => {
                encode_varint(SSH3_CHANNEL_EXTENDED_DATA, dst)?;
                encode_varint(*data_type, dst)?;
                encode_bytes(data, MAX_FRAME_BYTES, dst)?;
            }
        }
        Ok(())
    }

    /// Encode this SSH3 channel message into an owned [`Bytes`] buffer.
    pub fn encode_to_bytes(&self) -> Result<Bytes> {
        let cap = match self {
            Self::Data(d) | Self::ExtendedData { data: d, .. } => d.len().saturating_add(16),
            Self::Request { .. } => 64,
        };
        let mut buf = BytesMut::with_capacity(cap.min(MAX_FRAME_BYTES + 16));
        self.encode(&mut buf)?;
        Ok(buf.freeze())
    }

    /// Decode a single SSH3 channel message from `src`, advancing the slice.
    pub fn decode(src: &mut &[u8]) -> Result<Self> {
        let msg_type = decode_varint(src)?;
        match msg_type {
            SSH3_CHANNEL_DATA => {
                let data = decode_bytes(src, MAX_FRAME_BYTES)?;
                Ok(Self::Data(data))
            }
            SSH3_CHANNEL_REQUEST => {
                let req_type = decode_string(src)?;
                let want_reply = decode_bool(src, "channel-request want_reply")?;
                let request = Ssh3ChannelRequest::decode_payload(&req_type, src)?;
                Ok(Self::Request {
                    want_reply,
                    request,
                })
            }
            SSH3_CHANNEL_EXTENDED_DATA => {
                let data_type = decode_varint(src)?;
                let data = decode_bytes(src, MAX_FRAME_BYTES)?;
                Ok(Self::ExtendedData { data_type, data })
            }
            other => Err(OxError::Protocol(format!(
                "unknown SSH3 channel message type: {other}"
            ))),
        }
    }

    /// Asynchronously read the next SSH3 channel message from a QUIC receive stream.
    ///
    /// Returns `Ok(None)` on clean EOF at a message boundary.
    pub async fn read_async<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Option<Self>> {
        let Some(msg_type) = read_varint_async(reader).await? else {
            return Ok(None);
        };
        let msg = match msg_type {
            SSH3_CHANNEL_DATA => {
                let data = read_bytes_async(reader, MAX_FRAME_BYTES).await?;
                Self::Data(data)
            }
            SSH3_CHANNEL_REQUEST => {
                let req_type = read_string_async(reader).await?;
                let want_reply = read_bool_async(reader, "channel-request want_reply").await?;
                let request = Ssh3ChannelRequest::read_payload_async(&req_type, reader).await?;
                Self::Request {
                    want_reply,
                    request,
                }
            }
            SSH3_CHANNEL_EXTENDED_DATA => {
                let data_type = read_varint_required(reader).await?;
                let data = read_bytes_async(reader, MAX_FRAME_BYTES).await?;
                Self::ExtendedData { data_type, data }
            }
            other => {
                return Err(OxError::Protocol(format!(
                    "unknown SSH3 channel message type: {other}"
                )));
            }
        };
        Ok(Some(msg))
    }
}

// ============================================================================
// HTTP/3 + SSH3 QUIC Datagram Framing (RFC 9297 + SSH3 channel_id tag)
// ============================================================================

/// Encode an inner SSH3 UDP datagram payload tagged with `channel_id` varint.
pub fn encode_ssh3_udp_datagram(channel_id: u64, payload: &[u8]) -> Result<Bytes> {
    if payload.len() > MAX_UDP_DATAGRAM_BYTES {
        return Err(OxError::FrameTooLarge {
            actual: payload.len(),
            max: MAX_UDP_DATAGRAM_BYTES,
        });
    }
    let mut buf = BytesMut::with_capacity(varint_len(channel_id)? + payload.len());
    encode_varint(channel_id, &mut buf)?;
    buf.extend_from_slice(payload);
    Ok(buf.freeze())
}

/// Decode an inner SSH3 UDP datagram payload into `(channel_id, payload)`.
pub fn decode_ssh3_udp_datagram(mut data: &[u8]) -> Result<(u64, Bytes)> {
    let channel_id = decode_varint(&mut data)?;
    if data.len() > MAX_UDP_DATAGRAM_BYTES {
        return Err(OxError::FrameTooLarge {
            actual: data.len(),
            max: MAX_UDP_DATAGRAM_BYTES,
        });
    }
    Ok((channel_id, Bytes::copy_from_slice(data)))
}

/// Encode a full RFC 9297 HTTP/3 QUIC datagram carrying an SSH3 UDP channel payload:
/// `[quarter_stream_id: varint][channel_id: varint][payload...]`.
pub fn encode_h3_ssh3_datagram(
    quarter_stream_id: u64,
    channel_id: u64,
    payload: &[u8],
) -> Result<Bytes> {
    if payload.len() > MAX_UDP_DATAGRAM_BYTES {
        return Err(OxError::FrameTooLarge {
            actual: payload.len(),
            max: MAX_UDP_DATAGRAM_BYTES,
        });
    }
    let cap = varint_len(quarter_stream_id)? + varint_len(channel_id)? + payload.len();
    let mut buf = BytesMut::with_capacity(cap);
    encode_varint(quarter_stream_id, &mut buf)?;
    encode_varint(channel_id, &mut buf)?;
    buf.extend_from_slice(payload);
    Ok(buf.freeze())
}

/// Decode an RFC 9297 HTTP/3 QUIC datagram carrying an SSH3 UDP channel payload into
/// `(quarter_stream_id, channel_id, payload)`.
pub fn decode_h3_ssh3_datagram(mut datagram: &[u8]) -> Result<(u64, u64, Bytes)> {
    let quarter_stream_id = decode_varint(&mut datagram)?;
    let channel_id = decode_varint(&mut datagram)?;
    if datagram.len() > MAX_UDP_DATAGRAM_BYTES {
        return Err(OxError::FrameTooLarge {
            actual: datagram.len(),
            max: MAX_UDP_DATAGRAM_BYTES,
        });
    }
    Ok((
        quarter_stream_id,
        channel_id,
        Bytes::copy_from_slice(datagram),
    ))
}

// ============================================================================
// TLS 1.3 Exporter Conversation ID & SSH3 HTTP Authentication
// ============================================================================

/// Export the 32-byte SSH3 conversation ID from a QUIC connection's TLS 1.3 session
/// using label `"EXPORTER-SSH3"` and empty context (RFC 8446 Section 7.5).
pub fn export_ssh3_conversation_id(
    conn: &quinn::Connection,
) -> Result<[u8; SSH3_CONVERSATION_ID_LEN]> {
    let mut conversation_id = [0u8; SSH3_CONVERSATION_ID_LEN];
    conn.export_keying_material(&mut conversation_id, SSH3_EXPORTER_LABEL, &[])
        .map_err(|_| {
            OxError::Crypto("failed to export EXPORTER-SSH3 TLS 1.3 keying material".into())
        })?;
    Ok(conversation_id)
}

/// Supported JWS signature algorithms for SSH3 conversation-bound public-key JWTs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ssh3JwtAlgorithm {
    EdDsa,
    Rs256,
    Es256,
    Es384,
    Es512,
}

impl Ssh3JwtAlgorithm {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EdDsa => "EdDSA",
            Self::Rs256 => "RS256",
            Self::Es256 => "ES256",
            Self::Es384 => "ES384",
            Self::Es512 => "ES512",
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        match s {
            "EdDSA" => Ok(Self::EdDsa),
            "RS256" => Ok(Self::Rs256),
            "ES256" => Ok(Self::Es256),
            "ES384" => Ok(Self::Es384),
            "ES512" => Ok(Self::Es512),
            other => Err(OxError::AuthFailed(format!(
                "unsupported or forbidden SSH3 JWT algorithm: {other:?}"
            ))),
        }
    }
}

/// JWS Protected Header for SSH3 conversation-bound JWTs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ssh3JwtHeader {
    pub alg: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub typ: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
}

/// Claims payload for an SSH3 conversation-bound JWT (`francoismichel/ssh3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ssh3JwtClaims {
    /// Issuer — SSH username (e.g. `"alice"` or `"ssh3-alice"`).
    pub iss: String,
    /// Subject — `"ssh3"` (or `"ssh3-<username>"`).
    pub sub: String,
    /// Optional audience (e.g. `"ssh3"` or target host).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aud: Option<String>,
    /// Issued-at Unix timestamp (seconds).
    pub iat: u64,
    /// Expiration Unix timestamp (seconds).
    pub exp: u64,
    /// Optional unique token identifier (nonce).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jti: Option<String>,
    /// Base64-encoded 32-byte TLS 1.3 exporter conversation ID (`EXPORTER-SSH3`).
    pub client_id: String,
}

impl Ssh3JwtClaims {
    /// OxSSH issues a literal username as issuer and `ssh3` as subject.
    /// Legacy user-bearing subjects must agree with the issuer. Return an
    /// empty name on ambiguity so neither lookup nor verification accepts it.
    pub fn effective_username(&self) -> &str {
        let user = if self.sub == "ssh3" {
            self.iss.as_str()
        } else if let Some(user) = self.sub.strip_prefix("ssh3-")
            && (self.iss == user || self.iss == "ssh3" || self.iss == self.sub)
        {
            user
        } else {
            return "";
        };
        if user.chars().any(char::is_control) { "" } else { user }
    }
}

/// Successful verification result when authenticating an SSH3 JWT against `authorized_keys`.
#[derive(Debug, Clone)]
pub struct VerifiedSsh3Jwt {
    pub username: String,
    pub public_key: PublicKey,
    pub permissions: AuthorizedPermissions,
    pub claims: Ssh3JwtClaims,
}

/// Sign a conversation-bound SSH3 JWT (`EdDSA`, `RS256`, `ES256`, `ES384`, `ES512`)
/// using `private_key`, bound to `conversation_id` (`EXPORTER-SSH3`), at the current Unix time.
pub fn sign_ssh3_jwt(
    private_key: &PrivateKey,
    username: &str,
    conversation_id: &[u8; SSH3_CONVERSATION_ID_LEN],
    ttl_secs: u64,
) -> Result<String> {
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    sign_ssh3_jwt_at(
        private_key,
        username,
        conversation_id,
        now_unix,
        ttl_secs,
        None,
    )
}

/// Sign a conversation-bound SSH3 JWT at an explicit Unix timestamp `now_unix`.
pub fn sign_ssh3_jwt_at(
    private_key: &PrivateKey,
    username: &str,
    conversation_id: &[u8; SSH3_CONVERSATION_ID_LEN],
    now_unix: u64,
    ttl_secs: u64,
    audience: Option<String>,
) -> Result<String> {
    validate_private_key(private_key)?;
    if username.is_empty() {
        return Err(OxError::AuthFailed("SSH3 username cannot be empty".into()));
    }

    let alg = jwt_algorithm_for_private_key(private_key)?;
    let header = Ssh3JwtHeader {
        alg: alg.as_str().to_owned(),
        typ: Some("JWT".to_owned()),
        kid: None,
    };

    let mut jti_bytes = [0u8; 16];
    rand::rng().fill_bytes(&mut jti_bytes);
    let claims = Ssh3JwtClaims {
        iss: username.to_owned(),
        sub: "ssh3".to_owned(),
        aud: audience,
        iat: now_unix,
        exp: now_unix.saturating_add(ttl_secs.max(1)),
        jti: Some(hex::encode(jti_bytes)),
        client_id: BASE64_STANDARD.encode(conversation_id),
    };

    let header_json = serde_json::to_vec(&header)
        .map_err(|e| OxError::Crypto(format!("failed to serialize JWT header: {e}")))?;
    let claims_json = serde_json::to_vec(&claims)
        .map_err(|e| OxError::Crypto(format!("failed to serialize JWT claims: {e}")))?;

    let header_b64 = BASE64URL_NO_PAD.encode(header_json);
    let claims_b64 = BASE64URL_NO_PAD.encode(claims_json);
    let signing_input = format!("{header_b64}.{claims_b64}");

    let signature = sign_jws_bytes(private_key, alg, signing_input.as_bytes())?;
    let sig_b64 = BASE64URL_NO_PAD.encode(signature);
    Ok(format!("{signing_input}.{sig_b64}"))
}

/// Build the JWS signing input (`base64url(header).base64url(claims)`) and expected
/// SSH signature hash algorithm for an external signer such as `ssh-agent`.
pub fn build_ssh3_jwt_signing_input_for_pubkey(
    public_key: &PublicKey,
    username: &str,
    conversation_id: &[u8; SSH3_CONVERSATION_ID_LEN],
    ttl_secs: u64,
) -> Result<(String, Ssh3JwtAlgorithm, Option<ssh_key::HashAlg>)> {
    validate_public_key(public_key)?;
    if username.is_empty() {
        return Err(OxError::AuthFailed("SSH3 username cannot be empty".into()));
    }
    let (alg, ssh_hash) = match public_key.key_data() {
        KeyData::Ed25519(_) => (Ssh3JwtAlgorithm::EdDsa, None),
        KeyData::Rsa(_) => (Ssh3JwtAlgorithm::Rs256, Some(ssh_key::HashAlg::Sha256)),
        KeyData::Ecdsa(ec) => match ec.curve() {
            ssh_key::EcdsaCurve::NistP256 => (Ssh3JwtAlgorithm::Es256, None),
            ssh_key::EcdsaCurve::NistP384 => (Ssh3JwtAlgorithm::Es384, None),
            ssh_key::EcdsaCurve::NistP521 => (Ssh3JwtAlgorithm::Es512, None),
        },
        other => {
            return Err(OxError::Crypto(format!(
                "unsupported public key type for SSH3 JWT: {}",
                other.algorithm()
            )));
        }
    };
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let header = Ssh3JwtHeader {
        alg: alg.as_str().to_owned(),
        typ: Some("JWT".to_owned()),
        kid: None,
    };
    let mut jti_bytes = [0u8; 16];
    rand::rng().fill_bytes(&mut jti_bytes);
    let claims = Ssh3JwtClaims {
        iss: username.to_owned(),
        sub: "ssh3".to_owned(),
        aud: None,
        iat: now_unix,
        exp: now_unix.saturating_add(ttl_secs.max(1)),
        jti: Some(hex::encode(jti_bytes)),
        client_id: BASE64_STANDARD.encode(conversation_id),
    };
    let header_json = serde_json::to_vec(&header)
        .map_err(|e| OxError::Crypto(format!("failed to serialize JWT header: {e}")))?;
    let claims_json = serde_json::to_vec(&claims)
        .map_err(|e| OxError::Crypto(format!("failed to serialize JWT claims: {e}")))?;
    let signing_input = format!(
        "{}.{}",
        BASE64URL_NO_PAD.encode(header_json),
        BASE64URL_NO_PAD.encode(claims_json)
    );
    Ok((signing_input, alg, ssh_hash))
}

/// Convert an OpenSSH agent `ssh_key::Signature` over `signing_input` into a complete SSH3 JWT.
pub fn finish_ssh3_jwt_with_ssh_signature(
    signing_input: &str,
    alg: Ssh3JwtAlgorithm,
    sig: &ssh_key::Signature,
) -> Result<String> {
    let raw_jws_sig = match alg {
        Ssh3JwtAlgorithm::EdDsa | Ssh3JwtAlgorithm::Rs256 => sig.as_bytes().to_vec(),
        Ssh3JwtAlgorithm::Es256 | Ssh3JwtAlgorithm::Es384 | Ssh3JwtAlgorithm::Es512 => {
            let coord_len = match alg {
                Ssh3JwtAlgorithm::Es256 => 32,
                Ssh3JwtAlgorithm::Es384 => 48,
                Ssh3JwtAlgorithm::Es512 => 66,
                _ => unreachable!(),
            };
            // SSH ECDSA signature encodes ssh_string(r) || ssh_string(s); JWS expects fixed-width r || s.
            let blob = sig.as_bytes();
            let read_mpint = |pos: &mut usize| -> Result<&[u8]> {
                if *pos + 4 > blob.len() {
                    return Err(OxError::Crypto("truncated ECDSA mpint length".into()));
                }
                let len = u32::from_be_bytes([
                    blob[*pos],
                    blob[*pos + 1],
                    blob[*pos + 2],
                    blob[*pos + 3],
                ]) as usize;
                *pos += 4;
                if *pos + len > blob.len() {
                    return Err(OxError::Crypto("truncated ECDSA mpint body".into()));
                }
                let raw = &blob[*pos..*pos + len];
                *pos += len;
                let trimmed = raw
                    .iter()
                    .position(|&b| b != 0)
                    .map(|i| &raw[i..])
                    .unwrap_or(&[]);
                Ok(trimmed)
            };
            let mut pos = 0usize;
            let r_pos = read_mpint(&mut pos)?;
            let s_pos = read_mpint(&mut pos)?;
            let mut out = vec![0u8; coord_len * 2];
            if r_pos.len() > coord_len || s_pos.len() > coord_len {
                return Err(OxError::Crypto("ECDSA signature coordinate overflow".into()));
            }
            out[coord_len - r_pos.len()..coord_len].copy_from_slice(r_pos);
            out[coord_len * 2 - s_pos.len()..].copy_from_slice(s_pos);
            out
        }
    };
    Ok(format!(
        "{signing_input}.{}",
        BASE64URL_NO_PAD.encode(raw_jws_sig)
    ))
}

/// Parse unverified claims from a JWT string (bounded by `MAX_WIRE_STRING_BYTES`).
///
/// Useful on the server side solely to determine which user's `authorized_keys` to load
/// before cryptographic signature verification. NEVER trust returned claims before verifying!
pub fn peek_ssh3_jwt_claims(token: &str) -> Result<Ssh3JwtClaims> {
    if token.len() > MAX_WIRE_STRING_BYTES {
        return Err(OxError::FrameTooLarge {
            actual: token.len(),
            max: MAX_WIRE_STRING_BYTES,
        });
    }
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return Err(OxError::AuthFailed(
            "malformed SSH3 JWT: expected 3 dot-separated segments".into(),
        ));
    }
    let claims_bytes = BASE64URL_NO_PAD
        .decode(parts[1])
        .map_err(|_| OxError::AuthFailed("invalid base64url in SSH3 JWT claims".into()))?;
    serde_json::from_slice(&claims_bytes)
        .map_err(|e| OxError::AuthFailed(format!("invalid SSH3 JWT claims JSON: {e}")))
}

/// Verify a conversation-bound SSH3 JWT against `public_key` and `expected_conversation_id`
/// at the current system time.
pub fn verify_ssh3_jwt(
    token: &str,
    public_key: &PublicKey,
    expected_conversation_id: &[u8; SSH3_CONVERSATION_ID_LEN],
    expected_username: Option<&str>,
) -> Result<Ssh3JwtClaims> {
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    verify_ssh3_jwt_at(
        token,
        public_key,
        expected_conversation_id,
        expected_username,
        now_unix,
        DEFAULT_JWT_CLOCK_SKEW_SECS,
        DEFAULT_JWT_MAX_LIFETIME_SECS,
    )
}

/// Verify a conversation-bound SSH3 JWT against `public_key` and `expected_conversation_id`
/// at an explicit Unix timestamp `now_unix`.
#[allow(clippy::too_many_arguments)]
pub fn verify_ssh3_jwt_at(
    token: &str,
    public_key: &PublicKey,
    expected_conversation_id: &[u8; SSH3_CONVERSATION_ID_LEN],
    expected_username: Option<&str>,
    now_unix: u64,
    clock_skew_secs: u64,
    max_lifetime_secs: u64,
) -> Result<Ssh3JwtClaims> {
    if token.len() > MAX_WIRE_STRING_BYTES {
        return Err(OxError::FrameTooLarge {
            actual: token.len(),
            max: MAX_WIRE_STRING_BYTES,
        });
    }
    validate_public_key(public_key)?;

    let mut parts = token.split('.');
    let Some(header_b64) = parts.next() else {
        return Err(OxError::AuthFailed("empty SSH3 JWT".into()));
    };
    let Some(claims_b64) = parts.next() else {
        return Err(OxError::AuthFailed("truncated SSH3 JWT".into()));
    };
    let Some(sig_b64) = parts.next() else {
        return Err(OxError::AuthFailed("missing signature in SSH3 JWT".into()));
    };
    if parts.next().is_some() {
        return Err(OxError::AuthFailed(
            "malformed SSH3 JWT: extra segments".into(),
        ));
    }

    let header_bytes = BASE64URL_NO_PAD
        .decode(header_b64)
        .map_err(|_| OxError::AuthFailed("invalid base64url in SSH3 JWT header".into()))?;
    let header: Ssh3JwtHeader = serde_json::from_slice(&header_bytes)
        .map_err(|e| OxError::AuthFailed(format!("invalid SSH3 JWT header JSON: {e}")))?;

    if let Some(ref typ) = header.typ
        && !typ.eq_ignore_ascii_case("JWT")
    {
        return Err(OxError::AuthFailed(format!(
            "unexpected SSH3 JWT typ: {typ:?}"
        )));
    }
    let alg = Ssh3JwtAlgorithm::parse(&header.alg)?;

    let sig_bytes = BASE64URL_NO_PAD
        .decode(sig_b64)
        .map_err(|_| OxError::AuthFailed("invalid base64url in SSH3 JWT signature".into()))?;

    let signing_input = format!("{header_b64}.{claims_b64}");
    verify_jws_bytes(public_key, alg, signing_input.as_bytes(), &sig_bytes)?;

    let claims_bytes = BASE64URL_NO_PAD
        .decode(claims_b64)
        .map_err(|_| OxError::AuthFailed("invalid base64url in SSH3 JWT claims".into()))?;
    let claims: Ssh3JwtClaims = serde_json::from_slice(&claims_bytes)
        .map_err(|e| OxError::AuthFailed(format!("invalid SSH3 JWT claims JSON: {e}")))?;

    // Verify conversation binding (EXPORTER-SSH3) in constant time.
    let decoded_client_id = decode_conversation_id_claim(&claims.client_id)?;
    if !ct_eq(&decoded_client_id, expected_conversation_id) {
        return Err(OxError::AuthFailed(
            "SSH3 JWT client_id does not match TLS exporter conversation ID".into(),
        ));
    }

    // Verify temporal validity and bounded token lifetime.
    if claims.exp <= claims.iat {
        return Err(OxError::AuthFailed(
            "SSH3 JWT exp must follow iat".into(),
        ));
    }
    if claims.exp - claims.iat > max_lifetime_secs {
        return Err(OxError::AuthFailed(format!(
            "SSH3 JWT lifetime {}s exceeds maximum {}s",
            claims.exp - claims.iat,
            max_lifetime_secs
        )));
    }
    if now_unix.saturating_sub(clock_skew_secs) >= claims.exp {
        return Err(OxError::AuthFailed("SSH3 JWT has expired".into()));
    }
    if claims.iat > now_unix.saturating_add(clock_skew_secs) {
        return Err(OxError::AuthFailed(
            "SSH3 JWT iat is too far in the future".into(),
        ));
    }

    let user = claims.effective_username();
    if user.is_empty() {
        return Err(OxError::AuthFailed("SSH3 JWT has empty username".into()));
    }
    if let Some(expected) = expected_username
        && user != expected
    {
        return Err(OxError::AuthFailed(format!(
            "SSH3 JWT username mismatch: expected {expected:?}, got {user:?}"
        )));
    }

    Ok(claims)
}

/// Maximum number of `authorized_keys` entries verified in a bounded constant-time JWT scan
/// before stopping post-match continuation (prevents CPU DoS on huge files while hiding match
/// position on normal files).
const MAX_SSH3_JWT_CT_KEY_SCAN: usize = 64;

/// Execute a dummy Ed25519 signature verification via `aws-lc-rs` so rejected/empty-key SSH3 JWT
/// paths perform matching cryptographic work.
pub(crate) fn run_dummy_ed25519_jws_verify(token: &str) {
    let dummy_pk = dummy_ed25519_public_key();
    if let Some(ed) = dummy_pk.key_data().ed25519() {
        let input = if token.is_empty() {
            b"oxssh-ssh3-dummy.payload".as_slice()
        } else {
            token.as_bytes()
        };
        let dummy_sig = [0xA5u8; 64];
        let _ = std::hint::black_box(
            UnparsedPublicKey::new(&ED25519, ed.as_ref()).verify(input, &dummy_sig),
        );
    }
}

/// Verify a conversation-bound SSH3 JWT against an [`AuthorizedKeysVerifier`], enforcing
/// key algorithm policy, revocation (`RevokedKeys` / KRL), `from=`, and `expiry-time=`.
pub fn verify_ssh3_jwt_against_authorized_keys(
    token: &str,
    expected_conversation_id: &[u8; SSH3_CONVERSATION_ID_LEN],
    peer_ip: IpAddr,
    verifier: &AuthorizedKeysVerifier,
    now_unix: u64,
    clock_skew_secs: u64,
    max_lifetime_secs: u64,
) -> Result<VerifiedSsh3Jwt> {
    let mut matched: Option<VerifiedSsh3Jwt> = None;
    let mut last_err: Option<OxError> = None;
    let mut verified_count = 0usize;

    for entry in verifier.entries() {
        if entry.options.cert_authority {
            continue;
        }
        if matched.is_some() && verified_count >= MAX_SSH3_JWT_CT_KEY_SCAN {
            break;
        }
        verified_count += 1;
        match verify_ssh3_jwt_at(
            token,
            &entry.public_key,
            expected_conversation_id,
            None,
            now_unix,
            clock_skew_secs,
            max_lifetime_secs,
        ) {
            Ok(claims) => {
                let username = claims.effective_username().to_owned();
                match verifier.authorize_at(&username, &entry.public_key, peer_ip, now_unix) {
                    Ok(permissions) => {
                        if matched.is_none() {
                            matched = Some(VerifiedSsh3Jwt {
                                username,
                                public_key: entry.public_key.clone(),
                                permissions,
                                claims,
                            });
                        }
                    }
                    Err(e) => last_err = Some(e),
                }
            }
            Err(e) => {
                // Keep trying remaining authorized keys on signature/algorithm mismatch.
                last_err = Some(e);
            }
        }
    }

    if verified_count == 0 {
        run_dummy_ed25519_jws_verify(token);
    }

    if let Some(verified) = matched {
        return Ok(verified);
    }

    Err(last_err.unwrap_or_else(|| {
        OxError::AuthFailed("no authorized key matched SSH3 JWT signature".into())
    }))
}

fn decode_conversation_id_claim(encoded: &str) -> Result<Vec<u8>> {
    BASE64_STANDARD
        .decode(encoded)
        .or_else(|_| BASE64_STANDARD_NO_PAD.decode(encoded))
        .or_else(|_| BASE64URL_NO_PAD.decode(encoded))
        .map_err(|_| OxError::AuthFailed("invalid base64 in SSH3 JWT client_id claim".into()))
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    ct_eq_sha256(a, b)
}

fn jwt_algorithm_for_private_key(private_key: &PrivateKey) -> Result<Ssh3JwtAlgorithm> {
    match private_key.key_data() {
        KeypairData::Ed25519(_) => Ok(Ssh3JwtAlgorithm::EdDsa),
        KeypairData::Rsa(_) => Ok(Ssh3JwtAlgorithm::Rs256),
        KeypairData::Ecdsa(EcdsaKeypair::NistP256 { .. }) => Ok(Ssh3JwtAlgorithm::Es256),
        KeypairData::Ecdsa(EcdsaKeypair::NistP384 { .. }) => Ok(Ssh3JwtAlgorithm::Es384),
        KeypairData::Ecdsa(EcdsaKeypair::NistP521 { .. }) => Ok(Ssh3JwtAlgorithm::Es512),
        _ => Err(OxError::Crypto(format!(
            "SSH private key algorithm {} is not supported for SSH3 JWT signing",
            private_key.algorithm()
        ))),
    }
}

fn strip_leading_zeros(bytes: &[u8]) -> &[u8] {
    let first_nz = bytes
        .iter()
        .position(|&b| b != 0)
        .unwrap_or(bytes.len().saturating_sub(1));
    &bytes[first_nz..]
}

/// Compute `dividend mod (divisor - 1)` for positive unsigned big-endian byte slices.
///
/// Used to derive RSA CRT exponents `dP = d mod (p - 1)` and `dQ = d mod (q - 1)` from
/// OpenSSH RSA private keys (which store `n, e, d, p, q, iqmp`).
fn bigint_mod_minus_one(dividend: &[u8], divisor: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let d = strip_leading_zeros(dividend);
    let p = strip_leading_zeros(divisor);
    if p.is_empty() || (p.len() == 1 && p[0] <= 1) {
        return Err(OxError::Crypto("invalid RSA prime factor".into()));
    }

    // Compute m = p - 1.
    let mut m = Zeroizing::new(p.to_vec());
    let mut borrow = 1u16;
    for byte in m.iter_mut().rev() {
        let val = u16::from(*byte);
        if val >= borrow {
            *byte = (val - borrow) as u8;
            break;
        } else {
            *byte = (val + 256 - borrow) as u8;
            borrow = 1;
        }
    }
    let m_trimmed = strip_leading_zeros(&m);
    let m_len = m_trimmed.len();

    let mut rem = Zeroizing::new(vec![0u8; m_len]);
    for &byte in d {
        for bit_idx in (0..8).rev() {
            let bit = (byte >> bit_idx) & 1;
            let mut carry = bit;
            for r in rem.iter_mut().rev() {
                let next_carry = (*r >> 7) & 1;
                *r = (*r << 1) | carry;
                carry = next_carry;
            }

            let ge = carry != 0 || rem.as_slice() >= m_trimmed;
            if ge {
                let mut sub_borrow = 0i16;
                for (r, &mb) in rem.iter_mut().rev().zip(m_trimmed.iter().rev()) {
                    let diff = i16::from(*r) - i16::from(mb) - sub_borrow;
                    if diff < 0 {
                        *r = (diff + 256) as u8;
                        sub_borrow = 1;
                    } else {
                        *r = diff as u8;
                        sub_borrow = 0;
                    }
                }
            }
        }
    }

    let trimmed = strip_leading_zeros(&rem).to_vec();
    Ok(Zeroizing::new(trimmed))
}

fn sign_jws_bytes(
    private_key: &PrivateKey,
    alg: Ssh3JwtAlgorithm,
    signing_input: &[u8],
) -> Result<Vec<u8>> {
    match (private_key.key_data(), alg) {
        (KeypairData::Ed25519(kp), Ssh3JwtAlgorithm::EdDsa) => {
            let aws_kp = AwsEd25519KeyPair::from_seed_unchecked(kp.private.as_ref())
                .map_err(|e| OxError::Crypto(format!("invalid Ed25519 key for JWT: {e}")))?;
            Ok(aws_kp.sign(signing_input).as_ref().to_vec())
        }
        (KeypairData::Ecdsa(ecdsa_kp), _) => {
            let (aws_alg, priv_bytes, pub_bytes) = match (ecdsa_kp, alg) {
                (
                    EcdsaKeypair::NistP256 { public, private },
                    Ssh3JwtAlgorithm::Es256,
                ) => (
                    &ECDSA_P256_SHA256_FIXED_SIGNING,
                    private.as_slice(),
                    public.as_bytes(),
                ),
                (
                    EcdsaKeypair::NistP384 { public, private },
                    Ssh3JwtAlgorithm::Es384,
                ) => (
                    &ECDSA_P384_SHA384_FIXED_SIGNING,
                    private.as_slice(),
                    public.as_bytes(),
                ),
                (
                    EcdsaKeypair::NistP521 { public, private },
                    Ssh3JwtAlgorithm::Es512,
                ) => (
                    &ECDSA_P521_SHA512_FIXED_SIGNING,
                    private.as_slice(),
                    public.as_bytes(),
                ),
                _ => {
                    return Err(OxError::Crypto(
                        "ECDSA curve does not match requested JWS algorithm".into(),
                    ));
                }
            };
            let aws_kp =
                AwsEcdsaKeyPair::from_private_key_and_public_key(aws_alg, priv_bytes, pub_bytes)
                    .map_err(|e| OxError::Crypto(format!("invalid ECDSA key for JWT: {e}")))?;
            let rng = SystemRandom::new();
            let sig = aws_kp
                .sign(&rng, signing_input)
                .map_err(|_| OxError::Crypto("ECDSA JWT signing failed".into()))?;
            Ok(sig.as_ref().to_vec())
        }
        (KeypairData::Rsa(rsa_kp), Ssh3JwtAlgorithm::Rs256) => {
            let n = strip_leading_zeros(rsa_kp.public().n().as_bytes());
            let e = strip_leading_zeros(rsa_kp.public().e().as_bytes());
            let d = strip_leading_zeros(rsa_kp.private().d().as_bytes());
            let p = strip_leading_zeros(rsa_kp.private().p().as_bytes());
            let q = strip_leading_zeros(rsa_kp.private().q().as_bytes());
            let q_inv = strip_leading_zeros(rsa_kp.private().iqmp().as_bytes());
            let dp = bigint_mod_minus_one(d, p)?;
            let dq = bigint_mod_minus_one(d, q)?;

            let components = AwsRsaKeyPairComponents {
                public_key: AwsRsaPublicKeyComponents { n, e },
                d,
                p,
                q,
                dP: dp.as_slice(),
                dQ: dq.as_slice(),
                qInv: q_inv,
            };
            let aws_kp = AwsRsaKeyPair::from_components(&components)
                .map_err(|err| OxError::Crypto(format!("invalid RSA key for RS256 JWT: {err}")))?;
            let mut sig = vec![0u8; aws_kp.public_modulus_len()];
            let rng = SystemRandom::new();
            aws_kp
                .sign(&RSA_PKCS1_SHA256, &rng, signing_input, &mut sig)
                .map_err(|_| OxError::Crypto("RS256 JWT signing failed".into()))?;
            Ok(sig)
        }
        _ => Err(OxError::Crypto(
            "private key type does not match JWS algorithm".into(),
        )),
    }
}

fn verify_jws_bytes(
    public_key: &PublicKey,
    alg: Ssh3JwtAlgorithm,
    signing_input: &[u8],
    sig_bytes: &[u8],
) -> Result<()> {
    let key_data = match public_key.key_data().certificate() {
        Some(cert) => cert.public_key(),
        None => public_key.key_data(),
    };

    match (key_data, alg) {
        (KeyData::Ed25519(pk), Ssh3JwtAlgorithm::EdDsa) => {
            UnparsedPublicKey::new(&ED25519, pk.as_ref())
                .verify(signing_input, sig_bytes)
                .map_err(|_| OxError::AuthFailed("EdDSA JWT signature verification failed".into()))
        }
        (KeyData::Ecdsa(ecdsa_pub), alg) => {
            let (verify_alg, pub_bytes) = match (ecdsa_pub, alg) {
                (EcdsaPublicKey::NistP256(pt), Ssh3JwtAlgorithm::Es256) => {
                    (&ECDSA_P256_SHA256_FIXED, pt.as_bytes())
                }
                (EcdsaPublicKey::NistP384(pt), Ssh3JwtAlgorithm::Es384) => {
                    (&ECDSA_P384_SHA384_FIXED, pt.as_bytes())
                }
                (EcdsaPublicKey::NistP521(pt), Ssh3JwtAlgorithm::Es512) => {
                    (&ECDSA_P521_SHA512_FIXED, pt.as_bytes())
                }
                _ => {
                    return Err(OxError::AuthFailed(
                        "ECDSA public key curve does not match JWT alg".into(),
                    ));
                }
            };
            UnparsedPublicKey::new(verify_alg, pub_bytes)
                .verify(signing_input, sig_bytes)
                .map_err(|_| OxError::AuthFailed("ECDSA JWT signature verification failed".into()))
        }
        (KeyData::Rsa(rsa_pub), Ssh3JwtAlgorithm::Rs256) => {
            let components = AwsRsaPublicKeyComponents {
                n: strip_leading_zeros(rsa_pub.n().as_bytes()),
                e: strip_leading_zeros(rsa_pub.e().as_bytes()),
            };
            components
                .verify(&RSA_PKCS1_2048_8192_SHA256, signing_input, sig_bytes)
                .map_err(|_| OxError::AuthFailed("RS256 JWT signature verification failed".into()))
        }
        _ => Err(OxError::AuthFailed(format!(
            "public key algorithm {} does not match JWT alg {}",
            public_key.algorithm(),
            alg.as_str()
        ))),
    }
}

// ============================================================================
// HTTP Authorization Header (`Bearer` JWT/OIDC & `Basic` Password)
// ============================================================================

/// Parsed HTTP `Authorization` header for SSH3 Extended CONNECT requests.
#[derive(Clone, PartialEq, Eq)]
pub enum Ssh3AuthHeader {
    /// `Authorization: Bearer <token>` (conversation-bound SSH3 JWT or OIDC Bearer JWT).
    Bearer(String),
    /// `Authorization: Basic <base64(username:password)>`.
    Basic { username: String, password: String },
}

impl fmt::Debug for Ssh3AuthHeader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bearer(_) => f.write_str("Ssh3AuthHeader::Bearer([REDACTED])"),
            Self::Basic { username, .. } => f
                .debug_struct("Ssh3AuthHeader::Basic")
                .field("username", username)
                .field("password", &"[REDACTED]")
                .finish(),
        }
    }
}

impl Ssh3AuthHeader {
    /// Encode as an HTTP `Authorization` header value.
    pub fn to_header_value(&self) -> String {
        match self {
            Self::Bearer(token) => format!("Bearer {token}"),
            Self::Basic { username, password } => {
                let raw = Zeroizing::new(format!("{username}:{password}"));
                format!("Basic {}", BASE64_STANDARD.encode(raw.as_bytes()))
            }
        }
    }

    /// Parse an HTTP `Authorization` header value (`Bearer ...` or `Basic ...`).
    pub fn parse(header_value: &str) -> Result<Self> {
        if header_value.len() > MAX_WIRE_STRING_BYTES {
            return Err(OxError::FrameTooLarge {
                actual: header_value.len(),
                max: MAX_WIRE_STRING_BYTES,
            });
        }
        let trimmed = header_value.trim();
        let Some((scheme, credential)) = trimmed.split_once(char::is_whitespace) else {
            return Err(OxError::AuthFailed(
                "malformed HTTP Authorization header".into(),
            ));
        };
        let credential = credential.trim();
        if credential.is_empty() {
            return Err(OxError::AuthFailed(
                "empty credentials in HTTP Authorization header".into(),
            ));
        }

        if scheme.eq_ignore_ascii_case("Bearer") {
            Ok(Self::Bearer(credential.to_owned()))
        } else if scheme.eq_ignore_ascii_case("Basic") {
            let decoded = Zeroizing::new(
                BASE64_STANDARD
                    .decode(credential)
                    .map_err(|_| OxError::AuthFailed("invalid base64 in Basic auth header".into()))?,
            );
            let text = std::str::from_utf8(&decoded)
                .map_err(|_| OxError::AuthFailed("non-UTF8 Basic auth credentials".into()))?;
            let Some((username, password)) = text.split_once(':') else {
                return Err(OxError::AuthFailed(
                    "malformed Basic auth credentials (missing ':')".into(),
                ));
            };
            if username.is_empty() {
                return Err(OxError::AuthFailed("empty username in Basic auth".into()));
            }
            Ok(Self::Basic {
                username: username.to_owned(),
                password: password.to_owned(),
            })
        } else {
            Err(OxError::AuthFailed(format!(
                "unsupported HTTP Authorization scheme: {scheme:?}"
            )))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ssh_key::Algorithm;
    use ssh_key::getrandom::SysRng;
    use ssh_key::private::{EcdsaPrivateKey, RsaKeypair};
    use ssh_key::rand_core::UnwrapErr;

    fn generate_test_p256_key() -> PrivateKey {
        use aws_lc_rs::encoding::AsBigEndian as _;
        use aws_lc_rs::signature::KeyPair as _;
        let aws_p256 = AwsEcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
        let raw_priv = aws_p256.private_key().as_be_bytes().unwrap();
        let mut priv256 = [0u8; 32];
        let slice = raw_priv.as_ref();
        priv256[32 - slice.len()..].copy_from_slice(slice);
        let pub256 = match EcdsaPublicKey::from_sec1_bytes(aws_p256.public_key().as_ref()).unwrap()
        {
            EcdsaPublicKey::NistP256(p) => p,
            _ => unreachable!(),
        };
        PrivateKey::new(
            KeypairData::Ecdsa(EcdsaKeypair::NistP256 {
                public: pub256,
                private: EcdsaPrivateKey::from(priv256),
            }),
            "p256-test",
        )
        .unwrap()
    }

    #[test]
    fn varint_roundtrip_all_widths_and_bounds() {
        let cases = [
            (0u64, 1usize),
            (63, 1),
            (64, 2),
            (16_383, 2),
            (16_384, 4),
            (0xaf36_27e6, 8),
            (1_073_741_823, 4),
            (1_073_741_824, 8),
            (MAX_QUIC_VARINT, 8),
        ];
        for (val, expected_len) in cases {
            let mut buf = BytesMut::new();
            encode_varint(val, &mut buf).unwrap();
            assert_eq!(buf.len(), expected_len);
            let mut slice = buf.as_ref();
            let decoded = decode_varint(&mut slice).unwrap();
            assert_eq!(decoded, val);
            assert!(slice.is_empty());
        }

        let mut buf = BytesMut::new();
        assert!(encode_varint(MAX_QUIC_VARINT + 1, &mut buf).is_err());
    }

    #[test]
    fn bounded_varint_dos_cap_rejects_without_oom() {
        // Claim a 2^60-byte string inside a 9-byte buffer — MUST immediately return FrameTooLarge.
        let mut malicious = BytesMut::new();
        encode_varint(1u64 << 60, &mut malicious).unwrap();
        malicious.put_u8(0x41);

        let mut slice = malicious.as_ref();
        let err = decode_bytes(&mut slice, MAX_WIRE_STRING_BYTES).unwrap_err();
        assert!(matches!(err, OxError::FrameTooLarge { .. }));

        // Also test SSH3_CHANNEL_DATA claiming MAX_FRAME_BYTES + 1.
        let mut huge_data = BytesMut::new();
        encode_varint(SSH3_CHANNEL_DATA, &mut huge_data).unwrap();
        encode_varint((MAX_FRAME_BYTES + 1) as u64, &mut huge_data).unwrap();
        let mut data_slice = huge_data.as_ref();
        let err = Ssh3ChannelMessage::decode(&mut data_slice).unwrap_err();
        assert!(matches!(err, OxError::FrameTooLarge { .. }));
    }

    #[tokio::test]
    async fn bounded_async_reader_rejects_huge_varint_immediately() {
        let mut malicious = BytesMut::new();
        encode_varint(SSH3_CHANNEL_DATA, &mut malicious).unwrap();
        encode_varint(1u64 << 50, &mut malicious).unwrap();

        let mut cursor = std::io::Cursor::new(malicious.to_vec());
        let err = Ssh3ChannelMessage::read_async(&mut cursor).await.unwrap_err();
        assert!(matches!(err, OxError::FrameTooLarge { .. }));
    }

    #[test]
    fn channel_header_roundtrip_all_types() {
        let headers = vec![
            Ssh3ChannelHeader {
                conversation_control_stream_id: 0,
                channel_type: Ssh3ChannelType::Session,
                max_packet_size: SSH3_DEFAULT_MAX_PACKET_SIZE,
            },
            Ssh3ChannelHeader {
                conversation_control_stream_id: 4,
                channel_type: Ssh3ChannelType::DirectTcpIp {
                    target_host: "10.0.0.5".into(),
                    target_port: 8080,
                    originator_host: "127.0.0.1".into(),
                    originator_port: 54321,
                },
                max_packet_size: 65536,
            },
            Ssh3ChannelHeader {
                conversation_control_stream_id: 8,
                channel_type: Ssh3ChannelType::DirectUdp {
                    target_host: "1.1.1.1".into(),
                    target_port: 53,
                    originator_host: "127.0.0.1".into(),
                    originator_port: 40000,
                },
                max_packet_size: 1400,
            },
            Ssh3ChannelHeader {
                conversation_control_stream_id: 12,
                channel_type: Ssh3ChannelType::ForwardedTcpIp {
                    connected_host: "0.0.0.0".into(),
                    connected_port: 9000,
                    originator_host: "192.0.2.1".into(),
                    originator_port: 50000,
                },
                max_packet_size: 32768,
            },
            Ssh3ChannelHeader {
                conversation_control_stream_id: 16,
                channel_type: Ssh3ChannelType::ForwardedUdp {
                    connected_host: "::".into(),
                    connected_port: 51820,
                    originator_host: "2001:db8::1".into(),
                    originator_port: 51821,
                },
                max_packet_size: 1280,
            },
            Ssh3ChannelHeader {
                conversation_control_stream_id: 20,
                channel_type: Ssh3ChannelType::AuthAgent,
                max_packet_size: 16384,
            },
        ];

        for header in headers {
            let encoded = header.encode_to_bytes().unwrap();
            let mut slice = encoded.as_ref();
            let decoded = Ssh3ChannelHeader::decode(&mut slice).unwrap();
            assert_eq!(decoded, header);
            assert!(slice.is_empty());
        }
    }

    #[test]
    fn channel_messages_roundtrip_all_variants() {
        let messages = vec![
            Ssh3ChannelMessage::Data(Bytes::from_static(b"hello stdout")),
            Ssh3ChannelMessage::ExtendedData {
                data_type: SSH3_EXTENDED_DATA_STDERR,
                data: Bytes::from_static(b"err line\n"),
            },
            Ssh3ChannelMessage::Request {
                want_reply: true,
                request: Ssh3ChannelRequest::PtyReq {
                    term: "xterm-256color".into(),
                    cols: 120,
                    rows: 40,
                    pixel_width: 960,
                    pixel_height: 640,
                    modes: Bytes::from_static(&[0x00]),
                },
            },
            Ssh3ChannelMessage::Request {
                want_reply: true,
                request: Ssh3ChannelRequest::Shell,
            },
            Ssh3ChannelMessage::Request {
                want_reply: true,
                request: Ssh3ChannelRequest::Exec {
                    command: "uname -a".into(),
                },
            },
            Ssh3ChannelMessage::Request {
                want_reply: true,
                request: Ssh3ChannelRequest::Subsystem {
                    name: "sftp".into(),
                },
            },
            Ssh3ChannelMessage::Request {
                want_reply: false,
                request: Ssh3ChannelRequest::Env {
                    name: "LANG".into(),
                    value: "en_US.UTF-8".into(),
                },
            },
            Ssh3ChannelMessage::Request {
                want_reply: false,
                request: Ssh3ChannelRequest::WindowChange {
                    cols: 160,
                    rows: 50,
                    pixel_width: 1280,
                    pixel_height: 800,
                },
            },
            Ssh3ChannelMessage::Request {
                want_reply: false,
                request: Ssh3ChannelRequest::Signal {
                    signal_name: "INT".into(),
                },
            },
            Ssh3ChannelMessage::Request {
                want_reply: false,
                request: Ssh3ChannelRequest::ExitStatus { exit_status: 42 },
            },
            Ssh3ChannelMessage::Request {
                want_reply: false,
                request: Ssh3ChannelRequest::ExitSignal {
                    signal_name: "TERM".into(),
                    core_dumped: false,
                    error_message: "terminated".into(),
                    language_tag: "en".into(),
                },
            },
            Ssh3ChannelMessage::Request {
                want_reply: true,
                request: Ssh3ChannelRequest::AuthAgentReq,
            },
        ];

        let mut combined = BytesMut::new();
        for msg in &messages {
            msg.encode(&mut combined).unwrap();
        }
        let mut slice = combined.as_ref();
        for expected in &messages {
            let decoded = Ssh3ChannelMessage::decode(&mut slice).unwrap();
            assert_eq!(&decoded, expected);
        }
        assert!(slice.is_empty());
    }

    #[test]
    fn h3_ssh3_datagram_roundtrip() {
        let raw = encode_h3_ssh3_datagram(3, 44, b"udp-packet").unwrap();
        let (qsid, cid, payload) = decode_h3_ssh3_datagram(&raw).unwrap();
        assert_eq!(qsid, 3);
        assert_eq!(cid, 44);
        assert_eq!(payload.as_ref(), b"udp-packet");
    }

    #[test]
    fn jwt_conversation_bound_ed25519_ecdsa_rsa_roundtrip_and_replay_rejection() {
        let mut rng = UnwrapErr(SysRng);
        let conv_id = [0x5a; SSH3_CONVERSATION_ID_LEN];
        let wrong_conv_id = [0xa5; SSH3_CONVERSATION_ID_LEN];
        let now = 1_700_000_000u64;

        let rsa_kp = RsaKeypair::random(&mut rng, 2048).unwrap();
        let rsa_priv = PrivateKey::new(KeypairData::Rsa(rsa_kp), "rsa-test").unwrap();

        let keys = vec![
            PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap(),
            generate_test_p256_key(),
            rsa_priv,
        ];

        for privkey in &keys {
            let token = sign_ssh3_jwt_at(privkey, "alice", &conv_id, now, 60, None).unwrap();

            // Valid verification succeeds.
            let claims = verify_ssh3_jwt_at(
                &token,
                privkey.public_key(),
                &conv_id,
                Some("alice"),
                now + 10,
                30,
                300,
            )
            .unwrap();
            assert_eq!(claims.effective_username(), "alice");
            let mut identity = claims.clone();
            identity.iss = "ssh3-alice".into();
            assert_eq!(identity.effective_username(), "ssh3-alice");
            identity.sub = "ssh3-bob".into();
            assert_eq!(identity.effective_username(), "");
            identity.iss = "bob".into();
            assert_eq!(identity.effective_username(), "bob");

            // Wrong TLS exporter conversation ID MUST fail (anti-replay across connections).
            assert!(
                verify_ssh3_jwt_at(
                    &token,
                    privkey.public_key(),
                    &wrong_conv_id,
                    Some("alice"),
                    now + 10,
                    30,
                    300,
                )
                .is_err()
            );

            // Expired token MUST fail.
            assert!(
                verify_ssh3_jwt_at(
                    &token,
                    privkey.public_key(),
                    &conv_id,
                    Some("alice"),
                    now + 200,
                    30,
                    300,
                )
                .is_err()
            );

            // Wrong username MUST fail.
            assert!(
                verify_ssh3_jwt_at(
                    &token,
                    privkey.public_key(),
                    &conv_id,
                    Some("bob"),
                    now + 10,
                    30,
                    300,
                )
                .is_err()
            );

            // Tampered signature MUST fail.
            let mut tampered = token.clone();
            let last = tampered.pop().unwrap();
            tampered.push(if last == 'A' { 'B' } else { 'A' });
            assert!(
                verify_ssh3_jwt_at(
                    &tampered,
                    privkey.public_key(),
                    &conv_id,
                    Some("alice"),
                    now + 10,
                    30,
                    300,
                )
                .is_err()
            );
        }
    }

    #[test]
    fn jwt_expiration_is_exclusive_with_and_without_skew() {
        let key = PrivateKey::random(&mut UnwrapErr(SysRng), Algorithm::Ed25519).unwrap();
        let id = [1; SSH3_CONVERSATION_ID_LEN];
        let token = sign_ssh3_jwt_at(&key, "alice", &id, 100, 60, None).unwrap();
        for skew in [0, 30] {
            let verify = |now| {
                verify_ssh3_jwt_at(&token, key.public_key(), &id, None, now, skew, 300)
            };
            assert!(verify(159 + skew).is_ok());
            assert!(verify(160 + skew).is_err());
        }
    }

    #[test]
    fn jwt_alg_none_rejected() {
        let mut rng = UnwrapErr(SysRng);
        let privkey = PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap();
        let conv_id = [0x11; 32];
        let now = 1_700_000_000u64;

        let header = BASE64URL_NO_PAD.encode(br#"{"alg":"none","typ":"JWT"}"#);
        let claims = BASE64URL_NO_PAD.encode(
            serde_json::to_vec(&Ssh3JwtClaims {
                iss: "alice".into(),
                sub: "ssh3".into(),
                aud: None,
                iat: now,
                exp: now + 60,
                jti: None,
                client_id: BASE64_STANDARD.encode(conv_id),
            })
            .unwrap(),
        );
        let forged = format!("{header}.{claims}.");
        assert!(
            verify_ssh3_jwt_at(&forged, privkey.public_key(), &conv_id, None, now, 30, 300)
                .is_err()
        );
    }

    #[test]
    fn auth_header_roundtrip_and_redacted_debug() {
        let basic = Ssh3AuthHeader::Basic {
            username: "alice".into(),
            password: "super-secret-password".into(),
        };
        let encoded = basic.to_header_value();
        assert!(encoded.starts_with("Basic "));
        assert_eq!(Ssh3AuthHeader::parse(&encoded).unwrap(), basic);
        let dbg = format!("{basic:?}");
        assert!(!dbg.contains("super-secret-password"));

        let bearer = Ssh3AuthHeader::Bearer("eyJ.secret.token".into());
        let encoded = bearer.to_header_value();
        assert_eq!(encoded, "Bearer eyJ.secret.token");
        assert_eq!(Ssh3AuthHeader::parse(&encoded).unwrap(), bearer);
        let dbg = format!("{bearer:?}");
        assert!(!dbg.contains("eyJ.secret.token"));
    }
}

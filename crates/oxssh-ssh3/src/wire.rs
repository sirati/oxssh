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

/// Maximum number of `authorized_keys` entries verified in a bounded constant-time JWT scan
/// before stopping post-match continuation (prevents CPU DoS on huge files while hiding match
/// position on normal files).
const MAX_SSH3_JWT_CT_KEY_SCAN: usize = 64;

#[cfg(test)]
mod tests;

mod read_varint_async;
pub use read_varint_async::*;
mod ssh3_channel_type_types;
pub use ssh3_channel_type_types::*;
mod ssh3_channel_header;
mod ssh3_channel_request;
pub use ssh3_channel_request::*;
mod ssh3_channel_message;
pub use ssh3_channel_message::*;
mod ssh3;
pub use ssh3::*;
mod verify_ssh3_jwt_at;
pub use verify_ssh3_jwt_at::*;
mod sign_jws_bytes;
use sign_jws_bytes::*;
mod ssh3_auth_header;
pub use ssh3_auth_header::*;

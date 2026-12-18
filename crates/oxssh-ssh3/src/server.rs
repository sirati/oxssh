//! Lock-free SSH3 server handler (`Ssh3ServerHandler`) for incoming `quinn::Connection`s
//! negotiating ALPN `"h3"`.
//!
//! Security properties:
//! - Secret URL path check runs BEFORE authentication and returns `404 Not Found` on any
//!   mismatch (constant-time comparison), keeping the SSH3 endpoint invisible to scanners.
//! - Conversation-bound JWTs (`EXPORTER-SSH3`) are verified against `AuthorizedKeysVerifier`
//!   (enforcing key strength, KRL/`RevokedKeys`, `from=`, `expiry-time=`, `permitopen=`).
//! - Unauthenticated SSH3 channel streams (`0xaf3627e6`) are immediately reset.
//! - Per-connection channel count is strictly capped (`max_channels_per_conn`).
//! - Zero locks anywhere (`HashMap` state lives strictly inside single-owner Tokio tasks).

use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::{HeaderName, HeaderValue, StatusCode};
use oxssh_core::{DEFAULT_MAX_CHANNELS_PER_CONN, OxError, Result};
use oxssh_crypto::{AuthorizedKeysVerifier, AuthorizedPermissions, ct_eq_sha256};
use rand::RngCore;
use ssh_key::PublicKey;
use tokio::sync::{mpsc, watch};

use crate::channel::{ChannelLease, DatagramRouterHandle, Ssh3TcpStream, Ssh3UdpChannel};
use crate::h3_connect::{
    DEFAULT_MAX_FIELD_SECTION_SIZE, ExtendedConnectRequest, ExtendedConnectResponse,
    H3_FRAME_HEADERS, H3_NO_ERROR, H3_REQUEST_REJECTED, LocalH3Settings, is_grease_id,
    read_h3_headers_frame_after_type, skip_h3_frame_payload, start_h3_control,
    write_h3_headers_frame,
};
use crate::wire::{
    DEFAULT_JWT_CLOCK_SKEW_SECS, DEFAULT_JWT_MAX_LIFETIME_SECS, SSH3_CHANNEL_SIGNAL_VALUE,
    SSH3_CONVERSATION_ID_LEN, SSH3_DEFAULT_MAX_PACKET_SIZE, SSH3_EXTENDED_DATA_STDERR,
    SSH3_PROTOCOL, Ssh3AuthHeader, Ssh3ChannelHeader, Ssh3ChannelMessage, Ssh3ChannelRequest,
    Ssh3ChannelType, export_ssh3_conversation_id, peek_ssh3_jwt_claims, read_varint_async,
    run_dummy_ed25519_jws_verify, verify_ssh3_jwt_against_authorized_keys,
};

/// Default timeout for reading HTTP/3 request headers or an SSH3 channel header.
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// Default minimum latency floor enforced before returning `401 Unauthorized` on SSH3 auth failure.
pub const DEFAULT_SSH3_AUTH_FAILURE_FLOOR: Duration = Duration::from_millis(200);

/// Default pre-authentication grace deadline before closing an unauthenticated SSH3 connection.
pub const DEFAULT_SSH3_LOGIN_GRACE_TIME: Duration = Duration::from_secs(120);

/// Pluggable password verifier callback `(username, password, peer_ip) -> bool` (disabled by default).
pub type PasswordVerifier = Arc<dyn Fn(&str, &str, IpAddr) -> bool + Send + Sync>;

/// Pluggable OIDC / external Bearer token verifier `(token, conversation_id) -> Result<username>`.
pub type OidcTokenVerifier =
    Arc<dyn Fn(&str, &[u8; SSH3_CONVERSATION_ID_LEN]) -> Result<String> + Send + Sync>;

/// Per-user `AuthorizedKeysVerifier` lookup callback `(username, peer_ip)` for multi-user SSH3 servers.
pub type AuthorizedKeysLookup =
    Arc<dyn Fn(&str, IpAddr) -> Option<AuthorizedKeysVerifier> + Send + Sync>;

/// Final authorization hook. Runs on the blocking pool after proof verification.
pub type LoginVerifier = Arc<dyn Fn(&str, IpAddr, &Ssh3AuthMethod) -> bool + Send + Sync>;

/// Server configuration for [`Ssh3ServerHandler`].
#[derive(Clone)]
pub struct Ssh3ServerConfig {
    /// Secret URL path required in Extended CONNECT `:path` (e.g. `"/ssh3"` or `"/secret-xyz"`).
    /// Requests to any other path immediately receive `404 Not Found`.
    pub url_path: String,
    /// Optional single-store OpenSSH `authorized_keys` verifier for conversation-bound JWT auth.
    pub authorized_keys: Option<AuthorizedKeysVerifier>,
    /// Authoritative per-user lookup. A denial never falls back to the shared key store.
    pub authorized_keys_for_user: Option<AuthorizedKeysLookup>,
    /// Optional HTTP Basic password verifier (disabled by default).
    pub password_verifier: Option<PasswordVerifier>,
    /// Required account checks for all HTTP authentication methods.
    pub login_verifier: Option<LoginVerifier>,
    /// Optional OIDC / external Bearer token verifier (disabled by default).
    pub oidc_verifier: Option<OidcTokenVerifier>,
    /// Allowed JWT clock skew in seconds (default: 30s).
    pub jwt_clock_skew_secs: u64,
    /// Maximum accepted JWT lifetime `exp - iat` in seconds (default: 300s).
    pub jwt_max_lifetime_secs: u64,
    /// Maximum concurrently tracked open channels per connection.
    pub max_channels_per_conn: usize,
    /// Maximum accepted HTTP/3 header section size in bytes.
    pub max_field_section_size: usize,
    /// Minimum response pacing floor enforced before returning `401 Unauthorized` on auth failure
    /// (default: 200ms + 0..=20ms jitter).
    pub auth_failure_floor: Duration,
    /// Maximum time allowed before the first authenticated SSH3 conversation is established
    /// (default: 120s).
    pub login_grace_time: Duration,
}

/// Authentication method that succeeded for an SSH3 conversation.
#[derive(Debug, Clone)]
pub enum Ssh3AuthMethod {
    PublicKeyJwt { public_key: PublicKey },
    BasicPassword,
    OidcBearer,
}

/// Metadata & server-side channel opener for an authenticated SSH3 conversation.
#[derive(Clone)]
pub struct AuthenticatedConversation {
    pub conversation_control_stream_id: u64,
    pub quarter_stream_id: u64,
    pub conversation_id: [u8; SSH3_CONVERSATION_ID_LEN],
    pub username: String,
    pub peer_addr: SocketAddr,
    pub auth_method: Ssh3AuthMethod,
    pub permissions: Option<AuthorizedPermissions>,
    conn: quinn::Connection,
    datagram_router: DatagramRouterHandle,
}

/// Events emitted by [`Ssh3ServerHandler`] over a lock-free `mpsc::Sender<Ssh3ServerEvent>`.
pub enum Ssh3ServerEvent {
    /// An HTTP/3 Extended CONNECT request passed secret-path and auth verification.
    ConversationEstablished(AuthenticatedConversation),
    /// An authenticated conversation's Extended CONNECT control stream closed.
    ConversationClosed {
        conversation_id: [u8; SSH3_CONVERSATION_ID_LEN],
        conversation_control_stream_id: u64,
        username: String,
    },
    /// Client opened a `"session"` channel (shell / exec / pty / subsystem).
    SessionOpened {
        conversation: AuthenticatedConversation,
        session: Ssh3ServerSession,
    },
    /// Client opened a `"direct-tcpip"` TCP port-forwarding channel.
    DirectTcpOpened {
        conversation: AuthenticatedConversation,
        target_host: String,
        target_port: u16,
        originator_host: String,
        originator_port: u16,
        stream: Ssh3TcpStream,
    },
    /// Client opened a `"direct-udp"` UDP port-forwarding channel over QUIC datagrams.
    DirectUdpOpened {
        conversation: AuthenticatedConversation,
        target_host: String,
        target_port: u16,
        originator_host: String,
        originator_port: u16,
        channel: Ssh3UdpChannel,
    },
    /// Client opened an `"auth-agent@openssh.com"` channel.
    AuthAgentOpened {
        conversation: AuthenticatedConversation,
        stream: Ssh3TcpStream,
    },
}

/// Write half of an [`Ssh3ServerSession`].
pub struct Ssh3ServerSessionWriter {
    channel_id: u64,
    send: quinn::SendStream,
    _lease: Option<Arc<ChannelLease>>,
}

/// Read half of an [`Ssh3ServerSession`].
pub struct Ssh3ServerSessionReader {
    channel_id: u64,
    recv: quinn::RecvStream,
    _lease: Option<Arc<ChannelLease>>,
}

/// Server-side SSH3 `"session"` channel handle.
pub struct Ssh3ServerSession {
    writer: Ssh3ServerSessionWriter,
    reader: Ssh3ServerSessionReader,
}

/// Lock-free SSH3 HTTP/3 server connection handler.
#[derive(Clone, Debug)]
pub struct Ssh3ServerHandler {
    config: Ssh3ServerConfig,
}

mod authenticated_conversation;
mod ssh3_server_config;
mod ssh3_server_session_writer;

impl Ssh3ServerSessionReader {
    pub fn channel_id(&self) -> u64 {
        self.channel_id
    }

    /// Read the next [`Ssh3ChannelMessage`] from the client (`Data`, `Request`, `ExtendedData`),
    /// or `Ok(None)` when the client closes stdin (QUIC FIN).
    pub async fn recv_message(&mut self) -> Result<Option<Ssh3ChannelMessage>> {
        Ssh3ChannelMessage::read_async(&mut self.recv).await
    }
}

mod ssh3_server_session;

impl Ssh3ServerHandler {
    pub fn new(config: Ssh3ServerConfig) -> Self {
        Self { config }
    }

    pub fn config(&self) -> &Ssh3ServerConfig {
        &self.config
    }
}

mod ssh3_server_handler_authenticate_request;
mod ssh3_server_handler_connection;
use ssh3_server_handler_authenticate_request::*;

//! Lock-free SSH3 client (`Ssh3Client`) over HTTP/3 Extended CONNECT + QUIC streams & datagrams.
//!
//! Can either dial a new Quinn connection or attach directly to a `quinn::Connection`
//! handed off by OxSSH's handshake racer when a peer negotiates ALPN `"h3"`.

use std::fmt;
use std::net::SocketAddr;
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use oxssh_core::{OxError, Result, WindowSize};
use ssh_key::PrivateKey;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot, watch};

use crate::channel::{DatagramRouterHandle, Ssh3TcpStream, Ssh3UdpChannel};
use crate::h3_connect::{
    DEFAULT_MAX_FIELD_SECTION_SIZE, ExtendedConnectRequest, ExtendedConnectResponse, H3_NO_ERROR,
    H3ControlHandle, LocalH3Settings, read_h3_headers_frame, start_h3_control,
    write_h3_headers_frame,
};
use crate::wire::{
    DEFAULT_JWT_TTL_SECS, SSH3_CHANNEL_SIGNAL_VALUE, SSH3_CONVERSATION_ID_LEN,
    SSH3_DEFAULT_MAX_PACKET_SIZE, SSH3_EXTENDED_DATA_STDERR, SSH3_PROTOCOL, SSH3_USER_AGENT,
    Ssh3AuthHeader, Ssh3ChannelHeader, Ssh3ChannelMessage, Ssh3ChannelRequest, Ssh3ChannelType,
    export_ssh3_conversation_id, read_varint_async, sign_ssh3_jwt,
};

/// Default timeout waiting for HTTP/3 SETTINGS and Extended CONNECT response.
pub const DEFAULT_SSH3_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// Client authentication mechanism for an SSH3 Extended CONNECT request.
// This public API carries one credential per connection. Boxing the key would
// break existing callers constructing the PublicKey variant.
#[allow(clippy::large_enum_variant)]
#[derive(Clone)]
pub enum Ssh3ClientAuth {
    /// Conversation-bound JWT (`EdDSA`/`RS256`/`ES256`/`ES384`/`ES512`) signed using
    /// an OpenSSH private key and bound to the TLS 1.3 `EXPORTER-SSH3` conversation ID.
    PublicKey {
        private_key: PrivateKey,
        ttl_secs: u64,
    },
    /// HTTP Basic authentication (`Authorization: Basic base64(username:password)`).
    Password(String),
    /// External OIDC / pre-minted `Authorization: Bearer <token>`.
    BearerToken(String),
}

/// Configuration for establishing an [`Ssh3Client`] conversation.
#[derive(Clone)]
pub struct Ssh3ClientConfig {
    /// HTTP/3 `:authority` header (e.g. `"example.com:443"`).
    pub authority: String,
    /// HTTP/3 `:path` secret endpoint path (e.g. `"/ssh3"` or `"/s3cr3t"`).
    pub url_path: String,
    /// Remote SSH username.
    pub username: String,
    /// Authentication method (conversation-bound JWT, Basic password, or OIDC Bearer).
    pub auth: Ssh3ClientAuth,
    /// HTTP `User-Agent` header (defaults to `"SSH 3.0 oxssh/0.1"`).
    pub user_agent: String,
    /// Maximum packet size advertised in opened SSH3 channel headers.
    pub max_packet_size: u64,
    /// Timeout for HTTP/3 SETTINGS exchange and Extended CONNECT response.
    pub connect_timeout: Duration,
}

/// Collected output from [`Ssh3Client::exec`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub exit_status: Option<u32>,
    pub exit_signal: Option<String>,
}

/// Process exit metadata received on an [`Ssh3Session`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ssh3ExitInfo {
    Status(u32),
    Signal {
        signal_name: String,
        core_dumped: bool,
        error_message: String,
        language_tag: String,
    },
}

/// Inbound events emitted by an [`Ssh3Session`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ssh3SessionEvent {
    Stdout(Bytes),
    Stderr(Bytes),
    ExitStatus(u32),
    ExitSignal {
        signal_name: String,
        core_dumped: bool,
        error_message: String,
        language_tag: String,
    },
    Eof,
}

/// Incoming server-initiated forwarded channel (`forwarded-tcpip` or `forwarded-udp`).
pub enum Ssh3ForwardedChannel {
    Tcp {
        connected_host: String,
        connected_port: u16,
        originator_host: String,
        originator_port: u16,
        stream: Ssh3TcpStream,
    },
    Udp {
        connected_host: String,
        connected_port: u16,
        originator_host: String,
        originator_port: u16,
        channel: Ssh3UdpChannel,
    },
}

enum InboundDispatcherCmd {
    SetAgentSink {
        tx: mpsc::Sender<Ssh3TcpStream>,
        ack: oneshot::Sender<()>,
    },
    SetForwardSink {
        tx: mpsc::Sender<Ssh3ForwardedChannel>,
        ack: oneshot::Sender<()>,
    },
}

/// Active SSH3 client bound to an authenticated HTTP/3 Extended CONNECT conversation.
pub struct Ssh3Client {
    conn: quinn::Connection,
    conversation_id: [u8; SSH3_CONVERSATION_ID_LEN],
    conversation_control_stream_id: u64,
    quarter_stream_id: u64,
    max_packet_size: u64,
    datagram_router: DatagramRouterHandle,
    inbound_cmd_tx: mpsc::Sender<InboundDispatcherCmd>,
    _h3_control: H3ControlHandle,
    shutdown_tx: watch::Sender<bool>,
}

/// Handle to a running local UDP ProxyJump bridge created by [`Ssh3Client::proxy_jump_udp`].
pub struct Ssh3UdpProxy {
    local_addr: SocketAddr,
    channel_id: u64,
    stop_tx: watch::Sender<bool>,
}

// ============================================================================
// Lock-Free Interactive SSH3 Session (`Ssh3Session`)
// ============================================================================

enum SessionWriteCmd {
    Message {
        msg: Ssh3ChannelMessage,
        ack: oneshot::Sender<Result<()>>,
    },
    Eof {
        ack: oneshot::Sender<Result<()>>,
    },
}

/// Cloneable lock-free writer handle for an [`Ssh3Session`].
#[derive(Clone)]
pub struct Ssh3SessionWriter {
    channel_id: u64,
    tx: mpsc::Sender<SessionWriteCmd>,
}

/// Reader handle for receiving stdout, stderr, and exit events from an [`Ssh3Session`].
pub struct Ssh3SessionReader {
    channel_id: u64,
    event_rx: mpsc::Receiver<Ssh3SessionEvent>,
    exit_rx: watch::Receiver<Option<Ssh3ExitInfo>>,
}

/// Full-duplex interactive SSH3 session channel (`"session"`).
pub struct Ssh3Session {
    writer: Ssh3SessionWriter,
    reader: Ssh3SessionReader,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_debug_hides_secret_path_and_credentials() {
        let config = Ssh3ClientConfig::new(
            "example.org",
            "/secret-path",
            "alice",
            Ssh3ClientAuth::Password("secret-password".into()),
        );
        let debug = format!("{config:?}");
        assert!(!debug.contains("secret-path"));
        assert!(!debug.contains("secret-password"));
    }
}

impl fmt::Debug for Ssh3ClientAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PublicKey {
                private_key,
                ttl_secs,
            } => f
                .debug_struct("Ssh3ClientAuth::PublicKey")
                .field("algorithm", &private_key.algorithm())
                .field("ttl_secs", ttl_secs)
                .finish(),
            Self::Password(_) => f.write_str("Ssh3ClientAuth::Password([REDACTED])"),
            Self::BearerToken(_) => f.write_str("Ssh3ClientAuth::BearerToken([REDACTED])"),
        }
    }
}

impl Ssh3ClientAuth {
    /// Convenience constructor for public-key JWT auth with default 60s TTL.
    pub fn public_key(private_key: PrivateKey) -> Self {
        Self::PublicKey {
            private_key,
            ttl_secs: DEFAULT_JWT_TTL_SECS,
        }
    }
}

mod ssh3_client_config;
mod ssh3_client_dial;
mod ssh3_client_open_direct_udp;
mod ssh3_session_writer;
mod ssh3_udp_proxy;

impl Ssh3SessionReader {
    pub fn channel_id(&self) -> u64 {
        self.channel_id
    }

    /// Receive the next session event (`Stdout`, `Stderr`, `ExitStatus`, `ExitSignal`, `Eof`).
    pub async fn recv_event(&mut self) -> Option<Ssh3SessionEvent> {
        self.event_rx.recv().await
    }

    /// Latest exit status or exit signal reported by the remote peer, if any.
    pub fn exit_info(&self) -> Option<Ssh3ExitInfo> {
        self.exit_rx.borrow().clone()
    }
}

mod client_inbound_dispatcher;
mod ssh3_session;
use client_inbound_dispatcher::*;

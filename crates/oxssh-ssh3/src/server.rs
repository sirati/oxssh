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

/// Pluggable password verifier callback `(username, password, peer_ip) -> bool` (disabled by default).
pub type PasswordVerifier = Arc<dyn Fn(&str, &str, IpAddr) -> bool + Send + Sync>;

/// Pluggable OIDC / external Bearer token verifier `(token, conversation_id) -> Result<username>`.
pub type OidcTokenVerifier =
    Arc<dyn Fn(&str, &[u8; SSH3_CONVERSATION_ID_LEN]) -> Result<String> + Send + Sync>;

/// Per-user `AuthorizedKeysVerifier` lookup callback `(username, peer_ip)` for multi-user SSH3 servers.
pub type AuthorizedKeysLookup =
    Arc<dyn Fn(&str, IpAddr) -> Option<AuthorizedKeysVerifier> + Send + Sync>;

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
}

impl fmt::Debug for Ssh3ServerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ssh3ServerConfig")
            .field("url_path", &"[REDACTED]")
            .field("has_authorized_keys", &self.authorized_keys.is_some())
            .field(
                "has_authorized_keys_for_user",
                &self.authorized_keys_for_user.is_some(),
            )
            .field("has_password_verifier", &self.password_verifier.is_some())
            .field("has_oidc_verifier", &self.oidc_verifier.is_some())
            .field("max_channels_per_conn", &self.max_channels_per_conn)
            .finish()
    }
}

impl Ssh3ServerConfig {
    /// Create a server config bound to `url_path` using an OpenSSH `authorized_keys` verifier.
    pub fn new(url_path: impl Into<String>, authorized_keys: AuthorizedKeysVerifier) -> Self {
        Self {
            url_path: url_path.into(),
            authorized_keys: Some(authorized_keys),
            authorized_keys_for_user: None,
            password_verifier: None,
            oidc_verifier: None,
            jwt_clock_skew_secs: DEFAULT_JWT_CLOCK_SKEW_SECS,
            jwt_max_lifetime_secs: DEFAULT_JWT_MAX_LIFETIME_SECS,
            max_channels_per_conn: DEFAULT_MAX_CHANNELS_PER_CONN,
            max_field_section_size: DEFAULT_MAX_FIELD_SECTION_SIZE,
            auth_failure_floor: DEFAULT_SSH3_AUTH_FAILURE_FLOOR,
        }
    }

    /// Create a server config bound to `url_path` without pre-populated verifiers
    /// (attach `authorized_keys_for_user`, `password_verifier`, or `oidc_verifier`).
    pub fn with_url_path(url_path: impl Into<String>) -> Self {
        Self {
            url_path: url_path.into(),
            authorized_keys: None,
            authorized_keys_for_user: None,
            password_verifier: None,
            oidc_verifier: None,
            jwt_clock_skew_secs: DEFAULT_JWT_CLOCK_SKEW_SECS,
            jwt_max_lifetime_secs: DEFAULT_JWT_MAX_LIFETIME_SECS,
            max_channels_per_conn: DEFAULT_MAX_CHANNELS_PER_CONN,
            max_field_section_size: DEFAULT_MAX_FIELD_SECTION_SIZE,
            auth_failure_floor: DEFAULT_SSH3_AUTH_FAILURE_FLOOR,
        }
    }

    /// Override the uniform pacing floor enforced before returning `401 Unauthorized`.
    pub fn with_auth_failure_floor(mut self, floor: Duration) -> Self {
        self.auth_failure_floor = floor;
        self
    }

    fn normalized_path(&self) -> String {
        if self.url_path.is_empty() {
            "/ssh3".to_owned()
        } else if self.url_path.starts_with('/') {
            self.url_path.clone()
        } else {
            format!("/{}", self.url_path)
        }
    }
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

impl fmt::Debug for AuthenticatedConversation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthenticatedConversation")
            .field(
                "conversation_control_stream_id",
                &self.conversation_control_stream_id,
            )
            .field("username", &self.username)
            .field("peer_addr", &self.peer_addr)
            .field("auth_method", &self.auth_method)
            .finish()
    }
}

impl AuthenticatedConversation {
    /// Open a server-initiated `"auth-agent@openssh.com"` channel to the client.
    pub async fn open_auth_agent_channel(&self) -> Result<Ssh3TcpStream> {
        let (send, recv, channel_id) = self.open_channel_stream(Ssh3ChannelType::AuthAgent).await?;
        Ok(Ssh3TcpStream::new(channel_id, send, recv))
    }

    /// Open a server-initiated `"forwarded-tcpip"` reverse TCP forwarding channel to the client.
    pub async fn open_forwarded_tcp(
        &self,
        connected_host: &str,
        connected_port: u16,
        originator_host: &str,
        originator_port: u16,
    ) -> Result<Ssh3TcpStream> {
        let (send, recv, channel_id) = self
            .open_channel_stream(Ssh3ChannelType::ForwardedTcpIp {
                connected_host: connected_host.to_owned(),
                connected_port,
                originator_host: originator_host.to_owned(),
                originator_port,
            })
            .await?;
        Ok(Ssh3TcpStream::new(channel_id, send, recv))
    }

    /// Open a server-initiated `"forwarded-udp"` reverse UDP forwarding channel to the client.
    pub async fn open_forwarded_udp(
        &self,
        connected_host: &str,
        connected_port: u16,
        originator_host: &str,
        originator_port: u16,
    ) -> Result<Ssh3UdpChannel> {
        let (send, recv, channel_id) = self
            .open_channel_stream(Ssh3ChannelType::ForwardedUdp {
                connected_host: connected_host.to_owned(),
                connected_port,
                originator_host: originator_host.to_owned(),
                originator_port,
            })
            .await?;
        Ssh3UdpChannel::new(
            self.conn.clone(),
            self.quarter_stream_id,
            channel_id,
            send,
            recv,
            self.datagram_router.clone(),
        )
        .await
    }

    async fn open_channel_stream(
        &self,
        channel_type: Ssh3ChannelType,
    ) -> Result<(quinn::SendStream, quinn::RecvStream, u64)> {
        let (mut send, recv) = self
            .conn
            .open_bi()
            .await
            .map_err(|e| OxError::Transport(format!("failed to open server SSH3 channel: {e}")))?;
        let channel_id = u64::from(send.id());
        let header = Ssh3ChannelHeader {
            conversation_control_stream_id: self.conversation_control_stream_id,
            channel_type,
            max_packet_size: SSH3_DEFAULT_MAX_PACKET_SIZE,
        };
        let encoded = header.encode_to_bytes()?;
        send.write_all(&encoded)
            .await
            .map_err(|e| OxError::Transport(format!("failed to write server SSH3 header: {e}")))?;
        Ok((send, recv, channel_id))
    }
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

impl Ssh3ServerSessionWriter {
    pub fn channel_id(&self) -> u64 {
        self.channel_id
    }

    /// Write stdout bytes (`SSH3_CHANNEL_DATA`).
    pub async fn send_stdout(&mut self, data: Bytes) -> Result<()> {
        let encoded = Ssh3ChannelMessage::Data(data).encode_to_bytes()?;
        self.send
            .write_all(&encoded)
            .await
            .map_err(|e| OxError::Transport(format!("SSH3 server stdout write failed: {e}")))
    }

    /// Write stderr bytes (`SSH3_CHANNEL_EXTENDED_DATA`, `data_type = 1`).
    pub async fn send_stderr(&mut self, data: Bytes) -> Result<()> {
        let encoded = Ssh3ChannelMessage::ExtendedData {
            data_type: SSH3_EXTENDED_DATA_STDERR,
            data,
        }
        .encode_to_bytes()?;
        self.send
            .write_all(&encoded)
            .await
            .map_err(|e| OxError::Transport(format!("SSH3 server stderr write failed: {e}")))
    }

    /// Send an `"exit-status"` channel request (`SSH3_CHANNEL_REQUEST`).
    pub async fn send_exit_status(&mut self, exit_status: u32) -> Result<()> {
        let encoded = Ssh3ChannelMessage::Request {
            want_reply: false,
            request: Ssh3ChannelRequest::ExitStatus { exit_status },
        }
        .encode_to_bytes()?;
        self.send
            .write_all(&encoded)
            .await
            .map_err(|e| OxError::Transport(format!("SSH3 server exit-status write failed: {e}")))
    }

    /// Send an `"exit-signal"` channel request (`SSH3_CHANNEL_REQUEST`).
    pub async fn send_exit_signal(
        &mut self,
        signal_name: &str,
        core_dumped: bool,
        error_message: &str,
        language_tag: &str,
    ) -> Result<()> {
        let encoded = Ssh3ChannelMessage::Request {
            want_reply: false,
            request: Ssh3ChannelRequest::ExitSignal {
                signal_name: signal_name.to_owned(),
                core_dumped,
                error_message: error_message.to_owned(),
                language_tag: language_tag.to_owned(),
            },
        }
        .encode_to_bytes()?;
        self.send
            .write_all(&encoded)
            .await
            .map_err(|e| OxError::Transport(format!("SSH3 server exit-signal write failed: {e}")))
    }

    /// Close the server-to-client stream gracefully (sends QUIC FIN).
    pub fn finish(&mut self) -> Result<()> {
        self.send
            .finish()
            .map_err(|e| OxError::Transport(format!("SSH3 server session finish failed: {e}")))
    }
}

/// Read half of an [`Ssh3ServerSession`].
pub struct Ssh3ServerSessionReader {
    channel_id: u64,
    recv: quinn::RecvStream,
    _lease: Option<Arc<ChannelLease>>,
}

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

/// Server-side SSH3 `"session"` channel handle.
pub struct Ssh3ServerSession {
    writer: Ssh3ServerSessionWriter,
    reader: Ssh3ServerSessionReader,
}

impl Ssh3ServerSession {
    pub(crate) fn new(
        channel_id: u64,
        send: quinn::SendStream,
        recv: quinn::RecvStream,
        lease: Option<Arc<ChannelLease>>,
    ) -> Self {
        Self {
            writer: Ssh3ServerSessionWriter {
                channel_id,
                send,
                _lease: lease.clone(),
            },
            reader: Ssh3ServerSessionReader {
                channel_id,
                recv,
                _lease: lease,
            },
        }
    }

    pub fn channel_id(&self) -> u64 {
        self.writer.channel_id
    }

    pub async fn recv_message(&mut self) -> Result<Option<Ssh3ChannelMessage>> {
        self.reader.recv_message().await
    }

    pub async fn send_stdout(&mut self, data: Bytes) -> Result<()> {
        self.writer.send_stdout(data).await
    }

    pub async fn send_stderr(&mut self, data: Bytes) -> Result<()> {
        self.writer.send_stderr(data).await
    }

    pub async fn send_exit_status(&mut self, exit_status: u32) -> Result<()> {
        self.writer.send_exit_status(exit_status).await
    }

    pub async fn send_exit_signal(
        &mut self,
        signal_name: &str,
        core_dumped: bool,
        error_message: &str,
        language_tag: &str,
    ) -> Result<()> {
        self.writer
            .send_exit_signal(signal_name, core_dumped, error_message, language_tag)
            .await
    }

    pub fn finish(&mut self) -> Result<()> {
        self.writer.finish()
    }

    /// Split into independent lock-free writer and reader halves.
    pub fn split(self) -> (Ssh3ServerSessionWriter, Ssh3ServerSessionReader) {
        (self.writer, self.reader)
    }
}

/// Lock-free SSH3 HTTP/3 server connection handler.
#[derive(Clone, Debug)]
pub struct Ssh3ServerHandler {
    config: Ssh3ServerConfig,
}

impl Ssh3ServerHandler {
    pub fn new(config: Ssh3ServerConfig) -> Self {
        Self { config }
    }

    pub fn config(&self) -> &Ssh3ServerConfig {
        &self.config
    }

    /// Drive a single incoming `quinn::Connection` that negotiated ALPN `"h3"`, dispatching
    /// authenticated conversations and channels through `event_tx`.
    ///
    /// Runs until the QUIC connection closes or `event_tx` is dropped.
    pub async fn handle_connection(
        &self,
        conn: quinn::Connection,
        event_tx: mpsc::Sender<Ssh3ServerEvent>,
    ) -> Result<()> {
        let peer_addr = conn.remote_address();
        let conversation_id = export_ssh3_conversation_id(&conn)?;
        let expected_path = self.config.normalized_path();

        let _h3_control = start_h3_control(&conn, LocalH3Settings::default()).await?;
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let datagram_router = DatagramRouterHandle::spawn(conn.clone(), shutdown_rx);

        // Single-owner local state: NO Mutex, NO RwLock!
        let mut conversations: HashMap<u64, AuthenticatedConversation> = HashMap::new();
        let mut active_channels: usize = 0;
        let (conv_closed_tx, mut conv_closed_rx) = mpsc::channel::<u64>(32);
        let (chan_closed_tx, mut chan_closed_rx) = mpsc::unbounded_channel::<()>();

        loop {
            tokio::select! {
                biased;
                Some(()) = chan_closed_rx.recv() => {
                    active_channels = active_channels.saturating_sub(1);
                }
                Some(closed_conv_id) = conv_closed_rx.recv() => {
                    if let Some(conv) = conversations.remove(&closed_conv_id) {
                        let _ = event_tx
                            .send(Ssh3ServerEvent::ConversationClosed {
                                conversation_id,
                                conversation_control_stream_id: closed_conv_id,
                                username: conv.username,
                            })
                            .await;
                    }
                }
                bi = conn.accept_bi() => {
                    let (mut send, mut recv) = match bi {
                        Ok(pair) => pair,
                        Err(err) => {
                            tracing::debug!(peer = %peer_addr, error = %err, "SSH3 QUIC connection closed");
                            break;
                        }
                    };

                    let stream_id = u64::from(recv.id());
                    let first_varint = match read_first_non_grease_varint(&mut recv).await {
                        Ok(Some(v)) => v,
                        Ok(None) => continue,
                        Err(err) => {
                            tracing::debug!(peer = %peer_addr, error = %err, "malformed incoming h3 stream");
                            let _ = send.reset(quinn::VarInt::from_u32(H3_REQUEST_REJECTED));
                            continue;
                        }
                    };

                    if first_varint == H3_FRAME_HEADERS {
                        let req_fields = match tokio::time::timeout(
                            HEADER_READ_TIMEOUT,
                            read_h3_headers_frame_after_type(
                                &mut recv,
                                self.config.max_field_section_size,
                            ),
                        )
                        .await
                        {
                            Ok(Ok(fields)) => fields,
                            Ok(Err(err)) => {
                                tracing::debug!(peer = %peer_addr, error = %err, "bad HTTP/3 HEADERS");
                                let _ = send_simple_status(&mut send, StatusCode::BAD_REQUEST, None).await;
                                continue;
                            }
                            Err(_) => {
                                let _ = send.reset(quinn::VarInt::from_u32(H3_REQUEST_REJECTED));
                                continue;
                            }
                        };

                        let req = match ExtendedConnectRequest::from_header_fields(req_fields) {
                            Ok(r) => r,
                            Err(err) => {
                                tracing::debug!(peer = %peer_addr, error = %err, "invalid HTTP/3 request");
                                let _ = send_simple_status(&mut send, StatusCode::BAD_REQUEST, None).await;
                                continue;
                            }
                        };

                        // 1. Secret URL path check MUST run before auth (hidden endpoint returns 404).
                        if !ct_eq_bytes(req.path.as_bytes(), expected_path.as_bytes()) {
                            tracing::debug!(peer = %peer_addr, "SSH3 secret path mismatch -> 404");
                            let _ = send_simple_status(&mut send, StatusCode::NOT_FOUND, None).await;
                            continue;
                        }

                        // 2. Verify HTTP/3 Extended CONNECT `:method=CONNECT` & `:protocol=ssh3`.
                        if req.method != "CONNECT" {
                            let _ = send_simple_status(&mut send, StatusCode::METHOD_NOT_ALLOWED, None).await;
                            continue;
                        }
                        if req.protocol.as_deref() != Some(SSH3_PROTOCOL) {
                            let _ = send_simple_status(&mut send, StatusCode::BAD_REQUEST, None).await;
                            continue;
                        }

                        // 3. Authenticate request (conversation-bound JWT, Basic password, or OIDC).
                        let auth_started = tokio::time::Instant::now();
                        let auth_result = self.authenticate_request(
                            &req,
                            &conversation_id,
                            peer_addr,
                        );

                        let (username, auth_method, permissions) = match auth_result {
                            Ok(ok) => ok,
                            Err(_) => {
                                // External verifier errors can contain credentials.
                                tracing::debug!(peer = %peer_addr, "SSH3 auth rejected");
                                if !self.config.auth_failure_floor.is_zero() {
                                    let jitter_ms = rand::rng().next_u64() % 21;
                                    tokio::time::sleep_until(
                                        auth_started
                                            + self.config.auth_failure_floor
                                            + Duration::from_millis(jitter_ms),
                                    )
                                    .await;
                                }
                                let _ = send_simple_status(
                                    &mut send,
                                    StatusCode::UNAUTHORIZED,
                                    Some(("www-authenticate", "Bearer realm=\"ssh3\"")),
                                )
                                .await;
                                continue;
                            }
                        };

                        // 4. Register conversation BEFORE sending 200 OK so immediate client channels
                        //    never race with registration!
                        let conv = AuthenticatedConversation {
                            conversation_control_stream_id: stream_id,
                            quarter_stream_id: stream_id / 4,
                            conversation_id,
                            username: username.clone(),
                            peer_addr,
                            auth_method,
                            permissions,
                            conn: conn.clone(),
                            datagram_router: datagram_router.clone(),
                        };
                        conversations.insert(stream_id, conv.clone());

                        // 5. Send HTTP/3 200 OK (leaving stream open for conversation lifetime).
                        let ok_resp = ExtendedConnectResponse::new(StatusCode::OK);
                        if let Err(err) =
                            write_h3_headers_frame(&mut send, &ok_resp.to_header_fields()).await
                        {
                            conversations.remove(&stream_id);
                            tracing::debug!(peer = %peer_addr, error = %err, "failed to send 200 OK");
                            continue;
                        }

                        // Keep CONNECT stream open until peer ends it, then notify main loop.
                        let closed_tx = conv_closed_tx.clone();
                        let mut stop_rx = shutdown_tx.subscribe();
                        tokio::spawn(async move {
                            let mut send = send;
                            let mut recv = recv;
                            let mut scratch = [0u8; 256];
                            tokio::select! {
                                _ = stop_rx.changed() => {
                                    let _ = send.finish();
                                }
                                _ = async {
                                    while let Ok(Some(_)) = recv.read(&mut scratch).await {}
                                } => {
                                    let _ = send.finish();
                                }
                            }
                            let _ = closed_tx.send(stream_id).await;
                        });

                        if event_tx
                            .send(Ssh3ServerEvent::ConversationEstablished(conv))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    } else if first_varint == SSH3_CHANNEL_SIGNAL_VALUE {
                        let header = match tokio::time::timeout(
                            HEADER_READ_TIMEOUT,
                            Ssh3ChannelHeader::read_after_signal_async(&mut recv),
                        )
                        .await
                        {
                            Ok(Ok(h)) => h,
                            Ok(Err(err)) => {
                                tracing::debug!(peer = %peer_addr, error = %err, "bad SSH3 channel header");
                                let _ = send.reset(quinn::VarInt::from_u32(H3_REQUEST_REJECTED));
                                continue;
                            }
                            Err(_) => {
                                let _ = send.reset(quinn::VarInt::from_u32(H3_REQUEST_REJECTED));
                                continue;
                            }
                        };

                        let Some(conv) = conversations
                            .get(&header.conversation_control_stream_id)
                            .cloned()
                        else {
                            tracing::warn!(
                                peer = %peer_addr,
                                conv_stream_id = header.conversation_control_stream_id,
                                "rejecting SSH3 channel for unauthenticated/unknown conversation"
                            );
                            let _ = send.reset(quinn::VarInt::from_u32(H3_REQUEST_REJECTED));
                            let _ = recv.stop(quinn::VarInt::from_u32(H3_REQUEST_REJECTED));
                            continue;
                        };

                        // Drain any completed channel leases before checking concurrency cap.
                        while chan_closed_rx.try_recv().is_ok() {
                            active_channels = active_channels.saturating_sub(1);
                        }
                        if active_channels >= self.config.max_channels_per_conn {
                            tracing::warn!(
                                peer = %peer_addr,
                                max = self.config.max_channels_per_conn,
                                "SSH3 max_channels_per_conn reached"
                            );
                            let _ = send.reset(quinn::VarInt::from_u32(H3_REQUEST_REJECTED));
                            continue;
                        }

                        match header.channel_type {
                            Ssh3ChannelType::Session => {
                                active_channels += 1;
                                let lease = Some(ChannelLease::new(chan_closed_tx.clone()));
                                let session = Ssh3ServerSession::new(stream_id, send, recv, lease);
                                if event_tx
                                    .send(Ssh3ServerEvent::SessionOpened {
                                        conversation: conv,
                                        session,
                                    })
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                            }
                            Ssh3ChannelType::DirectTcpIp {
                                target_host,
                                target_port,
                                originator_host,
                                originator_port,
                            } => {
                                if let Some(ref perms) = conv.permissions
                                    && !perms.is_open_permitted(&target_host, target_port)
                                {
                                    tracing::warn!(
                                        user = %conv.username,
                                        target_host = %target_host,
                                        target_port,
                                        "direct-tcpip denied by authorized_keys permissions"
                                    );
                                    let _ = send.reset(quinn::VarInt::from_u32(H3_REQUEST_REJECTED));
                                    continue;
                                }
                                active_channels += 1;
                                let lease = Some(ChannelLease::new(chan_closed_tx.clone()));
                                let stream = Ssh3TcpStream::with_lease(stream_id, send, recv, lease);
                                if event_tx
                                    .send(Ssh3ServerEvent::DirectTcpOpened {
                                        conversation: conv,
                                        target_host,
                                        target_port,
                                        originator_host,
                                        originator_port,
                                        stream,
                                    })
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                            }
                            Ssh3ChannelType::DirectUdp {
                                target_host,
                                target_port,
                                originator_host,
                                originator_port,
                            } => {
                                if let Some(ref perms) = conv.permissions
                                    && !perms.is_open_permitted(&target_host, target_port)
                                {
                                    tracing::warn!(
                                        user = %conv.username,
                                        target_host = %target_host,
                                        target_port,
                                        "direct-udp denied by authorized_keys permissions"
                                    );
                                    let _ = send.reset(quinn::VarInt::from_u32(H3_REQUEST_REJECTED));
                                    continue;
                                }
                                active_channels += 1;
                                let lease = Some(ChannelLease::new(chan_closed_tx.clone()));
                                match Ssh3UdpChannel::with_lease(
                                    conn.clone(),
                                    conv.quarter_stream_id,
                                    stream_id,
                                    send,
                                    recv,
                                    datagram_router.clone(),
                                    lease,
                                )
                                .await
                                {
                                    Ok(channel) => {
                                        if event_tx
                                            .send(Ssh3ServerEvent::DirectUdpOpened {
                                                conversation: conv,
                                                target_host,
                                                target_port,
                                                originator_host,
                                                originator_port,
                                                channel,
                                            })
                                            .await
                                            .is_err()
                                        {
                                            break;
                                        }
                                    }
                                    Err(err) => {
                                        tracing::debug!(error = %err, "failed to set up direct-udp channel");
                                    }
                                }
                            }
                            Ssh3ChannelType::AuthAgent => {
                                active_channels += 1;
                                let lease = Some(ChannelLease::new(chan_closed_tx.clone()));
                                let stream = Ssh3TcpStream::with_lease(stream_id, send, recv, lease);
                                if event_tx
                                    .send(Ssh3ServerEvent::AuthAgentOpened {
                                        conversation: conv,
                                        stream,
                                    })
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                            }
                            other => {
                                tracing::debug!(
                                    peer = %peer_addr,
                                    channel_type = %other.as_str(),
                                    "unsupported client-initiated SSH3 channel type"
                                );
                                let _ = send.reset(quinn::VarInt::from_u32(H3_NO_ERROR));
                            }
                        }
                    } else {
                        tracing::debug!(
                            peer = %peer_addr,
                            first_varint = format_args!("0x{first_varint:x}"),
                            "unexpected first varint on HTTP/3 bidirectional stream"
                        );
                        let _ = send.reset(quinn::VarInt::from_u32(H3_REQUEST_REJECTED));
                    }
                }
            }
        }

        let _ = shutdown_tx.send(true);
        // Connection loss can win the race with a per-stream close notice.
        // Retire each remaining conversation under its original exporter ID.
        for (conversation_control_stream_id, conv) in conversations {
            if event_tx.send(Ssh3ServerEvent::ConversationClosed {
                conversation_id,
                conversation_control_stream_id,
                username: conv.username,
            }).await.is_err() {
                break;
            }
        }
        Ok(())
    }

    fn authenticate_request(
        &self,
        req: &ExtendedConnectRequest,
        conversation_id: &[u8; SSH3_CONVERSATION_ID_LEN],
        peer_addr: SocketAddr,
    ) -> Result<(String, Ssh3AuthMethod, Option<AuthorizedPermissions>)> {
        let auth_val = req
            .headers
            .get("authorization")
            .ok_or_else(|| OxError::AuthFailed("missing Authorization header".into()))?
            .to_str()
            .map_err(|_| OxError::AuthFailed("non-ASCII Authorization header".into()))?;

        let parsed = Ssh3AuthHeader::parse(auth_val)?;
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        match parsed {
            Ssh3AuthHeader::Bearer(token) => {
                // First attempt conversation-bound SSH3 public-key JWT auth.
                let mut jwt_err: Option<OxError> = None;
                let user_hint = peek_ssh3_jwt_claims(&token)
                    .ok()
                    .map(|c| c.effective_username().to_owned());

                let verifier = match &self.config.authorized_keys_for_user {
                    Some(lookup) => user_hint.as_deref()
                        .filter(|user| !user.is_empty())
                        .and_then(|user| lookup(user, peer_addr.ip())),
                    None => self.config.authorized_keys.clone(),
                };

                if let Some(ref ak_verifier) = verifier {
                    match verify_ssh3_jwt_against_authorized_keys(
                        &token,
                        conversation_id,
                        peer_addr.ip(),
                        ak_verifier,
                        now_unix,
                        self.config.jwt_clock_skew_secs,
                        self.config.jwt_max_lifetime_secs,
                    ) {
                        Ok(verified) => {
                            return Ok((
                                verified.username,
                                Ssh3AuthMethod::PublicKeyJwt {
                                    public_key: verified.public_key,
                                },
                                Some(verified.permissions),
                            ));
                        }
                        Err(e) => jwt_err = Some(e),
                    }
                } else if self.config.authorized_keys_for_user.is_some() {
                    // User lookup returned None (unknown/disallowed user): run dummy Ed25519
                    // signature verification so compute work matches a real check.
                    run_dummy_ed25519_jws_verify(&token);
                }

                // Fallback to external OIDC Bearer token verifier if configured.
                if let Some(ref oidc) = self.config.oidc_verifier {
                    let username = oidc(&token, conversation_id)?;
                    return Ok((username, Ssh3AuthMethod::OidcBearer, None));
                }

                Err(jwt_err.unwrap_or_else(|| {
                    OxError::AuthFailed("Bearer token authentication rejected".into())
                }))
            }
            Ssh3AuthHeader::Basic { username, password } => {
                let Some(ref verifier) = self.config.password_verifier else {
                    return Err(OxError::AuthFailed(
                        "HTTP Basic password authentication is disabled".into(),
                    ));
                };
                if verifier(&username, &password, peer_addr.ip()) {
                    Ok((username, Ssh3AuthMethod::BasicPassword, None))
                } else {
                    Err(OxError::AuthFailed("invalid Basic credentials".into()))
                }
            }
        }
    }
}

async fn read_first_non_grease_varint(recv: &mut quinn::RecvStream) -> Result<Option<u64>> {
    loop {
        let Some(v) = tokio::time::timeout(HEADER_READ_TIMEOUT, read_varint_async(recv))
            .await
            .map_err(|_| OxError::Timeout("timed out reading stream frame header".into()))??
        else {
            return Ok(None);
        };
        if is_grease_id(v) {
            tokio::time::timeout(HEADER_READ_TIMEOUT, skip_h3_frame_payload(recv, 64 * 1024))
                .await
                .map_err(|_| OxError::Timeout("timed out skipping GREASE frame".into()))??;
            continue;
        }
        return Ok(Some(v));
    }
}

async fn send_simple_status(
    send: &mut quinn::SendStream,
    status: StatusCode,
    extra_header: Option<(&'static str, &'static str)>,
) -> Result<()> {
    let mut resp = ExtendedConnectResponse::new(status);
    if let Some((k, v)) = extra_header {
        resp.headers
            .insert(HeaderName::from_static(k), HeaderValue::from_static(v));
    }
    write_h3_headers_frame(send, &resp.to_header_fields()).await?;
    let _ = send.finish();
    Ok(())
}

fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    ct_eq_sha256(a, b)
}

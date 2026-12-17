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
    DEFAULT_MAX_FIELD_SECTION_SIZE, ExtendedConnectRequest, ExtendedConnectResponse,
    H3_NO_ERROR, H3ControlHandle, LocalH3Settings, read_h3_headers_frame, start_h3_control,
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

impl fmt::Debug for Ssh3ClientConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ssh3ClientConfig")
            .field("authority", &self.authority)
            .field("url_path", &"[REDACTED]")
            .field("auth", &self.auth)
            .finish_non_exhaustive()
    }
}

impl Ssh3ClientConfig {
    pub fn new(
        authority: impl Into<String>,
        url_path: impl Into<String>,
        username: impl Into<String>,
        auth: Ssh3ClientAuth,
    ) -> Self {
        Self {
            authority: authority.into(),
            url_path: url_path.into(),
            username: username.into(),
            auth,
            user_agent: SSH3_USER_AGENT.to_owned(),
            max_packet_size: SSH3_DEFAULT_MAX_PACKET_SIZE,
            connect_timeout: DEFAULT_SSH3_CONNECT_TIMEOUT,
        }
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

impl Ssh3Client {
    /// Dial a new QUIC connection on `endpoint` (configured with ALPN `"h3"`) and
    /// establish an authenticated SSH3 conversation.
    pub async fn dial(
        endpoint: &quinn::Endpoint,
        addr: SocketAddr,
        server_name: &str,
        config: Ssh3ClientConfig,
    ) -> Result<Self> {
        let connecting = endpoint
            .connect(addr, server_name)
            .map_err(|e| OxError::Transport(format!("QUIC connect setup failed: {e}")))?;
        let conn = tokio::time::timeout(config.connect_timeout, connecting)
            .await
            .map_err(|_| OxError::Timeout("QUIC handshake timed out".into()))?
            .map_err(|e| OxError::Transport(format!("QUIC handshake failed: {e}")))?;
        Self::connect_on_connection(conn, config).await
    }

    /// Establish an authenticated SSH3 conversation on an already-connected `quinn::Connection`
    /// that negotiated ALPN `"h3"` (e.g. handed off from the handshake racer).
    pub async fn connect_on_connection(
        conn: quinn::Connection,
        config: Ssh3ClientConfig,
    ) -> Result<Self> {
        let mut h3_control = start_h3_control(&conn, LocalH3Settings::default()).await?;

        // RFC 9220 Section 3: wait for server's SETTINGS_ENABLE_CONNECT_PROTOCOL = 1.
        let peer_settings = tokio::time::timeout(config.connect_timeout, async {
            loop {
                if let Some(settings) = *h3_control.peer_settings_rx.borrow() {
                    return Ok(settings);
                }
                if h3_control.peer_settings_rx.changed().await.is_err() {
                    return Err(OxError::Transport(
                        "HTTP/3 control stream closed before receiving peer SETTINGS".into(),
                    ));
                }
            }
        })
        .await
        .map_err(|_| OxError::Timeout("timed out waiting for HTTP/3 peer SETTINGS".into()))??;

        if !peer_settings.enable_connect_protocol {
            return Err(OxError::Protocol(
                "HTTP/3 server does not advertise SETTINGS_ENABLE_CONNECT_PROTOCOL=1".into(),
            ));
        }

        // Derive the 32-byte TLS 1.3 exporter conversation ID (`EXPORTER-SSH3`).
        let conversation_id = export_ssh3_conversation_id(&conn)?;

        // Build Authorization header.
        let auth_header = match &config.auth {
            Ssh3ClientAuth::PublicKey {
                private_key,
                ttl_secs,
            } => {
                let jwt =
                    sign_ssh3_jwt(private_key, &config.username, &conversation_id, *ttl_secs)?;
                Ssh3AuthHeader::Bearer(jwt)
            }
            Ssh3ClientAuth::Password(password) => Ssh3AuthHeader::Basic {
                username: config.username.clone(),
                password: password.clone(),
            },
            Ssh3ClientAuth::BearerToken(token) => Ssh3AuthHeader::Bearer(token.clone()),
        };

        let mut headers = HeaderMap::new();
        let mut authorization = HeaderValue::from_str(&auth_header.to_header_value())
            .map_err(|_| OxError::Protocol("invalid characters in Authorization header".into()))?;
        authorization.set_sensitive(true);
        headers.insert(HeaderName::from_static("authorization"), authorization);
        headers.insert(
            HeaderName::from_static("user-agent"),
            HeaderValue::from_str(&config.user_agent)
                .map_err(|_| OxError::Protocol("invalid characters in User-Agent header".into()))?,
        );

        let connect_req = ExtendedConnectRequest {
            method: "CONNECT".to_owned(),
            protocol: Some(SSH3_PROTOCOL.to_owned()),
            scheme: Some("https".to_owned()),
            authority: config.authority.clone(),
            path: config.normalized_path(),
            headers,
        };

        let (mut connect_send, mut connect_recv) = conn
            .open_bi()
            .await
            .map_err(|e| OxError::Transport(format!("failed to open Extended CONNECT stream: {e}")))?;

        let conversation_control_stream_id = u64::from(connect_send.id());
        let quarter_stream_id = conversation_control_stream_id / 4;

        write_h3_headers_frame(&mut connect_send, &connect_req.to_header_fields()).await?;

        let resp_fields = tokio::time::timeout(
            config.connect_timeout,
            read_h3_headers_frame(&mut connect_recv, DEFAULT_MAX_FIELD_SECTION_SIZE),
        )
        .await
        .map_err(|_| OxError::Timeout("timed out waiting for SSH3 Extended CONNECT response".into()))??;

        let resp = ExtendedConnectResponse::from_header_fields(resp_fields)?;
        match resp.status {
            StatusCode::OK => {}
            StatusCode::NOT_FOUND => {
                let _ = connect_send.finish();
                return Err(OxError::Protocol(
                    "SSH3 endpoint returned HTTP 404 Not Found".into(),
                ));
            }
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => {
                let _ = connect_send.finish();
                return Err(OxError::AuthFailed(format!(
                    "SSH3 authentication rejected (HTTP {})",
                    resp.status.as_u16()
                )));
            }
            other => {
                let _ = connect_send.finish();
                return Err(OxError::Protocol(format!(
                    "SSH3 Extended CONNECT failed with HTTP status {}",
                    other.as_u16()
                )));
            }
        }

        let (shutdown_tx, mut shutdown_rx_ctrl) = watch::channel(false);

        // Keep the Extended CONNECT conversation stream alive until client closes or server ends it.
        tokio::spawn(async move {
            let mut send = connect_send;
            let mut recv = connect_recv;
            let mut scratch = [0u8; 256];
            tokio::select! {
                _ = shutdown_rx_ctrl.changed() => {
                    let _ = send.finish();
                }
                _ = async {
                    while let Ok(Some(_)) = recv.read(&mut scratch).await {}
                } => {}
            }
        });

        let datagram_router = DatagramRouterHandle::spawn(conn.clone(), shutdown_tx.subscribe());

        // Spawn single-owner actor accepting server-initiated SSH3 channels (agent / reverse forwards).
        let (inbound_cmd_tx, inbound_cmd_rx) = mpsc::channel::<InboundDispatcherCmd>(16);
        spawn_client_inbound_dispatcher(
            conn.clone(),
            conversation_control_stream_id,
            quarter_stream_id,
            datagram_router.clone(),
            inbound_cmd_rx,
            shutdown_tx.subscribe(),
        );

        Ok(Self {
            conn,
            conversation_id,
            conversation_control_stream_id,
            quarter_stream_id,
            max_packet_size: config.max_packet_size,
            datagram_router,
            inbound_cmd_tx,
            _h3_control: h3_control,
            shutdown_tx,
        })
    }

    /// 32-byte TLS 1.3 exporter conversation ID (`EXPORTER-SSH3`).
    pub fn conversation_id(&self) -> &[u8; SSH3_CONVERSATION_ID_LEN] {
        &self.conversation_id
    }

    /// QUIC bidirectional stream ID of the Extended CONNECT conversation stream.
    pub fn conversation_control_stream_id(&self) -> u64 {
        self.conversation_control_stream_id
    }

    /// Underlying `quinn::Connection`.
    pub fn connection(&self) -> &quinn::Connection {
        &self.conn
    }

    /// Close the SSH3 conversation and underlying QUIC connection gracefully.
    pub fn close(&self) {
        let _ = self.shutdown_tx.send(true);
        self.conn
            .close(quinn::VarInt::from_u32(H3_NO_ERROR), b"ssh3 client close");
    }

    /// Execute a single remote command over a new `"session"` channel and collect stdout,
    /// stderr, and exit status / signal.
    pub async fn exec(&self, command: &str) -> Result<CommandOutput> {
        let mut session = self.open_session().await?;
        session.request_exec(command).await?;
        session.send_eof().await?;

        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut exit_status = None;
        let mut exit_signal = None;

        while let Some(ev) = session.recv_event().await {
            match ev {
                Ssh3SessionEvent::Stdout(chunk) => stdout.extend_from_slice(&chunk),
                Ssh3SessionEvent::Stderr(chunk) => stderr.extend_from_slice(&chunk),
                Ssh3SessionEvent::ExitStatus(code) => exit_status = Some(code),
                Ssh3SessionEvent::ExitSignal { signal_name, .. } => {
                    exit_signal = Some(signal_name);
                }
                Ssh3SessionEvent::Eof => break,
            }
        }

        Ok(CommandOutput {
            stdout,
            stderr,
            exit_status,
            exit_signal,
        })
    }

    /// Open a new interactive SSH3 `"session"` channel supporting PTY, shell, exec,
    /// subsystem, env, window-change, signals, stdin/stdout/stderr, agent forwarding, and exit status.
    pub async fn open_session(&self) -> Result<Ssh3Session> {
        let (send, recv, channel_id) = self.open_channel_stream(Ssh3ChannelType::Session).await?;
        Ok(Ssh3Session::spawn(channel_id, send, recv))
    }

    /// Open a `"direct-tcpip"` forwarding channel to `(target_host, target_port)`.
    pub async fn open_direct_tcp(
        &self,
        target_host: &str,
        target_port: u16,
    ) -> Result<Ssh3TcpStream> {
        let channel_type = Ssh3ChannelType::DirectTcpIp {
            target_host: target_host.to_owned(),
            target_port,
            originator_host: "127.0.0.1".to_owned(),
            originator_port: 0,
        };
        let (send, recv, channel_id) = self.open_channel_stream(channel_type).await?;
        Ok(Ssh3TcpStream::new(channel_id, send, recv))
    }

    /// Open a `"direct-udp"` forwarding channel to `(target_host, target_port)` over
    /// QUIC datagrams tagged with `(quarter_stream_id, channel_id)`.
    pub async fn open_direct_udp(
        &self,
        target_host: &str,
        target_port: u16,
    ) -> Result<Ssh3UdpChannel> {
        let channel_type = Ssh3ChannelType::DirectUdp {
            target_host: target_host.to_owned(),
            target_port,
            originator_host: "127.0.0.1".to_owned(),
            originator_port: 0,
        };
        let (send, recv, channel_id) = self.open_channel_stream(channel_type).await?;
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

    /// Register a receiver for incoming server-opened `"auth-agent@openssh.com"` channels.
    ///
    /// Pair this with [`Ssh3Session::request_agent_forwarding`] on any session where the
    /// remote process should have access to the forwarded SSH agent.
    pub async fn request_agent_forwarding(&self) -> Result<mpsc::Receiver<Ssh3TcpStream>> {
        let (tx, rx) = mpsc::channel(32);
        let (ack_tx, ack_rx) = oneshot::channel();
        self.inbound_cmd_tx
            .send(InboundDispatcherCmd::SetAgentSink { tx, ack: ack_tx })
            .await
            .map_err(|_| OxError::ActorClosed("SSH3 client inbound dispatcher closed".into()))?;
        ack_rx
            .await
            .map_err(|_| OxError::ActorClosed("SSH3 client inbound dispatcher dropped ack".into()))?;
        Ok(rx)
    }

    /// Register a receiver for incoming server-opened `"forwarded-tcpip"` and
    /// `"forwarded-udp"` reverse forwarding channels.
    pub async fn accept_forwarded_channels(&self) -> Result<mpsc::Receiver<Ssh3ForwardedChannel>> {
        let (tx, rx) = mpsc::channel(64);
        let (ack_tx, ack_rx) = oneshot::channel();
        self.inbound_cmd_tx
            .send(InboundDispatcherCmd::SetForwardSink { tx, ack: ack_tx })
            .await
            .map_err(|_| OxError::ActorClosed("SSH3 client inbound dispatcher closed".into()))?;
        ack_rx
            .await
            .map_err(|_| OxError::ActorClosed("SSH3 client inbound dispatcher dropped ack".into()))?;
        Ok(rx)
    }

    /// Start a local loopback UDP ProxyJump bridge tunneling UDP datagrams to
    /// `(target_host, target_port)` over this SSH3 connection's QUIC datagrams (`direct-udp`).
    ///
    /// A downstream QUIC / SSH3 / OxSSH client can dial [`Ssh3UdpProxy::local_addr`] directly
    /// to hop through this bastion without TCP-over-TCP encapsulation.
    pub async fn proxy_jump_udp(
        &self,
        target_host: &str,
        target_port: u16,
    ) -> Result<Ssh3UdpProxy> {
        let udp_channel = self.open_direct_udp(target_host, target_port).await?;
        let socket = UdpSocket::bind("127.0.0.1:0").await?;
        let local_addr = socket.local_addr()?;
        let channel_id = udp_channel.channel_id();

        let (stop_tx, mut stop_rx) = watch::channel(false);
        let (udp_sender, mut udp_receiver) = udp_channel.split();

        tokio::spawn(async move {
            let mut buf = vec![0u8; 65_535];
            let mut active_peer: Option<SocketAddr> = None;

            loop {
                tokio::select! {
                    _ = stop_rx.changed() => break,
                    res = socket.recv_from(&mut buf) => {
                        match res {
                            Ok((n, peer)) => {
                                active_peer = Some(peer);
                                if let Err(err) = udp_sender.send(&buf[..n]) {
                                    tracing::debug!(error = %err, "proxy_jump_udp upstream send failed");
                                }
                            }
                            Err(_) => break,
                        }
                    }
                    maybe_dgram = udp_receiver.recv() => {
                        let Some(dgram) = maybe_dgram else { break; };
                        if let Some(peer) = active_peer {
                            let _ = socket.send_to(&dgram, peer).await;
                        }
                    }
                }
            }
            udp_receiver.close();
        });

        Ok(Ssh3UdpProxy {
            local_addr,
            channel_id,
            stop_tx,
        })
    }

    async fn open_channel_stream(
        &self,
        channel_type: Ssh3ChannelType,
    ) -> Result<(quinn::SendStream, quinn::RecvStream, u64)> {
        let (mut send, recv) = self
            .conn
            .open_bi()
            .await
            .map_err(|e| OxError::Transport(format!("failed to open SSH3 channel stream: {e}")))?;
        let channel_id = u64::from(send.id());
        let header = Ssh3ChannelHeader {
            conversation_control_stream_id: self.conversation_control_stream_id,
            channel_type,
            max_packet_size: self.max_packet_size,
        };
        let encoded = header.encode_to_bytes()?;
        send.write_all(&encoded)
            .await
            .map_err(|e| OxError::Transport(format!("failed to write SSH3 channel header: {e}")))?;
        Ok((send, recv, channel_id))
    }
}

impl Drop for Ssh3Client {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
    }
}

/// Handle to a running local UDP ProxyJump bridge created by [`Ssh3Client::proxy_jump_udp`].
pub struct Ssh3UdpProxy {
    local_addr: SocketAddr,
    channel_id: u64,
    stop_tx: watch::Sender<bool>,
}

impl Ssh3UdpProxy {
    /// Local loopback UDP socket address to dial from the second-hop QUIC/SSH3 client.
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Underlying SSH3 `direct-udp` QUIC channel ID.
    pub fn channel_id(&self) -> u64 {
        self.channel_id
    }

    /// Stop the UDP ProxyJump bridge cleanly.
    pub fn shutdown(self) {
        let _ = self.stop_tx.send(true);
    }
}

impl Drop for Ssh3UdpProxy {
    fn drop(&mut self) {
        let _ = self.stop_tx.send(true);
    }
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

impl Ssh3SessionWriter {
    pub fn channel_id(&self) -> u64 {
        self.channel_id
    }

    async fn send_message(&self, msg: Ssh3ChannelMessage) -> Result<()> {
        let (ack_tx, ack_rx) = oneshot::channel();
        self.tx
            .send(SessionWriteCmd::Message { msg, ack: ack_tx })
            .await
            .map_err(|_| OxError::ActorClosed("SSH3 session writer closed".into()))?;
        ack_rx
            .await
            .map_err(|_| OxError::ActorClosed("SSH3 session writer dropped ack".into()))?
    }

    /// Request a remote PTY (`pty-req`).
    pub async fn request_pty(&self, term: &str, size: WindowSize, modes: Bytes) -> Result<()> {
        self.send_message(Ssh3ChannelMessage::Request {
            want_reply: true,
            request: Ssh3ChannelRequest::PtyReq {
                term: term.to_owned(),
                cols: size.cols,
                rows: size.rows,
                pixel_width: size.pixel_width,
                pixel_height: size.pixel_height,
                modes,
            },
        })
        .await
    }

    /// Request an interactive login shell (`shell`).
    pub async fn request_shell(&self) -> Result<()> {
        self.send_message(Ssh3ChannelMessage::Request {
            want_reply: true,
            request: Ssh3ChannelRequest::Shell,
        })
        .await
    }

    /// Request execution of a command (`exec`).
    pub async fn request_exec(&self, command: &str) -> Result<()> {
        self.send_message(Ssh3ChannelMessage::Request {
            want_reply: true,
            request: Ssh3ChannelRequest::Exec {
                command: command.to_owned(),
            },
        })
        .await
    }

    /// Request a named subsystem (`subsystem`, e.g. `"sftp"`).
    pub async fn request_subsystem(&self, name: &str) -> Result<()> {
        self.send_message(Ssh3ChannelMessage::Request {
            want_reply: true,
            request: Ssh3ChannelRequest::Subsystem {
                name: name.to_owned(),
            },
        })
        .await
    }

    /// Set a remote environment variable (`env`).
    pub async fn set_env(&self, name: &str, value: &str) -> Result<()> {
        self.send_message(Ssh3ChannelMessage::Request {
            want_reply: false,
            request: Ssh3ChannelRequest::Env {
                name: name.to_owned(),
                value: value.to_owned(),
            },
        })
        .await
    }

    /// Notify the remote PTY of a terminal resize (`window-change`).
    pub async fn window_change(&self, size: WindowSize) -> Result<()> {
        self.send_message(Ssh3ChannelMessage::Request {
            want_reply: false,
            request: Ssh3ChannelRequest::WindowChange {
                cols: size.cols,
                rows: size.rows,
                pixel_width: size.pixel_width,
                pixel_height: size.pixel_height,
            },
        })
        .await
    }

    /// Deliver a POSIX signal to the remote process (`signal`, e.g. `"INT"`, `"TERM"`).
    pub async fn send_signal(&self, signal_name: &str) -> Result<()> {
        self.send_message(Ssh3ChannelMessage::Request {
            want_reply: false,
            request: Ssh3ChannelRequest::Signal {
                signal_name: signal_name.to_owned(),
            },
        })
        .await
    }

    /// Request SSH agent forwarding on this session (`auth-agent-req@openssh.com`).
    pub async fn request_agent_forwarding(&self) -> Result<()> {
        self.send_message(Ssh3ChannelMessage::Request {
            want_reply: true,
            request: Ssh3ChannelRequest::AuthAgentReq,
        })
        .await
    }

    /// Write bytes to remote stdin (`SSH3_CHANNEL_DATA`).
    pub async fn send_stdin(&self, data: Bytes) -> Result<()> {
        self.send_message(Ssh3ChannelMessage::Data(data)).await
    }

    /// Close remote stdin by sending QUIC stream FIN.
    pub async fn send_eof(&self) -> Result<()> {
        let (ack_tx, ack_rx) = oneshot::channel();
        self.tx
            .send(SessionWriteCmd::Eof { ack: ack_tx })
            .await
            .map_err(|_| OxError::ActorClosed("SSH3 session writer closed".into()))?;
        ack_rx
            .await
            .map_err(|_| OxError::ActorClosed("SSH3 session writer dropped ack".into()))?
    }
}

/// Reader handle for receiving stdout, stderr, and exit events from an [`Ssh3Session`].
pub struct Ssh3SessionReader {
    channel_id: u64,
    event_rx: mpsc::Receiver<Ssh3SessionEvent>,
    exit_rx: watch::Receiver<Option<Ssh3ExitInfo>>,
}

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

/// Full-duplex interactive SSH3 session channel (`"session"`).
pub struct Ssh3Session {
    writer: Ssh3SessionWriter,
    reader: Ssh3SessionReader,
}

impl Ssh3Session {
    fn spawn(channel_id: u64, mut send: quinn::SendStream, mut recv: quinn::RecvStream) -> Self {
        let (write_tx, mut write_rx) = mpsc::channel::<SessionWriteCmd>(128);
        let (event_tx, event_rx) = mpsc::channel::<Ssh3SessionEvent>(256);
        let (exit_tx, exit_rx) = watch::channel::<Option<Ssh3ExitInfo>>(None);

        // Single-owner outbound writer actor.
        tokio::spawn(async move {
            while let Some(cmd) = write_rx.recv().await {
                match cmd {
                    SessionWriteCmd::Message { msg, ack } => {
                        let res = match msg.encode_to_bytes() {
                            Ok(bytes) => send.write_all(&bytes).await.map_err(|e| {
                                OxError::Transport(format!("SSH3 session write failed: {e}"))
                            }),
                            Err(e) => Err(e),
                        };
                        let ok = res.is_ok();
                        let _ = ack.send(res);
                        if !ok {
                            break;
                        }
                    }
                    SessionWriteCmd::Eof { ack } => {
                        let res = send.finish().map_err(|e| {
                            OxError::Transport(format!("SSH3 session finish failed: {e}"))
                        });
                        let _ = ack.send(res);
                        break;
                    }
                }
            }
        });

        // Single-owner inbound reader actor.
        tokio::spawn(async move {
            loop {
                match Ssh3ChannelMessage::read_async(&mut recv).await {
                    Ok(Some(Ssh3ChannelMessage::Data(data))) => {
                        if event_tx.send(Ssh3SessionEvent::Stdout(data)).await.is_err() {
                            break;
                        }
                    }
                    Ok(Some(Ssh3ChannelMessage::ExtendedData { data_type, data })) => {
                        let ev = if data_type == SSH3_EXTENDED_DATA_STDERR {
                            Ssh3SessionEvent::Stderr(data)
                        } else {
                            Ssh3SessionEvent::Stdout(data)
                        };
                        if event_tx.send(ev).await.is_err() {
                            break;
                        }
                    }
                    Ok(Some(Ssh3ChannelMessage::Request { request, .. })) => match request {
                        Ssh3ChannelRequest::ExitStatus { exit_status } => {
                            let _ = exit_tx.send(Some(Ssh3ExitInfo::Status(exit_status)));
                            if event_tx
                                .send(Ssh3SessionEvent::ExitStatus(exit_status))
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                        Ssh3ChannelRequest::ExitSignal {
                            signal_name,
                            core_dumped,
                            error_message,
                            language_tag,
                        } => {
                            let _ = exit_tx.send(Some(Ssh3ExitInfo::Signal {
                                signal_name: signal_name.clone(),
                                core_dumped,
                                error_message: error_message.clone(),
                                language_tag: language_tag.clone(),
                            }));
                            if event_tx
                                .send(Ssh3SessionEvent::ExitSignal {
                                    signal_name,
                                    core_dumped,
                                    error_message,
                                    language_tag,
                                })
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                        _ => {}
                    },
                    Ok(None) => {
                        let _ = event_tx.send(Ssh3SessionEvent::Eof).await;
                        break;
                    }
                    Err(err) => {
                        tracing::debug!(error = %err, channel_id, "SSH3 session read ended");
                        let _ = event_tx.send(Ssh3SessionEvent::Eof).await;
                        break;
                    }
                }
            }
        });

        Self {
            writer: Ssh3SessionWriter {
                channel_id,
                tx: write_tx,
            },
            reader: Ssh3SessionReader {
                channel_id,
                event_rx,
                exit_rx,
            },
        }
    }

    pub fn channel_id(&self) -> u64 {
        self.writer.channel_id
    }

    pub async fn request_pty(&self, term: &str, size: WindowSize, modes: Bytes) -> Result<()> {
        self.writer.request_pty(term, size, modes).await
    }

    pub async fn request_shell(&self) -> Result<()> {
        self.writer.request_shell().await
    }

    pub async fn request_exec(&self, command: &str) -> Result<()> {
        self.writer.request_exec(command).await
    }

    pub async fn request_subsystem(&self, name: &str) -> Result<()> {
        self.writer.request_subsystem(name).await
    }

    pub async fn set_env(&self, name: &str, value: &str) -> Result<()> {
        self.writer.set_env(name, value).await
    }

    pub async fn window_change(&self, size: WindowSize) -> Result<()> {
        self.writer.window_change(size).await
    }

    pub async fn send_signal(&self, signal_name: &str) -> Result<()> {
        self.writer.send_signal(signal_name).await
    }

    pub async fn request_agent_forwarding(&self) -> Result<()> {
        self.writer.request_agent_forwarding().await
    }

    pub async fn send_stdin(&self, data: Bytes) -> Result<()> {
        self.writer.send_stdin(data).await
    }

    pub async fn send_eof(&self) -> Result<()> {
        self.writer.send_eof().await
    }

    pub async fn recv_event(&mut self) -> Option<Ssh3SessionEvent> {
        self.reader.recv_event().await
    }

    pub fn exit_info(&self) -> Option<Ssh3ExitInfo> {
        self.reader.exit_info()
    }

    /// Split into independent lock-free writer (cloneable) and reader halves.
    pub fn split(self) -> (Ssh3SessionWriter, Ssh3SessionReader) {
        (self.writer, self.reader)
    }
}

fn spawn_client_inbound_dispatcher(
    conn: quinn::Connection,
    expected_conv_stream_id: u64,
    quarter_stream_id: u64,
    datagram_router: DatagramRouterHandle,
    mut cmd_rx: mpsc::Receiver<InboundDispatcherCmd>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    tokio::spawn(async move {
        let mut agent_sink: Option<mpsc::Sender<Ssh3TcpStream>> = None;
        let mut forward_sink: Option<mpsc::Sender<Ssh3ForwardedChannel>> = None;

        loop {
            tokio::select! {
                biased;
                _ = shutdown_rx.changed() => break,
                cmd = cmd_rx.recv() => {
                    let Some(cmd) = cmd else { break; };
                    match cmd {
                        InboundDispatcherCmd::SetAgentSink { tx, ack } => {
                            agent_sink = Some(tx);
                            let _ = ack.send(());
                        }
                        InboundDispatcherCmd::SetForwardSink { tx, ack } => {
                            forward_sink = Some(tx);
                            let _ = ack.send(());
                        }
                    }
                }
                bi = conn.accept_bi() => {
                    let (mut send, mut recv) = match bi {
                        Ok(pair) => pair,
                        Err(_) => break,
                    };
                    let channel_id = u64::from(recv.id());
                    let Ok(Some(signal)) = read_varint_async(&mut recv).await else {
                        let _ = send.reset(quinn::VarInt::from_u32(H3_NO_ERROR));
                        continue;
                    };
                    if signal != SSH3_CHANNEL_SIGNAL_VALUE {
                        let _ = send.reset(quinn::VarInt::from_u32(H3_NO_ERROR));
                        continue;
                    }
                    let Ok(header) = Ssh3ChannelHeader::read_after_signal_async(&mut recv).await else {
                        let _ = send.reset(quinn::VarInt::from_u32(H3_NO_ERROR));
                        continue;
                    };
                    if header.conversation_control_stream_id != expected_conv_stream_id {
                        let _ = send.reset(quinn::VarInt::from_u32(H3_NO_ERROR));
                        continue;
                    }

                    match header.channel_type {
                        Ssh3ChannelType::AuthAgent => {
                            if let Some(ref tx) = agent_sink {
                                let stream = Ssh3TcpStream::new(channel_id, send, recv);
                                let _ = tx.send(stream).await;
                            } else {
                                let _ = send.reset(quinn::VarInt::from_u32(H3_NO_ERROR));
                            }
                        }
                        Ssh3ChannelType::ForwardedTcpIp {
                            connected_host,
                            connected_port,
                            originator_host,
                            originator_port,
                        } => {
                            if let Some(ref tx) = forward_sink {
                                let stream = Ssh3TcpStream::new(channel_id, send, recv);
                                let _ = tx.send(Ssh3ForwardedChannel::Tcp {
                                    connected_host,
                                    connected_port,
                                    originator_host,
                                    originator_port,
                                    stream,
                                }).await;
                            } else {
                                let _ = send.reset(quinn::VarInt::from_u32(H3_NO_ERROR));
                            }
                        }
                        Ssh3ChannelType::ForwardedUdp {
                            connected_host,
                            connected_port,
                            originator_host,
                            originator_port,
                        } => {
                            if let Some(ref tx) = forward_sink {
                                if let Ok(channel) = Ssh3UdpChannel::new(
                                    conn.clone(),
                                    quarter_stream_id,
                                    channel_id,
                                    send,
                                    recv,
                                    datagram_router.clone(),
                                ).await {
                                    let _ = tx.send(Ssh3ForwardedChannel::Udp {
                                        connected_host,
                                        connected_port,
                                        originator_host,
                                        originator_port,
                                        channel,
                                    }).await;
                                }
                            } else {
                                let _ = send.reset(quinn::VarInt::from_u32(H3_NO_ERROR));
                            }
                        }
                        _ => {
                            let _ = send.reset(quinn::VarInt::from_u32(H3_NO_ERROR));
                        }
                    }
                }
            }
        }
    });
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

use super::*;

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

        let (mut connect_send, mut connect_recv) = conn.open_bi().await.map_err(|e| {
            OxError::Transport(format!("failed to open Extended CONNECT stream: {e}"))
        })?;

        let conversation_control_stream_id = u64::from(connect_send.id());
        let quarter_stream_id = conversation_control_stream_id / 4;

        write_h3_headers_frame(&mut connect_send, &connect_req.to_header_fields()).await?;

        let resp_fields = tokio::time::timeout(
            config.connect_timeout,
            read_h3_headers_frame(&mut connect_recv, DEFAULT_MAX_FIELD_SECTION_SIZE),
        )
        .await
        .map_err(|_| {
            OxError::Timeout("timed out waiting for SSH3 Extended CONNECT response".into())
        })??;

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
}

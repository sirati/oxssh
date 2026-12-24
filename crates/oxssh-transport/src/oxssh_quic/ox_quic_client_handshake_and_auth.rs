use super::*;

mod hello;

impl OxQuicClient {
    /// Run the `oxssh/1` `ClientHello` / 0-RTT / authentication handshake over an established
    /// `quinn::Connection` that negotiated ALPN `"oxssh/1"`.
    pub async fn handshake_and_auth(
        conn: quinn::Connection,
        endpoint: Option<quinn::Endpoint>,
        adaptive_socket: Option<Arc<AdaptiveRedundancySocket>>,
        options: OxHandshakeOptions,
    ) -> Result<Self> {
        require_primary_alpn(&conn)?;
        if let Some(expected) = &options.auth.resume_host_fingerprint
            && peer_host_key_binding(&conn)?.fingerprint_sha256 != *expected
        {
            return Err(OxError::HostKeyMismatch(
                "session reconnect host key differs from the original authenticated key".into(),
            ));
        }
        let timeout = options.timeout;
        let (mut ctrl_send, mut ctrl_recv) = tokio::time::timeout(timeout, conn.open_bi())
            .await
            .map_err(|_| OxError::Timeout("timed out opening oxssh/1 control stream".into()))?
            .map_err(|e| OxError::Transport(format!("failed to open control stream: {e}")))?;
        set_stream_priority(&ctrl_send, StreamPriority::Control);

        let mut options = options;
        let has_fallback_1rtt = ox_auth_has_1rtt_fallback(&options.auth);

        let hello::NegotiatedHello {
            negotiated_caps,
            banner,
            resumed_session,
            sent_zero_rtt,
            used_forward_secret_0rtt,
            auth_key_fingerprint: hello_key_fp,
        } = hello::negotiate(
            &conn,
            &mut options,
            &mut ctrl_send,
            &mut ctrl_recv,
            has_fallback_1rtt,
        )
        .await?;

        // Check immediate 0-RTT AuthResult when a 0-RTT envelope was attached.
        let mut server_x25519_pub = options.zero_rtt.as_ref().map(|z| z.server_x25519_pub);
        let mut authenticated = false;
        let mut used_zero_rtt = false;
        let mut auth_method = String::new();
        let mut auth_key_fingerprint: Option<String> = None;

        if sent_zero_rtt {
            let zero_rtt_res = tokio::time::timeout(timeout, read_message(&mut ctrl_recv))
                .await
                .map_err(|_| OxError::Timeout("timed out reading 0-RTT AuthResult".into()))??;
            match zero_rtt_res {
                OxMessage::AuthResult {
                    ok: true,
                    key_accepted_probe: false,
                    server_x25519_pub: srv_pub,
                    ..
                } => {
                    if srv_pub.is_some() {
                        server_x25519_pub = srv_pub;
                    }
                    authenticated = true;
                    used_zero_rtt = true;
                    auth_key_fingerprint = hello_key_fp;
                    auth_method = if used_forward_secret_0rtt {
                        "0-rtt(challenge)".into()
                    } else if resumed_session.is_some() {
                        "0-rtt(resume)".into()
                    } else {
                        "0-rtt(fresh)".into()
                    };
                    debug!(
                        target: "oxssh_diag::d1",
                        "0-RTT authentication accepted by server ({})",
                        auth_method
                    );
                }
                OxMessage::AuthResult {
                    ok: false,
                    message,
                    server_x25519_pub: srv_pub,
                    ..
                } => {
                    if srv_pub.is_some() {
                        server_x25519_pub = srv_pub;
                    }
                    // If the caller supplied fallback credentials (keys/password/kbd), continue
                    // into standard 1-RTT authentication; otherwise fail with the server's message.
                    if !has_fallback_1rtt {
                        return Err(OxError::AuthFailed(message));
                    }
                    debug!(
                        target: "oxssh_diag::d2",
                        "0-RTT authentication not accepted ({}); falling back to 1-RTT auth",
                        message
                    );
                }
                other => {
                    return Err(OxError::Protocol(format!(
                        "expected AuthResult after 0-RTT ServerHello, got {other:?}"
                    )));
                }
            }
        }

        if !authenticated {
            let auth_out = run_client_auth_sequence(
                &conn,
                &mut ctrl_send,
                &mut ctrl_recv,
                &options.auth,
                timeout,
            )
            .await?;
            server_x25519_pub = auth_out.server_x25519_pub.or(server_x25519_pub);
            auth_method = auth_out.method;
            auth_key_fingerprint = auth_out.key_fingerprint;
        }

        // Spawn Quinn path-loss feeder so adaptive redundancy scales 1x -> 2x -> 3x automatically!
        let (loss_feeder, initial_metrics) = match &adaptive_socket {
            Some(sock) => {
                let feeder = spawn_quinn_loss_feeder(conn.clone(), Arc::clone(sock));
                (Some(feeder), sock.metrics())
            }
            None => (None, FlakyMetrics::default()),
        };

        let transport_kind = if adaptive_socket.is_some() {
            OxTransportKind::DirectUdp
        } else {
            OxTransportKind::TcpQmux
        };

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (restart_tx, restart_rx) = watch::channel(None);
        let (system_notice_tx, _initial_notice_rx) = broadcast::channel(64);
        let (handoff_tx, handoff_rx) = watch::channel(None);
        let (handoffs_tx, handoffs_rx) = watch::channel(Arc::new(HashMap::new()));
        let (metrics_tx, metrics_rx) = watch::channel(initial_metrics);
        let (socket_watch_tx, socket_rx) = watch::channel(adaptive_socket.clone());
        let (bonded_paths_tx, bonded_paths_rx) = watch::channel(1usize);
        let (bonded_sibling_paths_tx, bonded_sibling_paths_rx) =
            watch::channel(Vec::<BondedPathSnapshot>::new());
        let (tcp_companion_tx, tcp_companion_rx) = watch::channel(false);
        let (policy_tx, multipath_policy_rx) = watch::channel(options.multipath_policy.clone());
        let (group_id_tx, multipath_group_rx) = watch::channel(None);
        let (ctrl_tx, ctrl_cmd_rx) = mpsc::channel(128);
        let (inbound_tx, inbound_cmd_rx) = mpsc::channel(64);

        let demux = DatagramDemuxHandle::spawn(conn.clone(), shutdown_rx.clone());
        spawn_client_inbound_dispatcher(conn.clone(), inbound_cmd_rx, shutdown_rx);
        let client_endpoint = endpoint.clone();
        spawn_client_control_actor(
            conn.clone(),
            options.handshake_id,
            options.multipath_policy,
            endpoint,
            adaptive_socket,
            loss_feeder,
            ctrl_send,
            ctrl_recv,
            ctrl_cmd_rx,
            restart_tx,
            system_notice_tx.clone(),
            handoff_tx,
            handoffs_tx,
            metrics_tx,
            socket_watch_tx,
            bonded_paths_tx,
            bonded_sibling_paths_tx,
            tcp_companion_tx,
            policy_tx,
            group_id_tx,
            shutdown_tx.clone(),
        );

        Ok(Self {
            conn,
            endpoint: client_endpoint,
            trusted_route: None,
            transport_kind,
            capabilities: negotiated_caps,
            server_x25519_pub,
            username: options.auth.username,
            handshake_id: options.handshake_id,
            attempt_idx: options.attempt_idx,
            server_banner: banner,
            resumed_session,
            used_zero_rtt,
            auth_method,
            auth_key_fingerprint,
            qmux_links: None,
            host_key_status: None,
            ctrl_tx,
            inbound_tx,
            demux,
            next_udp_channel_id: Arc::new(AtomicU32::new(1)),
            next_sibling_path_id: Arc::new(AtomicU32::new(2)),
            restart_rx,
            system_notice_tx,
            handoff_rx,
            handoffs_rx,
            metrics_rx,
            socket_rx,
            bonded_paths_rx,
            bonded_sibling_paths_rx,
            tcp_companion_rx,
            multipath_policy_rx,
            multipath_group_rx,
            shutdown_tx,
        })
    }
}

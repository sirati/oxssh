use super::*;

pub(super) fn spawn_tcp_companion_bonding_task(
    client: OxQuicClient,
    tcp_addr: SocketAddr,
    params: ConnectParams,
    source: InFlightQmux,
) {
    let abort_source = |src: InFlightQmux| match src {
        InFlightQmux::Ready(raw) => {
            raw.conn.close(0u32.into(), b"tcp companion not needed");
        }
        InFlightQmux::Pending(handle) => {
            handle.abort();
        }
        InFlightQmux::DialFresh | InFlightQmux::OnDemandOnly => {}
    };
    if params.transport_mode == TransportMode::Quic
        || params.tcp_companion == TcpCompanionMode::No
    {
        abort_source(source);
        return;
    }
    if params.tcp_companion == TcpCompanionMode::Auto {
        abort_source(source);
        spawn_auto_ondemand_tcp_failover(client, tcp_addr, params);
        return;
    }
    tokio::spawn(async move {
        let mut shutdown_rx = client.shutdown_rx();
        if *shutdown_rx.borrow() {
            return;
        }

        let raw_opt = match source {
            InFlightQmux::Ready(raw) => Some(*raw),
            InFlightQmux::Pending(mut handle) => {
                tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => {
                        handle.abort();
                        None
                    }
                    res = &mut handle => res.ok().and_then(Result::ok),
                }
            }
            InFlightQmux::DialFresh | InFlightQmux::OnDemandOnly => {
                let p = params.clone();
                let links = params.tcp_companion_links.max(1);
                tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => None,
                    res = dial_quic_over_mux_tls_only(
                        tcp_addr,
                        p,
                        vec![ALPN_OXSSH_V1.to_vec()],
                        links,
                    ) => res.ok(),
                }
            }
        };

        let Some(raw) = raw_opt else {
            return;
        };
        if *shutdown_rx.borrow() {
            raw.conn.close(0u32.into(), b"primary closed");
            return;
        }
        if negotiated_alpn(&raw.conn).as_deref() != Some(ALPN_OXSSH_V1) {
            raw.conn.close(0u32.into(), b"non-oxssh tcp companion");
            return;
        }

        let Ok((group_id, group_secret, primary_pid)) = client.request_multipath_group().await
        else {
            raw.conn.close(0u32.into(), b"multipath group unavailable");
            return;
        };
        let pid = client.allocate_sibling_path_id();
        let initial_up = raw.pool.up_count().max(1);
        let guard_any: Arc<dyn Any + Send + Sync> = raw.guard;

        match client
            .attach_sibling_path_with_meta(
                raw.conn,
                Some(raw.endpoint),
                None,
                pid,
                group_id,
                group_secret,
                crate::oxssh_quic::TCP_COMPANION_ATTEMPT_IDX,
                Some(guard_any),
                true,
                Some(initial_up),
            )
            .await
        {
            Ok(active_paths) => {
                debug!(
                    target: "oxssh_diag::d1",
                    "Bonded 1-link warm standby TCP QMUX companion ({}, active_paths={}).",
                    tcp_addr,
                    active_paths
                );
                spawn_standby_scale_monitor(
                    client,
                    primary_pid,
                    pid,
                    raw.pool,
                    raw.expand_links_tx,
                );
            }
            Err(e) => {
                debug!(
                    target: "oxssh_diag::d2",
                    "Warm TCP QMUX companion bonding skipped ({}): {}",
                    tcp_addr,
                    e
                );
            }
        }
    });
}

pub(super) async fn complete_mux_quic_primary(
    raw: RawMuxQuicHandshake,
    params: &mut ConnectParams,
    handshake_id: HandshakeId,
) -> Result<RacedConnection> {
    let RawMuxQuicHandshake {
        conn,
        endpoint,
        pool: _,
        expand_links_tx,
        guard,
        host_key_status,
        qmux_links,
    } = raw;
    let alpn = negotiated_alpn(&conn);
    match alpn.as_deref() {
        Some(a) if a == ALPN_OXSSH_V1 => {
            // Promoted to active primary QMUX transport: scale up slots 1..N now!
            expand_links_tx.send_replace(true);
            let attempt_idx = match params.forward_secret_zero_rtt_envelopes.as_ref() {
                Some(v) if !v.is_empty() && v.len() <= 2 => 0,
                _ => 2,
            };
            let opts = OxHandshakeOptions {
                handshake_id,
                attempt_idx,
                capabilities: params.effective_capabilities(),
                multipath_policy: split_policy_from_multipath_mode(params.multipath_mode),
                auth: params.ox_auth_config(),
                zero_rtt: params.zero_rtt.clone(),
                prebuilt_zero_rtt_envelope: params.prebuilt_zero_rtt_envelope.clone(),
                forward_secret_zero_rtt_envelopes: params.forward_secret_zero_rtt_envelopes.clone(),
                forward_secret_zero_rtt_builder: params.forward_secret_zero_rtt_builder.take(),
                timeout: params.connect_timeout,
            };
            let mut client = OxQuicClient::handshake_and_auth(conn, Some(endpoint), None, opts)
                .await?
                .with_qmux_links(qmux_links);
            if let Some(status) = host_key_status {
                client = client.with_host_key_status(status);
            }
            let guard_any: Arc<dyn Any + Send + Sync> = guard;
            client.attach_keep_alive(guard_any).await;
            Ok(RacedConnection::OxQuic(client))
        }
        other => {
            conn.close(0u32.into(), b"unexpected ALPN over QMUX");
            Err(OxError::Protocol(format!(
                "QMUX server negotiated unsupported ALPN: {:?}",
                other.map(|b| String::from_utf8_lossy(b).into_owned())
            )))
        }
    }
}

impl QmuxProbeRead {
    pub(super) fn new(inner: BoxRead, qmux_rejected_tx: watch::Sender<bool>) -> Self {
        Self {
            inner,
            checked: false,
            buf: [0u8; 4],
            filled: 0,
            replay_pos: 0,
            qmux_rejected_tx,
        }
    }
}

impl AsyncRead for QmuxProbeRead {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.checked {
            while this.filled < 4 {
                let filled = this.filled;
                let mut tmp = ReadBuf::new(&mut this.buf[filled..4]);
                match Pin::new(&mut this.inner).poll_read(cx, &mut tmp) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => {
                        this.checked = true;
                        this.qmux_rejected_tx.send_replace(true);
                        return Poll::Ready(Err(e));
                    }
                    Poll::Ready(Ok(())) => {
                        let n = tmp.filled().len();
                        if n == 0 {
                            this.checked = true;
                            this.qmux_rejected_tx.send_replace(true);
                            return Poll::Ready(Ok(()));
                        }
                        this.filled += n;
                    }
                }
            }
            this.checked = true;
            if &this.buf == TCP_MAGIC_SSH2 {
                this.qmux_rejected_tx.send_replace(true);
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "peer responded with SSH2 banner instead of QMUX",
                )));
            }
        }

        if this.replay_pos < this.filled {
            let avail = this.filled - this.replay_pos;
            let to_copy = avail.min(out.remaining());
            out.put_slice(&this.buf[this.replay_pos..this.replay_pos + to_copy]);
            this.replay_pos += to_copy;
            return Poll::Ready(Ok(()));
        }

        Pin::new(&mut this.inner).poll_read(cx, out)
    }
}

use super::*;

impl HandshakeRacer {
    /// Establish an authenticated connection to `params` using its configured [`TransportMode`].
    ///
    /// Resolves ALL IPv4 + IPv6 addresses across both the primary target and any `alt_targets`
    /// (`HostNames` / `AltHostName`) simultaneously via [`oxssh_multipath::resolve_all_targets`]:
    /// - Single resolved endpoint -> runs the 2x redundant UDP (`attempt_idx = 0, 1`) + TCP race.
    /// - Multiple distinct endpoints -> races QUIC TLS handshakes across ALL resolved endpoints in
    ///   parallel (plus parallel TCP fallback in `Auto`), authenticates ONCE on the winning primary
    ///   path (zero duplicate 1Password/FIDO2 prompts), and bonds healthy sibling QUIC connections
    ///   in the background via `MultipathGroupRequest` + signed `MultipathJoin`!
    pub async fn connect(params: ConnectParams) -> Result<RacedConnection> {
        let had_fs_zero_rtt = params
            .forward_secret_zero_rtt_envelopes
            .as_ref()
            .is_some_and(|v| !v.is_empty())
            || params.forward_secret_zero_rtt_builder.is_some();
        let has_1rtt_fallback = unified_auth_has_1rtt_fallback(&params.auth);

        match Self::connect_inner(params.clone()).await {
            Ok(conn) => Ok(conn),
            Err(err)
                if had_fs_zero_rtt
                    && has_1rtt_fallback
                    && !matches!(
                        err,
                        OxError::ReplayRejected(_)
                            | OxError::HostKeyMismatch(_)
                            | OxError::DuplicateHandshake
                    ) =>
            {
                debug!(
                    error = %err,
                    "forward-secret 0-RTT challenge rejected (host key rotated or vault stale); falling back to 1-RTT"
                );
                let mut fallback = params;
                fallback.forward_secret_zero_rtt_envelopes = None;
                fallback.forward_secret_zero_rtt_builder = None;
                fallback.handshake_id = None;
                Self::connect_inner(fallback).await
            }
            Err(err) => Err(err),
        }
    }

    pub(super) async fn connect_inner(mut params: ConnectParams) -> Result<RacedConnection> {
        let tcp_addrs = match resolve_all_connect_addrs(&params, params.port).await {
            Ok(addrs) => addrs,
            Err(e) => {
                debug!(
                    target: "oxssh_diag::d1",
                    "Could not resolve hostname {} port {}: {}",
                    params.effective_dial_host(),
                    params.port,
                    e
                );
                return Err(e);
            }
        };
        let quic_addrs = if params.effective_quic_port() == params.port {
            tcp_addrs.clone()
        } else {
            resolve_all_connect_addrs(&params, params.effective_quic_port()).await?
        };

        let first_ip = tcp_addrs[0].ip();
        debug!(
            target: "oxssh_diag::d1",
            "Connecting to {} [{}] port {} (user={}, transport={}).",
            params.effective_dial_host(),
            first_ip,
            params.port,
            params.auth.username,
            transport_mode_label(params.transport_mode)
        );
        if params.effective_quic_port() != params.port {
            debug!(
                target: "oxssh_diag::d2",
                "QUIC/UDP target port is {} (TCP port is {}).",
                params.effective_quic_port(),
                params.port
            );
        }

        let multi_endpoint = quic_addrs.len() >= 2 || tcp_addrs.len() >= 2;
        match params.transport_mode {
            TransportMode::Auto if !multi_endpoint => {
                Self::race_auto(tcp_addrs[0], quic_addrs[0], params).await
            }
            TransportMode::Auto => {
                Self::race_multi_target(
                    quic_addrs,
                    Some(tcp_addrs),
                    params,
                    vec![ALPN_OXSSH_V1.to_vec(), ALPN_HTTP3.to_vec()],
                    false,
                )
                .await
            }
            TransportMode::Quic if quic_addrs.len() == 1 => {
                Self::race_dual_quic(quic_addrs[0], params).await
            }
            TransportMode::Quic => {
                let enable_early_redundancy =
                    !matches!(params.redundancy_mode, RedundancyMode::Fixed(0));
                Self::race_multi_target(
                    quic_addrs,
                    None,
                    params,
                    vec![ALPN_OXSSH_V1.to_vec()],
                    enable_early_redundancy,
                )
                .await
            }
            TransportMode::Ssh3 if quic_addrs.len() == 1 => {
                Self::dial_ssh3_only(quic_addrs[0], params).await
            }
            TransportMode::Ssh3 => {
                Self::race_multi_target(quic_addrs, None, params, vec![ALPN_HTTP3.to_vec()], false)
                    .await
            }
            TransportMode::Ssh2Tcp if tcp_addrs.len() == 1 => {
                let ssh2 = dial_ssh2_tcp(tcp_addrs[0], &params).await?;
                Ok(RacedConnection::Ssh2(ssh2))
            }
            TransportMode::Ssh2Tcp => {
                let (_cancel_tx, cancel_rx) = watch::channel(false);
                let ssh2 = dial_ssh2_multi_tcp(tcp_addrs, params, cancel_rx).await?;
                Ok(RacedConnection::Ssh2(ssh2))
            }
            TransportMode::QuicOverUdpMux if tcp_addrs.len() == 1 => {
                Self::dial_quic_over_direct_udpmux(tcp_addrs[0], &mut params).await
            }
            TransportMode::QuicOverUdpMux => {
                let mut best_err = None;
                for addr in tcp_addrs {
                    match Self::dial_quic_over_direct_udpmux(addr, &mut params).await {
                        Ok(conn) => return Ok(conn),
                        Err(e) => {
                            let fatal = matches!(
                                e,
                                OxError::HostKeyMismatch(_) | OxError::ReplayRejected(_)
                            );
                            best_err = merge_race_error(best_err, e);
                            if fatal {
                                return Err(best_err.unwrap());
                            }
                        }
                    }
                }
                Err(best_err.unwrap_or_else(|| {
                    OxError::Transport("all udpmux target endpoints failed".into())
                }))
            }
        }
    }

    /// Connect through an arbitrary chain of `ProxyJump` bastions to `target`, supporting all 4
    /// mixed QUIC / plain-SSH2 topologies seamlessly.
    pub async fn connect_with_proxy_jump(
        hops: &[JumpConnectSpec],
        target: ConnectParams,
    ) -> Result<RacedConnection> {
        if hops.is_empty() {
            return Self::connect(target).await;
        }

        let total_hops = hops.len();
        debug!(
            target: "oxssh_diag::d1",
            "ProxyJump hop 1/{}: connecting to {}:{} (user={}).",
            total_hops,
            hops[0].params.effective_dial_host(),
            hops[0].params.port,
            hops[0].params.auth.username
        );

        // Establish hop 0 directly.
        let mut current = Self::connect(hops[0].params.clone()).await?;
        let mut current_spec = &hops[0];
        let mut current_is_direct_hop0 = true;

        // Hop sequentially through hops[1..] and finally to `target`.
        for (idx, next_hop) in hops[1..].iter().enumerate() {
            debug!(
                target: "oxssh_diag::d1",
                "ProxyJump hop {}/{}: tunneling to {}:{} (user={}).",
                idx + 2,
                total_hops,
                next_hop.params.effective_dial_host(),
                next_hop.params.port,
                next_hop.params.auth.username
            );
            current = hop_through_bastion(
                current,
                current_spec,
                current_is_direct_hop0,
                next_hop.params.clone(),
            )
            .await?;
            current_spec = next_hop;
            current_is_direct_hop0 = false;
        }

        debug!(
            target: "oxssh_diag::d1",
            "ProxyJump final target: tunneling to {}:{} (user={}).",
            target.effective_dial_host(),
            target.port,
            target.auth.username
        );
        hop_through_bastion(current, current_spec, current_is_direct_hop0, target).await
    }
}

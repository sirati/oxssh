use super::*;

pub(super) async fn replay_session_input(
    resumed_info: &SessionResumedInfo,
    recent_inputs: &mut RecentInputBuffer,
    new_stream: &mut OxSessionStream,
    path: ResumePath,
) {
    if path == ResumePath::Reconnected {
        if resumed_info.truncated {
            if diag::current_level().shows_debug1() {
                diag_debug1!("Reconnected; some output exceeded server replay buffer.");
            } else if diag::has_log_file() {
                diag::write_diag_line(
                    Some("debug1: "),
                    "Reconnected; some output exceeded server replay buffer.",
                );
            }
        }

        // Replay any inputs buffered while UDP was blackholed or during daemon handoff!
        if recent_inputs.has_gap_after(resumed_info.last_input_seq) {
            warn!(
                last_input_seq = resumed_info.last_input_seq,
                earliest_buffered = ?recent_inputs.earliest_seq(),
                "unacked stdin exceeded local replay ring during reconnect"
            );
        }
    }
    let replay = recent_inputs.unacked_after(resumed_info.last_input_seq);
    recent_inputs.prune_up_to(resumed_info.last_input_seq);
    for (seq, payload) in replay {
        match tokio::time::timeout(
            POST_RECONNECT_SETUP_TIMEOUT,
            new_stream.send_input(seq, payload),
        )
        .await
        {
            Ok(Ok(())) => {}
            _ => break,
        }
    }
}

/// Bind the RAM-only `ForwardGrant` on a reconnected `oxsshd` shell QUIC connection so
/// forwarding (`-L`/`-R`/`-D`/UDP/`-A`/`-X`/`-w` + `FORWARD_LEASE_V1`) stays multiplexed on the
/// SAME primary QUIC connection across drops and IP changes without re-running pubkey auth.
pub(super) async fn bind_reconnected_forwards(
    client: &OxQuicClient,
    forward_registry: &ForwardRegistryHandle,
) -> bool {
    if peer_host_key_binding(client.connection()).is_err() {
        return false;
    }
    let Some((grant_id, grant_secret)) = forward_registry.forward_grant() else {
        return false;
    };
    match tokio::time::timeout(
        POST_RECONNECT_SETUP_TIMEOUT,
        client.bind_forward_grant(grant_id, &grant_secret),
    )
    .await
    {
        Ok(Ok(())) => {
            let transport = ClientTransport::OxQuic(client.clone());
            if let Err(e) = forward_registry.replace_transport(transport.clone()).await {
                warn!(error = %e, "forwarding transport replace after ForwardGrantBind failed");
            }
            forward_registry.publish_account_transport(transport);
            forward_registry
                .reconnecting
                .store(false, std::sync::atomic::Ordering::Release);
            info!("bound RAM-only ForwardGrant on reconnected shell QUIC connection");
            true
        }
        Ok(Err(OxError::PermissionDenied(reason))) => {
            debug!(
                %reason,
                "RAM-only ForwardGrant rejected on shell reconnect; clearing stale grant"
            );
            forward_registry.set_forward_grant(None);
            false
        }
        Ok(Err(e)) => {
            debug!(error = %e, "ForwardGrantBind failed on shell reconnect");
            false
        }
        Err(_) => {
            debug!("ForwardGrantBind timed out on shell reconnect");
            false
        }
    }
}

pub(super) async fn restore_session_transport(
    client: &OxQuicClient,
    session_stream: &mut OxSessionStream,
    opts: &PrimarySessionOptions,
    enhance: &mut InteractiveEnhanceState,
    transport_watch_tx: &watch::Sender<ClientTransport>,
) {
    transport_watch_tx.send_replace(ClientTransport::OxQuic(client.clone()));
    if opts.allocate_pty {
        let size = local_window_size().unwrap_or_default();
        let _ = tokio::time::timeout(
            POST_RECONNECT_SETUP_TIMEOUT,
            session_stream.window_change(size),
        )
        .await;
        enhance.on_resize(size);
    }
    let _ = tokio::time::timeout(
        POST_RECONNECT_SETUP_TIMEOUT,
        enhance.on_ox_stream_ready(client, session_stream, opts, true),
    )
    .await;
}

/// Bind RAM-only `ForwardGrant` on the reconnected `oxsshd` QUIC connection (keeping shell +
/// forwards on ONE QUIC connection), then restore PTY resize and interactive enhancements.
#[allow(
    dead_code,
    reason = "wiring hook exposed for drive_persistent_session.rs"
)]
pub(super) async fn restore_session_transport_with_forwards(
    client: &OxQuicClient,
    session_stream: &mut OxSessionStream,
    opts: &PrimarySessionOptions,
    enhance: &mut InteractiveEnhanceState,
    transport_watch_tx: &watch::Sender<ClientTransport>,
    forward_registry: &ForwardRegistryHandle,
) {
    let _ = bind_reconnected_forwards(client, forward_registry).await;
    restore_session_transport(client, session_stream, opts, enhance, transport_watch_tx).await;
}

/// Gracefully close the latest shell transport on clean exit / `~.` detach when it diverged
/// from `cli.rs`'s `account_transport_tx` (e.g. after a `SessionResume` reconnect or UDP upgrade
/// without a bound `ForwardGrant`).
pub(super) async fn close_diverged_shell_transport(
    shell_tx: &watch::Sender<ClientTransport>,
    account_transport_tx: &watch::Sender<ClientTransport>,
) {
    let shell = shell_tx.borrow().clone();
    let account_id = account_transport_tx
        .borrow()
        .as_ox_quic()
        .map(|c| c.connection().stable_id());
    let same_as_account = shell
        .as_ox_quic()
        .is_some_and(|c| Some(c.connection().stable_id()) == account_id);
    if !same_as_account {
        shell.close_graceful().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use oxssh_crypto::{AuthorizedKeysVerifier, HostKeyPair, HostKeyPolicy, KnownHostsStore};
    use oxssh_ssh2::russh::keys::ssh_key::{Algorithm, PrivateKey};
    use oxssh_transport::oxssh_quic::is_clean_client_exit_close;
    use oxssh_transport::{
        DdosConfig, DualServer, DualServerConfig, OxQuicServerConfig, OxServerAuth, OxServerEvent,
        UnifiedAuthConfig,
    };

    #[tokio::test]
    async fn close_diverged_shell_transport_gracefully_closes_only_diverged_shell_conn() {
        let mut rng_key = oxssh_ssh2::russh::keys::ssh_key::rand_core::UnwrapErr(
            oxssh_ssh2::russh::keys::ssh_key::getrandom::SysRng,
        );
        let user_key = PrivateKey::random(&mut rng_key, Algorithm::Ed25519).unwrap();
        let host_key = Arc::new(HostKeyPair::generate_ed25519("diverged-shell-test").unwrap());
        let verifier = AuthorizedKeysVerifier::parse(&user_key.public_key().to_openssh().unwrap());
        let mut ox_cfg =
            OxQuicServerConfig::new(Arc::clone(&host_key), OxServerAuth::authorized_keys(verifier));
        ox_cfg.auth_failure_floor = Duration::ZERO;
        let mut srv_cfg = DualServerConfig::new(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            host_key,
            Some(ox_cfg),
            None,
            None,
        );
        srv_cfg.ddos = DdosConfig::default();
        srv_cfg.ddos.penalties.enabled = false;

        let (server, mut backends) = DualServer::start(srv_cfg).await.expect("start DualServer");
        let (conn_tx, mut conn_rx) = mpsc::channel::<quinn::Connection>(4);
        let driver = tokio::spawn(async move {
            while let Some(ev) = backends.ox_quic_rx.recv().await {
                if let OxServerEvent::Authenticated { conn, .. } = ev {
                    let _ = conn_tx.send(conn.connection().clone()).await;
                }
            }
        });

        let mut params = ConnectParams::new(
            "localhost",
            server.local_addr().port(),
            UnifiedAuthConfig::with_private_key("alice", user_key),
        );
        params.connect_host = Some("127.0.0.1".into());
        params.transport_mode = TransportMode::Quic;
        params.host_key_policy = HostKeyPolicy::AcceptNew;
        params.known_hosts = KnownHostsStore::default();

        let c1 = HandshakeRacer::connect(params.clone())
            .await
            .unwrap()
            .into_ox_quic()
            .unwrap();
        let _srv1 = tokio::time::timeout(Duration::from_secs(2), conn_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let c2 = HandshakeRacer::connect(params)
            .await
            .unwrap()
            .into_ox_quic()
            .unwrap();
        let srv2 = tokio::time::timeout(Duration::from_secs(2), conn_rx.recv())
            .await
            .unwrap()
            .unwrap();

        let (account_tx, _account_rx) = watch::channel(ClientTransport::OxQuic(c1.clone()));
        let (shell_tx, _shell_rx) = watch::channel(ClientTransport::OxQuic(c1.clone()));

        // Same transport: must remain open for `cli.rs` shutdown / ControlMaster / ForwardGrant revoke.
        close_diverged_shell_transport(&shell_tx, &account_tx).await;
        assert!(c1.connection().close_reason().is_none());

        // Diverged shell transport: must send `ApplicationClosed(0, b"client close")` on `c2`.
        shell_tx.send_replace(ClientTransport::OxQuic(c2.clone()));
        close_diverged_shell_transport(&shell_tx, &account_tx).await;
        let reason2 = tokio::time::timeout(Duration::from_secs(2), srv2.closed())
            .await
            .expect("server must observe clean client close on diverged shell conn");
        assert!(
            is_clean_client_exit_close(Some(&reason2)),
            "expected ApplicationClosed(0, b\"client close\"), got: {reason2:?}"
        );
        assert!(c1.connection().close_reason().is_none());

        c1.close();
        driver.abort();
        server.shutdown().await;
    }
}

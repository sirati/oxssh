use super::*;

mod endpoints;

pub(super) async fn bridge_ssh3_session_to_duplex(
    session: Ssh3ServerSession,
    mut duplex: tokio::io::DuplexStream,
) {
    let (mut writer, mut reader) = session.split();
    let (in_tx, mut in_rx) = mpsc::channel::<Bytes>(128);
    let r_task = tokio::spawn(async move {
        while let Ok(Some(msg)) = reader.recv_message().await {
            if let Ssh3ChannelMessage::Data(d) = msg
                && in_tx.send(d).await.is_err()
            {
                break;
            }
        }
    });

    let mut read_buf = vec![0u8; 256 * 1024];
    let mut in_eof = false;
    loop {
        tokio::select! {
            n = duplex.read(&mut read_buf) => {
                match n {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if writer.send_stdout(Bytes::copy_from_slice(&read_buf[..n])).await.is_err() {
                            break;
                        }
                    }
                }
            }
            maybe_in = in_rx.recv(), if !in_eof => {
                match maybe_in {
                    Some(d) => {
                        if duplex.write_all(&d).await.is_err() {
                            break;
                        }
                    }
                    None => {
                        in_eof = true;
                        let _ = duplex.shutdown().await;
                    }
                }
            }
        }
    }
    r_task.abort();
    let _ = writer.send_exit_status(0).await;
    let _ = writer.finish();
}

// ============================================================================
// Unprivileged `--privsep-net-child` Runtime (ZERO SSH host private key!)
// ============================================================================

/// Run the unprivileged network parser child (`--privsep-net-child`).
///
/// Drops privileges to `config.privsep_user` BEFORE binding/processing any untrusted packets,
/// generates an ephemeral TLS certificate signed by the privileged parent via
/// `PrivsepRequest::SignHostTranscript`, and delegates all 0-RTT unsealing, authentication,
/// and session spawning strictly over `privsep` IPC.
pub async fn run_privsep_net_child(
    config: ServerConfig,
    data_dir: PathBuf,
    sessions_dir: PathBuf,
    privsep: PrivsepAuthHandle,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<Vec<SocketAddr>> {
    run_privsep_net_child_with_prebound(config, data_dir, sessions_dir, privsep, None, shutdown_rx)
        .await
}

/// Run the unprivileged network parser child (`--privsep-net-child`) with optional
/// root-parent pre-bound listener sockets.
///
/// Drops privileges to `config.privsep_user` FIRST (never retaining root or
/// `CAP_NET_BIND_SERVICE`) and adopts `prebound` sockets without invoking `bind(2)` when
/// provided.
pub async fn run_privsep_net_child_with_prebound(
    config: ServerConfig,
    data_dir: PathBuf,
    sessions_dir: PathBuf,
    privsep: PrivsepAuthHandle,
    prebound: Option<crate::privsep_ipc::PreboundListeners>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<Vec<SocketAddr>> {
    config.validate()?;

    // 1. Drop to unprivileged privsep user BEFORE adopting/parsing untrusted packets!
    drop_to_privsep_user(&config.privsep_user)?;

    let host_info = privsep.host_public_info().await?;
    let mut alpns = vec![ALPN_OXSSH_V1.to_vec()];
    if config.ssh3_enabled {
        alpns.push(ALPN_HTTP3.to_vec());
    }
    let server_tls = build_privsep_server_tls_config(
        &privsep,
        &ServerTlsOptions {
            alpn_protocols: alpns,
            server_names: vec!["localhost".to_owned()],
            enable_zero_rtt: true,
        },
        config.require_post_quantum,
    )
    .await?;

    let reset_key = load_or_create_stateless_reset_key(&data_dir).unwrap_or_else(|_| {
        let mut k = [0u8; 64];
        rand::rng().fill_bytes(&mut k);
        k
    });

    let mut ep_cfg = flaky_endpoint_config();
    ep_cfg.reset_key(Arc::new(hmac::Key::new(hmac::HMAC_SHA256, &reset_key)));
    // Generous 10-minute idle timeout (600 s) with 15 s keepalives so flaky links,
    // Wi-Fi roams, and temporary blackouts survive just as reliably as (or better than) TCP.
    let transport = Arc::new(oxssh_transport::oxssh_transport_config(true, 600, 15));
    let quic_srv_cfg = build_server_config(server_tls, transport)?;

    let ddos = DdosHandle::spawn(DdosConfig::from_server_config(&config));
    let sessions = SessionRegistryHandle::spawn();
    let _ = sessions.discover_surviving_sessions(&sessions_dir).await;

    let (config_tx, config_rx) = watch::channel(Arc::new(config.clone()));
    let _keep_cfg_tx = config_tx;

    let (ox_tx, ox_rx) = mpsc::channel::<OxServerEvent>(512);
    let (ssh3_tx, ssh3_rx) = mpsc::channel::<Ssh3ServerEvent>(512);
    let (_ssh2_tx, ssh2_rx) = mpsc::channel::<Ssh2ServerEvent>(16);
    let (ctrl_tx, ctrl_rx) = mpsc::channel::<RuntimeControlCmd>(32);

    let (bound_addrs, endpoints) =
        endpoints::open_privsep_udp_endpoints(&config, prebound, &ep_cfg, &quic_srv_cfg)?;

    let sys_notice_cfg = SystemNoticeMonitorConfig::default();
    let nologin_paths = sys_notice_cfg.nologin_paths.clone();
    let sys_notice_rx = spawn_system_notice_monitor(sys_notice_cfg);
    let runtime = OxServerRuntime::new(
        config_rx.clone(),
        privsep.clone(),
        sessions.clone(),
        sessions_dir,
        bound_addrs.clone(),
        false,
        nologin_paths,
        ctrl_tx,
        None,
    );
    let runtime_task = tokio::spawn(runtime.run(ox_rx, ssh3_rx, ssh2_rx, ctrl_rx, sys_notice_rx));

    let next_conn_id = Arc::new(AtomicU64::new(1));
    let banner = read_banner_file(config.banner.as_deref());
    let ssh3_handler = if config.ssh3_enabled {
        Some(Ssh3ServerHandler::new(
            Ssh3ServerConfig::with_url_path(&config.ssh3_url_path)
                .with_login_grace_time(login_grace(config.login_grace_time_secs)),
        ))
    } else {
        None
    };

    let mut accept_tasks = Vec::new();
    for ep in endpoints.clone() {
        let ddos_c = ddos.clone();
        let privsep_c = privsep.clone();
        let sessions_c = sessions.clone();
        let host_info_c = host_info.clone();
        let ox_tx_c = ox_tx.clone();
        let ssh3_tx_c = ssh3_tx.clone();
        let ssh3_h = ssh3_handler.clone();
        let conn_ids = Arc::clone(&next_conn_id);
        let banner_c = banner.clone();
        let cfg_rx_c = config_rx.clone();
        let max_auth = config.max_auth_tries;
        let grace = login_grace(config.login_grace_time_secs);
        let mut stop_rx = shutdown_rx.clone();

        accept_tasks.push(tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    changed = stop_rx.changed() => {
                        if changed.is_err() || *stop_rx.borrow() {
                            break;
                        }
                    }
                    maybe_inc = ep.accept() => {
                        let Some(incoming) = maybe_inc else { break; };
                        let accepted_at = tokio::time::Instant::now();
                        let peer_addr = incoming.remote_address();
                        let peer_ip = peer_addr.ip();
                        if matches!(ddos_c.is_blocked(peer_ip).await, Ok(Some(_))) {
                            incoming.ignore();
                            continue;
                        }
                        if ddos_c.should_require_quic_retry()
                            && !incoming.remote_address_validated()
                            && incoming.may_retry()
                        {
                            let _ = incoming.retry();
                            continue;
                        }
                        let Ok(permit) = ddos_c.try_acquire_startup(peer_ip).await else {
                            incoming.refuse();
                            continue;
                        };

                        let ddos_i = ddos_c.clone();
                        let privsep_i = privsep_c.clone();
                        let sessions_i = sessions_c.clone();
                        let host_i = host_info_c.clone();
                        let ox_i = ox_tx_c.clone();
                        let ssh3_i = ssh3_tx_c.clone();
                        let ssh3_hi = ssh3_h.clone();
                        let cid = OxConnectionId(conn_ids.fetch_add(1, Ordering::Relaxed));
                        let b_i = banner_c.clone();
                        let cfg_rx_i = cfg_rx_c.clone();

                        tokio::spawn(async move {
                            let Ok(connecting) = incoming.accept() else { return; };
                            let Ok(Ok(conn)) = tokio::time::timeout(grace.min(Duration::from_secs(120)), connecting).await else {
                                let _ = ddos_i.record_grace_timeout(peer_ip).await;
                                return;
                            };
                            match negotiated_alpn(&conn).as_deref() {
                                Some(a) if a == ALPN_OXSSH_V1 => {
                                    let remaining = if grace == Duration::MAX {
                                        grace
                                    } else {
                                        grace.saturating_sub(accepted_at.elapsed())
                                    };
                                    let _ = privsep_connection::handle_privsep_ox_connection(
                                        cid, conn, ddos_i, permit, privsep_i, sessions_i, host_i,
                                        b_i, max_auth, remaining, cfg_rx_i, ox_i,
                                    )
                                    .await;
                                }
                                Some(a) if a == ALPN_HTTP3 => {
                                    if let Some(handler) = ssh3_hi {
                                        oxssh_transport::dual_listener::drive_ssh3_connection_with_permit(
                                            handler, conn, peer_ip, permit, ddos_i, ssh3_i,
                                        )
                                        .await;
                                    } else {
                                        let _ = ddos_i.record_no_auth(peer_ip).await;
                                        conn.close(
                                            quinn::VarInt::from_u32(OXSSH_APP_ERR_PROTOCOL),
                                            b"h3 disabled",
                                        );
                                        drop(permit);
                                    }
                                }
                                _ => {
                                    let _ = ddos_i.record_no_auth(peer_ip).await;
                                    conn.close(
                                        quinn::VarInt::from_u32(OXSSH_APP_ERR_PROTOCOL),
                                        b"unsupported ALPN",
                                    );
                                }
                            }
                        });
                    }
                }
            }
        }));
    }

    // Wait for shutdown signal.
    while shutdown_rx.changed().await.is_ok() {
        if *shutdown_rx.borrow() {
            break;
        }
    }
    for ep in endpoints {
        ep.close(0u32.into(), b"privsep child shutdown");
    }
    for t in accept_tasks {
        let _ = tokio::time::timeout(Duration::from_secs(2), t).await;
    }
    drop(ox_tx);
    drop(ssh3_tx);
    let _ = tokio::time::timeout(Duration::from_secs(2), runtime_task).await;
    ddos.shutdown().await;
    Ok(bound_addrs)
}

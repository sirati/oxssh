//! Zero-lock loopback fixtures for Audit 11 racer regression tests.

use super::*;
use oxssh_core::ALPN_OXSSH_V1;
use oxssh_crypto::{ServerChallengePoolHandle, build_pinned_server_tls_config_with_pq};
use oxssh_transport::oxssh_transport_config;
use quinn_flaky::{
    AdaptiveRedundancySocket, RedundancyConfig, build_server_config, flaky_endpoint_config,
};
use std::sync::atomic::{AtomicUsize, Ordering};

pub(super) fn known_hosts_for(port: u16, host_key: &HostKeyPair) -> KnownHostsStore {
    KnownHostsStore::parse(&format!(
        "[localhost]:{port} {}",
        host_key.private_key().public_key().to_openssh().unwrap()
    ))
}

fn build_quic_endpoint(
    server_tls: rustls::ServerConfig,
    addr: SocketAddr,
) -> std::io::Result<(quinn::Endpoint, Arc<AdaptiveRedundancySocket>)> {
    let srv_cfg =
        build_server_config(server_tls, Arc::new(oxssh_transport_config(false, 30, 5))).unwrap();
    let sock = AdaptiveRedundancySocket::bind(addr, RedundancyConfig::server())?;
    let ep = quinn::Endpoint::new_with_abstract_socket(
        flaky_endpoint_config(),
        Some(srv_cfg),
        Arc::clone(&sock) as Arc<dyn quinn::AsyncUdpSocket>,
        Arc::new(quinn::TokioRuntime),
    )?;
    Ok((ep, sock))
}

fn spawn_ssh2_with_auth_counter(
    host_key: &HostKeyPair,
    user_key: &PrivateKey,
    tag: &'static str,
    listener: TcpListener,
    stop_rx: watch::Receiver<bool>,
) -> Arc<AtomicUsize> {
    let cfg = Ssh2ServerConfig::from_host_key_pair(
        host_key,
        Ssh2ServerAuth::authorized_keys(verifier_for_keys(&[user_key])),
    );
    let (server, mut backend) = Ssh2Server::new(cfg).unwrap();
    let auth_count = Arc::new(AtomicUsize::new(0));
    let auth_bg = Arc::clone(&auth_count);
    tokio::spawn(async move {
        while let Some(ev) = backend.next_event().await {
            match ev {
                Ssh2ServerEvent::Authenticated { .. } => {
                    auth_bg.fetch_add(1, Ordering::SeqCst);
                }
                Ssh2ServerEvent::SessionOpened { reply, .. } => {
                    let _ = reply.send(Ok(()));
                }
                Ssh2ServerEvent::ExecRequest {
                    channel_id,
                    command,
                    session_handle,
                    reply,
                    ..
                } => {
                    let _ = reply.send(SessionRequestReply::AcceptEvents);
                    tokio::spawn(async move {
                        let cmd = String::from_utf8_lossy(&command);
                        let _ = session_handle
                            .data(channel_id, Bytes::from(format!("{tag}:ssh2:{cmd}")))
                            .await;
                        let _ = session_handle.exit_status_request(channel_id, 0).await;
                        let _ = session_handle.eof(channel_id).await;
                        let _ = session_handle.close(channel_id).await;
                    });
                }
                _ => {}
            }
        }
    });
    tokio::spawn(async move {
        let _ = server.serve_listener(listener, stop_rx).await;
    });
    auth_count
}

async fn bind_shared_quic_and_tcp(
    server_tls: rustls::ServerConfig,
    mut stop_rx: watch::Receiver<bool>,
) -> (TcpListener, SocketAddr) {
    let mut bound = None;
    for _ in 0..64 {
        let tcp = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();
        let addr = tcp.local_addr().unwrap();
        if let Ok((ep, sock)) = build_quic_endpoint(server_tls.clone(), addr) {
            bound = Some((tcp, ep, sock, addr));
            break;
        }
    }
    let (tcp, ep, sock, addr) = bound.expect("bind shared TCP+UDP loopback port");
    tokio::spawn(async move {
        let _keep_sock = sock;
        loop {
            let incoming = tokio::select! {
                biased;
                _ = stop_rx.changed() => break,
                inc = ep.accept() => inc,
            };
            let Some(inc) = incoming else { break };
            tokio::spawn(async move {
                let _ = inc.await;
            });
        }
        ep.close(0u32.into(), b"shutdown");
    });
    (tcp, addr)
}

/// Shared TCP+UDP loopback endpoint: UDP runs a MITM OxSSH QUIC server (`mitm_key`), while TCP
/// runs a valid `Ssh2Server` (`real_key`).
pub(super) async fn spawn_mitm_quic_with_ssh2_tcp(
    mitm_key: &HostKeyPair,
    real_key: &HostKeyPair,
    user_key: &PrivateKey,
    tag: &'static str,
) -> (SocketAddr, Arc<AtomicUsize>, watch::Sender<bool>) {
    let (stop_tx, stop_rx) = watch::channel(false);
    let tls = build_server_tls_config(
        mitm_key,
        &ServerTlsOptions {
            alpn_protocols: vec![ALPN_OXSSH_V1.to_vec(), ALPN_HTTP3.to_vec()],
            server_names: vec!["localhost".into()],
            enable_zero_rtt: false,
        },
    )
    .unwrap();
    let (tcp, addr) = bind_shared_quic_and_tcp(tls, stop_rx.clone()).await;
    let auth_count = spawn_ssh2_with_auth_counter(real_key, user_key, tag, tcp, stop_rx);
    (addr, auth_count, stop_tx)
}

/// Shared TCP+UDP loopback endpoint simulating `oxssh -p 443`: UDP speaks HTTP/3 (`ALPN_HTTP3`)
/// with a plain TLS certificate MISSING the OxSSH extension; TCP speaks vanilla `Ssh2Server`.
pub(super) async fn spawn_non_oxssh_h3_and_ssh2_server(
    ssh2_host_key: &HostKeyPair,
    user_key: &PrivateKey,
) -> (SocketAddr, watch::Sender<bool>) {
    let (stop_tx, stop_rx) = watch::channel(false);
    let (plain_tls, _pin) = build_pinned_server_tls_config_with_pq(
        vec![ALPN_HTTP3.to_vec()],
        &["localhost".to_owned()],
        false,
    )
    .unwrap();
    let (tcp, addr) = bind_shared_quic_and_tcp(plain_tls, stop_rx.clone()).await;
    let _ = spawn_ssh2_with_auth_counter(ssh2_host_key, user_key, "audit11-h3fb", tcp, stop_rx);
    (addr, stop_tx)
}

/// Mock `oxssh/1` QUIC server that reads `ZeroRttChallengeHello`, burns the envelope in `pool`,
/// then drops the connection before replying.
pub(super) async fn spawn_burn_then_drop_quic_server(
    host_key: &HostKeyPair,
    pool: ServerChallengePoolHandle,
    hellos_seen: Arc<AtomicUsize>,
) -> (SocketAddr, watch::Sender<bool>) {
    let tls = build_server_tls_config(
        host_key,
        &ServerTlsOptions {
            alpn_protocols: vec![ALPN_OXSSH_V1.to_vec()],
            server_names: vec!["localhost".into()],
            enable_zero_rtt: true,
        },
    )
    .unwrap();
    let (ep, sock) = build_quic_endpoint(tls, SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
    let addr = ep.local_addr().unwrap();
    let (stop_tx, mut stop_rx) = watch::channel(false);
    tokio::spawn(async move {
        let _keep_sock = sock;
        loop {
            let incoming = tokio::select! {
                biased;
                _ = stop_rx.changed() => break,
                inc = ep.accept() => inc,
            };
            let Some(inc) = incoming else { break };
            let (pool, seen) = (pool.clone(), Arc::clone(&hellos_seen));
            tokio::spawn(async move {
                let Ok(conn) = inc.await else { return };
                let Ok((_send, mut recv)) = conn.accept_bi().await else { return };
                if let Ok(OxMessage::ZeroRttChallengeHello { envelope, .. }) =
                    read_message(&mut recv).await
                {
                    let _ = pool.verify_envelope(envelope).await;
                    seen.fetch_add(1, Ordering::SeqCst);
                }
                conn.close(1u32.into(), b"drop after burning 0-rtt");
            });
        }
        ep.close(0u32.into(), b"shutdown");
    });
    (addr, stop_tx)
}

/// Vanilla SSH3 (`ALPN_HTTP3`) bastion that relays `DirectTcpOpened` to target TCP and blackholes
/// `DirectUdpOpened` so `hop_through_ssh3` takes its `Auto` TCP SSHv2 fallback path.
pub(super) async fn spawn_ssh3_bastion_udp_blackhole(
    host_key: &HostKeyPair,
    user_key: &PrivateKey,
) -> (SocketAddr, watch::Sender<bool>) {
    let tls = build_server_tls_config(
        host_key,
        &ServerTlsOptions {
            alpn_protocols: vec![ALPN_HTTP3.to_vec()],
            server_names: vec!["localhost".into()],
            enable_zero_rtt: false,
        },
    )
    .unwrap();
    let qcrypto = quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(tls)).unwrap();
    let mut qcfg = quinn::ServerConfig::with_crypto(Arc::new(qcrypto));
    qcfg.transport_config(Arc::new(default_ssh3_transport_config()));
    let ep = quinn::Endpoint::server(qcfg, SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
    let addr = ep.local_addr().unwrap();

    let (stop_tx, mut stop_rx) = watch::channel(false);
    let (ev_tx, mut ev_rx) = mpsc::channel(32);
    let handler = Ssh3ServerHandler::new(Ssh3ServerConfig::new(
        "/ssh3-jump",
        verifier_for_keys(&[user_key]),
    ));
    let mut accept_stop = stop_rx.clone();
    tokio::spawn(async move {
        loop {
            let incoming = tokio::select! {
                biased;
                _ = accept_stop.changed() => break,
                inc = ep.accept() => inc,
            };
            let Some(inc) = incoming else { break };
            let (h, tx) = (handler.clone(), ev_tx.clone());
            tokio::spawn(async move {
                if let Ok(conn) = inc.await {
                    let _ = h.handle_connection(conn, tx).await;
                }
            });
        }
        ep.close(0u32.into(), b"shutdown");
    });

    tokio::spawn(async move {
        while let Some(ev) = tokio::select! {
            biased;
            _ = stop_rx.changed() => None,
            ev = ev_rx.recv() => ev,
        } {
            match ev {
                Ssh3ServerEvent::DirectTcpOpened { target_host, target_port, stream, .. } => {
                    tokio::spawn(relay_ssh3_tcp(target_host, target_port, stream));
                }
                Ssh3ServerEvent::DirectUdpOpened { channel, .. } => {
                    let mut hold = stop_rx.clone();
                    tokio::spawn(async move { let _keep = (channel, hold.changed().await); });
                }
                _ => {}
            }
        }
    });
    (addr, stop_tx)
}

async fn relay_ssh3_tcp(host: String, port: u16, stream: oxssh_ssh3::Ssh3TcpStream) {
    let Ok(tcp) = TcpStream::connect((host.as_str(), port)).await else { return };
    let _ = tcp.set_nodelay(true);
    let ((mut trd, mut twr), (mut swr, mut srd)) = (tcp.into_split(), stream.split());
    let t2s = async {
        let mut buf = vec![0u8; 16 * 1024];
        while let Ok(n) = trd.read(&mut buf).await && n > 0 {
            if swr.send(Bytes::copy_from_slice(&buf[..n])).await.is_err() { break; }
        }
        let _ = swr.finish();
    };
    let s2t = async {
        while let Ok(Some(c)) = srd.recv().await {
            if twr.write_all(&c).await.is_err() { break; }
        }
        let _ = twr.shutdown().await;
    };
    tokio::join!(t2s, s2t);
}

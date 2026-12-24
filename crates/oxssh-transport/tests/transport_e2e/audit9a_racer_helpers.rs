//! Zero-lock loopback fixtures for Audit 9A racer regression tests.

use super::*;
use oxssh_core::ALPN_OXSSH_V1;
use oxssh_proto::OXSSH_PROTO_VERSION;
use oxssh_transport::{
    ForwardSecretZeroRttBuilder, SealedBoundZeroRttEnvelope, oxssh_transport_config,
};
use quinn_flaky::{
    AdaptiveRedundancySocket, RedundancyConfig, build_server_config, flaky_endpoint_config,
};
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};

#[derive(Clone, Copy)]
pub(super) enum MockQuicBehavior {
    DropAfterHello,
    RejectReplay,
}

pub(super) async fn bind_shared_tcp_udp() -> (TcpListener, UdpSocket, SocketAddr) {
    for _ in 0..64 {
        let tcp = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();
        let addr = tcp.local_addr().unwrap();
        if let Ok(udp) = UdpSocket::bind(addr).await {
            return (tcp, udp, addr);
        }
    }
    panic!("failed to bind shared TCP+UDP loopback port");
}

pub(super) async fn bind_blackhole_udp_and_reserved_tcp()
-> (tokio::net::TcpSocket, UdpSocket, SocketAddr) {
    for _ in 0..64 {
        let udp = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();
        let addr = udp.local_addr().unwrap();
        let sock = tokio::net::TcpSocket::new_v4().unwrap();
        if sock.bind(addr).is_ok() {
            return (sock, udp, addr);
        }
    }
    panic!("failed to reserve shared TCP+UDP loopback port");
}

pub(super) fn spawn_udp_blackhole_drain(sock: UdpSocket, mut stop_rx: watch::Receiver<bool>) {
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        loop {
            tokio::select! {
                biased;
                _ = stop_rx.changed() => break,
                res = sock.recv_from(&mut buf) => if res.is_err() { break },
            }
        }
    });
}

fn spawn_raw_tcp_forwarder(
    listener: TcpListener,
    upstream: SocketAddr,
    mut stop_rx: watch::Receiver<bool>,
) {
    tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                biased;
                _ = stop_rx.changed() => break,
                res = listener.accept() => res,
            };
            let Ok((mut client, _)) = accepted else { break };
            let mut conn_stop = stop_rx.clone();
            tokio::spawn(async move {
                let _ = client.set_nodelay(true);
                let Ok(mut server) = TcpStream::connect(upstream).await else { return };
                let _ = server.set_nodelay(true);
                tokio::select! {
                    biased;
                    _ = conn_stop.changed() => {}
                    _ = tokio::io::copy_bidirectional(&mut client, &mut server) => {}
                }
            });
        }
    });
}

fn build_mock_quic_endpoint(
    host_key: &HostKeyPair,
    addr: SocketAddr,
) -> std::io::Result<(quinn::Endpoint, Arc<AdaptiveRedundancySocket>)> {
    let server_tls = build_server_tls_config(
        host_key,
        &ServerTlsOptions {
            alpn_protocols: vec![ALPN_OXSSH_V1.to_vec()],
            server_names: vec!["localhost".into()],
            enable_zero_rtt: false,
        },
    )
    .unwrap();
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

pub(super) async fn spawn_mock_alpn_quic_server(
    host_key: Arc<HostKeyPair>,
    behavior: MockQuicBehavior,
    tcp_upstream: Option<SocketAddr>,
    hello_seen: Arc<AtomicUsize>,
    on_hello: Option<watch::Sender<bool>>,
) -> (SocketAddr, watch::Sender<bool>) {
    let (stop_tx, mut stop_rx) = watch::channel(false);
    let (ep, sock, addr) = if let Some(upstream) = tcp_upstream {
        let mut bound = None;
        for _ in 0..64 {
            let tcp = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
                .await
                .unwrap();
            let a = tcp.local_addr().unwrap();
            if let Ok((ep, sock)) = build_mock_quic_endpoint(&host_key, a) {
                spawn_raw_tcp_forwarder(tcp, upstream, stop_rx.clone());
                bound = Some((ep, sock, a));
                break;
            }
        }
        bound.expect("bind shared TCP+mock-QUIC loopback port")
    } else {
        let (ep, sock) =
            build_mock_quic_endpoint(&host_key, SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
                .unwrap();
        let a = ep.local_addr().unwrap();
        (ep, sock, a)
    };

    tokio::spawn(async move {
        let _keep_sock = sock;
        loop {
            let incoming = tokio::select! {
                biased;
                _ = stop_rx.changed() => break,
                inc = ep.accept() => inc,
            };
            let Some(inc) = incoming else { break };
            let seen = Arc::clone(&hello_seen);
            let on_hello = on_hello.clone();
            tokio::spawn(async move {
                let Ok(conn) = inc.await else { return };
                let Ok((mut send, mut recv)) = conn.accept_bi().await else { return };
                if read_message(&mut recv).await.is_err() {
                    return;
                }
                seen.fetch_add(1, Ordering::SeqCst);
                if let Some(tx) = on_hello {
                    tx.send_replace(true);
                }
                match behavior {
                    MockQuicBehavior::DropAfterHello => {
                        conn.close(1u32.into(), b"simulated primary failure");
                    }
                    MockQuicBehavior::RejectReplay => {
                        let _ = write_message(
                            &mut send,
                            &OxMessage::ServerHello {
                                version: OXSSH_PROTO_VERSION,
                                accepted: false,
                                duplicate_winner: false,
                                capabilities: Capabilities::default(),
                                server_time_ms: now_unix_ms(),
                                banner: Some("0-RTT challenge replay rejected".into()),
                                resumed_session: None,
                            },
                        )
                        .await;
                        let _ = send.finish();
                        let _ = tokio::time::timeout(Duration::from_secs(2), conn.closed()).await;
                    }
                }
            });
        }
        ep.close(0u32.into(), b"shutdown");
    });
    (addr, stop_tx)
}

pub(super) async fn spawn_gated_udp_proxy(
    upstream: SocketAddr,
    mut release_rx: watch::Receiver<bool>,
) -> (SocketAddr, watch::Sender<bool>) {
    let front = Arc::new(UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).await.unwrap());
    let addr = front.local_addr().unwrap();
    let (stop_tx, mut stop_rx) = watch::channel(false);
    tokio::spawn(async move {
        let released = tokio::select! {
            biased;
            _ = stop_rx.changed() => false,
            r = release_rx.wait_for(|v| *v) => r.is_ok(),
        };
        if !released {
            return;
        }
        let mut nat: HashMap<SocketAddr, Arc<UdpSocket>> = HashMap::new();
        let mut buf = vec![0u8; 65_536];
        loop {
            let recv = tokio::select! {
                biased;
                _ = stop_rx.changed() => break,
                r = front.recv_from(&mut buf) => r,
            };
            let Ok((n, client_addr)) = recv else { break };
            let back = if let Some(existing) = nat.get(&client_addr) {
                Arc::clone(existing)
            } else {
                let Ok(s) = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).await else {
                    continue;
                };
                if s.connect(upstream).await.is_err() {
                    continue;
                }
                let back = Arc::new(s);
                let (back_rx, front_tx, mut rx_stop) =
                    (Arc::clone(&back), Arc::clone(&front), stop_rx.clone());
                tokio::spawn(async move {
                    let mut rbuf = vec![0u8; 65_536];
                    loop {
                        let got = tokio::select! {
                            biased;
                            _ = rx_stop.changed() => break,
                            r = back_rx.recv(&mut rbuf) => r,
                        };
                        let Ok(m) = got else { break };
                        let _ = front_tx.send_to(&rbuf[..m], client_addr).await;
                    }
                });
                nat.insert(client_addr, Arc::clone(&back));
                back
            };
            let _ = back.send(&buf[..n]).await;
        }
    });
    (addr, stop_tx)
}

pub(super) fn make_counting_bound_builder(
    cli_dir: std::path::PathBuf,
    user_key: PrivateKey,
    sign_count: Arc<AtomicUsize>,
) -> ForwardSecretZeroRttBuilder {
    Arc::new(move |host_fp, username, attempt_idx, tls_auth_secret| {
        let (cli_dir, user_key, sign_count) =
            (cli_dir.clone(), user_key.clone(), Arc::clone(&sign_count));
        Box::pin(async move {
            sign_count.fetch_add(1, Ordering::SeqCst);
            let intent = ZeroRttIntent::FreshConnect {
                public_key_openssh: String::new(),
                signature_blob: Vec::new(),
                initial_command: None,
                pty: None,
            };
            let mut vault = ClientChallengeVault::open_default(&cli_dir)?;
            let Some(mut batch) = vault.pop_and_seal_bound_with_key(
                &host_fp,
                &username,
                &intent,
                attempt_idx,
                &tls_auth_secret,
                &user_key,
            )?
            else {
                return Ok(None);
            };
            Ok(batch.envelopes.pop().map(|envelope| SealedBoundZeroRttEnvelope {
                handshake_id: batch.handshake_id,
                envelope,
                auth_key_fingerprint: None,
            }))
        })
    })
}

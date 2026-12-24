use super::*;
use oxssh_config::TcpCompanionMode;
use oxssh_core::TransportMode;
use oxssh_crypto::{AuthorizedKeysVerifier, HostKeyPair, HostKeyPolicy, KnownHostsStore};
use oxssh_proto::{Capabilities, FORWARD_LEASE_V1};
use oxssh_transport::oxssh_quic::LeaseOpen;
use oxssh_transport::replay_stream::ReplayStream;
use oxssh_transport::{
    ConnectParams, DualServer, DualServerConfig, ExtensionNegotiateAnswer, HandshakeRacer,
    OxQuicServerConfig, OxServerAuth, OxServerEvent, UnifiedAuthConfig, unrestricted_permissions,
};
use std::sync::atomic::AtomicBool;
use tokio::time::timeout;

async fn spawn_test_lease_server(
    allow_leases: Arc<AtomicBool>,
) -> (u16, DualServer, watch::Sender<bool>) {
    let host_key = Arc::new(HostKeyPair::generate_ed25519("lease-test.local").unwrap());
    let auth = OxServerAuth::authorized_keys(AuthorizedKeysVerifier::default())
        .with_password_verifier(Arc::new(|user, pass, _peer| {
            let ok = user == "alice" && pass.as_str() == "secret";
            Box::pin(async move { Ok(ok.then(unrestricted_permissions)) })
        }));
    let mut ox_cfg = OxQuicServerConfig::new(Arc::clone(&host_key), auth);
    ox_cfg.capabilities = Capabilities::all();

    let mut cfg = DualServerConfig::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        host_key,
        Some(ox_cfg),
        None,
        None,
    );
    cfg.tcp_enabled = false;
    cfg.ddos.penalties.enabled = false;

    let (server, mut backends) = DualServer::start(cfg).await.expect("start DualServer");
    let port = server.local_addr().port();
    let (lease_tx, mut lease_rx) = mpsc::channel::<LeaseOpen>(64);
    let (stop_tx, mut stop_rx) = watch::channel(false);

    let lease_tx_ev = lease_tx.clone();
    let mut stop_ev = stop_rx.clone();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = stop_ev.changed() => break,
                ev = backends.ox_quic_rx.recv() => {
                    let Some(ev) = ev else { break };
                    match ev {
                        OxServerEvent::Authenticated { conn, .. } => {
                            conn.enable_forward_leases(lease_tx_ev.clone());
                        }
                        OxServerEvent::ExtensionNegotiate { reply, .. } => {
                            let _ = reply.send(ExtensionNegotiateAnswer {
                                supported: vec![FORWARD_LEASE_V1.to_owned()],
                                max_rx_ram_bytes: 0,
                                max_datagram_bytes: 0,
                            });
                        }
                        _ => {}
                    }
                }
            }
        }
    });

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = stop_rx.changed() => break,
                open = lease_rx.recv() => {
                    let Some(mut open) = open else { break };
                    let allowed = allow_leases.load(Ordering::Acquire);
                    tokio::spawn(async move {
                        if !allowed {
                            let _ = write_message(
                                &mut open.stream,
                                &OxMessage::ChannelResponse {
                                    ok: false,
                                    bound_port: None,
                                    message: "policy denied".into(),
                                },
                            )
                            .await;
                            return;
                        }
                        let _ = write_message(
                            &mut open.stream,
                            &OxMessage::ChannelResponse {
                                ok: true,
                                bound_port: None,
                                message: String::new(),
                            },
                        )
                        .await;
                        let (mut local, mut echo_end) = tokio::io::duplex(64 * 1024);
                        tokio::spawn(async move {
                            let mut buf = [0u8; 1024];
                            while let Ok(n) = echo_end.read(&mut buf).await {
                                if n == 0 || echo_end.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        });
                        let mut replay = ReplayStream::default();
                        let _ = replay.attach(&mut local, &mut open.stream).await;
                    });
                }
            }
        }
    });

    (port, server, stop_tx)
}

async fn connect_test_client(port: u16) -> OxQuicClient {
    let mut auth = UnifiedAuthConfig::new("alice");
    auth.pubkey_auth = false;
    auth.try_agent = false;
    auth.identity_files.clear();
    auth.password_auth = true;
    auth.kbd_interactive_auth = false;
    auth.password_provider = Some(Arc::new(|_, _| {
        Box::pin(async { Some(zeroize::Zeroizing::new("secret".to_owned())) })
    }));
    let mut p = ConnectParams::new("localhost", port, auth);
    p.connect_host = Some("127.0.0.1".to_owned());
    p.transport_mode = TransportMode::Quic;
    p.tcp_companion = TcpCompanionMode::No;
    p.host_key_policy = HostKeyPolicy::AcceptNew;
    p.known_hosts = KnownHostsStore::default();
    p.connect_timeout = Duration::from_secs(10);
    HandshakeRacer::connect(p)
        .await
        .expect("connect test client")
        .into_ox_quic()
        .expect("OxQuic")
}

#[tokio::test]
async fn direct_lease_blocks_across_transport_outage_and_succeeds_on_replacement_link() {
    let allow = Arc::new(AtomicBool::new(true));
    let (port, server, stop_tx) = spawn_test_lease_server(Arc::clone(&allow)).await;

    let client1 = connect_test_client(port).await;
    let registry = ForwardRegistryActor::spawn(
        ClientTransport::OxQuic(client1.clone()),
        ForwardOptions::default(),
    );
    let entry = registry
        .add_forward(ForwardSpec::Local {
            bind: ForwardEndpoint::Tcp {
                host: "127.0.0.1".into(),
                port: 0,
            },
            target: ForwardEndpoint::Tcp {
                host: "127.0.0.1".into(),
                port: 9999,
            },
        })
        .await
        .expect("add local forward");

    // Break the active QUIC transport BEFORE the local TCP client connects!
    client1.close();
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert!(client1.connection().close_reason().is_some());

    // Open a local TCP socket during the outage: it MUST stay open & block, NOT drop!
    let mut tcp = TcpStream::connect(&entry.bound_addr)
        .await
        .expect("local listener stays up during outage");
    tcp.write_all(b"survived-outage").await.expect("write");

    let mut peek = [0u8; 15];
    assert!(
        timeout(Duration::from_millis(200), tcp.read_exact(&mut peek))
            .await
            .is_err(),
        "local TCP socket must stay blocked cleanly while transport is down (not EOF/reset)"
    );

    // Swap in a healthy replacement OxQuicClient: the blocked local TCP forward completes!
    let client2 = connect_test_client(port).await;
    registry
        .replace_transport(ClientTransport::OxQuic(client2.clone()))
        .await
        .expect("replace transport");

    timeout(Duration::from_secs(5), tcp.read_exact(&mut peek))
        .await
        .expect("echo after replacement link")
        .expect("read_exact");
    assert_eq!(&peek, b"survived-outage");
    drop(tcp);

    // Explicit PermissionDenied must still fail immediately without hanging on links.changed()!
    allow.store(false, Ordering::Release);
    let mut denied_tcp = TcpStream::connect(&entry.bound_addr)
        .await
        .expect("connect for denied test");
    let mut one = [0u8; 1];
    let n = timeout(Duration::from_secs(3), denied_tcp.read(&mut one))
        .await
        .expect("explicit PermissionDenied must fail promptly")
        .expect("read eof");
    assert_eq!(n, 0, "denied forward should close local socket promptly");

    let _ = registry.shutdown().await;
    client2.close();
    let _ = stop_tx.send(true);
    server.shutdown().await;
}

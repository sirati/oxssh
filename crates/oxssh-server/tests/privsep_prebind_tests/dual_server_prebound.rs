use oxssh_core::OxError;
use oxssh_ssh2::{Ssh2ServerAuth, Ssh2ServerConfig};
use oxssh_transport::dual_listener::{PreboundDualSockets, bind_shared_tcp_udp_std};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use super::*;

fn make_dual_cfg(
    listen_addr: SocketAddr,
    host_key: Arc<HostKeyPair>,
    user_key: &PrivateKey,
    tcp_enabled: bool,
    udp_enabled: bool,
) -> DualServerConfig {
    let ox_auth = OxServerAuth::authorized_keys(verifier_for_key(user_key));
    let ox_cfg = OxQuicServerConfig::new(Arc::clone(&host_key), ox_auth);
    let ssh2_auth = Ssh2ServerAuth::authorized_keys(verifier_for_key(user_key));
    let ssh2_cfg = Ssh2ServerConfig::new(vec![host_key.private_key().clone()], ssh2_auth);

    let mut cfg = DualServerConfig::new(listen_addr, host_key, Some(ox_cfg), None, Some(ssh2_cfg));
    cfg.tcp_enabled = tcp_enabled;
    cfg.udp_enabled = udp_enabled;
    cfg.ddos.penalties.enabled = false;
    cfg
}

async fn verify_ssh2_banner(addr: SocketAddr) {
    let mut stream = timeout(Duration::from_secs(5), TcpStream::connect(addr))
        .await
        .expect("tcp connect timeout")
        .expect("tcp connect");
    stream
        .write_all(b"SSH-2.0-OxsshPreboundTest\r\n")
        .await
        .expect("write client banner");
    let mut buf = [0u8; 32];
    let n = timeout(Duration::from_secs(5), stream.read(&mut buf))
        .await
        .expect("banner read timeout")
        .expect("banner read");
    assert!(
        buf[..n].starts_with(b"SSH-2.0-"),
        "expected SSH-2.0 banner, got {:?}",
        String::from_utf8_lossy(&buf[..n])
    );
}

#[tokio::test]
async fn dual_server_adopts_prebound_udp_only_tcp_only_and_dual_without_binding() {
    let host_key = Arc::new(HostKeyPair::generate_ed25519("dual-prebound-host").unwrap());
    let user_key = gen_ed25519_key();
    let any_lo = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);

    // 1. UDP-only prebound adoption + live QUIC handshake.
    let (udp_prebound, udp_addr) = bind_shared_tcp_udp_std(any_lo, false, true, false).unwrap();
    assert!(udp_prebound.tcp_listener.is_none());
    assert!(udp_prebound.udp_socket.is_some());

    let udp_cfg = make_dual_cfg(any_lo, Arc::clone(&host_key), &user_key, false, true);
    let (udp_srv, mut udp_backends) =
        DualServer::start_with_prebound_sockets(udp_cfg, udp_prebound)
            .await
            .expect("UDP-only DualServer prebound start");
    assert_eq!(udp_srv.udp_addr(), Some(udp_addr));
    assert_eq!(udp_srv.tcp_addr(), None);

    let client = HandshakeRacer::connect(make_connect_params(
        udp_addr.port(),
        "alice",
        user_key.clone(),
        &host_key,
    ))
    .await
    .expect("QUIC connect to prebound UDP-only DualServer")
    .into_ox_quic()
    .unwrap();
    let ev = timeout(Duration::from_secs(5), udp_backends.ox_quic_rx.recv())
        .await
        .expect("event timeout")
        .expect("auth event");
    assert!(matches!(ev, OxServerEvent::Authenticated { .. }));
    client.close();
    udp_srv.shutdown().await;

    // 2. TCP-only prebound adoption + live SSH-2.0 banner exchange.
    let (tcp_prebound, tcp_addr) = bind_shared_tcp_udp_std(any_lo, true, false, false).unwrap();
    assert!(tcp_prebound.tcp_listener.is_some());
    assert!(tcp_prebound.udp_socket.is_none());

    let tcp_cfg = make_dual_cfg(any_lo, Arc::clone(&host_key), &user_key, true, false);
    let (tcp_srv, _tcp_backends) = DualServer::start_with_prebound_sockets(tcp_cfg, tcp_prebound)
        .await
        .expect("TCP-only DualServer prebound start");
    assert_eq!(tcp_srv.tcp_addr(), Some(tcp_addr));
    assert_eq!(tcp_srv.udp_addr(), None);
    verify_ssh2_banner(tcp_addr).await;
    tcp_srv.shutdown().await;

    // 3. Dual TCP+UDP prebound adoption sharing one ephemeral port.
    let (dual_prebound, dual_addr) = bind_shared_tcp_udp_std(any_lo, true, true, false).unwrap();
    assert_eq!(
        dual_prebound.tcp_listener.as_ref().unwrap().local_addr().unwrap(),
        dual_addr
    );
    assert_eq!(
        dual_prebound.udp_socket.as_ref().unwrap().local_addr().unwrap(),
        dual_addr
    );

    let dual_cfg = make_dual_cfg(any_lo, Arc::clone(&host_key), &user_key, true, true);
    let (dual_srv, mut dual_backends) =
        DualServer::start_with_prebound_sockets(dual_cfg, dual_prebound)
            .await
            .expect("Dual TCP+UDP DualServer prebound start");
    assert_eq!(dual_srv.tcp_addr(), Some(dual_addr));
    assert_eq!(dual_srv.udp_addr(), Some(dual_addr));

    verify_ssh2_banner(dual_addr).await;
    let dual_client = HandshakeRacer::connect(make_connect_params(
        dual_addr.port(),
        "alice",
        user_key.clone(),
        &host_key,
    ))
    .await
    .expect("QUIC connect to prebound dual TCP+UDP DualServer")
    .into_ox_quic()
    .unwrap();
    let ev = timeout(Duration::from_secs(5), dual_backends.ox_quic_rx.recv())
        .await
        .expect("dual event timeout")
        .expect("dual auth event");
    assert!(matches!(ev, OxServerEvent::Authenticated { .. }));
    dual_client.close();
    dual_srv.shutdown().await;

    // 4. Missing or mismatched prebound sockets must fail with Config error (never bind!).
    let missing_udp = make_dual_cfg(any_lo, Arc::clone(&host_key), &user_key, false, true);
    let err = DualServer::start_with_prebound_sockets(missing_udp, PreboundDualSockets::default())
        .await
        .err()
        .expect("missing UDP socket must fail");
    assert!(matches!(err, OxError::Config(_)), "unexpected error: {err}");

    let missing_tcp = make_dual_cfg(any_lo, Arc::clone(&host_key), &user_key, true, false);
    let err = DualServer::start_with_prebound_sockets(missing_tcp, PreboundDualSockets::default())
        .await
        .err()
        .expect("missing TCP listener must fail");
    assert!(matches!(err, OxError::Config(_)), "unexpected error: {err}");

    let (extra_tcp, _) = bind_shared_tcp_udp_std(any_lo, true, true, false).unwrap();
    let udp_only_cfg = make_dual_cfg(any_lo, host_key, &user_key, false, true);
    let err = DualServer::start_with_prebound_sockets(udp_only_cfg, extra_tcp)
        .await
        .err()
        .expect("unexpected TCP listener for UDP-only config must fail");
    assert!(matches!(err, OxError::Config(_)), "unexpected error: {err}");
}

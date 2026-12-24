use std::os::fd::AsFd;

use oxssh_server::privsep_ipc::{
    PreboundListeners, prebind_configured_listeners, recv_prebound_listeners,
    send_prebound_listeners,
};
use rustix::io::{FdFlags, fcntl_getfd};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket, UnixStream};

use super::*;

#[tokio::test]
async fn scm_rights_preserves_multi_port_mapping_flags_delivery_and_followup_ipc() {
    let mut addrs = pick_distinct_loopback_ports(2);
    if std::net::UdpSocket::bind("[::1]:0").is_ok() {
        let v6_probe = std::net::UdpSocket::bind("[::1]:0").unwrap();
        let v6_addr = v6_probe.local_addr().unwrap();
        drop(v6_probe);
        addrs.push(v6_addr);
    }

    // Exercise dual TCP+UDP, UDP-only, and TCP-only configs across multiple addresses.
    for (tcp_enabled, udp_enabled) in [(true, true), (false, true), (true, false)] {
        let mut cfg = base_udp_only_config(addrs.clone());
        cfg.tcp_enabled = tcp_enabled;
        cfg.udp_enabled = udp_enabled;

        let prebound = prebind_configured_listeners(&cfg).expect("prebind listeners");
        assert_eq!(prebound.len(), addrs.len());
        let expected: Vec<(SocketAddr, SocketAddr)> = prebound
            .addresses
            .iter()
            .map(|a| (a.configured_addr, a.bound_addr))
            .collect();

        let (mut parent_sock, mut child_sock) = UnixStream::pair().expect("UnixStream::pair");
        let send_task = tokio::spawn(async move {
            send_prebound_listeners(&mut parent_sock, prebound)
                .await
                .expect("send_prebound_listeners");
            parent_sock
        });
        let received = recv_prebound_listeners(&mut child_sock)
            .await
            .expect("recv_prebound_listeners");
        let parent_sock = send_task.await.unwrap();

        assert_eq!(received.len(), expected.len());
        for (entry, (exp_cfg, exp_bound)) in received.addresses.iter().zip(expected.iter()) {
            assert_eq!(entry.configured_addr, *exp_cfg);
            assert_eq!(entry.bound_addr, *exp_bound);

            if udp_enabled {
                let udp = entry.udp_socket.as_ref().expect("received UDP socket");
                assert_eq!(udp.local_addr().unwrap(), *exp_bound);
                assert!(
                    fcntl_getfd(udp.as_fd())
                        .unwrap()
                        .contains(FdFlags::CLOEXEC),
                    "received UDP fd must have FD_CLOEXEC"
                );
                let mut probe = [0u8; 8];
                assert_eq!(
                    udp.recv_from(&mut probe).unwrap_err().kind(),
                    std::io::ErrorKind::WouldBlock,
                    "received UDP socket must be non-blocking"
                );
            } else {
                assert!(entry.udp_socket.is_none());
            }

            if tcp_enabled {
                let tcp = entry.tcp_listener.as_ref().expect("received TCP listener");
                assert_eq!(tcp.local_addr().unwrap(), *exp_bound);
                assert!(
                    fcntl_getfd(tcp.as_fd())
                        .unwrap()
                        .contains(FdFlags::CLOEXEC),
                    "received TCP fd must have FD_CLOEXEC"
                );
                assert_eq!(
                    tcp.accept().unwrap_err().kind(),
                    std::io::ErrorKind::WouldBlock,
                    "received TCP listener must be non-blocking"
                );
            } else {
                assert!(entry.tcp_listener.is_none());
            }
        }

        // Verify live UDP packet delivery and TCP accept on every transferred socket.
        for (_cfg_addr, bound_addr, pair) in received.into_dual_sockets() {
            if let Some(std_udp) = pair.udp_socket {
                let recv_udp = UdpSocket::from_std(std_udp).expect("tokio UdpSocket::from_std");
                let sender_bind = if bound_addr.is_ipv6() {
                    "[::1]:0"
                } else {
                    "127.0.0.1:0"
                };
                let sender = UdpSocket::bind(sender_bind).await.unwrap();
                sender.send_to(b"prebound-ping", bound_addr).await.unwrap();
                let mut buf = [0u8; 32];
                let (n, _from) = timeout(Duration::from_secs(5), recv_udp.recv_from(&mut buf))
                    .await
                    .expect("udp recv timeout")
                    .expect("udp recv");
                assert_eq!(&buf[..n], b"prebound-ping");
            }
            if let Some(std_tcp) = pair.tcp_listener {
                let listener =
                    tokio::net::TcpListener::from_std(std_tcp).expect("tokio TcpListener::from_std");
                let dial_task = tokio::spawn(async move {
                    let mut s = TcpStream::connect(bound_addr).await.unwrap();
                    s.write_all(b"tcp-ok").await.unwrap();
                });
                let (mut accepted, _) = timeout(Duration::from_secs(5), listener.accept())
                    .await
                    .expect("tcp accept timeout")
                    .expect("tcp accept");
                let mut buf = [0u8; 6];
                accepted.read_exact(&mut buf).await.unwrap();
                assert_eq!(&buf, b"tcp-ok");
                dial_task.await.unwrap();
            }
        }

        // Verify the exact same UnixStream seamlessly carries framed Privsep IPC afterward.
        let host_key = Arc::new(HostKeyPair::generate_ed25519("ipc-followup-host").unwrap());
        let (_cfg_tx, cfg_rx) = watch::channel(Arc::new(cfg));
        let tmp = TempDirGuard::new("oxsshd-prebind-ipc");
        let parent_auth = PrivsepAuthHandle::in_process(InProcessPrivsepConfig {
            host_key: Arc::clone(&host_key),
            config_rx: cfg_rx,
            sessions_dir: tmp.path().to_path_buf(),
            single_user: false,
            strict_modes: false,
            use_subprocess_holders: false,
            holder_executable: None,
            overrides: ServerAuthOverrides::default(),
        });
        let (p_read, p_write) = parent_sock.into_split();
        let (c_read, c_write) = child_sock.into_split();
        let parent_task = tokio::spawn(async move {
            PrivsepParentServer::serve(p_read, p_write, parent_auth)
                .await
                .unwrap();
        });
        let child_ipc = PrivsepAuthHandle::over_ipc(c_read, c_write);
        let info = child_ipc.host_public_info().await.expect("followup IPC");
        assert_eq!(info.host_fingerprint_sha256, host_key.fingerprint_sha256());
        drop(child_ipc);
        parent_task.await.unwrap();
    }
}

#[tokio::test]
async fn prebind_preserves_ipv6_only_and_skips_dual_stack_overlap() {
    let any_v6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0);
    if std::net::UdpSocket::bind(any_v6).is_err() {
        return; // Host has no IPv6 stack.
    }

    // 1. IPV6_V6ONLY survives SCM_RIGHTS transfer (corresponding IPv4 port remains free).
    let mut v6_only_cfg = base_udp_only_config(vec![any_v6]);
    v6_only_cfg.ipv6_only = true;
    let prebound = prebind_configured_listeners(&v6_only_cfg).expect("prebind v6-only");
    let v6_port = prebound.bound_addrs()[0].port();

    let (mut p_sock, mut c_sock) = UnixStream::pair().unwrap();
    let send_task = tokio::spawn(async move {
        send_prebound_listeners(&mut p_sock, prebound).await.unwrap();
    });
    let received: PreboundListeners = recv_prebound_listeners(&mut c_sock).await.unwrap();
    send_task.await.unwrap();

    assert_eq!(received.bound_addrs()[0].port(), v6_port);
    let _v4_udp = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, v6_port))
        .expect("IPv4 UDP port must remain free when IPV6_V6ONLY=true");
    drop(received);

    // 2. Dual-stack `[::]:P` + `0.0.0.0:P` overlap skips duplicate IPv4 AddrInUse cleanly.
    let probe = std::net::UdpSocket::bind(any_v6).unwrap();
    let shared_port = probe.local_addr().unwrap().port();
    drop(probe);

    let overlap_cfg = base_udp_only_config(vec![
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), shared_port),
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), shared_port),
    ]);
    let overlap_bound =
        prebind_configured_listeners(&overlap_cfg).expect("dual-stack overlap must succeed");
    assert!(!overlap_bound.is_empty());
    assert!(
        overlap_bound
            .bound_addrs()
            .iter()
            .all(|a| a.port() == shared_port)
    );
}

#[path = "audit7b_regressions.rs"]
mod audit7b_regressions;

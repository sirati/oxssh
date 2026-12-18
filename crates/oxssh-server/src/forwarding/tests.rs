use super::*;
use oxssh_config::{AllowForwarding, ServerConfig};
use oxssh_ssh2::default_authorized_permissions;

#[cfg(unix)]
#[test]
fn listener_cleanup_preserves_replacement_files() {
    let path = std::env::temp_dir().join(format!("oxssh-{}", rand::random::<u64>()));
    let _listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
    let guard = StreamLocalListenerGuard {
        stop_tx: watch::channel(false).0,
        socket_path: path.clone(),
        identity: socket_identity(&path).unwrap(),
    };
    std::fs::remove_file(&path).unwrap();
    std::fs::File::create_new(&path).unwrap();
    drop(guard);
    assert!(path.is_file());
    std::fs::remove_file(path).unwrap();
}

#[test]
fn forwarding_policy_enforces_server_and_key_restrictions() {
    let cfg = ServerConfig {
        allow_tcp_forwarding: AllowForwarding::Local,
        allow_udp_forwarding: AllowForwarding::Remote,
        permit_open: vec!["127.0.0.1:8080".into()],
        permit_listen: vec!["127.0.0.1:9000".into()],
        gateway_ports: ServerGatewayPorts::No,
        x11_forwarding: false,
        permit_tunnel: PermitTunnel::PointToPoint,
        ..Default::default()
    };

    let eff = cfg.resolve_for_login("alice", &[], IpAddr::V4(Ipv4Addr::LOCALHOST));
    let mut perms = default_authorized_permissions();
    let pol = ForwardingPolicy::new(&eff, &perms);

    assert!(pol.check_local_tcp("127.0.0.1", 8080).is_ok());
    assert!(pol.check_local_tcp("127.0.0.1", 9999).is_err());
    assert!(pol.check_remote_tcp("127.0.0.1", 9000).is_err());
    assert!(pol.check_local_udp("127.0.0.1", 8080).is_err());
    assert!(pol.check_remote_udp("127.0.0.1", 9000).is_ok());
    assert!(pol.check_x11_forwarding().is_err());
    assert!(pol.check_tunnel(TunnelMode::PointToPoint).is_ok());
    assert!(pol.check_tunnel(TunnelMode::Ethernet).is_err());
    assert_eq!(pol.resolve_bind_host("0.0.0.0"), "127.0.0.1");

    // Key-level restriction must further narrow permissions.
    perms.allow_port_forwarding = false;
    perms.allow_agent_forwarding = false;
    let pol2 = ForwardingPolicy::new(&eff, &perms);
    assert!(pol2.check_agent_forwarding().is_err());
    assert!(pol2.check_tunnel(TunnelMode::PointToPoint).is_err());
}

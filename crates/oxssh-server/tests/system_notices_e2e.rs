//! End-to-end integration tests for system broadcast notices (`Shutdown`, `Reboot`,
//! `Sleep`, `Hibernate`, `Resume`, `Wall`, `NoLogin`, scheduled shutdown cancellation,
//! Linux `systemd-logind` D-Bus signals, and `/run/nologin` enforcement) across both
//! `oxssh/1` QUIC and `SSH-2.0` TCP clients.

#![forbid(unsafe_code)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use oxssh_config::{PermitRootLogin, ServerConfig};
use oxssh_core::{OxError, TransportMode};
use oxssh_crypto::{AuthorizedKeysVerifier, HostKeyPair, HostKeyPolicy, KnownHostsStore};
use oxssh_platform::{
    CANCELLED_SHUTDOWN_MESSAGE, SystemNoticeMonitorConfig,
};
use oxssh_proto::{SystemNoticeEvent, SystemNoticeKind};
use oxssh_server::{RunningServer, RunningServerOptions, ServerAuthOverrides};
use oxssh_ssh2::{
    SessionChannelEvent, Ssh2AuthConfig, Ssh2Client, Ssh2ClientConfig,
};
use oxssh_transport::{ConnectParams, HandshakeRacer, RacedConnection, UnifiedAuthConfig};
use rand::RngCore;
use ssh_key::getrandom::SysRng;
use ssh_key::rand_core::UnwrapErr;
use ssh_key::{Algorithm, PrivateKey};
use tokio::time::timeout;

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let mut rnd = [0u8; 8];
        rand::rng().fill_bytes(&mut rnd);
        let path = std::env::temp_dir().join(format!("{prefix}-{}", hex::encode(rnd)));
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn gen_ed25519_key() -> PrivateKey {
    let mut rng = UnwrapErr(SysRng);
    PrivateKey::random(&mut rng, Algorithm::Ed25519).expect("gen ed25519 key")
}

fn verifier_for_keys(keys: &[&PrivateKey]) -> AuthorizedKeysVerifier {
    let lines: Vec<String> = keys
        .iter()
        .map(|k| k.public_key().to_openssh().unwrap())
        .collect();
    AuthorizedKeysVerifier::parse(&lines.join("\n"))
}

fn make_connect_params(
    port: u16,
    username: &str,
    key: PrivateKey,
    mode: TransportMode,
) -> ConnectParams {
    let mut p = ConnectParams::new(
        "localhost",
        port,
        UnifiedAuthConfig::with_private_key(username, key),
    );
    p.connect_host = Some("127.0.0.1".to_owned());
    p.transport_mode = mode;
    p.host_key_policy = HostKeyPolicy::AcceptNew;
    p.known_hosts = KnownHostsStore::default();
    p.connect_timeout = Duration::from_secs(10);
    p
}

fn base_server_config() -> ServerConfig {
    let mut cfg = ServerConfig {
        listen_addrs: vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)],
        udp_enabled: true,
        tcp_enabled: true,
        print_motd: false,
        permit_root_login: PermitRootLogin::Yes,
        ..Default::default()
    };
    cfg.per_source_penalties.enabled = false;
    cfg
}

fn make_server_options(
    cfg: ServerConfig,
    host_key: HostKeyPair,
    base_dir: &Path,
    user_keys: &[&PrivateKey],
    notice_cfg: SystemNoticeMonitorConfig,
) -> RunningServerOptions {
    let mut opts = RunningServerOptions::new(
        cfg,
        host_key,
        base_dir.join("data"),
        base_dir.join("sessions"),
    );
    opts.strict_modes = false;
    opts.auth_overrides = ServerAuthOverrides {
        static_authorized_keys: Some(Arc::new(verifier_for_keys(user_keys))),
        allow_virtual_users: true,
        ..ServerAuthOverrides::default()
    };
    // Map all virtual fixture names to the test process. A production
    // unprivileged daemon cannot log in as the actual system root account.
    opts.single_user = true;
    opts.system_notice_config = notice_cfg;
    opts
}

#[tokio::test]
async fn e2e_injected_system_notices_delivered_to_ox_quic_and_ssh2_clients() {
    let tmp = TempDirGuard::new("oxsshd-notices-e2e");
    let host_key = HostKeyPair::generate_ed25519("test").expect("host key");
    let user_key = gen_ed25519_key();

    let opts = make_server_options(
        base_server_config(),
        host_key,
        tmp.path(),
        &[&user_key],
        SystemNoticeMonitorConfig::disabled(),
    );
    let server = RunningServer::start(opts).await.expect("start server");
    let port = server.local_addr().port();

    // 1. Connect two `oxssh/1` QUIC clients.
    let RacedConnection::OxQuic(client_a) = HandshakeRacer::connect(make_connect_params(
        port,
        "alice",
        user_key.clone(),
        TransportMode::Quic,
    ))
    .await
    .expect("connect oxssh client A") else {
        panic!("expected OxQuic client A");
    };
    let RacedConnection::OxQuic(client_b) = HandshakeRacer::connect(make_connect_params(
        port,
        "bob",
        user_key.clone(),
        TransportMode::Quic,
    ))
    .await
    .expect("connect oxssh client B") else {
        panic!("expected OxQuic client B");
    };

    let mut rx_a = client_a.system_notice_rx();
    let mut rx_b = client_b.system_notice_rx();

    // 2. Connect a standard TCP `SSH-2.0` client with an active session channel.
    let RacedConnection::Ssh2(ssh2_client) = HandshakeRacer::connect(make_connect_params(
        port,
        "carol",
        user_key.clone(),
        TransportMode::Ssh2Tcp,
    ))
    .await
    .expect("connect SSH-2.0 client") else {
        panic!("expected Ssh2 client");
    };
    let ssh2_chan = ssh2_client.open_session().await.expect("open ssh2 session");
    ssh2_chan
        .exec("echo READY; sleep 10", true)
        .await
        .expect("exec ssh2");
    let (mut ssh2_reader, _ssh2_writer) = ssh2_chan.split();

    // Wait until the SSHv2 channel is fully active and printing READY.
    timeout(Duration::from_secs(5), async {
        let mut seen = Vec::new();
        while let Some(ev) = ssh2_reader.next_event().await {
            if let SessionChannelEvent::Stdout(data) = ev {
                seen.extend_from_slice(&data);
                if String::from_utf8_lossy(&seen).contains("READY") {
                    break;
                }
            }
        }
    })
    .await
    .expect("ssh2 channel READY timeout");

    // 3. Inject Shutdown, Sleep, Hibernate, Resume, and Wall notices deterministically!
    let expected = vec![
        SystemNoticeEvent {
            kind: SystemNoticeKind::Shutdown,
            message: "The system is going down for shutdown/reboot NOW!".into(),
            scheduled_unix_secs: Some(1_800_000_000),
        },
        SystemNoticeEvent::new(
            SystemNoticeKind::Sleep,
            "The system is going to sleep / hibernate NOW!",
        ),
        SystemNoticeEvent::new(SystemNoticeKind::Hibernate, "System entering hibernation"),
        SystemNoticeEvent::new(
            SystemNoticeKind::Resume,
            "The system has resumed from sleep / hibernate.",
        ),
        SystemNoticeEvent::new(SystemNoticeKind::Wall, "Operator maintenance broadcast"),
    ];

    for notice in &expected {
        let count = server
            .broadcast_system_notice_event(notice.clone())
            .await
            .expect("broadcast_system_notice_event");
        assert!(
            count >= 3,
            "expected delivery to 2 oxssh/1 clients + 1 SSH-2.0 client, got {count}"
        );
    }

    // 4. Verify BOTH `oxssh/1` clients received all 5 notices in exact order.
    for want in &expected {
        let got_a = timeout(Duration::from_secs(5), rx_a.recv())
            .await
            .expect("client A notice timeout")
            .expect("client A notice recv");
        assert_eq!(&got_a, want);

        let got_b = timeout(Duration::from_secs(5), rx_b.recv())
            .await
            .expect("client B notice timeout")
            .expect("client B notice recv");
        assert_eq!(&got_b, want);
    }

    // 5. Verify the `SSH-2.0` client ALSO received all 5 broadcast banners on stderr!
    let mut ssh2_stderr = String::new();
    timeout(Duration::from_secs(5), async {
        while let Some(ev) = ssh2_reader.next_event().await {
            if let SessionChannelEvent::Stderr(data) = ev {
                ssh2_stderr.push_str(&String::from_utf8_lossy(&data));
                if expected.iter().all(|n| ssh2_stderr.contains(&n.message)) {
                    break;
                }
            }
        }
    })
    .await
    .expect("ssh2 stderr broadcast timeout");

    for want in &expected {
        assert!(
            ssh2_stderr.contains(&format!("({})", want.kind)),
            "SSHv2 stderr missing kind ({}): {ssh2_stderr:?}",
            want.kind
        );
        assert!(
            ssh2_stderr.contains(&want.message),
            "SSHv2 stderr missing message {:?}: {ssh2_stderr:?}",
            want.message
        );
    }

    client_a.close();
    client_b.close();
    let _ = ssh2_client.disconnect().await;
    server.shutdown().await;
}

#[tokio::test]
async fn e2e_scheduled_shutdown_cancel_and_nologin_enforcement() {
    let tmp = TempDirGuard::new("oxsshd-nologin-e2e");
    let host_key = HostKeyPair::generate_ed25519("test").expect("host key");
    let user_key = gen_ed25519_key();

    let sched_path = tmp.path().join("scheduled");
    let nologin_path = tmp.path().join("nologin");

    let mut notice_cfg = SystemNoticeMonitorConfig::disabled();
    notice_cfg.scheduled_shutdown_path = Some(sched_path.clone());
    notice_cfg.nologin_paths = vec![nologin_path.clone()];
    notice_cfg.poll_interval = Duration::from_millis(50);

    let opts = make_server_options(
        base_server_config(),
        host_key,
        tmp.path(),
        &[&user_key],
        notice_cfg,
    );
    let server = RunningServer::start(opts).await.expect("start server");
    let port = server.local_addr().port();

    // Connect an `oxssh/1` client before shutdown/nologin files appear.
    let RacedConnection::OxQuic(alice) = HandshakeRacer::connect(make_connect_params(
        port,
        "alice",
        user_key.clone(),
        TransportMode::Quic,
    ))
    .await
    .expect("connect alice") else {
        panic!("expected OxQuic");
    };
    let mut rx = alice.system_notice_rx();

    // 1. Write scheduled reboot file -> client receives Reboot notice!
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let deadline = now_secs + 600;
    std::fs::write(
        &sched_path,
        format!("USEC={}000000\nMODE=reboot\nWALL_MESSAGE=E2E scheduled reboot\n", deadline),
    )
    .unwrap();

    let ev1 = timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("scheduled reboot timeout")
        .expect("scheduled reboot recv");
    assert_eq!(ev1.kind, SystemNoticeKind::Reboot);
    assert_eq!(ev1.scheduled_unix_secs, Some(deadline));
    assert!(ev1.message.contains("E2E scheduled reboot"));

    // 2. Remove scheduled file before deadline -> cancellation broadcast!
    std::fs::remove_file(&sched_path).unwrap();
    let ev2 = timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("cancel timeout")
        .expect("cancel recv");
    assert_eq!(ev2.kind, SystemNoticeKind::General);
    assert_eq!(ev2.message, CANCELLED_SHUTDOWN_MESSAGE);

    // 3. Create nologin file -> connected client receives NoLogin notice!
    std::fs::write(&nologin_path, "System locked for urgent upgrade\n").unwrap();
    let ev3 = timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("nologin notice timeout")
        .expect("nologin notice recv");
    assert_eq!(ev3.kind, SystemNoticeKind::NoLogin);
    assert_eq!(ev3.message, "System locked for urgent upgrade");

    // 4. New non-root `oxssh/1` login MUST be rejected with the nologin message!
    let err = HandshakeRacer::connect(make_connect_params(
        port,
        "bob",
        user_key.clone(),
        TransportMode::Quic,
    ))
    .await
    .expect_err("non-root oxssh/1 login must be rejected while nologin exists");
    assert!(
        matches!(err, OxError::AuthFailed(_)),
        "expected AuthFailed, got {err:?}"
    );
    assert!(
        err.to_string().contains("System locked for urgent upgrade"),
        "expected nologin message in error, got: {err}"
    );

    // 5. New non-root `SSH-2.0` login MUST see the nologin banner AND fail authentication!
    let mut ssh2_cfg = Ssh2ClientConfig::new("127.0.0.1", port);
    ssh2_cfg.host_key_policy = HostKeyPolicy::AcceptNew;
    let ssh2_bob = Ssh2Client::connect_tcp(("127.0.0.1", port), ssh2_cfg)
        .await
        .expect("tcp connect ssh2");
    let auth_res = ssh2_bob
        .authenticate(&Ssh2AuthConfig::with_private_key("bob", user_key.clone()))
        .await;
    assert!(
        auth_res.is_err(),
        "non-root SSH-2.0 login must be denied while nologin exists"
    );
    let banner = ssh2_bob.auth_banner().unwrap_or_default();
    assert!(
        banner.contains("System locked for urgent upgrade"),
        "expected SSH-2.0 auth banner to contain nologin message, got: {banner:?}"
    );
    let _ = ssh2_bob.disconnect().await;

    // 6. Root login MUST still succeed while nologin is active (OpenSSH `sshd` parity)!
    let RacedConnection::OxQuic(root_client) = HandshakeRacer::connect(make_connect_params(
        port,
        "root",
        user_key.clone(),
        TransportMode::Quic,
    ))
    .await
    .expect("root login must succeed while nologin is active") else {
        panic!("expected OxQuic root client");
    };
    root_client.close();

    // 7. Removing nologin restores non-root logins immediately.
    std::fs::remove_file(&nologin_path).unwrap();
    let RacedConnection::OxQuic(bob_ok) = HandshakeRacer::connect(make_connect_params(
        port,
        "bob",
        user_key,
        TransportMode::Quic,
    ))
    .await
    .expect("bob login should succeed after nologin removal") else {
        panic!("expected OxQuic bob client");
    };
    bob_ok.close();

    alice.close();
    server.shutdown().await;
}

#[cfg(unix)]
#[tokio::test]
async fn e2e_mock_dbus_logind_signals_broadcast_to_connected_client() {
    use oxssh_platform::encode_dbus_login1_bool_signal;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UnixListener;

    let tmp = TempDirGuard::new("oxsshd-dbus-e2e");
    let sock_path = tmp.path().join("system_bus_socket");
    let listener = UnixListener::bind(&sock_path).expect("bind mock dbus socket");

    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<()>();
    let (trigger_tx, trigger_rx) = tokio::sync::oneshot::channel::<()>();

    let dbus_task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept dbus");
        // Read SASL AUTH EXTERNAL line.
        let mut line = Vec::new();
        let mut b = [0u8; 1];
        while !line.ends_with(b"\r\n") {
            stream.read_exact(&mut b).await.unwrap();
            line.push(b[0]);
        }
        stream
            .write_all(b"OK fedcba9876543210fedcba9876543210\r\n")
            .await
            .unwrap();
        // Read BEGIN line.
        line.clear();
        while !line.ends_with(b"\r\n") {
            stream.read_exact(&mut b).await.unwrap();
            line.push(b[0]);
        }
        // Drain Hello + AddMatch frames.
        for _ in 0..2 {
            let mut hdr = [0u8; 16];
            stream.read_exact(&mut hdr).await.unwrap();
            let body_len = u32::from_le_bytes(hdr[4..8].try_into().unwrap()) as usize;
            let fields_len = u32::from_le_bytes(hdr[12..16].try_into().unwrap()) as usize;
            let aligned = ((16 + fields_len) + 7) & !7;
            let rem = aligned + body_len - 16;
            let mut rest = vec![0u8; rem];
            stream.read_exact(&mut rest).await.unwrap();
        }
        let _ = ready_tx.send(());
        let _ = trigger_rx.await;

        let s1 = encode_dbus_login1_bool_signal(1, "PrepareForSleep", true, true);
        let s2 = encode_dbus_login1_bool_signal(2, "PrepareForSleep", false, true);
        let s3 = encode_dbus_login1_bool_signal(3, "PrepareForShutdown", true, true);
        stream.write_all(&s1).await.unwrap();
        stream.write_all(&s2).await.unwrap();
        stream.write_all(&s3).await.unwrap();
        stream.flush().await.unwrap();
    });

    let host_key = HostKeyPair::generate_ed25519("test").expect("host key");
    let user_key = gen_ed25519_key();
    let mut notice_cfg = SystemNoticeMonitorConfig::disabled();
    notice_cfg.dbus_socket_path = Some(sock_path);
    notice_cfg.poll_interval = Duration::from_secs(60);

    let opts = make_server_options(
        base_server_config(),
        host_key,
        tmp.path(),
        &[&user_key],
        notice_cfg,
    );
    let server = RunningServer::start(opts).await.expect("start server");
    timeout(Duration::from_secs(5), ready_rx)
        .await
        .expect("dbus ready timeout")
        .expect("dbus ready");

    let RacedConnection::OxQuic(client) = HandshakeRacer::connect(make_connect_params(
        server.local_addr().port(),
        "alice",
        user_key,
        TransportMode::Quic,
    ))
    .await
    .expect("connect client") else {
        panic!("expected OxQuic");
    };
    let mut rx = client.system_notice_rx();

    let _ = trigger_tx.send(());

    let e1 = timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("sleep timeout")
        .expect("sleep recv");
    assert_eq!(e1.kind, SystemNoticeKind::Sleep);

    let e2 = timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("resume timeout")
        .expect("resume recv");
    assert_eq!(e2.kind, SystemNoticeKind::Resume);

    let e3 = timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("shutdown timeout")
        .expect("shutdown recv");
    assert_eq!(e3.kind, SystemNoticeKind::Shutdown);

    dbus_task.await.expect("dbus task");
    client.close();
    server.shutdown().await;
}

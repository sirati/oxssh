use std::io::Read as _;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::fd::{AsFd, OwnedFd};
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use oxssh_core::OxError;
use oxssh_platform::UserIdentity;
use oxssh_server::privsep_ipc::{
    PreboundAddress, PreboundListeners, adopt_privsep_ipc_stream_from_stdin,
    recv_prebound_listeners, resolve_privsep_identity_with, send_prebound_listeners,
};
use oxssh_server::write_framed;
use rustix::io::{FdFlags, fcntl_getfd};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::process::Command;
use tokio::time::timeout;

use super::TempDirGuard;

const ADOPT_CTRL_ENV: &str = "OXSSH_TEST_ADOPT_STDIN_CTRL_SOCK";
const ADOPT_TEST_NAME: &str = "scm_rights_transfer::audit7b_regressions::adopt_privsep_ipc_stream_rebinds_stdin_to_devnull_and_eof_on_drop";

#[tokio::test]
async fn adopt_privsep_ipc_stream_rebinds_stdin_to_devnull_and_eof_on_drop() {
    if let Some(ctrl_path) = std::env::var_os(ADOPT_CTRL_ENV) {
        let mut ctrl = timeout(Duration::from_secs(5), UnixStream::connect(ctrl_path))
            .await
            .expect("child ctrl connect timeout")
            .expect("child ctrl connect");

        let mut ipc = adopt_privsep_ipc_stream_from_stdin()
            .expect("adopt_privsep_ipc_stream_from_stdin must succeed");

        let stdin_stat = rustix::fs::fstat(std::io::stdin()).expect("fstat stdin");
        let devnull = std::fs::File::open("/dev/null").expect("open /dev/null");
        let devnull_stat = rustix::fs::fstat(&devnull).expect("fstat /dev/null");
        assert_eq!(
            (stdin_stat.st_dev, stdin_stat.st_ino),
            (devnull_stat.st_dev, devnull_stat.st_ino),
            "FD 0 must point to /dev/null after adoption"
        );
        assert!(
            !fcntl_getfd(std::io::stdin())
                .unwrap()
                .contains(FdFlags::CLOEXEC)
        );
        assert!(fcntl_getfd(ipc.as_fd()).unwrap().contains(FdFlags::CLOEXEC));

        let mut stdin_buf = [0u8; 8];
        assert_eq!(std::io::stdin().read(&mut stdin_buf).unwrap(), 0);

        let mut ping = [0u8; 4];
        timeout(Duration::from_secs(5), ipc.read_exact(&mut ping))
            .await
            .expect("child IPC ping timeout")
            .expect("child IPC ping");
        assert_eq!(&ping, b"ping");
        ipc.write_all(b"pong").await.expect("child IPC pong");
        ipc.flush().await.expect("child IPC flush");

        // Dropping the adopted UnixStream must close the sole child reference
        // to the IPC socketpair immediately while this process stays alive.
        drop(ipc);

        let mut release = [0u8; 1];
        let _ = timeout(Duration::from_secs(5), ctrl.read(&mut release)).await;
        return;
    }

    let tmp = TempDirGuard::new("oxsshd-adopt-stdin");
    let ctrl_path = tmp.path().join("ctrl.sock");
    let ctrl_listener = UnixListener::bind(&ctrl_path).expect("bind ctrl sock");

    let (parent_std, child_std) = std::os::unix::net::UnixStream::pair().expect("socketpair");
    parent_std.set_nonblocking(true).expect("nonblocking");
    let mut parent_ipc = UnixStream::from_std(parent_std).expect("from_std");

    // Pre-seed IPC bytes before spawning so a broken child reading stdin would steal them.
    parent_ipc.write_all(b"ping").await.expect("write ping");
    parent_ipc.flush().await.expect("flush ping");

    let mut cmd = Command::new(std::env::current_exe().expect("current_exe"));
    cmd.arg("--exact")
        .arg(ADOPT_TEST_NAME)
        .env(ADOPT_CTRL_ENV, &ctrl_path)
        .stdin(Stdio::from(OwnedFd::from(child_std)))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().expect("spawn adopt stdin child");
    drop(cmd);

    let (mut ctrl, _) = timeout(Duration::from_secs(5), ctrl_listener.accept())
        .await
        .expect("accept ctrl timeout")
        .expect("accept ctrl");

    let mut pong = [0u8; 4];
    timeout(Duration::from_secs(5), parent_ipc.read_exact(&mut pong))
        .await
        .expect("parent IPC pong timeout")
        .expect("parent IPC pong");
    assert_eq!(&pong, b"pong");

    let mut eof_buf = [0u8; 1];
    let n = timeout(Duration::from_secs(5), parent_ipc.read(&mut eof_buf))
        .await
        .expect("dropping adopted UnixStream must immediately yield EOF on parent")
        .expect("parent IPC EOF read");
    assert_eq!(n, 0, "expected clean EOF on parent IPC end");
    assert!(
        child.try_wait().expect("try_wait").is_none(),
        "child process must still be alive when parent observes IPC EOF"
    );

    ctrl.write_all(b"Q").await.expect("release child");
    drop(ctrl);

    let output = timeout(Duration::from_secs(5), child.wait_with_output())
        .await
        .expect("child exit timeout")
        .expect("child wait_with_output");
    assert!(
        output.status.success(),
        "child failed ({:?})\nstdout: {}\nstderr: {}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[tokio::test]
async fn send_and_recv_prebound_listeners_validate_empty_groups_and_dual_bound_addrs() {
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 2222);

    // 1. send_prebound_listeners rejects empty PreboundAddress BEFORE sending manifest.
    let (mut p_sock, mut c_sock) = UnixStream::pair().expect("socketpair");
    let empty_group = PreboundListeners {
        addresses: vec![PreboundAddress {
            configured_addr: addr,
            bound_addr: addr,
            tcp_listener: None,
            udp_socket: None,
        }],
    };
    let err = send_prebound_listeners(&mut p_sock, empty_group)
        .await
        .expect_err("empty PreboundAddress must be rejected");
    assert!(matches!(err, OxError::Config(_)), "unexpected error: {err}");
    drop(p_sock);
    let mut leaked = [0u8; 1];
    assert_eq!(
        c_sock.read(&mut leaked).await.expect("read after reject"),
        0,
        "send_prebound_listeners must not write manifest on empty group"
    );

    // 2. recv_prebound_listeners rejects unreferenced group_index BEFORE READY_BYTE.
    for manifest in [
        serde_json::json!({
            "version": 1, "groups": 2,
            "entries": [{
                "group_index": 0, "configured_addr": "127.0.0.1:2222",
                "bound_addr": "127.0.0.1:2222", "kind": "Udp"
            }]
        }),
        serde_json::json!({ "version": 1, "groups": 1, "entries": [] }),
    ] {
        let (mut p_sock, mut c_sock) = UnixStream::pair().expect("socketpair");
        write_framed(&mut p_sock, &manifest)
            .await
            .expect("write malformed manifest");
        let err = recv_prebound_listeners(&mut c_sock)
            .await
            .expect_err("unreferenced group_index must fail");
        assert!(
            matches!(err, OxError::Protocol(ref msg) if msg.contains("empty address group")),
            "unexpected error: {err}"
        );
        drop(c_sock);
        let mut ready = [0u8; 1];
        assert_eq!(
            p_sock.read(&mut ready).await.expect("read ready"),
            0,
            "recv_prebound_listeners must reject unreferenced group_index before READY_BYTE"
        );
    }

    // 3. recv_prebound_listeners rejects a dual TCP+UDP group with mismatched bound_addrs.
    let tcp = std::net::TcpListener::bind("127.0.0.1:0").expect("bind tcp");
    let tcp_addr = tcp.local_addr().expect("tcp local_addr");
    let udp = loop {
        let candidate = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind udp");
        if candidate.local_addr().expect("udp local_addr") != tcp_addr {
            break candidate;
        }
    };
    let mismatched = PreboundListeners {
        addresses: vec![PreboundAddress {
            configured_addr: tcp_addr,
            bound_addr: tcp_addr,
            tcp_listener: Some(tcp),
            udp_socket: Some(udp),
        }],
    };
    let (mut p_sock, mut c_sock) = UnixStream::pair().expect("socketpair");
    let send_task =
        tokio::spawn(async move { send_prebound_listeners(&mut p_sock, mismatched).await });
    let err = recv_prebound_listeners(&mut c_sock)
        .await
        .expect_err("mismatched dual TCP+UDP bound_addrs must be rejected");
    assert!(
        matches!(err, OxError::Protocol(ref msg) if msg.contains("mismatched bound_addr")),
        "unexpected error: {err}"
    );
    drop(c_sock);
    assert!(
        timeout(Duration::from_secs(5), send_task)
            .await
            .expect("send task timeout")
            .expect("send task join")
            .is_err(),
        "sender must fail cleanly when receiver rejects mismatched dual bound_addrs"
    );
}

fn fake_identity(name: &str, uid: u32) -> UserIdentity {
    UserIdentity {
        username: name.to_owned(),
        uid,
        gid: uid,
        supplementary_gids: vec![uid],
        home_dir: PathBuf::from("/var/empty"),
        shell: PathBuf::from("/usr/bin/false"),
    }
}

#[test]
fn privsep_user_lookup_priority_includes_macos_underscore_sshd_before_nobody() {
    // Full fallback order when none exist.
    let mut tried = Vec::new();
    let err = resolve_privsep_identity_with("_oxssh", |name| {
        tried.push(name.to_owned());
        Err(OxError::PermissionDenied(format!("missing {name}")))
    })
    .expect_err("all missing must fail");
    assert_eq!(tried, vec!["_oxssh", "sshd", "_sshd", "nobody"]);
    assert!(err.to_string().contains("_sshd"), "unexpected error: {err}");

    // macOS layout: `_sshd` exists alongside `nobody` (no `_oxssh`, no `sshd`).
    let mut mac_tried = Vec::new();
    let mac_id = resolve_privsep_identity_with("_oxssh", |name| {
        mac_tried.push(name.to_owned());
        match name {
            "_sshd" => Ok(fake_identity("_sshd", 75)),
            "nobody" => Ok(fake_identity("nobody", 65534)),
            _ => Err(OxError::PermissionDenied("not found".into())),
        }
    })
    .expect("macOS _sshd must be selected");
    assert_eq!(mac_id.username, "_sshd");
    assert_eq!(mac_tried, vec!["_oxssh", "sshd", "_sshd"]);

    // Final fallback to `nobody` when `_oxssh`, `sshd`, and `_sshd` are all absent.
    let nobody = resolve_privsep_identity_with("_oxssh", |name| match name {
        "nobody" => Ok(fake_identity("nobody", 65534)),
        _ => Err(OxError::PermissionDenied("not found".into())),
    })
    .expect("nobody fallback must work");
    assert_eq!(nobody.username, "nobody");

    // Root UID (0) must always be rejected fail-closed.
    let root_err = resolve_privsep_identity_with("root", |_| Ok(fake_identity("root", 0)))
        .expect_err("uid 0 must be rejected");
    assert!(
        matches!(root_err, OxError::PermissionDenied(ref msg) if msg.contains("non-root")),
        "unexpected error: {root_err}"
    );
}

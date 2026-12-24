use std::os::fd::OwnedFd;
use std::process::Stdio;

use oxssh_server::backend::run_privsep_net_child_with_prebound;
use oxssh_server::privsep_ipc::{
    PreboundListeners, prebind_configured_listeners, recv_prebound_listeners,
    send_prebound_listeners,
};
use tokio::net::UnixStream;
use tokio::process::Command;

use super::*;

#[tokio::test]
async fn privsep_net_child_adopts_multi_port_prebound_udp_over_scm_rights() {
    let tmp = TempDirGuard::new("oxsshd-privsep-multi");
    let host_key = Arc::new(HostKeyPair::generate_ed25519("privsep-multi-host").unwrap());
    let user_key = gen_ed25519_key();

    let addrs = pick_distinct_loopback_ports(2);
    let cfg = base_udp_only_config(addrs.clone());
    let prebound = prebind_configured_listeners(&cfg).expect("prebind 2 UDP ports");
    assert_eq!(prebound.bound_addrs(), addrs);

    let (_cfg_tx, cfg_rx) = watch::channel(Arc::new(cfg.clone()));
    let parent_auth = PrivsepAuthHandle::in_process(InProcessPrivsepConfig {
        host_key: Arc::clone(&host_key),
        config_rx: cfg_rx,
        sessions_dir: tmp.path().join("sessions"),
        single_user: false,
        strict_modes: false,
        use_subprocess_holders: false,
        holder_executable: None,
        overrides: ServerAuthOverrides {
            static_authorized_keys: Some(Arc::new(verifier_for_key(&user_key))),
            allow_virtual_users: true,
            ..ServerAuthOverrides::default()
        },
    });

    let (mut parent_sock, mut child_sock) = UnixStream::pair().expect("UnixStream::pair");
    let send_task = tokio::spawn(async move {
        send_prebound_listeners(&mut parent_sock, prebound)
            .await
            .expect("send_prebound_listeners");
        parent_sock
    });
    let received_prebound = recv_prebound_listeners(&mut child_sock)
        .await
        .expect("recv_prebound_listeners");
    let parent_sock = send_task.await.unwrap();

    let (p_read, p_write) = parent_sock.into_split();
    let (c_read, c_write) = child_sock.into_split();
    let parent_task = tokio::spawn(async move {
        let _ = PrivsepParentServer::serve(p_read, p_write, parent_auth).await;
    });
    let child_ipc = PrivsepAuthHandle::over_ipc(c_read, c_write);

    let (stop_tx, stop_rx) = watch::channel(false);
    let data_dir = tmp.path().join("data");
    let sessions_dir = tmp.path().join("sessions");
    let child_cfg = cfg.clone();
    let child_task = tokio::spawn(async move {
        run_privsep_net_child_with_prebound(
            child_cfg,
            data_dir,
            sessions_dir,
            child_ipc,
            Some(received_prebound),
            stop_rx,
        )
        .await
        .expect("privsep net child run")
    });

    // Connect independent QUIC clients to BOTH pre-bound UDP ports.
    for (idx, addr) in addrs.iter().enumerate() {
        let client = HandshakeRacer::connect(make_connect_params(
            addr.port(),
            "alice",
            user_key.clone(),
            &host_key,
        ))
        .await
        .expect("QUIC connect to prebound privsep port")
        .into_ox_quic()
        .unwrap();
        let expected_msg = format!("prebound-port-{idx}");
        let (out, _, code) = ox_exec_collect(&client, &format!("printf '{expected_msg}'")).await;
        assert_eq!(out, expected_msg.as_bytes());
        assert_eq!(code, 0);
        client.close();
    }

    let _ = stop_tx.send(true);
    let bound_addrs = timeout(Duration::from_secs(5), child_task)
        .await
        .expect("child shutdown timeout")
        .expect("child join");
    assert_eq!(bound_addrs, addrs);
    let _ = timeout(Duration::from_secs(5), parent_task).await;

    // Empty prebound bundle must error cleanly rather than calling bind(2).
    let (p2, c2) = UnixStream::pair().unwrap();
    let (p2_r, p2_w) = p2.into_split();
    let (c2_r, c2_w) = c2.into_split();
    let (_t2, rx2) = watch::channel(Arc::new(cfg.clone()));
    let auth2 = PrivsepAuthHandle::in_process(InProcessPrivsepConfig {
        host_key,
        config_rx: rx2,
        sessions_dir: tmp.path().join("sessions"),
        single_user: false,
        strict_modes: false,
        use_subprocess_holders: false,
        holder_executable: None,
        overrides: ServerAuthOverrides::default(),
    });
    let p2_task = tokio::spawn(async move {
        let _ = PrivsepParentServer::serve(p2_r, p2_w, auth2).await;
    });
    let (_stop2_tx, stop2_rx) = watch::channel(false);
    let err = run_privsep_net_child_with_prebound(
        cfg,
        tmp.path().join("data"),
        tmp.path().join("sessions"),
        PrivsepAuthHandle::over_ipc(c2_r, c2_w),
        Some(PreboundListeners::default()),
        stop2_rx,
    )
    .await
    .expect_err("empty prebound bundle must fail without binding");
    assert!(
        err.to_string().contains("no pre-bound UDP sockets"),
        "unexpected error: {err}"
    );
    let _ = timeout(Duration::from_secs(5), p2_task).await;
}

#[tokio::test]
async fn real_oxsshd_privsep_net_child_subprocess_adopts_prebound_udp_over_stdin() {
    let tmp = TempDirGuard::new("oxsshd-privsep-subproc");
    let data_dir = tmp.path().join("data");
    let sessions_dir = tmp.path().join("sessions");
    std::fs::create_dir_all(&data_dir).unwrap();
    std::fs::create_dir_all(&sessions_dir).unwrap();

    let host_key = Arc::new(HostKeyPair::generate_ed25519("privsep-subproc-host").unwrap());
    let user_key = gen_ed25519_key();

    // Pre-bind UDP socket in parent BEFORE spawning the real `oxsshd --privsep-net-child` binary.
    let prebind_cfg = base_udp_only_config(vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)]);
    let prebound = prebind_configured_listeners(&prebind_cfg).expect("prebind subprocess UDP");
    let bound_addr = prebound.bound_addrs()[0];

    // Write a minimal child config file pointing at a different unreachable port (port 1)
    // to prove the child adopts the SCM_RIGHTS pre-bound socket and NEVER calls bind(2)
    // on its configured listen_addrs!
    let cfg_path = tmp.path().join("oxsshd.toml");
    std::fs::write(
        &cfg_path,
        "listen_addrs = [\"127.0.0.1:1\"]\nudp_enabled = true\ntcp_enabled = false\nprint_motd = false\n[per_source_penalties]\nenabled = false\n",
    )
    .unwrap();

    let parent_cfg = base_udp_only_config(vec![bound_addr]);
    let (_cfg_tx, cfg_rx) = watch::channel(Arc::new(parent_cfg));
    let parent_auth = PrivsepAuthHandle::in_process(InProcessPrivsepConfig {
        host_key: Arc::clone(&host_key),
        config_rx: cfg_rx,
        sessions_dir: sessions_dir.clone(),
        single_user: false,
        strict_modes: false,
        use_subprocess_holders: false,
        holder_executable: None,
        overrides: ServerAuthOverrides {
            static_authorized_keys: Some(Arc::new(verifier_for_key(&user_key))),
            allow_virtual_users: true,
            ..ServerAuthOverrides::default()
        },
    });

    let (parent_std, child_std) = std::os::unix::net::UnixStream::pair().unwrap();
    parent_std.set_nonblocking(true).unwrap();
    let mut parent_ipc = UnixStream::from_std(parent_std).unwrap();

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_oxsshd"));
    cmd.arg("--privsep-net-child")
        .arg("--udp-only")
        .arg("-f")
        .arg(&cfg_path)
        .arg("--data-dir")
        .arg(&data_dir)
        .arg("--sessions-dir")
        .arg(&sessions_dir)
        .stdin(Stdio::from(OwnedFd::from(child_std)))
        .stdout(Stdio::null())
        .stderr(Stdio::inherit());
    let mut child = cmd.spawn().expect("spawn oxsshd --privsep-net-child");
    drop(cmd);

    timeout(
        Duration::from_secs(10),
        send_prebound_listeners(&mut parent_ipc, prebound),
    )
    .await
    .expect("transfer timeout")
    .expect("send prebound UDP socket to real subprocess");

    let (p_read, p_write) = parent_ipc.into_split();
    let parent_task = tokio::spawn(async move {
        let _ = PrivsepParentServer::serve(p_read, p_write, parent_auth).await;
    });

    let client = HandshakeRacer::connect(make_connect_params(
        bound_addr.port(),
        "alice",
        user_key,
        &host_key,
    ))
    .await
    .expect("QUIC connect to real oxsshd --privsep-net-child subprocess")
    .into_ox_quic()
    .unwrap();

    let (out, _, code) = ox_exec_collect(&client, "printf 'real-subprocess-prebound-ok'").await;
    assert_eq!(out, b"real-subprocess-prebound-ok");
    assert_eq!(code, 0);

    client.close();
    let _ = child.kill().await;
    let _ = child.wait().await;
    let _ = timeout(Duration::from_secs(5), parent_task).await;
}

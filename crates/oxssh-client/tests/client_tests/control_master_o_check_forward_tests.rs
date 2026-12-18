use super::*;

// ============================================================================
// 5. ControlMaster `-O check` / `-O forward` / `-O cancel` / `-O exit` Flow
// ============================================================================

#[tokio::test]
async fn control_master_o_check_forward_cancel_exit_flow() {
    let echo_addr = spawn_tcp_echo_server().await;
    let registry =
        ForwardRegistryActor::spawn(ForwardConnector::DirectLocal, ForwardOptions::default());

    // Wire a real lock-free ChannelMuxBackend driven by our ForwardRegistryHandle.
    let (backend, mut backend_rx) = ChannelMuxBackend::channel(64);
    let reg_clone = registry.clone();
    tokio::spawn(async move {
        while let Some(cmd) = backend_rx.recv().await {
            match cmd {
                BackendCmd::AddForward { spec, reply, .. } => {
                    let res = reg_clone.add_forward(spec).await.map(|e| e.bound_addr);
                    let _ = reply.send(res);
                }
                BackendCmd::CancelForward { spec, reply, .. } => {
                    let res = reg_clone.cancel_forward(&spec).await;
                    let _ = reply.send(res);
                }
                BackendCmd::OpenSession { reply, .. } => {
                    let _ = reply.send(Err(oxssh_core::OxError::Unsupported("mock".into())));
                }
                BackendCmd::Shutdown => break,
            }
        }
    });

    // Unique short control socket path under /tmp (stays well below 104-byte Unix sun_path limit).
    let mut rand_id = [0u8; 6];
    rand::RngCore::fill_bytes(&mut rand::rng(), &mut rand_id);
    let ctl_dir = PathBuf::from(format!("/tmp/oxssh-ctl-test-{}", hex::encode(rand_id)));
    let ctl_path = ctl_dir.join("master.sock");

    let cfg = ControlMasterConfig::new(&ctl_path, ControlPersist::Yes);
    let (_handle, master_join) = ControlMasterActor::spawn(cfg, backend)
        .await
        .expect("spawn ControlMasterActor");

    // 1) `-O check`: master alive, 0 sessions, 0 forwards.
    let check1 = execute_control_command(&ctl_path, ControlCommand::Check, &[])
        .await
        .expect("-O check");
    match check1 {
        ControlCommandOutput::Check(info) => {
            assert_eq!(info.master_pid, std::process::id());
            assert_eq!(info.active_sessions, 0);
            assert_eq!(info.forwards, 0);
        }
        other => panic!("expected Check output, got {other:?}"),
    }

    // 2) `-O forward`: dynamically establish a live `-L` forward through the master.
    let fwd_spec = ForwardSpec::Local {
        bind: ForwardEndpoint::Tcp {
            host: "127.0.0.1".into(),
            port: 0,
        },
        target: ForwardEndpoint::Tcp {
            host: "127.0.0.1".into(),
            port: echo_addr.port(),
        },
    };
    let added_out = execute_control_command(
        &ctl_path,
        ControlCommand::Forward,
        std::slice::from_ref(&fwd_spec),
    )
    .await
    .expect("-O forward");

    let bound_addr: SocketAddr = match added_out {
        ControlCommandOutput::ForwardsAdded(items) => {
            assert_eq!(items.len(), 1);
            items[0]
                .bound_addr
                .parse()
                .expect("valid forwarded socket addr")
        }
        other => panic!("expected ForwardsAdded, got {other:?}"),
    };

    // Confirm `-O check` now reports `forwards == 1` AND the forwarded port relays bytes!
    let check2 = execute_control_command(&ctl_path, ControlCommand::Check, &[])
        .await
        .expect("-O check after forward");
    assert!(matches!(
        check2,
        ControlCommandOutput::Check(info) if info.forwards == 1
    ));

    {
        let mut s = TcpStream::connect(bound_addr)
            .await
            .expect("connect mux forward");
        s.write_all(b"via-control-master").await.unwrap();
        let mut buf = [0u8; 18];
        s.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"via-control-master");
    }

    // 3) `-O cancel`: tear down the forward cleanly.
    let cancel_out = execute_control_command(
        &ctl_path,
        ControlCommand::Cancel,
        std::slice::from_ref(&fwd_spec),
    )
    .await
    .expect("-O cancel");
    assert_eq!(cancel_out, ControlCommandOutput::ForwardsCancelled(1));

    let check3 = execute_control_command(&ctl_path, ControlCommand::Check, &[])
        .await
        .expect("-O check after cancel");
    assert!(matches!(
        check3,
        ControlCommandOutput::Check(info) if info.forwards == 0
    ));

    // 4) `-O exit`: terminate master cleanly.
    let exit_out = execute_control_command(&ctl_path, ControlCommand::Exit, &[])
        .await
        .expect("-O exit");
    assert_eq!(exit_out, ControlCommandOutput::ExitSent);

    let reason = tokio::time::timeout(Duration::from_secs(3), master_join)
        .await
        .expect("master exit timeout")
        .expect("master join");
    assert_eq!(reason, oxssh_mux::MasterExitReason::ExitCommand);

    // Subsequent `-O check` must fail now that master exited.
    assert!(
        execute_control_command(&ctl_path, ControlCommand::Check, &[])
            .await
            .is_err()
    );

    registry.shutdown().await.unwrap();
    let _ = std::fs::remove_dir_all(&ctl_dir);
}

// ============================================================================
// 6. `--doctor` Diagnostic Probe Test
// ============================================================================

#[tokio::test]
async fn doctor_detects_tcp_banner_and_udp_bind() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener.accept().await {
            let _ = sock.write_all(b"SSH-2.0-OxSSH_0.1.0\r\n").await;
        }
    });

    let args =
        CliArgs::parse_from(["--doctor", "-p", &addr.port().to_string(), "127.0.0.1"]).unwrap();
    let resolved = args
        .resolve_config_with_loader(ClientConfigLoader::empty())
        .unwrap();

    let report = run_doctor(&resolved).await;
    assert!(report.dns_latency.is_some());
    assert!(report.tcp_reachable);
    assert_eq!(report.ssh_banner.as_deref(), Some("SSH-2.0-OxSSH_0.1.0"));
    assert!(report.udp_bind_ok);
    let text = report.format_report();
    assert!(text.contains("SSH-2.0-OxSSH_0.1.0"));
    assert!(text.contains("OxSSH Doctor"));
}

use super::*;

#[tokio::test]
async fn stdio_forward_pump_bidirectional_and_eof() {
    let echo_addr = spawn_tcp_echo_server().await;
    let remote = oxssh_client::ForwardedStream::DirectTcp(
        TcpStream::connect(echo_addr).await.expect("connect echo"),
    );

    let (mut stdin_writer, stdin_reader) = tokio::io::duplex(4096);
    let (stdout_writer, mut stdout_reader) = tokio::io::duplex(4096);

    let pump_task = tokio::spawn(oxssh_client::pump_stdio(
        stdin_reader,
        stdout_writer,
        remote,
    ));

    stdin_writer
        .write_all(b"stdio-proxy-command-test")
        .await
        .unwrap();
    stdin_writer.shutdown().await.unwrap();

    let mut received = Vec::new();
    stdout_reader.read_to_end(&mut received).await.unwrap();
    assert_eq!(received, b"stdio-proxy-command-test");

    pump_task.await.unwrap().expect("pump_stdio ok");
}

#[tokio::test]
async fn control_master_o_stop_exits_cleanly() {
    let (backend, mut rx) = ChannelMuxBackend::channel(16);
    tokio::spawn(async move {
        while let Some(cmd) = rx.recv().await {
            if matches!(cmd, BackendCmd::Shutdown) {
                break;
            }
        }
    });

    let mut rand_id = [0u8; 6];
    rand::RngCore::fill_bytes(&mut rand::rng(), &mut rand_id);
    let ctl_dir = PathBuf::from(format!("/tmp/oxssh-stop-test-{}", hex::encode(rand_id)));
    let ctl_path = ctl_dir.join("m.sock");

    let cfg = ControlMasterConfig::new(&ctl_path, ControlPersist::Yes);
    let (_handle, join) = ControlMasterActor::spawn(cfg, backend).await.unwrap();

    let res = execute_control_command(&ctl_path, ControlCommand::Stop, &[])
        .await
        .expect("-O stop");
    assert_eq!(res, ControlCommandOutput::StopSent);

    let reason = tokio::time::timeout(Duration::from_secs(3), join)
        .await
        .expect("stop timeout")
        .unwrap();
    assert_eq!(reason, oxssh_mux::MasterExitReason::StopCommand);
    let _ = std::fs::remove_dir_all(&ctl_dir);
}

#[test]
fn binary_handles_version_config_dump_and_query_flags() {
    let bin = env!("CARGO_BIN_EXE_oxssh");

    // `-V` exits 0 and prints the OxSSH version banner.
    let v_out = std::process::Command::new(bin)
        .arg("-V")
        .output()
        .expect("run oxssh -V");
    assert!(v_out.status.success());
    let v_combined = format!(
        "{}{}",
        String::from_utf8_lossy(&v_out.stdout),
        String::from_utf8_lossy(&v_out.stderr)
    );
    assert!(v_combined.contains(VERSION_STRING));

    // `-G -F none` exits 0 and dumps resolved lowercase OpenSSH + OxSSH config to stdout.
    let g_out = std::process::Command::new(bin)
        .args([
            "-G",
            "-F",
            "none",
            "-p",
            "2222",
            "-l",
            "deploy",
            "--transport",
            "quic",
            "--redundancy",
            "3",
            "app.example.com",
        ])
        .output()
        .expect("run oxssh -G");
    assert!(g_out.status.success());
    let g_stdout = String::from_utf8_lossy(&g_out.stdout);
    assert!(g_stdout.contains("hostname app.example.com\n"));
    assert!(g_stdout.contains("user deploy\n"));
    assert!(g_stdout.contains("port 2222\n"));
    assert!(g_stdout.contains("transportmode quic\n"));
    assert!(g_stdout.contains("redundancymode 3\n"));

    // `-Q kex` exits 0 and lists post-quantum ML-KEM KEX first.
    let q_out = std::process::Command::new(bin)
        .args(["-Q", "kex"])
        .output()
        .expect("run oxssh -Q kex");
    assert!(q_out.status.success());
    let q_stdout = String::from_utf8_lossy(&q_out.stdout);
    assert!(q_stdout.contains("mlkem768x25519-sha256"));
}

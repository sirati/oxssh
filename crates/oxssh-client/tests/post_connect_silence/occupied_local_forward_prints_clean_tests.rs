use super::*;

#[cfg(unix)]
#[tokio::test]
async fn occupied_local_forward_prints_clean_error_before_remote_stdout() {
    let (tmp_dir, key_path, host_key, verifier) = setup_test_keys_and_dir("fwd-err");

    let mut ox_cfg = OxQuicServerConfig::new(
        Arc::clone(&host_key),
        OxServerAuth::authorized_keys(verifier),
    );
    ox_cfg.auth_failure_floor = Duration::ZERO;

    let mut srv_cfg = DualServerConfig::new(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        host_key,
        Some(ox_cfg),
        None,
        None,
    );
    srv_cfg.ddos = DdosConfig::default();
    srv_cfg.ddos.penalties.enabled = false;

    let (server, mut backends) = DualServer::start(srv_cfg).await.expect("start DualServer");
    let port = server.local_addr().port();

    let server_driver = tokio::spawn(async move {
        let mut sid_counter: u8 = 1;
        while let Some(ev) = backends.ox_quic_rx.recv().await {
            if let OxServerEvent::SessionOpen {
                mut send, mut recv, ..
            } = ev
            {
                let tag = sid_counter;
                sid_counter = sid_counter.wrapping_add(1);
                tokio::spawn(async move {
                    let _ = write_message(
                        &mut send,
                        &OxMessage::SessionOpened {
                            session_id: SessionId([tag; 16]),
                            resume_secret: ResumeSecret([0x22; 32]),
                        },
                    )
                    .await;
                    while let Ok(msg) = read_message(&mut recv).await {
                        if let OxMessage::ExecRequest { .. } = msg {
                            let _ = write_message(
                                &mut send,
                                &OxMessage::SessionData {
                                    offset: 0,
                                    is_stderr: false,
                                    compressed_zstd: false,
                                    payload: b"REMOTE_STDOUT_OK\n".to_vec(),
                                },
                            )
                            .await;
                            let _ =
                                write_message(&mut send, &OxMessage::ExitStatus { code: 0 }).await;
                            let _ = send.finish();
                            break;
                        }
                    }
                });
            }
        }
    });

    // Occupy a local loopback port so `-L 127.0.0.1:<occupied_port>:127.0.0.1:9` fails to bind.
    let occupied = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind occupied listener");
    let occupied_port = occupied.local_addr().expect("occupied addr").port();
    let fwd_spec = format!("127.0.0.1:{occupied_port}:127.0.0.1:9");

    // 1. Separate stdout/stderr check without `-v`: stderr must contain clean `oxssh:` error,
    //    NOT `WARN` or `Warning:`, while remote stdout still arrives cleanly.
    let mut cmd = base_oxssh_command(&tmp_dir, &key_path, port);
    cmd.args(["-L", &fwd_spec, "alice@127.0.0.1", "echo_marker"]);
    let out = cmd.output().await.expect("run oxssh with occupied -L");
    assert!(
        out.status.success(),
        "expected exit 0 when ExitOnForwardFailure=no, got {:?}, stderr={}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out.stdout), "REMOTE_STDOUT_OK\n");

    let stderr_str = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr_str.starts_with("oxssh: forward "),
        "expected clean 'oxssh: forward ...' error on stderr, got:\n{stderr_str}"
    );
    assert!(
        stderr_str.contains(&format!("bind [127.0.0.1]:{occupied_port}:")),
        "expected explicit bind address/port in forward error, got:\n{stderr_str}"
    );
    assert!(
        !stderr_str.contains("WARN") && !stderr_str.contains("Warning:"),
        "forward bind failure must be a clean error, NOT a warning:\n{stderr_str}"
    );

    // 2. Chronological ordering check: redirect stdout and stderr to the same append-mode file
    //    and verify the pre-session forward error appears strictly BEFORE remote stdout!
    let combined_path = tmp_dir.join("combined.out");
    let combined_file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&combined_path)
        .expect("open combined output file");
    let combined_stdout = combined_file.try_clone().expect("clone combined file");

    let mut ordered_cmd = base_oxssh_command(&tmp_dir, &key_path, port);
    ordered_cmd
        .args(["-L", &fwd_spec, "alice@127.0.0.1", "echo_marker"])
        .stdout(Stdio::from(combined_stdout))
        .stderr(Stdio::from(combined_file));
    let ordered_status = ordered_cmd
        .status()
        .await
        .expect("run oxssh with merged output");
    assert!(ordered_status.success());

    let combined_text = std::fs::read_to_string(&combined_path).expect("read combined output");
    let err_pos = combined_text
        .find("oxssh: forward ")
        .expect("combined output missing forward error");
    let stdout_pos = combined_text
        .find("REMOTE_STDOUT_OK")
        .expect("combined output missing remote stdout");
    assert!(
        err_pos < stdout_pos,
        "pre-session forward error must appear strictly BEFORE remote stdout:\n{combined_text}"
    );

    // 3. `-q` suppresses the non-fatal forward error cleanly.
    let mut quiet_cmd = base_oxssh_command(&tmp_dir, &key_path, port);
    quiet_cmd.args(["-q", "-L", &fwd_spec, "alice@127.0.0.1", "echo_marker"]);
    let quiet_out = quiet_cmd.output().await.expect("run oxssh -q");
    assert!(quiet_out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&quiet_out.stdout),
        "REMOTE_STDOUT_OK\n"
    );
    assert!(
        quiet_out.stderr.is_empty(),
        "-q must suppress non-fatal forward error, got:\n{}",
        String::from_utf8_lossy(&quiet_out.stderr)
    );

    drop(occupied);
    server_driver.abort();
    server.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

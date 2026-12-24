//! Dual opt-in nested relay over the per-session `0600` `OXSSH_NESTED_SOCK` Unix socket.
use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn send_sock_msg(stream: &mut tokio::net::UnixStream, msg: &AnsiExtMessage) {
    let json = serde_json::to_vec(msg).unwrap();
    stream
        .write_all(&(json.len() as u32).to_be_bytes())
        .await
        .unwrap();
    stream.write_all(&json).await.unwrap();
    stream.flush().await.unwrap();
}

async fn recv_sock_msg(stream: &mut tokio::net::UnixStream) -> AnsiExtMessage {
    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr).await.unwrap();
    let len = u32::from_be_bytes(hdr) as usize;
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body).await.unwrap();
    serde_json::from_slice(&body).unwrap()
}

pub(super) async fn run_dual_opt_in_socket_relay(
    client: &oxssh_transport::OxQuicClient,
    tmp: &TempDirGuard,
    win: WindowSize,
) {
    let sock_file = tmp.path().join("nested_sock.path");
    let grid_file = tmp.path().join("grid_3b.bin");
    let emit_grid_flag = tmp.path().join("emit_grid.flag");
    let grid_done_flag = tmp.path().join("grid_done.flag");
    let finish_flag = tmp.path().join("finish_3b.flag");
    let pty_stdin_capture = tmp.path().join("pty_stdin_3b.bin");

    let grid_bytes = render_discovery_grid(0x1234_5678, 40, 10);
    std::fs::write(&grid_file, &grid_bytes).unwrap();

    let cmd_3b = format!(
        "stty -echo raw 2>/dev/null || true; \
         printf '%s' \"$OXSSH_NESTED_SOCK\" > '{}'; \
         while [ ! -f '{}' ]; do sleep 0.01; done; \
         cat '{}'; \
         touch '{}'; \
         while [ ! -f '{}' ]; do sleep 0.01; done; \
         dd bs=4096 count=1 iflag=nonblock of='{}' 2>/dev/null || true",
        sock_file.display(),
        emit_grid_flag.display(),
        grid_file.display(),
        grid_done_flag.display(),
        finish_flag.display(),
        pty_stdin_capture.display()
    );

    let (_sid, _sec, mut sess_b) = client.open_session(None, false).await.unwrap();
    sess_b
        .request_pty("xterm-256color", win, Vec::new())
        .await
        .unwrap();
    sess_b
        .send_shell_assist_config(true, true, 500)
        .await
        .unwrap();
    sess_b.request_exec(&cmd_3b).await.unwrap();

    let sock_file_c = sock_file.clone();
    let emit_c = emit_grid_flag.clone();
    let done_c = grid_done_flag.clone();
    let finish_c = finish_flag.clone();
    let inner_task = tokio::spawn(async move {
        let sock_path = timeout(Duration::from_secs(5), async {
            loop {
                if let Ok(s) = std::fs::read_to_string(&sock_file_c)
                    && !s.is_empty()
                {
                    break PathBuf::from(s);
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .expect("OXSSH_NESTED_SOCK exported");

        let mut stream = tokio::net::UnixStream::connect(&sock_path)
            .await
            .expect("connect OXSSH_NESTED_SOCK");

        // 1. Inner opts OUT (nonce 100) -> NestedScreenDiff gen 1 MUST be blocked.
        send_sock_msg(
            &mut stream,
            &AnsiExtMessage::ClientBeacon {
                protocol_version: ANSI_EXT_PROTOCOL_VERSION,
                session_nonce: 100,
                advertised_cols: 40,
                advertised_rows: 10,
                shell_assist_opt_in: true,
                nested_passthrough_opt_in: false,
                hop_depth: 0,
            },
        )
        .await;
        let ack_100 = timeout(Duration::from_secs(3), recv_sock_msg(&mut stream))
            .await
            .expect("ack 100");
        assert!(matches!(
            ack_100,
            AnsiExtMessage::ServerAck {
                session_nonce: 100,
                outer_opt_in: true,
                is_tmux_suspected: true,
                request_grid_probe: false,
                ..
            }
        ));
        send_sock_msg(
            &mut stream,
            &encode_nested_screen_diff(0, NestedViewport::full(40, 10), 1, true, b"OPTED_OUT"),
        )
        .await;
        send_sock_msg(&mut stream, &AnsiExtMessage::NestedSessionEnd { session_nonce: 100 }).await;

        // 2. Inner opts IN (nonce 202, 40x10 tmux pane) -> ServerAck + ViewportResolved over socket!
        send_sock_msg(
            &mut stream,
            &AnsiExtMessage::ClientBeacon {
                protocol_version: ANSI_EXT_PROTOCOL_VERSION,
                session_nonce: 202,
                advertised_cols: 40,
                advertised_rows: 10,
                shell_assist_opt_in: true,
                nested_passthrough_opt_in: true,
                hop_depth: 0,
            },
        )
        .await;
        let ack_202 = timeout(Duration::from_secs(3), recv_sock_msg(&mut stream))
            .await
            .expect("ack 202");
        send_sock_msg(
            &mut stream,
            &AnsiExtMessage::GridProbeBegin {
                session_nonce: 202,
                probe_id: 0x1234_5678,
                cols: 40,
                rows: 10,
            },
        )
        .await;
        std::fs::write(&emit_c, b"1").unwrap();
        timeout(Duration::from_secs(3), async {
            while !done_c.exists() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("grid written");
        tokio::time::sleep(Duration::from_millis(80)).await;
        send_sock_msg(
            &mut stream,
            &AnsiExtMessage::GridProbeEnd {
                session_nonce: 202,
                probe_id: 0x1234_5678,
            },
        )
        .await;
        let vp_msg = timeout(Duration::from_secs(3), recv_sock_msg(&mut stream))
            .await
            .expect("viewport resolved over socket");

        send_sock_msg(
            &mut stream,
            &AnsiExtMessage::HistorySync {
                epoch: 9,
                total_available: 1,
                entries: vec!["nested-cmd".into()],
                incremental: false,
            },
        )
        .await;
        send_sock_msg(
            &mut stream,
            &AnsiExtMessage::CompletionCacheUpdate {
                prefix: "git ".into(),
                level: 1,
                is_filepath: false,
                candidates: vec![CompletionCandidate::new("status")],
                exhausted: false,
            },
        )
        .await;
        send_sock_msg(
            &mut stream,
            &encode_nested_screen_diff(0, NestedViewport::full(40, 10), 42, false, b"NESTED_DIFF_OK"),
        )
        .await;
        tokio::time::sleep(Duration::from_millis(80)).await;
        std::fs::write(&finish_c, b"1").unwrap();
        (ack_202, vp_msg)
    });

    let mut assist_msgs_3b = Vec::new();
    timeout(Duration::from_secs(10), async {
        while let Some(msg) = sess_b.recv_message().await.expect("recv") {
            match msg {
                OxMessage::ShellAssistPayload { .. } => {
                    let decoded = decode_shell_assist_payload(&msg)
                        .expect("decode payload")
                        .expect("is payload");
                    assist_msgs_3b.push(decoded);
                }
                OxMessage::ExitStatus { .. } => break,
                _ => {}
            }
        }
    })
    .await
    .expect("3b timed out");

    let (ack_202, vp_msg) = inner_task.await.expect("inner socket task");
    assert!(matches!(
        ack_202,
        AnsiExtMessage::ServerAck {
            session_nonce: 202,
            outer_opt_in: true,
            is_tmux_suspected: true,
            request_grid_probe: false,
            ..
        }
    ));
    assert!(matches!(
        vp_msg,
        AnsiExtMessage::ViewportResolved {
            session_nonce: 202,
            viewport: NestedViewport {
                col: 0,
                row: 0,
                cols: 40,
                rows: 10,
                full_screen: false,
            }
        }
    ));
    assert!(
        std::fs::read(&pty_stdin_capture).unwrap_or_default().is_empty(),
        "OXSSH_NESTED_SOCK replies must NEVER inject APC bytes into PTY stdin"
    );
    assert!(
        !assist_msgs_3b
            .iter()
            .any(|m| matches!(m, AnsiExtMessage::NestedScreenDiff { generation: 1, .. }))
    );
    assert!(assist_msgs_3b.iter().any(|m| matches!(
        m,
        AnsiExtMessage::HistorySync { epoch: 9, entries, .. } if entries == &vec!["nested-cmd".to_owned()]
    )));
    assert!(assist_msgs_3b.iter().any(|m| matches!(
        m,
        AnsiExtMessage::CompletionCacheUpdate { prefix, candidates, .. }
            if prefix == "git " && candidates.iter().any(|c| c.text == "status")
    )));
    assert!(assist_msgs_3b.iter().any(|m| matches!(
        m,
        AnsiExtMessage::NestedScreenDiff {
            hop_depth: 1,
            generation: 42,
            viewport: NestedViewport {
                col: 0,
                row: 0,
                cols: 40,
                rows: 10,
                full_screen: false,
            },
            ..
        }
    )));
}

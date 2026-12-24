//! Regression tests for Audit 1A/1B findings in `oxssh-server` + `oxssh-session`:
//! - #3: Refusal to inject raw `ServerAck` APC into PTY stdin when tmux/screen owns PTY,
//!   while `OXSSH_NESTED_SOCK` handles tmux cleanly with zero PTY writes.
//! - #6: `SessionHolder` persists nested hop state across detach/reconnect, resyncs active hops
//!   (or clears exited hops), and strips replayed ring APC frames with zero stale `ServerAck`s.
//! - #8: Live `~0`/`~P`/`~H` disabling on OuterClient keeps APC interception active during an
//!   active nested hop and disables cleanly on `NestedSessionEnd`.
//! - #14: `sync_foreground_shell_status` throttles and arms deferred timer when `--shell-assist` is off.

#![cfg(unix)]
#![forbid(unsafe_code)]

use std::time::Duration;

use oxssh_core::WindowSize;
use oxssh_platform::PtyCommand;
use oxssh_session::{
    SessionCommand, SessionConfig, SessionRegistryHandle, prepare_nested_sock_path,
};
use oxssh_shell::{
    ANSI_EXT_PROTOCOL_VERSION, AnsiExtMessage, BandwidthTier, encode_apc_frame,
    encode_tmux_passthrough_frame,
};
use oxssh_server::shell_assist::{ShellAssistController, ShellAssistSessionConfig};
use rand::RngCore;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn temp_dir(prefix: &str) -> std::path::PathBuf {
    let mut rnd = [0u8; 6];
    rand::rng().fill_bytes(&mut rnd);
    let p = std::env::temp_dir().join(format!("oxsshd-{prefix}-{}", hex::encode(rnd)));
    std::fs::create_dir_all(&p).unwrap();
    p
}

#[tokio::test]
async fn server_never_injects_apc_into_tmux_pty_and_keeps_active_hop_across_live_disable() {
    let cfg = SessionConfig::new("audit-tmux-refuse")
        .unwrap()
        .with_idle_timeout(Duration::from_secs(30));
    let sid = cfg.session_id;
    let secret = cfg.resume_secret.clone();
    let registry = SessionRegistryHandle::spawn();
    let win = WindowSize { cols: 80, rows: 24, pixel_width: 0, pixel_height: 0 };
    let (_info, _h) = registry
        .create_session(
            cfg,
            SessionCommand::Pty {
                command: PtyCommand::Command("exec sleep 10".into()),
                size: win,
                env: vec![("TERM".into(), "xterm-256color".into())],
                cwd: None,
                user_drop: None,
            },
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    let att = registry.resume(sid, secret, 0).await.unwrap();

    let mut ctrl = ShellAssistController::new(ShellAssistSessionConfig {
        is_pty: true,
        initial_size: win,
        shell_assist_enabled: false,
        nested_passthrough_enabled: true,
        ..ShellAssistSessionConfig::default()
    });

    // 1. Tmux DCS-wrapped ClientBeacon on PTY stdout MUST NOT produce any `pty_writes`!
    let tmux_beacon = encode_tmux_passthrough_frame(&AnsiExtMessage::ClientBeacon {
        protocol_version: ANSI_EXT_PROTOCOL_VERSION,
        session_nonce: 333,
        advertised_cols: 80,
        advertised_rows: 24,
        shell_assist_opt_in: false,
        nested_passthrough_opt_in: true,
        hop_depth: 0,
    })
    .unwrap();
    let out_tmux = ctrl.handle_pty_output(&tmux_beacon, &att).await;
    assert!(out_tmux.pty_writes.is_empty(), "must never inject ServerAck into tmux PTY stdin");
    assert!(!ctrl.has_active_nested_session());

    // 2. Non-tmux matching-size ClientBeacon registers active hop.
    let apc_beacon = encode_apc_frame(&AnsiExtMessage::ClientBeacon {
        protocol_version: ANSI_EXT_PROTOCOL_VERSION,
        session_nonce: 444,
        advertised_cols: 80,
        advertised_rows: 24,
        shell_assist_opt_in: false,
        nested_passthrough_opt_in: false,
        hop_depth: 0,
    })
    .unwrap();
    let out_ok = ctrl.handle_pty_output(&apc_beacon, &att).await;
    assert_eq!(out_ok.pty_writes.len(), 1);
    assert!(ctrl.has_active_nested_session());

    // 3. Outer disables all features live (`~0`): controller MUST remain active while hop 444 lives
    //    so APC frames never leak raw and NestedSessionEnd still clears state!
    let _ = ctrl.handle_config(false, false, 0);
    let _ = ctrl.handle_nested_host_config(false, false, false);
    assert!(ctrl.is_active());

    // Throttled fg check with `--shell-assist` OFF must arm deferred timer when non-shell fg!
    let fg_throttled = ctrl.sync_foreground_shell_status(&att, false).await;
    assert!(
        fg_throttled.arm_fg_check_timer.is_some(),
        "fg check throttle with shell-assist=off must arm deferred timer"
    );

    let end_frame = encode_apc_frame(&AnsiExtMessage::NestedSessionEnd { session_nonce: 444 }).unwrap();
    let out_end = ctrl.handle_pty_output(&end_frame, &att).await;
    assert!(out_end.clean_pty_bytes.is_empty());
    assert!(out_end
        .upstream_messages
        .contains(&AnsiExtMessage::NestedSessionEnd { session_nonce: 444 }));
    assert!(!ctrl.has_active_nested_session());
    assert!(!ctrl.is_active(), "controller must return to dormant after last hop exits");

    registry.terminate(sid).await.unwrap();
}

#[tokio::test]
async fn holder_persists_nested_state_across_attach_without_replaying_stale_server_acks() {
    let dir = temp_dir("holder-resync");
    let mut cfg = SessionConfig::new("audit-resync")
        .unwrap()
        .with_idle_timeout(Duration::from_secs(30));
    let (sock_dir, sock_path) =
        prepare_nested_sock_path(Some(&dir), cfg.session_id, oxssh_platform::current_euid());
    let uid = Some(oxssh_platform::current_euid());
    cfg = cfg.with_nested_sock(sock_dir, sock_path.clone(), uid, None);
    let sid = cfg.session_id;
    let secret = cfg.resume_secret.clone();

    let stale_beacon = encode_apc_frame(&AnsiExtMessage::ClientBeacon {
        protocol_version: ANSI_EXT_PROTOCOL_VERSION,
        session_nonce: 888,
        advertised_cols: 80,
        advertised_rows: 24,
        shell_assist_opt_in: false,
        nested_passthrough_opt_in: false,
        hop_depth: 0,
    })
    .unwrap();
    let beacon_file = dir.join("stale_beacon.bin");
    std::fs::write(&beacon_file, &stale_beacon).unwrap();

    let registry = SessionRegistryHandle::spawn();
    let (_info, _h) = registry
        .create_session(
            cfg,
            SessionCommand::Pty {
                command: PtyCommand::Command(format!("cat '{}'; sleep 10", beacon_file.display())),
                size: WindowSize::default(),
                env: vec![("TERM".into(), "xterm-256color".into())],
                cwd: None,
                user_drop: None,
            },
        )
        .await
        .unwrap();

    // Connect a live inner client over OXSSH_NESTED_SOCK and register hop 707 + RTT 135ms + password_prompt.
    let mut sock = tokio::net::UnixStream::connect(&sock_path).await.unwrap();
    let send_msg = |msg: &AnsiExtMessage| {
        let json = serde_json::to_vec(msg).unwrap();
        let mut frame = Vec::with_capacity(4 + json.len());
        frame.extend_from_slice(&(json.len() as u32).to_be_bytes());
        frame.extend_from_slice(&json);
        frame
    };

    let mut att1 = registry.resume(sid, secret.clone(), 0).await.unwrap();
    let mut ctrl1 = ShellAssistController::new(ShellAssistSessionConfig {
        is_pty: true,
        ..ShellAssistSessionConfig::default()
    });
    let _ = ctrl1.handle_nested_host_config(true, false, false);

    for payload in [
        send_msg(&AnsiExtMessage::ClientBeacon {
            protocol_version: ANSI_EXT_PROTOCOL_VERSION,
            session_nonce: 707,
            advertised_cols: 80,
            advertised_rows: 24,
            shell_assist_opt_in: false,
            nested_passthrough_opt_in: false,
            hop_depth: 0,
        }),
        send_msg(&AnsiExtMessage::LinkMetricsHint {
            session_nonce: Some(707),
            rtt_ms: 135,
            loss_ppm: 0,
            bandwidth_tier: BandwidthTier::Medium,
        }),
        send_msg(&AnsiExtMessage::NestedTermState {
            session_nonce: 707,
            alt_screen: false,
            password_prompt: true,
            cursor_visible: true,
            mouse_mode: false,
        }),
    ] {
        sock.write_all(&payload).await.unwrap();
    }
    sock.flush().await.unwrap();

    let mut got_sock_msgs = 0usize;
    tokio::time::timeout(Duration::from_secs(3), async {
        while got_sock_msgs < 3 {
            if let Some(oxssh_session::SessionEvent::NestedSocketMsg { conn_id, payload }) =
                att1.next_event().await
            {
                got_sock_msgs += 1;
                let out = ctrl1.handle_nested_socket_message(conn_id, &payload, &att1).await;
                if let Some(hops) = out.persist_nested_hops {
                    att1.set_nested_state(hops).await.unwrap();
                }
                for (cid, reply) in out.nested_socket_replies {
                    att1.send_nested_reply(cid, serde_json::to_vec(&reply).unwrap())
                        .await
                        .unwrap();
                }
            }
        }
    })
    .await
    .expect("pump 3 socket messages");

    // Read the ServerAck back over the socket.
    let mut hdr = [0u8; 4];
    sock.read_exact(&mut hdr).await.unwrap();
    let mut body = vec![0u8; u32::from_be_bytes(hdr) as usize];
    sock.read_exact(&mut body).await.unwrap();
    assert!(matches!(
        serde_json::from_slice::<AnsiExtMessage>(&body).unwrap(),
        AnsiExtMessage::ServerAck { session_nonce: 707, .. }
    ));

    // Detach attachment 1 and simulate fresh reconnect / --attach at offset 0!
    att1.detach().await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    let att2 = registry.resume(sid, secret.clone(), 0).await.unwrap();

    let mut ctrl2 = ShellAssistController::new(ShellAssistSessionConfig {
        is_pty: true,
        ..ShellAssistSessionConfig::default()
    });
    let _ = ctrl2.handle_nested_host_config(true, false, false);

    // 1. Replayed historical beacon chunk MUST be stripped with ZERO ServerAck pty_writes!
    let clean_replay = ctrl2.handle_replayed_pty_output(&stale_beacon);
    assert!(clean_replay.is_empty());

    // 2. Resync from SessionHolder MUST immediately emit hop 707 + 135ms RTT + password_prompt!
    let resync = ctrl2.resync_nested_state_from_holder(&att2, true).await;
    assert!(resync.pty_writes.is_empty());
    assert!(resync.upstream_messages.iter().any(|m| matches!(
        m,
        AnsiExtMessage::NestedSessionBegin { session_nonce: 707, .. }
    )));
    assert!(resync.upstream_messages.iter().any(|m| matches!(
        m,
        AnsiExtMessage::LinkMetricsHint { session_nonce: Some(707), rtt_ms: 135, .. }
    )));
    assert!(resync.upstream_messages.iter().any(|m| matches!(
        m,
        AnsiExtMessage::NestedTermState { session_nonce: 707, password_prompt: true, .. }
    )));

    // 3. Close inner socket while detached -> next attach emits NestedSessionEnd { session_nonce: 0 }!
    att2.detach().await.unwrap();
    drop(sock);
    tokio::time::sleep(Duration::from_millis(50)).await;
    let att3 = registry.resume(sid, secret, 0).await.unwrap();
    let mut ctrl3 = ShellAssistController::new(ShellAssistSessionConfig {
        is_pty: true,
        ..ShellAssistSessionConfig::default()
    });
    let _ = ctrl3.handle_nested_host_config(true, false, false);
    let cleared = ctrl3.resync_nested_state_from_holder(&att3, true).await;
    assert!(cleared
        .upstream_messages
        .contains(&AnsiExtMessage::NestedSessionEnd { session_nonce: 0 }));

    registry.terminate(sid).await.unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

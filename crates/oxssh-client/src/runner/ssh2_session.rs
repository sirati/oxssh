use super::legacy_input::{Channel, InputOutcome, Keyboard};
use super::*;

pub(super) async fn run_ssh2_session(
    client: Ssh2Client,
    jump_specs: &[JumpConnectSpec],
    opts: PrimarySessionOptions,
    forward_registry: ForwardRegistryHandle,
) -> Result<i32> {
    let session_started = Instant::now();
    diag_debug2!(
        "Opening SSHv2 session channel (pty={}).",
        if opts.allocate_pty { "yes" } else { "no" }
    );
    let open_started = Instant::now();
    let channel = client.open_session().await?;
    let initial_rtt_ms = opts
        .allocate_pty
        .then(|| open_started.elapsed().as_millis().min(10_000) as u32);
    diag_debug1!("Opened SSHv2 session channel {}.", channel.id());

    for (k, v) in &opts.env_vars {
        diag_debug2!("Sending env {}", diag::format_env_for_diag(k, v));
        let _ = channel.set_env(k, v, false).await;
    }
    if opts.forward_agent {
        let _ = channel.request_agent_forwarding(true).await;
    }
    if let Some(ref x11) = opts.x11 {
        let _ = channel
            .request_x11_forwarding(
                x11.single_connection,
                &x11.auth_protocol,
                &x11.auth_cookie,
                x11.screen_number,
                false,
            )
            .await;
    }
    if opts.allocate_pty {
        let term = std::env::var("TERM").unwrap_or_else(|_| "xterm-256color".into());
        let size = local_window_size().unwrap_or_default();
        diag_debug1!("Requesting pty ({}, {}x{}).", term, size.cols, size.rows);
        channel.request_pty(&term, size, &[], true).await?;
    }
    if opts.is_subsystem {
        let sub = opts
            .command
            .as_deref()
            .ok_or_else(|| OxError::Config("subsystem (-s) requires a subsystem name".into()))?;
        diag_debug1!("Sending subsystem: {}", sub);
        channel.request_subsystem(sub, true).await?;
    } else if let Some(ref cmd) = opts.command {
        diag_debug1!("Sending command: {}", diag::command_label(cmd));
        channel.exec(cmd.as_bytes(), true).await?;
    } else {
        diag_debug1!("Entering interactive session.");
        channel.request_shell(true).await?;
    }

    let established_guard = diag::SessionEstablishedGuard::enter();
    let raw_guard = if opts.allocate_pty {
        diag::RawModeDiagGuard::enter()
    } else {
        None
    };

    let (mut reader, writer) = channel.split();
    let (mut stdin_rx, user_disconnect_rx, escape_ctrl) = if opts.stdin_null {
        let (_never_tx, rx) = watch::channel(false);
        (None, rx, None)
    } else {
        let effective_esc = if opts.allocate_pty {
            opts.escape_char
        } else {
            EscapeChar::None
        };
        let handle = spawn_stdin_reader(effective_esc);
        (
            Some(handle.rx),
            handle.user_disconnect_rx,
            Some(handle.escape_ctrl),
        )
    };
    let mut resize_rx = if opts.allocate_pty {
        Some(spawn_resize_watcher())
    } else {
        None
    };

    let overlay_cleanup = Arc::new(OverlayCleanupFlags::new());
    let nested_end_guard = Arc::new(NestedEndGuard::new(std::env::var_os("TMUX").is_some()));
    let close_client = client.clone();
    let race_outcome = race_with_user_disconnect(user_disconnect_rx, async {
        if opts.stdin_null {
            let _ = writer.eof().await;
        }
        let (chaff_tx, mut chaff_rx) = if opts.allocate_pty
            && let Some(cfg) = build_chaff_config(opts.obscure_keystroke_timing)
        {
            let (tx, rx) = KeystrokeChaffScheduler::spawn(cfg, 128);
            (Some(tx), Some(rx))
        } else {
            (None, None)
        };

        let mut keyboard = Keyboard::new(
            Channel::Ssh2(&client, &writer),
            &opts,
            jump_specs,
            &forward_registry,
            escape_ctrl.as_ref(),
            chaff_tx,
            initial_rtt_ms,
            Arc::clone(&nested_end_guard),
            Arc::clone(&overlay_cleanup),
        );
        keyboard.init_nested().await;
        let mut notice_rx = forward_registry.subscribe_notices();
        let mut notices_open = true;
        let mut exit_code: Option<i32> = None;
        let mut stdin_eof_sent = opts.stdin_null;
        let mut bytes_sent: u64 = 0;
        let mut bytes_received: u64 = 0;

        loop {
            let nested_timer_dl = keyboard.next_nested_timer_deadline();
            let has_nested_sock = keyboard.has_nested_socket();
            tokio::select! {
                biased;

                maybe_in = recv_opt(&mut stdin_rx), if stdin_rx.is_some() && !stdin_eof_sent => {
                    match maybe_in {
                        Some(StdinChunk::Data(bytes)) => {
                            let res = keyboard.handle(bytes, &mut stdin_rx, &mut bytes_sent).await?;
                            if !matches!(res, InputOutcome::Continue) {
                                keyboard.finish_nested();
                                return Ok(match res {
                                    InputOutcome::Disconnect => SessionExitOutcome::UserDisconnect { already_printed: true },
                                    _ => SessionExitOutcome::Exited { code: exit_code.unwrap_or(EXIT_CODE_ERROR), tx_total: bytes_sent, rx_total: bytes_received },
                                });
                            }
                        }
                        Some(StdinChunk::Eof | StdinChunk::TtyRevoked) | None => {
                            stdin_eof_sent = true;
                            let _ = writer.eof().await;
                        }
                    }
                }

                maybe_sock = keyboard.recv_nested_socket_msg(), if has_nested_sock => {
                    if let Some(msg) = maybe_sock {
                        keyboard.handle_nested_socket_msg(msg)?;
                    }
                }

                _ = async {
                    match nested_timer_dl {
                        Some(dl) => tokio::time::sleep_until(tokio::time::Instant::from_std(dl)).await,
                        None => std::future::pending().await,
                    }
                }, if nested_timer_dl.is_some() => {
                    let res = keyboard.poll_nested_timers(&mut stdin_rx, &mut bytes_sent).await?;
                    if !matches!(res, InputOutcome::Continue) {
                        keyboard.finish_nested();
                        return Ok(match res {
                            InputOutcome::Disconnect => SessionExitOutcome::UserDisconnect { already_printed: true },
                            _ => SessionExitOutcome::Exited { code: exit_code.unwrap_or(EXIT_CODE_ERROR), tx_total: bytes_sent, rx_total: bytes_received },
                        });
                    }
                }

                maybe_ev = reader.next_event() => {
                    match maybe_ev {
                        Some(SessionChannelEvent::Stdout(data)) => {
                            bytes_received = bytes_received.saturating_add(data.len() as u64);
                            keyboard.on_stdout(&data)?;
                        }
                        Some(SessionChannelEvent::Stderr(data)) => {
                            bytes_received = bytes_received.saturating_add(data.len() as u64);
                            keyboard.on_stderr(&data)?;
                        }
                        Some(SessionChannelEvent::ExitStatus(code)) => {
                            exit_code = Some(code as i32);
                        }
                        Some(SessionChannelEvent::ExitSignal { signal, .. }) => {
                            exit_code = Some(signal_exit_code(&russh_sig_name(&signal)));
                        }
                        Some(SessionChannelEvent::Closed) | None => {
                            keyboard.finish_nested();
                            return Ok::<SessionExitOutcome, OxError>(SessionExitOutcome::Exited {
                                code: exit_code.unwrap_or(0),
                                tx_total: bytes_sent,
                                rx_total: bytes_received,
                            });
                        }
                        _ => {}
                    }
                }

                maybe_frame = recv_opt(&mut chaff_rx), if chaff_rx.is_some() => {
                    let Some(frame) = maybe_frame else {
                        chaff_rx = None;
                        continue;
                    };
                    match frame {
                        ChaffFrame::Data { payload, .. } => {
                            keyboard.on_wire_input_sent(&payload);
                            bytes_sent = bytes_sent.saturating_add(payload.len() as u64);
                            if writer.write_stdin(payload).await.is_err() {
                                keyboard.finish_nested();
                                return Ok(SessionExitOutcome::Exited {
                                    code: exit_code.unwrap_or(EXIT_CODE_ERROR),
                                    tx_total: bytes_sent,
                                    rx_total: bytes_received,
                                });
                            }
                        }
                        ChaffFrame::Chaff { .. } => {
                            // Cover traffic must never wait for a round trip.
                            let _ = client.send_keepalive(false).await;
                        }
                    }
                }

                maybe_size = recv_opt(&mut resize_rx), if resize_rx.is_some() => {
                    if let Some(size) = maybe_size {
                        keyboard.on_resize(size);
                        let _ = writer.window_change(size).await;
                    } else {
                        resize_rx = None;
                    }
                }

                res = notice_rx.recv(), if notices_open => {
                    match res {
                        Ok(notice) => keyboard.on_client_alert(&notice)?,
                        Err(broadcast::error::RecvError::Lagged(_)) => {}
                        Err(broadcast::error::RecvError::Closed) => notices_open = false,
                    }
                }
            }
        }
    })
    .await;

    flush_session_teardown(&overlay_cleanup, &nested_end_guard);

    match race_outcome {
        DisconnectRace::UserDisconnect => {
            let _ = write_local_stderr(b"\r\nConnection closed by escape sequence.\r\n");
            close_client.try_disconnect();
            drop(raw_guard);
            drop(established_guard);
            diag_debug1!("Session closed by user escape sequence.");
            Ok(EXIT_CODE_ERROR)
        }
        DisconnectRace::Completed(Ok(SessionExitOutcome::Exited {
            code,
            tx_total,
            rx_total,
        })) => {
            drop(raw_guard);
            drop(established_guard);
            diag_debug1!("Exit status {}", code);
            diag_debug1!(
                "Transferred: sent {}, received {} bytes, in {:.1} seconds",
                tx_total,
                rx_total,
                session_started.elapsed().as_secs_f64()
            );
            Ok(code)
        }
        DisconnectRace::Completed(Ok(SessionExitOutcome::UserDisconnect { already_printed })) => {
            if !already_printed {
                let _ = write_local_stderr(b"\r\nConnection closed by escape sequence.\r\n");
            }
            close_client.try_disconnect();
            drop(raw_guard);
            drop(established_guard);
            diag_debug1!("Session closed by user escape sequence.");
            Ok(EXIT_CODE_ERROR)
        }
        DisconnectRace::Completed(Ok(SessionExitOutcome::LocalDetached)) => {
            drop(raw_guard);
            drop(established_guard);
            Ok(0)
        }
        DisconnectRace::Completed(Err(err)) => {
            drop(raw_guard);
            drop(established_guard);
            Err(err)
        }
    }
}

pub(crate) mod input;

use super::legacy_input::InputOutcome;
use super::*;

pub(super) async fn run_mux_slave_session(
    ctl_client: ControlClient,
    control_path: &Path,
    resolved: &ResolvedHostConfig,
    req: OpenSessionRequest,
    allocate_pty: bool,
    listener: Option<oxssh_platform::LocalIpcListener>,
) -> Result<i32> {
    let host = resolved.hostname.as_str();
    let escape_char = resolved.escape_char;
    let rich_fd = resolved.rich_transport_fd;
    let session_started = Instant::now();
    for (k, v) in &req.env {
        diag_debug2!("Sending env {}", diag::format_env_for_diag(k, v));
    }
    if let Some(ref pty) = req.pty {
        diag_debug1!(
            "Requesting pty ({}, {}x{}).",
            pty.term,
            pty.size.cols,
            pty.size.rows
        );
    }
    if let Some(ref sub) = req.subsystem {
        diag_debug1!("Sending subsystem: {}", sub);
    } else if let Some(ref cmd) = req.command {
        diag_debug1!("Sending command: {}", diag::command_label(cmd));
    } else {
        diag_debug1!("Entering interactive session.");
    }
    let is_subsystem = req.subsystem.is_some();
    let open_started = Instant::now();
    let session = ctl_client.open_session(req).await?;
    let initial_rtt_ms =
        allocate_pty.then(|| open_started.elapsed().as_millis().min(10_000) as u32);
    let bridge = if session.rich_accepted() {
        let listener = listener.ok_or_else(|| {
            OxError::Protocol("unsolicited rich channel from control master".into())
        })?;
        Some(crate::mux_bulk::bridge(listener, rich_fd).await?)
    } else {
        drop(listener);
        crate::rich::decline(rich_fd).await;
        None
    };
    let stdin_null = resolved.stdin_null || session.rich_accepted();
    let established_guard = diag::SessionEstablishedGuard::enter();
    if is_subsystem && !allocate_pty {
        return input::run_mux_subsystem_transfer(session, stdin_null).await;
    }
    let (mut writer, mut reader) = session.split();
    let raw_guard = if allocate_pty {
        diag::RawModeDiagGuard::enter()
    } else {
        None
    };

    // Dedicated non-cancelled reader task for mux frames.
    let (srv_tx, mut srv_rx) = mpsc::channel::<Result<Option<MuxServerFrame>>>(128);
    tokio::spawn(async move {
        loop {
            let res = reader.recv().await;
            let stop = matches!(res, Ok(None) | Err(_));
            if srv_tx.send(res).await.is_err() || stop {
                break;
            }
        }
    });

    let (mut stdin_rx, user_disconnect_rx, escape_ctrl) = if stdin_null {
        let (_never_tx, rx) = watch::channel(false);
        (None, rx, None)
    } else {
        let effective_esc = if allocate_pty {
            escape_char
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
    let mut resize_rx = if allocate_pty {
        Some(spawn_resize_watcher())
    } else {
        None
    };

    let is_tmux = std::env::var_os("TMUX").is_some();
    let nested_end_guard = Arc::new(NestedEndGuard::new(is_tmux));
    let nested_probe =
        should_probe_nested_apc(allocate_pty, resolved.nested_terminal_passthrough);
    let init_size = if allocate_pty {
        local_window_size().unwrap_or_default()
    } else {
        WindowSize::default()
    };

    let race_outcome = race_with_user_disconnect(user_disconnect_rx, async {
        if stdin_null {
            let _ = writer.send_stdin_eof().await;
        }
        let mut escape_proc = EscapeProcessor::new(escape_char);
        let mut nested = NestedHopClient::new(
            nested_probe,
            is_tmux,
            init_size,
            initial_rtt_ms,
            Arc::clone(&nested_end_guard),
        );
        input::init_mux_nested(
            &mut nested,
            allocate_pty,
            init_size,
            resolved.nested_terminal_passthrough,
        )
        .await;
        let (mut stdout_sanitizer, mut stderr_sanitizer) = input::new_mux_sanitizers(allocate_pty);
        let mut exit_code: Option<i32> = None;
        let mut stdin_eof_sent = stdin_null;
        let mut bytes_sent: u64 = 0;
        let mut bytes_received: u64 = 0;
        let finish_mux = |nested: &mut NestedHopClient| {
            let end = nested.take_session_end_frame();
            if !end.is_empty() {
                let _ = write_local_stdout(&end);
            }
        };

        loop {
            let nested_timer_dl = nested.next_timer_deadline();
            let has_nested_sock = nested.has_socket();
            tokio::select! {
                biased;

                maybe_in = recv_opt(&mut stdin_rx), if stdin_rx.is_some() && !stdin_eof_sent => {
                    match maybe_in {
                        Some(StdinChunk::Data(bytes)) => {
                            let mut keyboard = input::MuxKeyboard {
                                client: &ctl_client,
                                control_path,
                                host,
                                escape_char,
                                control: escape_ctrl.as_ref(),
                                escapes: &mut escape_proc,
                                writer: &mut writer,
                                nested: &mut nested,
                            };
                            let res = keyboard.handle(bytes, allocate_pty, &mut stdin_rx, &mut bytes_sent).await;
                            if !matches!(res, InputOutcome::Continue) {
                                finish_mux(&mut nested);
                                return Ok(match res {
                                    InputOutcome::Disconnect => SessionExitOutcome::UserDisconnect { already_printed: true },
                                    _ => SessionExitOutcome::Exited { code: exit_code.unwrap_or(EXIT_CODE_ERROR), tx_total: bytes_sent, rx_total: bytes_received },
                                });
                            }
                        }
                        Some(StdinChunk::Eof | StdinChunk::TtyRevoked) | None => {
                            stdin_eof_sent = true;
                            let _ = writer.send_stdin_eof().await;
                        }
                    }
                }

                maybe_sock = nested.recv_socket_msg(), if has_nested_sock => {
                    if let Some(msg) = maybe_sock {
                        let res = nested.handle_socket_message(msg);
                        if !res.stdout_frames.is_empty() {
                            write_local_stdout(&res.stdout_frames)?;
                        }
                    }
                }

                _ = async {
                    match nested_timer_dl {
                        Some(dl) => tokio::time::sleep_until(tokio::time::Instant::from_std(dl)).await,
                        None => std::future::pending().await,
                    }
                }, if nested_timer_dl.is_some() => {
                    let timer_out = nested.poll_timers();
                    if !timer_out.stdout_frames.is_empty() {
                        write_local_stdout(&timer_out.stdout_frames)?;
                    }
                    if !timer_out.flushed_stdin.is_empty() {
                        let mut keyboard = input::MuxKeyboard {
                            client: &ctl_client,
                            control_path,
                            host,
                            escape_char,
                            control: escape_ctrl.as_ref(),
                            escapes: &mut escape_proc,
                            writer: &mut writer,
                            nested: &mut nested,
                        };
                        if let InputOutcome::Disconnect = keyboard.handle_clean(&timer_out.flushed_stdin, &mut stdin_rx, &mut bytes_sent).await {
                            finish_mux(&mut nested);
                            return Ok(SessionExitOutcome::UserDisconnect { already_printed: true });
                        }
                    }
                }

                maybe_frame = srv_rx.recv() => {
                    match maybe_frame {
                        Some(Ok(Some(MuxServerFrame::Stdout(data)))) => {
                            bytes_received = bytes_received.saturating_add(data.len() as u64);
                            input::sanitize_and_emit_mux_stdout(&data, &mut stdout_sanitizer, &mut nested)?;
                        }
                        Some(Ok(Some(MuxServerFrame::Stderr(data)))) => {
                            bytes_received = bytes_received.saturating_add(data.len() as u64);
                            input::sanitize_and_emit_mux_stderr(&data, &mut stderr_sanitizer)?;
                        }
                        Some(Ok(Some(MuxServerFrame::ExitStatus { code }))) => exit_code = Some(code),
                        Some(Ok(Some(MuxServerFrame::ExitSignal { signal, .. }))) => exit_code = Some(signal_exit_code(&signal)),
                        Some(Ok(Some(MuxServerFrame::Error { message }))) => return Err(OxError::Transport(message)),
                        Some(Ok(Some(MuxServerFrame::Eof))) | Some(Ok(None)) | None => {
                            finish_mux(&mut nested);
                            return Ok::<SessionExitOutcome, OxError>(SessionExitOutcome::Exited {
                                code: exit_code.unwrap_or(0),
                                tx_total: bytes_sent,
                                rx_total: bytes_received,
                            });
                        }
                        Some(Err(e)) => return Err(e),
                    }
                }

                maybe_size = recv_opt(&mut resize_rx), if resize_rx.is_some() => {
                    if let Some(size) = maybe_size {
                        let telemetry = nested.on_resize(size);
                        if !telemetry.is_empty() {
                            let _ = write_local_stdout(&telemetry);
                        }
                        let _ = writer.resize(size).await;
                    } else {
                        resize_rx = None;
                    }
                }
            }
        }
    })
    .await;

    let nested_end = nested_end_guard.take_end_frame();
    if !nested_end.is_empty() {
        let _ = write_local_stdout(&nested_end);
    }

    if let Some(bridge) = bridge
        && matches!(
            race_outcome,
            DisconnectRace::Completed(Ok(SessionExitOutcome::Exited { .. }))
        )
    {
        bridge.finish().await?;
    }

    drop(raw_guard);
    drop(established_guard);
    match race_outcome {
        DisconnectRace::UserDisconnect => {
            let _ = write_local_stderr(b"\r\nConnection closed by escape sequence.\r\n");
            diag_debug1!("Session closed by user escape sequence.");
            Ok(EXIT_CODE_ERROR)
        }
        DisconnectRace::Completed(Ok(SessionExitOutcome::Exited {
            code,
            tx_total,
            rx_total,
        })) => {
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
            diag_debug1!("Session closed by user escape sequence.");
            Ok(EXIT_CODE_ERROR)
        }
        DisconnectRace::Completed(Ok(SessionExitOutcome::LocalDetached)) => Ok(0),
        DisconnectRace::Completed(Err(err)) => Err(err),
    }
}

mod input;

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
    let session = ctl_client.open_session(req).await?;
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
        // Keep both directions live even if the master is blocked writing a
        // response while the SFTP client fills its request pipeline.
        let (mut writer, mut reader) = session.split();
        let upload = async {
            if !stdin_null {
                let mut rx = spawn_stdin_reader(EscapeChar::None).rx;
                while let Some(StdinChunk::Data(bytes)) = rx.recv().await {
                    writer.send_stdin(bytes).await?;
                }
            }
            writer.send_stdin_eof().await
        };
        let download = async {
            use tokio::io::AsyncWriteExt;
            let mut stdout = tokio::io::stdout();
            let mut stderr = tokio::io::stderr();
            let mut code = 0;
            while let Some(frame) = reader.recv().await? {
                match frame {
                    MuxServerFrame::Stdout(data) => {
                        stdout.write_all(&data).await?;
                        stdout.flush().await?;
                    }
                    MuxServerFrame::Stderr(data) => {
                        stderr.write_all(&data).await?;
                        stderr.flush().await?;
                    }
                    MuxServerFrame::ExitStatus { code: c } => code = c,
                    MuxServerFrame::ExitSignal { signal, .. } => code = signal_exit_code(&signal),
                    MuxServerFrame::Error { message } => return Err(OxError::Transport(message)),
                    MuxServerFrame::Eof => return Ok(code),
                }
            }
            Err(OxError::Transport(
                "control master closed during subsystem transfer".into(),
            ))
        };
        tokio::pin!(download);
        return tokio::select! {
            result = &mut download => result,
            result = upload => {
                result?;
                download.await
            }
        };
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

    let race_outcome = race_with_user_disconnect(user_disconnect_rx, async {
        if stdin_null {
            let _ = writer.send_stdin_eof().await;
        }
        let mut escape_proc = EscapeProcessor::new(escape_char);
        let mut exit_code: Option<i32> = None;
        let mut stdin_eof_sent = stdin_null;
        let mut bytes_sent: u64 = 0;
        let mut bytes_received: u64 = 0;

        loop {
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
                            };
                            match keyboard.handle(bytes, allocate_pty, &mut stdin_rx, &mut bytes_sent).await {
                                InputOutcome::Continue => {}
                                InputOutcome::WriteFailed => return Ok(SessionExitOutcome::Exited {
                                    code: exit_code.unwrap_or(EXIT_CODE_ERROR),
                                    tx_total: bytes_sent,
                                    rx_total: bytes_received,
                                }),
                                InputOutcome::Disconnect => return Ok(SessionExitOutcome::UserDisconnect {
                                    already_printed: true,
                                }),
                            }
                        }
                        Some(StdinChunk::Eof | StdinChunk::TtyRevoked) | None => {
                            stdin_eof_sent = true;
                            let _ = writer.send_stdin_eof().await;
                        }
                    }
                }

                maybe_frame = srv_rx.recv() => {
                    match maybe_frame {
                        Some(Ok(Some(MuxServerFrame::Stdout(data)))) => {
                            bytes_received = bytes_received.saturating_add(data.len() as u64);
                            write_local_stdout(&data)?;
                        }
                        Some(Ok(Some(MuxServerFrame::Stderr(data)))) => {
                            bytes_received = bytes_received.saturating_add(data.len() as u64);
                            write_local_stderr(&data)?;
                        }
                        Some(Ok(Some(MuxServerFrame::ExitStatus { code }))) => {
                            exit_code = Some(code);
                        }
                        Some(Ok(Some(MuxServerFrame::ExitSignal { signal, .. }))) => {
                            exit_code = Some(signal_exit_code(&signal));
                        }
                        Some(Ok(Some(MuxServerFrame::Error { message }))) => {
                            return Err(OxError::Transport(message));
                        }
                        Some(Ok(Some(MuxServerFrame::Eof))) | Some(Ok(None)) | None => {
                            return Ok::<SessionExitOutcome, OxError>(SessionExitOutcome::Exited {
                                code: exit_code.unwrap_or(0),
                                tx_total: bytes_sent,
                                rx_total: bytes_received,
                            });
                        }
                        Some(Err(e)) => {
                            return Err(e);
                        }
                    }
                }

                maybe_size = recv_opt(&mut resize_rx), if resize_rx.is_some() => {
                    if let Some(size) = maybe_size {
                        let _ = writer.resize(size).await;
                    } else {
                        resize_rx = None;
                    }
                }
            }
        }
    })
    .await;

    if let Some(bridge) = bridge
        && matches!(
            race_outcome,
            DisconnectRace::Completed(Ok(SessionExitOutcome::Exited { .. }))
        )
    {
        bridge.finish().await?;
    }

    match race_outcome {
        DisconnectRace::UserDisconnect => {
            let _ = write_local_stderr(b"\r\nConnection closed by escape sequence.\r\n");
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

use super::*;

pub(super) async fn open_mux_backend_session(
    transport: ClientTransport,
    params: oxssh_mux::SessionOpenParams,
    ram_mb: u32,
    require_pq: bool,
) -> Result<BackendSessionIo> {
    let (input_tx, mut input_rx) = mpsc::channel::<SessionInputEvent>(128);
    let (output_tx, output_rx) = mpsc::channel::<SessionOutputEvent>(128);

    match transport {
        ClientTransport::OxQuic(ox) => {
            let login_pty = params.pty.is_some() && params.command.is_none() && params.subsystem.is_none();
            let (mut stream, driver, ipc) = crate::mux_bulk::open(&ox, &params, ram_mb, require_pq).await?;
            for (k, v) in &params.env {
                let _ = stream.set_env(k, v).await;
            }
            if let Some(ref pty) = params.pty {
                stream.request_pty(&pty.term, pty.size, pty.modes.clone()).await?;
            }
            if let Some(ref sub) = params.subsystem {
                stream.request_subsystem(sub).await?;
                // Native subsystems switch to raw QUIC bytes after the request.
                let (send, recv) = stream.into_raw_streams();
                return Ok(crate::mux_bulk::subsystem(
                    oxssh_transport::OxByteStream::new(send, recv),
                    driver,
                ));
            } else if let Some(ref cmd) = params.command {
                stream.request_exec(cmd).await?;
                if let (Some(ipc), Some(driver)) = (ipc, driver) {
                    return Ok(crate::mux_bulk::rich(ipc, stream, driver));
                }
            } else {
                stream.request_shell().await?;
            }
            let (mut writer, mut reader) = stream.split();

            tokio::spawn(async move {
                let mut seq = 1u64;
                while let Some(ev) = input_rx.recv().await {
                    match ev {
                        SessionInputEvent::Stdin(data) => {
                            if writer.send_input(seq, data).await.is_err() {
                                break;
                            }
                            seq = seq.saturating_add(1);
                        }
                        SessionInputEvent::StdinEof => {
                            let _ = writer.finish();
                        }
                        SessionInputEvent::Resize(sz) => {
                            let _ = writer.window_change(sz).await;
                        }
                        SessionInputEvent::Signal(sig) => {
                            let _ = writer.send_signal(&sig).await;
                        }
                        SessionInputEvent::Close => {
                            let _ = writer.finish();
                            break;
                        }
                    }
                }
            });

            tokio::spawn(async move {
                loop {
                    match reader.recv_message().await {
                        Ok(Some(OxMessage::SystemNotice {
                            kind: SystemNoticeKind::General,
                            message,
                            ..
                        })) if login_pty => {
                            let ev = SessionOutputEvent::Stderr(format_login_notice(&message));
                            if output_tx.send(ev).await.is_err() {
                                break;
                            }
                        }
                        Ok(Some(OxMessage::SessionData {
                            is_stderr,
                            compressed_zstd,
                            payload,
                            ..
                        })) => {
                            let raw = if compressed_zstd {
                                match decompress_output(&payload, MAX_FRAME_BYTES) {
                                    Ok(d) => d,
                                    Err(e) => {
                                        let _ =
                                            output_tx.send(SessionOutputEvent::Error(e.to_string())).await;
                                        break;
                                    }
                                }
                            } else {
                                payload
                            };
                            let ev = if is_stderr {
                                SessionOutputEvent::Stderr(raw)
                            } else {
                                SessionOutputEvent::Stdout(raw)
                            };
                            if output_tx.send(ev).await.is_err() {
                                break;
                            }
                        }
                        Ok(Some(OxMessage::ExitStatus { code })) => {
                            let _ = output_tx.send(SessionOutputEvent::ExitStatus(code)).await;
                        }
                        Ok(Some(OxMessage::ExitSignal {
                            signal,
                            core_dumped,
                            message,
                        })) => {
                            let _ = output_tx
                                .send(SessionOutputEvent::ExitSignal {
                                    signal,
                                    core_dumped,
                                    message,
                                })
                                .await;
                        }
                        Ok(Some(_)) => {}
                        Ok(None) => {
                            let _ = output_tx.send(SessionOutputEvent::Eof).await;
                            break;
                        }
                        Err(e) => {
                            let _ = output_tx.send(SessionOutputEvent::Error(e.to_string())).await;
                            break;
                        }
                    }
                }
            });
        }

        ClientTransport::Ssh2(s2) => {
            let ch = s2.open_session().await?;
            for (k, v) in &params.env {
                let _ = ch.set_env(k, v, false).await;
            }
            if params.forward_agent {
                let _ = ch.request_agent_forwarding(false).await;
            }
            if let Some(ref pty) = params.pty {
                ch.request_pty(&pty.term, pty.size, &[], true).await?;
            }
            if let Some(ref sub) = params.subsystem {
                ch.request_subsystem(sub, true).await?;
            } else if let Some(ref cmd) = params.command {
                ch.exec(cmd.as_bytes(), true).await?;
            } else {
                ch.request_shell(true).await?;
            }
            let (mut reader, writer) = ch.split();

            tokio::spawn(async move {
                while let Some(ev) = input_rx.recv().await {
                    match ev {
                        SessionInputEvent::Stdin(data) => {
                            if writer.write_stdin(data).await.is_err() {
                                break;
                            }
                        }
                        SessionInputEvent::StdinEof => {
                            let _ = writer.eof().await;
                        }
                        SessionInputEvent::Resize(sz) => {
                            let _ = writer.window_change(sz).await;
                        }
                        SessionInputEvent::Signal(sig) => {
                            let _ = writer.signal(parse_russh_sig(&sig)).await;
                        }
                        SessionInputEvent::Close => {
                            let _ = writer.close().await;
                            break;
                        }
                    }
                }
            });

            tokio::spawn(async move {
                while let Some(ev) = reader.next_event().await {
                    let mapped = match ev {
                        SessionChannelEvent::Stdout(b) => Some(SessionOutputEvent::Stdout(b.to_vec())),
                        SessionChannelEvent::Stderr(b) => Some(SessionOutputEvent::Stderr(b.to_vec())),
                        SessionChannelEvent::ExitStatus(c) => Some(SessionOutputEvent::ExitStatus(c as i32)),
                        SessionChannelEvent::ExitSignal {
                            signal,
                            core_dumped,
                            error_message,
                            ..
                        } => Some(SessionOutputEvent::ExitSignal {
                            signal: russh_sig_name(&signal),
                            core_dumped,
                            message: error_message,
                        }),
                        SessionChannelEvent::Eof | SessionChannelEvent::Closed => {
                            Some(SessionOutputEvent::Eof)
                        }
                        _ => None,
                    };
                    if let Some(out) = mapped {
                        let is_eof = matches!(out, SessionOutputEvent::Eof);
                        if output_tx.send(out).await.is_err() || is_eof {
                            break;
                        }
                    }
                }
            });
        }

        ClientTransport::Ssh3(s3) => {
            let sess = s3.open_session().await?;
            for (k, v) in &params.env {
                let _ = sess.set_env(k, v).await;
            }
            if params.forward_agent {
                let _ = sess.request_agent_forwarding().await;
            }
            if let Some(ref pty) = params.pty {
                sess.request_pty(&pty.term, pty.size, Bytes::from(pty.modes.clone()))
                    .await?;
            }
            if let Some(ref sub) = params.subsystem {
                sess.request_subsystem(sub).await?;
            } else if let Some(ref cmd) = params.command {
                sess.request_exec(cmd).await?;
            } else {
                sess.request_shell().await?;
            }
            let (writer, mut reader) = sess.split();

            tokio::spawn(async move {
                while let Some(ev) = input_rx.recv().await {
                    match ev {
                        SessionInputEvent::Stdin(data) => {
                            if writer.send_stdin(Bytes::from(data)).await.is_err() {
                                break;
                            }
                        }
                        SessionInputEvent::StdinEof => {
                            let _ = writer.send_eof().await;
                        }
                        SessionInputEvent::Resize(sz) => {
                            let _ = writer.window_change(sz).await;
                        }
                        SessionInputEvent::Signal(sig) => {
                            let _ = writer.send_signal(&sig).await;
                        }
                        SessionInputEvent::Close => {
                            let _ = writer.send_eof().await;
                            break;
                        }
                    }
                }
            });

            tokio::spawn(async move {
                while let Some(ev) = reader.recv_event().await {
                    let out = match ev {
                        Ssh3SessionEvent::Stdout(b) => SessionOutputEvent::Stdout(b.to_vec()),
                        Ssh3SessionEvent::Stderr(b) => SessionOutputEvent::Stderr(b.to_vec()),
                        Ssh3SessionEvent::ExitStatus(c) => SessionOutputEvent::ExitStatus(c as i32),
                        Ssh3SessionEvent::ExitSignal {
                            signal_name,
                            core_dumped,
                            error_message,
                            ..
                        } => SessionOutputEvent::ExitSignal {
                            signal: signal_name,
                            core_dumped,
                            message: error_message,
                        },
                        Ssh3SessionEvent::Eof => SessionOutputEvent::Eof,
                    };
                    let is_eof = matches!(out, SessionOutputEvent::Eof);
                    if output_tx.send(out).await.is_err() || is_eof {
                        break;
                    }
                }
            });
        }
    }

    Ok(BackendSessionIo {
        input_tx,
        output_rx,
        rich_accepted: false,
    })
}

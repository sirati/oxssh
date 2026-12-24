use super::*;

pub(super) async fn handle_escape_command_line(
    stdin_rx: &mut Option<mpsc::Receiver<StdinChunk>>,
    target: CommandTarget<'_>,
    escape_ctrl: Option<&Arc<StdinEscapeControl>>,
) -> Option<(EscapeFeature, Option<bool>)> {
    let pause_guard = escape_ctrl.map(|c| EscapePauseGuard::enter(c));
    let _ = crossterm::terminal::disable_raw_mode();
    diag::set_raw_mode_active(false);
    let _ = write_local_stderr(b"\r\noxssh> ");

    let mut line = Vec::new();
    if let Some(rx) = stdin_rx.as_mut() {
        'read_line: while let Some(chunk) = rx.recv().await {
            match chunk {
                StdinChunk::Data(bytes) => {
                    for b in bytes {
                        match b {
                            b'\r' | b'\n' => break 'read_line,
                            0x03 | 0x04 => {
                                line.clear();
                                break 'read_line;
                            }
                            0x7f | 0x08 => {
                                line.pop();
                            }
                            other => line.push(other),
                        }
                    }
                }
                StdinChunk::Eof | StdinChunk::TtyRevoked => break,
            }
        }
    }
    // Re-arm OS-thread emergency `~.` before executing any potentially slow forward RPC!
    drop(pause_guard);

    let mut feature_action: Option<(EscapeFeature, Option<bool>)> = None;
    let line_str = String::from_utf8_lossy(&line);
    match parse_escape_command(&line_str) {
        Ok(EscapeCommand::Noop) => {}
        Ok(EscapeCommand::Help) => {
            let _ = write_local_stderr(format_command_line_help().as_bytes());
        }
        Ok(EscapeCommand::SetFeature { feature, enabled }) => {
            feature_action = Some((feature, enabled));
        }
        Ok(EscapeCommand::AddForward(spec)) => {
            let res = match target {
                CommandTarget::Registry(reg) => match reg.add_forward(spec).await {
                    Ok(e) => {
                        forward_recovery::ensure_forward_grant_for_dynamic_forward(reg).await;
                        Ok(e.bound_addr)
                    }
                    Err(err) => Err(err),
                },
                CommandTarget::ControlClient(ctl) => {
                    ctl.add_forward(spec).await.map(|e| e.bound_addr)
                }
            };
            match res {
                Ok(bound) => {
                    let msg = format!("Forwarding port ({bound}).\r\n");
                    let _ = write_local_stderr(msg.as_bytes());
                }
                Err(e) => {
                    let msg = format!("Port forwarding failed: {e}\r\n");
                    let _ = write_local_stderr(msg.as_bytes());
                }
            }
        }
        Ok(EscapeCommand::CancelForward(cancel_target)) => {
            let res = match target {
                CommandTarget::Registry(reg) => reg
                    .cancel_by_target(&cancel_target)
                    .await
                    .map(|s| format_forward_spec(&s)),
                CommandTarget::ControlClient(ctl) => {
                    let maybe_spec = match cancel_target {
                        crate::escape::CancelTarget::ExactSpec(s) => Some(s),
                        other => ctl.list_forwards().await.ok().and_then(|list| {
                            list.into_iter()
                                .find(|f| match_cancel_for_mux(&f.spec, &other))
                                .map(|f| f.spec)
                        }),
                    };
                    match maybe_spec {
                        Some(s) => {
                            let desc = format_forward_spec(&s);
                            ctl.cancel_forward(s).await.map(|()| desc)
                        }
                        None => Err(OxError::Config(
                            "no matching active forward on master".into(),
                        )),
                    }
                }
            };
            match res {
                Ok(desc) => {
                    let msg = format!("Canceled forwarding ({desc}).\r\n");
                    let _ = write_local_stderr(msg.as_bytes());
                }
                Err(e) => {
                    let msg = format!("Cancel forwarding failed: {e}\r\n");
                    let _ = write_local_stderr(msg.as_bytes());
                }
            }
        }
        Err(e) => {
            let msg = format!("{e}\r\n");
            let _ = write_local_stderr(msg.as_bytes());
        }
    }

    let _ = crossterm::terminal::enable_raw_mode();
    diag::set_raw_mode_active(true);
    feature_action
}

pub(super) fn match_cancel_for_mux(
    spec: &ForwardSpec,
    target: &crate::escape::CancelTarget,
) -> bool {
    match target {
        crate::escape::CancelTarget::ExactSpec(s) => spec == s,
        crate::escape::CancelTarget::LocalBind(ep) => {
            matches!(spec, ForwardSpec::Local { bind, .. } if bind == ep)
        }
        crate::escape::CancelTarget::RemoteBind(ep) => {
            matches!(spec, ForwardSpec::Remote { bind, .. } if bind == ep)
        }
        crate::escape::CancelTarget::DynamicBind { bind_port, .. } => {
            matches!(spec, ForwardSpec::DynamicSocks { bind_port: p, .. } if p == bind_port)
        }
    }
}

/// Suspend the local client process on Unix (`~^Z` -> `SIGTSTP`) safely with zero `unsafe`.
pub(super) fn suspend_client_tty() {
    let _ = crossterm::terminal::disable_raw_mode();
    diag::set_raw_mode_active(false);
    let _ = write_local_stderr(b"\r\n[suspend oxssh]\r\n");
    #[cfg(unix)]
    {
        let pid = std::process::id().to_string();
        let _ = std::process::Command::new("kill")
            .args(["-TSTP", &pid])
            .status();
    }
    let _ = crossterm::terminal::enable_raw_mode();
    diag::set_raw_mode_active(true);
}

pub(super) fn check_local_cancel_chunk(
    chunk: Option<StdinChunk>,
    escape_proc: &mut EscapeProcessor,
    allocate_pty: bool,
    persist_session: bool,
) -> Option<BackoffWaitOutcome> {
    match chunk {
        Some(StdinChunk::Data(bytes)) => {
            if allocate_pty {
                for ev in escape_proc.feed(&bytes) {
                    if matches!(ev, EscapeEvent::Disconnect) {
                        let _ =
                            write_local_stderr(b"\r\nConnection closed by escape sequence.\r\n");
                        return Some(BackoffWaitOutcome::UserDisconnect);
                    }
                }
            } else if bytes.contains(&0x03) {
                return Some(BackoffWaitOutcome::UserDisconnect);
            }
            None
        }
        Some(StdinChunk::TtyRevoked) => {
            if allocate_pty && persist_session {
                Some(BackoffWaitOutcome::LocalDetached)
            } else {
                Some(BackoffWaitOutcome::UserDisconnect)
            }
        }
        _ => None,
    }
}

pub(super) async fn wait_reconnect_backoff(
    delay: Duration,
    stdin_rx: &mut Option<mpsc::Receiver<StdinChunk>>,
    escape_proc: &mut EscapeProcessor,
    allocate_pty: bool,
    persist_session: bool,
) -> BackoffWaitOutcome {
    let sleep = tokio::time::sleep(delay);
    tokio::pin!(sleep);
    #[cfg(unix)]
    let mut sighup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()).ok();
    #[cfg(unix)]
    let mut sigterm =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();

    loop {
        #[cfg(unix)]
        let sig_fut = async {
            match (sighup.as_mut(), sigterm.as_mut()) {
                (Some(h), Some(t)) => {
                    tokio::select! {
                        _ = h.recv() => {}
                        _ = t.recv() => {}
                    }
                }
                (Some(h), None) => {
                    let _ = h.recv().await;
                }
                (None, Some(t)) => {
                    let _ = t.recv().await;
                }
                (None, None) => std::future::pending::<()>().await,
            }
        };
        #[cfg(not(unix))]
        let sig_fut = std::future::pending::<()>();

        tokio::select! {
            biased;
            _ = sig_fut => {
                return if persist_session {
                    BackoffWaitOutcome::LocalDetached
                } else {
                    BackoffWaitOutcome::UserDisconnect
                };
            }
            maybe_in = recv_opt(stdin_rx), if stdin_rx.is_some() => {
                if matches!(maybe_in, None | Some(StdinChunk::Eof)) {
                    *stdin_rx = None;
                    continue;
                }
                if let Some(cancel) = check_local_cancel_chunk(maybe_in, escape_proc, allocate_pty, persist_session) {
                    return cancel;
                }
            }
            _ = &mut sleep => return BackoffWaitOutcome::Elapsed,
        }
    }
}

use super::*;

pub(super) async fn wait_reconnect_attempt_or_cancel<T>(
    mut res_rx: oneshot::Receiver<Result<T>>,
    _dial_task: &tokio::task::JoinHandle<()>,
    stdin_rx: &mut Option<mpsc::Receiver<StdinChunk>>,
    escape_proc: &mut EscapeProcessor,
    allocate_pty: bool,
    persist_session: bool,
) -> AttemptWaitOutcome<T> {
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
                    AttemptWaitOutcome::LocalDetached
                } else {
                    AttemptWaitOutcome::UserDisconnect
                };
            }
            maybe_in = recv_opt(stdin_rx), if stdin_rx.is_some() => {
                if matches!(maybe_in, None | Some(StdinChunk::Eof)) {
                    *stdin_rx = None;
                    continue;
                }
                match check_local_cancel_chunk(maybe_in, escape_proc, allocate_pty, persist_session) {
                    Some(BackoffWaitOutcome::UserDisconnect) => {
                        return AttemptWaitOutcome::UserDisconnect;
                    }
                    Some(BackoffWaitOutcome::LocalDetached) => {
                        return AttemptWaitOutcome::LocalDetached;
                    }
                    _ => {}
                }
            }
            res = &mut res_rx => {
                return AttemptWaitOutcome::Finished(res.unwrap_or_else(|_| {
                    Err(OxError::Transport("reconnect attempt task aborted".into()))
                }));
            }
        }
    }
}

/// Automatic macOS Terminal.app / iTerm2 tab restore handler (`--restore-terminal-session`).
pub(super) async fn run_restore_terminal_session() -> Result<i32> {
    let Some(tid) = current_terminal_session_id() else {
        return Ok(0);
    };
    let Some(record) = load_terminal_session_record(&tid) else {
        return Ok(0);
    };

    // Ensure the persistent `client_sessions.json` also contains this record so 0-RTT
    // ResumeSession lookup via `--attach <session_id>` always hits immediately.
    save_session_record(&SavedSessionRecord {
        remote_user: record.remote_user.clone(),
        host: record.host.clone(),
        quic_port: record.quic_port,
        session_id: record.session_id,
        name: record.name.clone(),
        resume_secret: record.resume_secret.clone(),
        server_x25519_pub: record.server_x25519_pub,
        host_key_fingerprint: record.host_key_fingerprint.clone(),
    });

    let mut restore_argv = strip_restore_args(&record.args);
    // Insert `--wait-for-network` and `--attach <sid>` BEFORE positional destination/command
    // so CLI option parsing always accepts them even if trailing args existed.
    let mut final_argv = Vec::with_capacity(restore_argv.len() + 3);
    final_argv.push("--wait-for-network".to_owned());
    final_argv.push("--attach".to_owned());
    final_argv.push(record.session_id.to_string());
    final_argv.append(&mut restore_argv);

    let mut parsed = CliArgs::parse_from(final_argv)?;
    // Preserve clean user args so subsequent reboots also keep the exact original flags.
    parsed.raw_argv = strip_restore_args(&record.args);
    Box::pin(run_cli(parsed)).await
}

pub(super) fn saved_sessions_file_path() -> PathBuf {
    // Store in persistent `config_dir()` (survives reboots on macOS/Linux/Windows).
    paths::config_dir().join("client_sessions.json")
}

pub(super) fn legacy_saved_sessions_file_path() -> PathBuf {
    paths::runtime_dir().join("client_sessions.json")
}

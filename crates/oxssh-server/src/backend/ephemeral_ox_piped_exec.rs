use super::*;

const SEND_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);
const STDIN_WRITER_QUEUE_DEPTH: usize = 32;

/// Wait for the client to acknowledge all buffered `SessionData` + `ExitStatus` + `FIN`
/// (or stop/close the stream) before dropping `recv` and triggering QUIC `STOP_SENDING(0)`.
/// Continues draining inbound client frames while waiting so the stream never backpressures.
pub(super) async fn drain_send_before_drop_recv(
    send: quinn::SendStream,
    mut in_rx: mpsc::Receiver<OxMessage>,
    reader_task: JoinHandle<()>,
    mut stdin_eof: bool,
) {
    let stopped = send.stopped();
    tokio::pin!(stopped);
    let deadline = tokio::time::sleep(SEND_DRAIN_TIMEOUT);
    tokio::pin!(deadline);

    loop {
        tokio::select! {
            biased;
            _ = &mut stopped => break,
            _ = &mut deadline => break,
            maybe_in = in_rx.recv(), if !stdin_eof => {
                if maybe_in.is_none() {
                    stdin_eof = true;
                }
            }
        }
    }
    reader_task.abort();
}

fn spawn_child_stdin_writer(
    child_stdin: Option<tokio::process::ChildStdin>,
) -> (Option<mpsc::Sender<Vec<u8>>>, Option<JoinHandle<()>>) {
    let Some(mut sin) = child_stdin else {
        return (None, None);
    };
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(STDIN_WRITER_QUEUE_DEPTH);
    let task = tokio::spawn(async move {
        while let Some(payload) = rx.recv().await {
            if sin.write_all(&payload).await.is_err() {
                return;
            }
            let _ = sin.flush().await;
        }
        let _ = sin.shutdown().await;
    });
    (Some(tx), Some(task))
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn run_ephemeral_ox_piped_exec(
    login: Option<crate::pam_exec::Login>,
    cmd: Option<&str>,
    env: &[(String, String)],
    cwd: Option<&Path>,
    user_drop: Option<&oxssh_platform::UserIdentity>,
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    enable_zstd: bool,
    rich_driver: Option<quinn_bulk::BulkSidecarDriver>,
) {
    if let Some(driver) = rich_driver {
        let mut rich_env = env.to_vec();
        let endpoint = match crate::rich::Endpoint::new(&mut rich_env, user_drop) {
            Ok(endpoint) => endpoint,
            Err(error) => {
                debug!(%error, "rich endpoint setup failed");
                return;
            }
        };
        match crate::pam_exec::piped(login.as_ref(), cmd, &rich_env, cwd, user_drop).await {
            Ok(mut child) => {
                if let Err(error) =
                    crate::rich::serve(endpoint, &mut child, send, recv, driver).await
                {
                    debug!(%error, "rich command session failed");
                    crate::pam_exec::stop(&mut child, login.is_some()).await;
                }
            }
            Err(error) => debug!(%error, "rich command spawn failed"),
        }
        return;
    }
    let mut child = match crate::pam_exec::piped(login.as_ref(), cmd, env, cwd, user_drop).await {
        Ok(c) => c,
        Err(err) => {
            let _ = write_message(
                &mut send,
                &OxMessage::ErrorNotice {
                    code: 500,
                    message: format!("failed spawning command: {err}"),
                },
            )
            .await;
            let _ = send.finish();
            let _ = tokio::time::timeout(SEND_DRAIN_TIMEOUT, send.stopped()).await;
            drop(recv);
            return;
        }
    };

    let (mut stdin_tx, stdin_task) = spawn_child_stdin_writer(child.stdin.take());
    let child_stdout = child.stdout.take();
    let child_stderr = child.stderr.take();

    let (out_tx, mut out_rx) = mpsc::channel::<(bool, Vec<u8>)>(128);
    if let Some(mut c_out) = child_stdout {
        let tx = out_tx.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 64 * 1024];
            while let Ok(n) = c_out.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                if tx.send((false, buf[..n].to_vec())).await.is_err() {
                    break;
                }
            }
        });
    }
    if let Some(mut c_err) = child_stderr {
        let tx = out_tx.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 8192];
            while let Ok(n) = c_err.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                if tx.send((true, buf[..n].to_vec())).await.is_err() {
                    break;
                }
            }
        });
    }
    drop(out_tx);

    let (in_tx, mut in_rx) = mpsc::channel::<OxMessage>(128);
    let (signal_tx, mut signal_rx) = mpsc::channel::<String>(16);
    let reader_task = tokio::spawn(async move {
        while let Ok(msg) = read_message(&mut recv).await {
            match msg {
                OxMessage::SignalRequest { signal } => {
                    let _ = signal_tx.try_send(signal);
                }
                other => {
                    if in_tx.send(other).await.is_err() {
                        break;
                    }
                }
            }
        }
    });

    let mut offset = 0u64;
    let mut last_seq: Option<u64> = None;
    let mut pending_stdin: Option<Vec<u8>> = None;
    let mut stdin_eof = false;
    let mut signal_closed = false;
    let mut out_eof = false;
    let mut exit_code: Option<i32> = None;
    let mut send_failed = false;

    while !out_eof || exit_code.is_none() {
        let mut close_stdin = false;
        tokio::select! {
            biased;
            maybe_sig = signal_rx.recv(), if !signal_closed => {
                match maybe_sig {
                    Some(_) => {
                        crate::pam_exec::stop(&mut child, login.is_some()).await;
                    }
                    None => signal_closed = true,
                }
            }
            maybe_out = out_rx.recv(), if !out_eof => {
                match maybe_out {
                    Some((is_stderr, data)) => {
                        let len = data.len() as u64;
                        let chunk = oxssh_session::SessionDataChunk {
                            offset,
                            is_stderr,
                            payload: data,
                        };
                        offset += len;
                        let msg = chunk.to_ox_message(enable_zstd, ZSTD_MIN_COMPRESS_BYTES);
                        if write_message(&mut send, &msg).await.is_err() {
                            send_failed = true;
                            crate::pam_exec::stop(&mut child, login.is_some()).await;
                            break;
                        }
                    }
                    None => out_eof = true,
                }
            }
            permit = async {
                stdin_tx.as_ref().expect("stdin_tx checked by guard").reserve().await
            }, if pending_stdin.is_some() && stdin_tx.is_some() => {
                match permit {
                    Ok(permit) => {
                        if let Some(payload) = pending_stdin.take() {
                            permit.send(payload);
                        }
                    }
                    Err(_) => {
                        pending_stdin = None;
                        close_stdin = true;
                    }
                }
            }
            maybe_in = in_rx.recv(), if !stdin_eof && pending_stdin.is_none() => {
                match maybe_in {
                    Some(OxMessage::SessionInput { seq, payload }) => {
                        if last_seq.is_some_and(|l| seq <= l) {
                            continue;
                        }
                        last_seq = Some(seq);
                        if let Some(ref tx) = stdin_tx {
                            match tx.try_send(payload) {
                                Ok(()) => {}
                                Err(mpsc::error::TrySendError::Full(payload)) => {
                                    pending_stdin = Some(payload);
                                }
                                Err(mpsc::error::TrySendError::Closed(_)) => {
                                    close_stdin = true;
                                }
                            }
                        }
                    }
                    Some(_) => {}
                    None => {
                        stdin_eof = true;
                        close_stdin = true;
                    }
                }
            }
            status = child.wait(), if exit_code.is_none() => {
                exit_code = Some(status.ok().and_then(|s| s.code()).unwrap_or(-1));
            }
        }
        if close_stdin {
            stdin_tx = None;
        }
    }

    drop(stdin_tx);
    if let Some(task) = stdin_task {
        task.abort();
    }

    if send_failed {
        reader_task.abort();
        let _ = send.finish();
        return;
    }

    let exit_sent = write_message(
        &mut send,
        &OxMessage::ExitStatus {
            code: exit_code.unwrap_or(0),
        },
    )
    .await
    .is_ok();
    let _ = send.finish();
    if exit_sent {
        drain_send_before_drop_recv(send, in_rx, reader_task, stdin_eof).await;
    } else {
        reader_task.abort();
    }
}

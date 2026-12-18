use super::*;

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
            return;
        }
    };

    let mut child_stdin = child.stdin.take();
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
    let reader_task = tokio::spawn(async move {
        while let Ok(msg) = read_message(&mut recv).await {
            if in_tx.send(msg).await.is_err() {
                break;
            }
        }
    });

    let mut offset = 0u64;
    let mut last_seq: Option<u64> = None;
    let mut stdin_eof = false;
    let mut out_eof = false;
    let mut exit_code: Option<i32> = None;

    while !out_eof || exit_code.is_none() {
        tokio::select! {
            biased;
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
                            crate::pam_exec::stop(&mut child,login.is_some()).await;
                            break;
                        }
                    }
                    None => out_eof = true,
                }
            }
            maybe_in = in_rx.recv(), if !stdin_eof => {
                match maybe_in {
                    Some(OxMessage::SessionInput { seq, payload }) => {
                        if last_seq.is_some_and(|l| seq <= l) {
                            continue;
                        }
                        last_seq = Some(seq);
                        if let Some(ref mut sin) = child_stdin {
                            if sin.write_all(&payload).await.is_err() {
                                child_stdin = None;
                            } else {
                                let _ = sin.flush().await;
                            }
                        }
                    }
                    Some(OxMessage::SignalRequest { .. }) => {
                        crate::pam_exec::stop(&mut child,login.is_some()).await;
                    }
                    Some(_) => {}
                    None => {
                        stdin_eof = true;
                        if let Some(mut sin) = child_stdin.take() {
                            let _ = sin.shutdown().await;
                        }
                    }
                }
            }
            status = child.wait(), if exit_code.is_none() => {
                exit_code = Some(status.ok().and_then(|s| s.code()).unwrap_or(-1));
            }
        }
    }

    reader_task.abort();
    let _ = write_message(
        &mut send,
        &OxMessage::ExitStatus {
            code: exit_code.unwrap_or(0),
        },
    )
    .await;
    let _ = send.finish();
}

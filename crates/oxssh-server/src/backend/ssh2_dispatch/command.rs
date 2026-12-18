use super::*;
use oxssh_session::SessionProcess;

impl OxServerRuntime {
    pub(super) async fn start_ssh2_command(
        &mut self,
        conn_id: ConnectionId,
        channel_id: oxssh_ssh2::russh::ChannelId,
        requested_exec: Option<String>,
        session_handle: oxssh_ssh2::russh::server::Handle,
        channel: Option<oxssh_ssh2::russh::Channel<oxssh_ssh2::russh::server::Msg>>,
        reply: oneshot::Sender<SessionRequestReply>,
    ) {
        let server_addr = self.primary_server_addr();
        let Some(entry) = self.ssh2_conns.get_mut(&conn_id) else {
            let _ = reply.send(SessionRequestReply::Reject);
            return;
        };
        let forced =
            effective_force_command(&entry.effective, &entry.permissions).map(ToOwned::to_owned);
        if entry.user == "root"
            && entry.effective.permit_root_login == PermitRootLogin::ForcedCommandsOnly
            && forced.is_none()
        {
            let _ = reply.send(SessionRequestReply::Reject);
            return;
        }

        let login =
            crate::pam_exec::Login::for_user(&entry.effective, &entry.account, entry.peer_addr);
        // Handle `ForceCommand internal-sftp ...` directly on raw stream.
        if let Some(ref fc) = forced
            && is_internal_sftp_command(fc)
        {
            if let Some(ch_state) = entry.channels.get_mut(&channel_id) {
                ch_state.is_subsystem = true;
            }
            let Some(ch) = channel else {
                let _ = reply.send(SessionRequestReply::Reject);
                return;
            };
            match SftpEndpoint::new(fc, &entry.effective, &entry.account, login) {
                Ok(sftp) => sftp.start_ssh2(ch, reply),
                Err(_) => {
                    let _ = reply.send(SessionRequestReply::Reject);
                }
            }
            return;
        }

        let Some(ch_state) = entry.channels.get_mut(&channel_id) else {
            let _ = reply.send(SessionRequestReply::Reject);
            return;
        };

        let is_shell = requested_exec.is_none() && forced.is_none();
        let pty_spec = ch_state.pty.clone();
        let env = build_session_env(
            &entry.effective,
            &entry.permissions,
            &entry.account,
            entry.peer_addr,
            server_addr,
            entry.forwards.agent_socket_path(),
            entry.forwards.x11_display(),
            pty_spec.as_ref().map(|p| p.term.as_str()),
            &ch_state.env,
            if forced.is_some() {
                requested_exec.as_deref()
            } else {
                None
            },
        );
        let cwd = default_cwd(&entry.account);
        let effective_cmd = forced.or(requested_exec);
        let login_warnings = login_warning::warnings_for(
            self.degraded_config,
            entry.auth_key_algorithm.as_deref(),
            is_shell,
            pty_spec.is_some(),
            &entry.account.shell,
        );
        let print_motd = is_shell && entry.effective.print_motd;
        let user_drop = piped_user_drop(&entry.account);

        let (stdin_tx, mut stdin_rx) = mpsc::channel::<Vec<u8>>(128);
        let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<Ssh2ChannelCtrl>(32);
        ch_state.stdin_tx = Some(stdin_tx);
        ch_state.ctrl_tx = Some(ctrl_tx);

        tokio::spawn(async move {
            let process = if let Some(pty) = pty_spec {
                let cmd = match effective_cmd {
                    Some(line) => PtyCommand::Command(line),
                    None => PtyCommand::Shell(None),
                };
                crate::pam_exec::pty(
                    login.as_ref(),
                    cmd,
                    &env,
                    cwd.as_deref(),
                    pty.size,
                    user_drop,
                )
                .await
                .map(SessionProcess::Pty)
            } else {
                crate::pam_exec::piped(
                    login.as_ref(),
                    effective_cmd.as_deref(),
                    &env,
                    cwd.as_deref(),
                    user_drop.as_ref(),
                )
                .await
                .map(SessionProcess::Piped)
            };
            let Ok(process) = process else {
                let _ = reply.send(SessionRequestReply::Reject);
                return;
            };
            if reply.send(SessionRequestReply::AcceptEvents).is_err() {
                match process {
                    SessionProcess::Pty(pty) => {
                        let _ = pty.shutdown().await;
                    }
                    SessionProcess::Piped(mut child) => {
                        crate::pam_exec::stop(&mut child, login.is_some()).await;
                    }
                }
                return;
            }
            for warning in login_warnings {
                let _ = session_handle
                    .extended_data(channel_id, 1, login_warning::stderr(&warning))
                    .await;
            }
            if print_motd && let Some(motd) = read_motd_bytes() {
                let _ = session_handle.data(channel_id, Bytes::from(motd)).await;
            }

            match process {
                SessionProcess::Pty(async_pty) => {
                    let (pty_in, mut pty_out, pty_ctrl) = async_pty.into_parts();
                    let mut exit_rx = pty_ctrl.wait_exit();

                    let mut stdin_open = true;
                    let mut exit_code: Option<i32> = None;

                    loop {
                        tokio::select! {
                            data = stdin_rx.recv(), if stdin_open => {
                                match data {
                                    Some(bytes) => {
                                        if pty_in.send(bytes).await.is_err() {
                                            stdin_open = false;
                                        }
                                    }
                                    None => stdin_open = false,
                                }
                            }
                            ctrl = ctrl_rx.recv() => {
                                match ctrl {
                                    Some(Ssh2ChannelCtrl::Resize(ws)) => {
                                        let _ = pty_ctrl.resize(ws).await;
                                    }
                                    Some(Ssh2ChannelCtrl::Signal(sig)) => {
                                        let _ = pty_ctrl.send_signal(&sig).await;
                                    }
                                    Some(Ssh2ChannelCtrl::Eof) => stdin_open = false,
                                    Some(Ssh2ChannelCtrl::Close) | None => {
                                        let _ = pty_ctrl.shutdown().await;
                                        break;
                                    }
                                }
                            }
                            out = pty_out.recv() => {
                                match out {
                                    Some(bytes) => {
                                        if session_handle.data(channel_id, Bytes::from(bytes)).await.is_err() {
                                            let _ = pty_ctrl.shutdown().await;
                                            break;
                                        }
                                    }
                                    None => break,
                                }
                            }
                            code = &mut exit_rx, if exit_code.is_none() => {
                                exit_code = Some(code.unwrap_or(-1));
                                // Brief drain of remaining PTY output before closing.
                                let drain_deadline = tokio::time::Instant::now() + Duration::from_millis(150);
                                while let Ok(Some(bytes)) = tokio::time::timeout_at(drain_deadline, pty_out.recv()).await {
                                    let _ = session_handle.data(channel_id, Bytes::from(bytes)).await;
                                }
                                break;
                            }
                        }
                    }

                    let code = match exit_code {
                        Some(c) => c,
                        None => tokio::time::timeout(Duration::from_secs(1), exit_rx)
                            .await
                            .ok()
                            .and_then(|r| r.ok())
                            .unwrap_or(0),
                    };
                    let _ = session_handle
                        .exit_status_request(channel_id, code.max(0) as u32)
                        .await;
                    let _ = session_handle.eof(channel_id).await;
                    let _ = session_handle.close(channel_id).await;
                }
                SessionProcess::Piped(mut child) => {
                    let child_stdin = child.stdin.take();
                    let child_stdout = child.stdout.take();
                    let child_stderr = child.stderr.take();

                    if let Some(mut c_in) = child_stdin {
                        tokio::spawn(async move {
                            while let Some(bytes) = stdin_rx.recv().await {
                                if c_in.write_all(&bytes).await.is_err() {
                                    break;
                                }
                                let _ = c_in.flush().await;
                            }
                            let _ = c_in.shutdown().await;
                        });
                    }

                    let sh_out = session_handle.clone();
                    let out_task = tokio::spawn(async move {
                        if let Some(mut c_out) = child_stdout {
                            let mut buf = vec![0u8; 8192];
                            while let Ok(n) = c_out.read(&mut buf).await {
                                if n == 0 {
                                    break;
                                }
                                if sh_out
                                    .data(channel_id, Bytes::copy_from_slice(&buf[..n]))
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                            }
                        }
                    });

                    let sh_err = session_handle.clone();
                    let err_task = tokio::spawn(async move {
                        if let Some(mut c_err) = child_stderr {
                            let mut buf = vec![0u8; 8192];
                            while let Ok(n) = c_err.read(&mut buf).await {
                                if n == 0 {
                                    break;
                                }
                                if sh_err
                                    .extended_data(channel_id, 1, Bytes::copy_from_slice(&buf[..n]))
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                            }
                        }
                    });

                    let exit_code = loop {
                        tokio::select! {
                            status = child.wait() => {
                                break status.ok().and_then(|s| s.code()).unwrap_or(-1);
                            }
                            ctrl = ctrl_rx.recv() => {
                                match ctrl {
                                    Some(Ssh2ChannelCtrl::Signal(_)) | Some(Ssh2ChannelCtrl::Close) => {
                                        crate::pam_exec::stop(&mut child,login.is_some()).await;
                                        break child.wait().await.ok().and_then(|s| s.code()).unwrap_or(-1);
                                    }
                                    Some(Ssh2ChannelCtrl::Resize(_)) | Some(Ssh2ChannelCtrl::Eof) => {}
                                    None => {
                                        break child.wait().await.ok().and_then(|s| s.code()).unwrap_or(-1);
                                    }
                                }
                            }
                        }
                    };

                    let _ = out_task.await;
                    let _ = err_task.await;
                    let _ = session_handle
                        .exit_status_request(channel_id, exit_code.max(0) as u32)
                        .await;
                    let _ = session_handle.eof(channel_id).await;
                    let _ = session_handle.close(channel_id).await;
                }
            }
        });
    }
}

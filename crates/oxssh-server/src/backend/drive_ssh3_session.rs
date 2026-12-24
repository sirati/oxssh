use super::*;

mod launch;
mod pumps;
use launch::{LaunchRequest, Ssh3Launch};

// ============================================================================
// SSH3 (`h3`) Session Driver
// ============================================================================

#[allow(clippy::too_many_arguments)]
pub(super) async fn drive_ssh3_session(
    degraded_config: bool,
    conv: AuthenticatedConversation,
    mut session: Ssh3ServerSession,
    effective: EffectiveServerConfig,
    account: UserAccountSummary,
    permissions: AuthorizedPermissions,
    agent_sock: Option<PathBuf>,
    x11_display: Option<String>,
    server_addr: SocketAddr,
) {
    let Some(LaunchRequest {
        launch,
        pty_spec,
        client_env,
    }) = launch::receive(&mut session, &effective, &permissions).await
    else {
        return;
    };

    let forced = effective_force_command(&effective, &permissions).map(ToOwned::to_owned);
    if conv.username == "root"
        && effective.permit_root_login == PermitRootLogin::ForcedCommandsOnly
        && forced.is_none()
    {
        let _ = session.send_exit_status(126).await;
        let _ = session.finish();
        return;
    }

    let login = crate::pam_exec::Login::for_user(&effective, &account, Some(conv.peer_addr));
    // Subsystem / `ForceCommand internal-sftp`
    if matches!(launch, Ssh3Launch::Subsystem(_))
        || forced.as_deref().is_some_and(is_internal_sftp_command)
    {
        let name = match &launch {
            Ssh3Launch::Subsystem(name) => name.as_str(),
            _ => "sftp",
        };
        let sub_cmd = match forced
            .clone()
            .or_else(|| effective.subsystems.get(name).cloned())
        {
            Some(c) => c,
            None => {
                let _ = session.send_exit_status(127).await;
                let _ = session.finish();
                return;
            }
        };
        if is_internal_sftp_command(&sub_cmd) {
            if let Ok(sftp) = SftpEndpoint::new(&sub_cmd, &effective, &account, login) {
                let (client_side, server_side) = tokio::io::duplex(256 * 1024);
                let sftp_task = tokio::spawn(async move {
                    let _ = sftp.serve(server_side).await;
                });
                bridge_ssh3_session_to_duplex(session, client_side).await;
                let _ = sftp_task.await;
            }
            return;
        }
    }

    let original_cmd = match &launch {
        Ssh3Launch::Exec(c) => Some(c.as_str()),
        Ssh3Launch::Subsystem(n) => Some(n.as_str()),
        Ssh3Launch::Shell => None,
    };
    let is_shell = matches!(launch, Ssh3Launch::Shell) && forced.is_none();
    let env = build_session_env(
        &effective,
        &permissions,
        &account,
        Some(conv.peer_addr),
        server_addr,
        agent_sock.as_deref(),
        x11_display.as_deref(),
        pty_spec.as_ref().map(|p| p.term.as_str()),
        &client_env,
        if forced.is_some() { original_cmd } else { None },
        None,
    );
    let cwd = default_cwd(&account);
    let effective_cmd = match (forced, launch) {
        (Some(fc), _) => Some(fc),
        (None, Ssh3Launch::Exec(c)) => Some(c),
        (None, Ssh3Launch::Subsystem(n)) => effective.subsystems.get(&n).cloned(),
        (None, Ssh3Launch::Shell) => None,
    };

    let auth_key_alg = match &conv.auth_method {
        oxssh_ssh3::Ssh3AuthMethod::PublicKeyJwt { public_key } => {
            Some(public_key.algorithm().as_str().to_owned())
        }
        _ => None,
    };
    let (mut writer, reader) = session.split();
    for warning in login_warning::warnings_for(
        degraded_config,
        auth_key_alg.as_deref(),
        is_shell,
        pty_spec.is_some(),
        &account.shell,
    ) {
        let _ = writer.send_stderr(login_warning::stderr(&warning)).await;
    }
    if is_shell
        && effective.print_motd
        && let Some(motd) = read_motd_bytes()
    {
        let _ = writer.send_stdout(Bytes::from(motd)).await;
    }

    if let Some(pty) = pty_spec {
        let user_drop = if oxssh_platform::current_euid() == 0 && account.uid != 0 {
            Some(account.to_user_identity())
        } else {
            None
        };
        let pty_cmd = match effective_cmd {
            Some(c) => PtyCommand::Command(c),
            None => PtyCommand::Shell(None),
        };
        let Ok(async_pty) = crate::pam_exec::pty(
            login.as_ref(),
            pty_cmd,
            &env,
            cwd.as_deref(),
            pty.size,
            user_drop,
        )
        .await
        else {
            let _ = writer.send_exit_status(127).await;
            let _ = writer.finish();
            return;
        };
        let (pty_in, mut pty_out, pty_ctrl) = async_pty.into_parts();
        let mut exit_rx = pty_ctrl.wait_exit();

        let (r_task, mut in_rx) = pumps::read_channel(reader);

        let mut exit_code: Option<i32> = None;
        let mut client_eof = false;
        loop {
            tokio::select! {
                out = pty_out.recv() => {
                    match out {
                        Some(bytes) => {
                            if writer.send_stdout(Bytes::from(bytes)).await.is_err() {
                                let _ = pty_ctrl.shutdown().await;
                                break;
                            }
                        }
                        None => break,
                    }
                }
                msg = in_rx.recv(), if !client_eof => {
                    match msg {
                        Some(Ssh3ChannelMessage::Data(d)) => {
                            let _ = pty_in.send(d.to_vec()).await;
                        }
                        Some(Ssh3ChannelMessage::Request { request: Ssh3ChannelRequest::WindowChange { cols, rows, pixel_width, pixel_height }, .. }) => {
                            let _ = pty_ctrl.resize(WindowSize { cols, rows, pixel_width, pixel_height }).await;
                        }
                        Some(Ssh3ChannelMessage::Request { request: Ssh3ChannelRequest::Signal { signal_name }, .. }) => {
                            let _ = pty_ctrl.send_signal(&signal_name).await;
                        }
                        Some(_) => {}
                        None => client_eof = true,
                    }
                }
                code = &mut exit_rx, if exit_code.is_none() => {
                    exit_code = Some(code.unwrap_or(-1));
                    let deadline = tokio::time::Instant::now() + Duration::from_millis(150);
                    while let Ok(Some(bytes)) = tokio::time::timeout_at(deadline, pty_out.recv()).await {
                        let _ = writer.send_stdout(Bytes::from(bytes)).await;
                    }
                    break;
                }
            }
        }
        r_task.abort();
        let code = exit_code.unwrap_or(0).max(0) as u32;
        let _ = writer.send_exit_status(code).await;
        let _ = writer.finish();
    } else {
        let user_drop = piped_user_drop(&account);
        let mut child = match crate::pam_exec::piped(
            login.as_ref(),
            effective_cmd.as_deref(),
            &env,
            cwd.as_deref(),
            user_drop.as_ref(),
        )
        .await
        {
            Ok(c) => c,
            Err(_) => {
                let _ = writer.send_exit_status(127).await;
                let _ = writer.finish();
                return;
            }
        };
        let mut c_in = child.stdin.take();
        let (out_tx, mut out_rx) = mpsc::channel::<(bool, Vec<u8>)>(128);
        if let Some(stdout) = child.stdout.take() {
            pumps::pipe_output(stdout, out_tx.clone(), false);
        }
        if let Some(stderr) = child.stderr.take() {
            pumps::pipe_output(stderr, out_tx.clone(), true);
        }
        drop(out_tx);

        let (r_task, mut in_rx) = pumps::read_channel(reader);

        let mut out_eof = false;
        let mut in_eof = false;
        let mut exit_code: Option<i32> = None;

        while !out_eof || exit_code.is_none() {
            tokio::select! {
                maybe_out = out_rx.recv(), if !out_eof => {
                    match maybe_out {
                        Some((false, bytes)) => {
                            if writer.send_stdout(Bytes::from(bytes)).await.is_err() {
                                crate::pam_exec::stop(&mut child,login.is_some()).await;
                                break;
                            }
                        }
                        Some((true, bytes)) => {
                            if writer.send_stderr(Bytes::from(bytes)).await.is_err() {
                                crate::pam_exec::stop(&mut child,login.is_some()).await;
                                break;
                            }
                        }
                        None => out_eof = true,
                    }
                }
                maybe_in = in_rx.recv(), if !in_eof => {
                    match maybe_in {
                        Some(Ssh3ChannelMessage::Data(d)) => {
                            if let Some(ref mut sin) = c_in {
                                if sin.write_all(&d).await.is_err() {
                                    c_in = None;
                                } else {
                                    let _ = sin.flush().await;
                                }
                            }
                        }
                        Some(Ssh3ChannelMessage::Request { request: Ssh3ChannelRequest::Signal { .. }, .. }) => {
                            crate::pam_exec::stop(&mut child,login.is_some()).await;
                        }
                        Some(_) => {}
                        None => {
                            in_eof = true;
                            if let Some(mut sin) = c_in.take() {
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
        r_task.abort();
        let code = exit_code.unwrap_or(0).max(0) as u32;
        let _ = writer.send_exit_status(code).await;
        let _ = writer.finish();
    }
}

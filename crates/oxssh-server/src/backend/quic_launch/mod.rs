use super::*;

mod holder;

pub(super) async fn drive_ox_session_open(
    ctx: OxSessionLaunchContext,
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
) {
    if write_message(
        &mut send,
        &OxMessage::SessionOpened {
            session_id: ctx.session_id,
            resume_secret: ctx.resume_secret.clone(),
        },
    )
    .await
    .is_err()
    {
        return;
    }

    let mut pty_spec: Option<SpawnPtySpec> = None;
    let mut client_env: Vec<(String, String)> = Vec::new();
    let mut pre_screen_diff: Option<(bool, bool)> = None;
    let mut pre_shell_assist: Option<(bool, bool, u32)> = None;
    let mut pre_nested_host_config: Option<(bool, bool, bool, bool)> = None;

    enum LaunchAction {
        Shell,
        Exec(String),
        Subsystem(String),
    }

    let action = loop {
        match read_message(&mut recv).await {
            Ok(OxMessage::EnvRequest { key, value }) => {
                if ctx.effective.is_env_accepted(&key) {
                    client_env.push((key, value));
                }
            }
            Ok(OxMessage::PtyRequest { term, size, .. }) => {
                if ctx.effective.permit_tty && ctx.conn.permissions.allow_pty {
                    pty_spec = Some(SpawnPtySpec { term, size });
                } else {
                    let _ = write_message(
                        &mut send,
                        &OxMessage::ErrorNotice {
                            code: 403,
                            message: "PTY allocation is disabled by policy".into(),
                        },
                    )
                    .await;
                    let _ = send.finish();
                    return;
                }
            }
            Ok(OxMessage::ScreenDiffControl {
                enabled,
                request_full_resync,
            }) => {
                pre_screen_diff = Some((enabled, request_full_resync));
            }
            Ok(OxMessage::ShellAssistConfig {
                enabled,
                nested_passthrough,
                max_history,
            }) => {
                pre_shell_assist = Some((enabled, nested_passthrough, max_history));
            }
            Ok(msg @ OxMessage::ShellAssistPayload { .. }) => {
                if let Ok(Some(oxssh_shell::AnsiExtMessage::NestedHostConfig {
                    predict_active,
                    screen_diff_active,
                    shell_assist_active,
                    upstream_screen_diff_active,
                })) = crate::shell_assist::decode_shell_assist_payload(&msg)
                {
                    pre_nested_host_config = Some((
                        predict_active,
                        screen_diff_active,
                        shell_assist_active,
                        upstream_screen_diff_active,
                    ));
                }
            }
            Ok(OxMessage::ShellRequest) => break LaunchAction::Shell,
            Ok(OxMessage::ExecRequest { command }) => break LaunchAction::Exec(command),
            Ok(OxMessage::SubsystemRequest { name }) => break LaunchAction::Subsystem(name),
            Ok(other) => {
                debug!(?other, "unexpected message before session start");
            }
            Err(_) => return,
        }
    };

    if (ctx.rich_driver.is_some()
        && (!matches!(action, LaunchAction::Exec(_)) || pty_spec.is_some()))
        || (ctx.sftp_driver.is_some()
            && !matches!(&action, LaunchAction::Subsystem(n) if n == "sftp"))
    {
        return;
    }
    let login =
        crate::pam_exec::Login::for_user(&ctx.effective, &ctx.account, Some(ctx.conn.peer_addr));
    let forced =
        effective_force_command(&ctx.effective, &ctx.conn.permissions).map(ToOwned::to_owned);
    if ctx.conn.username == "root"
        && ctx.effective.permit_root_login == PermitRootLogin::ForcedCommandsOnly
        && forced.is_none()
    {
        let _ = write_message(
            &mut send,
            &OxMessage::ErrorNotice {
                code: 403,
                message: "root login requires a forced command".into(),
            },
        )
        .await;
        let _ = send.finish();
        return;
    }

    // 1. Subsystems (or `ForceCommand internal-sftp ...`)
    match &action {
        LaunchAction::Subsystem(name) => {
            let sub_cmd = if let Some(ref fc) = forced {
                fc.clone()
            } else if let Some(cmd) = ctx.effective.subsystems.get(name) {
                cmd.clone()
            } else {
                let _ = write_message(
                    &mut send,
                    &OxMessage::ErrorNotice {
                        code: 404,
                        message: format!("unknown subsystem '{name}'"),
                    },
                )
                .await;
                let _ = send.finish();
                return;
            };

            if is_internal_sftp_command(&sub_cmd) {
                let _ = send.set_priority(StreamPriority::Bulk.as_i32());
                match SftpEndpoint::new(&sub_cmd, &ctx.effective, &ctx.account, login) {
                    Ok(sftp) => {
                        let result = sftp.serve_quic(recv, send, ctx.sftp_driver).await;
                        if let Err(err) = result {
                            debug!(error = %err, "oxssh/1 internal-sftp ended");
                        }
                    }
                    Err(err) => {
                        let _ = write_message(
                            &mut send,
                            &OxMessage::ErrorNotice {
                                code: 500,
                                message: err.to_string(),
                            },
                        )
                        .await;
                        let _ = send.finish();
                    }
                }
                return;
            }

            let env = build_session_env(
                &ctx.effective,
                &ctx.conn.permissions,
                &ctx.account,
                Some(ctx.conn.peer_addr),
                ctx.server_addr,
                ctx.agent_sock.as_deref(),
                ctx.x11_display.as_deref(),
                None,
                &client_env,
                Some(name),
                None,
            );
            let cwd = default_cwd(&ctx.account);
            let user_drop = piped_user_drop(&ctx.account);
            let stream = oxssh_transport::OxByteStream::new(send, recv);
            let _ =
                run_external_subsystem_stream(login, &sub_cmd, env, cwd, user_drop, stream, None)
                    .await;
            return;
        }
        _ => {
            if let Some(ref fc) = forced
                && is_internal_sftp_command(fc)
            {
                let _ = send.set_priority(StreamPriority::Bulk.as_i32());
                if let Ok(sftp) = SftpEndpoint::new(fc, &ctx.effective, &ctx.account, login) {
                    let _ = sftp.serve_quic(recv, send, None).await;
                }
                return;
            }
        }
    }

    let original_cmd = match &action {
        LaunchAction::Exec(cmd) => Some(cmd.as_str()),
        _ => None,
    };
    let is_interactive_shell = matches!(action, LaunchAction::Shell) && forced.is_none();

    let nested_sock = pty_spec.as_ref().map(|_| {
        oxssh_session::prepare_nested_sock_path(
            Some(&ctx.sessions_dir),
            ctx.session_id,
            ctx.account.uid,
        )
    });
    let env = build_session_env(
        &ctx.effective,
        &ctx.conn.permissions,
        &ctx.account,
        Some(ctx.conn.peer_addr),
        ctx.server_addr,
        ctx.agent_sock.as_deref(),
        ctx.x11_display.as_deref(),
        pty_spec.as_ref().map(|p| p.term.as_str()),
        &client_env,
        if forced.is_some() { original_cmd } else { None },
        nested_sock.as_ref().map(|(_, p)| p.as_path()),
    );
    let cwd = default_cwd(&ctx.account);

    let spawn_cmd = match (forced, action) {
        (Some(fc), _) => SpawnCommandSpec::Command(fc),
        (None, LaunchAction::Shell) => SpawnCommandSpec::Shell(None),
        (None, LaunchAction::Exec(cmd)) => SpawnCommandSpec::Command(cmd),
        (None, LaunchAction::Subsystem(_)) => unreachable!(),
    };

    // Fast path for non-persistent non-PTY `exec`: direct piped process so client EOF cleanly
    // closes child stdin (essential for `cat`, `git-receive-pack`, `scp`, etc.).
    if !ctx.persist && pty_spec.is_none() {
        let cmd_str = match &spawn_cmd {
            SpawnCommandSpec::Command(c) => Some(c.as_str()),
            SpawnCommandSpec::Shell(_) => None,
            SpawnCommandSpec::Exec { .. } => None,
        };
        let user_drop = piped_user_drop(&ctx.account);
        run_ephemeral_ox_piped_exec(
            login,
            cmd_str,
            &env,
            cwd.as_deref(),
            user_drop.as_ref(),
            send,
            recv,
            ctx.conn.capabilities.zstd_compression,
            ctx.rich_driver,
        )
        .await;
        return;
    }

    let (nested_sock_dir, nested_sock_path) = match nested_sock {
        Some((dir, path)) => (dir, Some(path)),
        None => (None, None),
    };
    let command = holder::CommandSetup {
        spawn_cmd,
        pty_spec,
        env,
        cwd,
        pre_screen_diff,
        pre_shell_assist,
        pre_nested_host_config,
        is_interactive_shell,
        nested_sock_path,
        nested_sock_dir,
    };
    holder::start(ctx, command, send, recv).await;
}

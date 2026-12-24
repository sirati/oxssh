use super::*;

/// Settings collected before handing an interactive or persistent command to the holder.
pub(super) struct CommandSetup {
    pub(super) spawn_cmd: SpawnCommandSpec,
    pub(super) pty_spec: Option<SpawnPtySpec>,
    pub(super) env: Vec<(String, String)>,
    pub(super) cwd: Option<PathBuf>,
    pub(super) pre_screen_diff: Option<(bool, bool)>,
    pub(super) pre_shell_assist: Option<(bool, bool, u32)>,
    pub(super) pre_nested_host_config: Option<(bool, bool, bool, bool)>,
    pub(super) is_interactive_shell: bool,
    pub(super) nested_sock_path: Option<PathBuf>,
    pub(super) nested_sock_dir: Option<PathBuf>,
}

pub(super) async fn start(
    ctx: OxSessionLaunchContext,
    command: CommandSetup,
    mut send: quinn::SendStream,
    recv: quinn::RecvStream,
) {
    let CommandSetup {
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
    } = command;
    let is_pty = pty_spec.is_some();
    let initial_size = pty_spec.as_ref().map(|p| p.size).unwrap_or_default();

    // Persistent sessions (and PTY shells) run inside a `SessionHolder` (with IPC socket in
    // `sessions_dir` when `persist == true`) via `PrivsepAuthHandle::spawn_session`!
    let spawned = match ctx
        .privsep
        .spawn_user_session(
            SpawnSessionRequest {
                exec_grant: None,
                username: ctx.conn.username.clone(),
                name: ctx.name,
                command: spawn_cmd,
                pty: pty_spec,
                env,
                cwd: cwd.clone(),
                persist: ctx.persist,
                require_ipc: false,
                session_id: Some(ctx.session_id),
                resume_secret: Some(ctx.resume_secret.clone()),
                idle_timeout_secs: ctx.effective.session_timeout_secs,
                ring_capacity: DEFAULT_SESSION_RING_BYTES,
                survival_bind_ip: Some(ctx.server_addr.ip()),
                require_post_quantum: ctx.require_post_quantum,
                nested_sock_path,
                nested_sock_dir,
            },
            ctx.conn.peer_addr.ip(),
            &ctx.account,
        )
        .await
    {
        Ok(s) => s,
        Err(err) => {
            let _ = write_message(
                &mut send,
                &OxMessage::ErrorNotice {
                    code: 500,
                    message: format!("failed spawning session: {err}"),
                },
            )
            .await;
            let _ = send.finish();
            return;
        }
    };

    if let Some(local_handle) = spawned.local_handle {
        if let Err(err) = ctx.sessions.register_local(local_handle).await {
            let _ = write_message(
                &mut send,
                &OxMessage::ErrorNotice {
                    code: 500,
                    message: format!("failed registering session: {err}"),
                },
            )
            .await;
            let _ = send.finish();
            return;
        }
    } else if spawned.ipc_path.is_some() || ctx.persist {
        // Detached `--session-holder` or privsep parent IPC holder: discover and register its IPC socket!
        let _ = ctx
            .sessions
            .discover_surviving_sessions(&ctx.sessions_dir)
            .await;
    }

    let mut att = match ctx
        .sessions
        .resume(spawned.session_id, spawned.resume_secret, 0)
        .await
    {
        Ok(a) => a,
        Err(err) => {
            let _ = write_message(
                &mut send,
                &OxMessage::ErrorNotice {
                    code: 500,
                    message: format!("failed attaching to spawned session: {err}"),
                },
            )
            .await;
            let _ = send.finish();
            return;
        }
    };
    if ctx.persist {
        let _ = ctx
            .runtime_ctrl_tx
            .send(RuntimeControlCmd::RegisterAttachedSession(
                ctx.conn.conn_id,
                spawned.session_id,
            ))
            .await;
    }

    // Deliver the detached `--session-holder`'s direct survival endpoint over the authenticated
    // primary `oxssh/1` control stream right after attaching!
    let direct_ep = match spawned.direct_endpoint {
        Some(ep) => Some(ep),
        None if ctx.persist => ctx
            .sessions
            .get_info(spawned.session_id)
            .await
            .ok()
            .and_then(|i| i.direct_endpoint),
        None => None,
    };
    if let Some(ep) = direct_ep {
        let _ = ctx
            .conn
            .send_session_handoff(
                spawned.session_id,
                ep.direct_udp_port,
                ep.direct_tcp_port,
                ep.holder_cert_sha256,
            )
            .await;
        let _ = ctx
            .runtime_ctrl_tx
            .try_send(RuntimeControlCmd::RegisterSessionHandoff {
                conn_id: ctx.conn.conn_id,
                session_id: spawned.session_id,
                endpoint: ep,
            });
    }

    // Opt-in double-sided ScreenDiff: strictly dormant until the client explicitly sends
    // `ScreenDiffControl(true)` and always gated on server-negotiated `screen_diff` policy.
    let mut screen_diff_enabled = false;
    if is_pty && let Some((enabled, full_resync)) = pre_screen_diff {
        let effective_enabled = enabled && ctx.conn.capabilities.screen_diff;
        if effective_enabled {
            let _ = att.take_replay_chunks();
        }
        if att
            .set_screen_diff(effective_enabled, full_resync && effective_enabled)
            .await
            .is_ok()
        {
            screen_diff_enabled = effective_enabled;
        }
    }

    // Emit `/etc/motd` on non-persistent interactive shells without disturbing persistent ring
    // offsets or opt-in `screen_diff` streams.
    let mut offset_shift = 0u64;
    for warning in login_warning::warnings_for(
        ctx.degraded_config,
        ctx.conn.auth_key_algorithm(),
        is_interactive_shell,
        is_pty,
        &ctx.account.shell,
    ) {
        let (notice, shift) =
            login_warning::quic_message(&warning, offset_shift, ctx.persist, screen_diff_enabled);
        let _ = write_message(&mut send, &notice).await;
        offset_shift += shift;
    }
    if is_interactive_shell
        && !ctx.persist
        && !screen_diff_enabled
        && ctx.effective.print_motd
        && let Some(motd) = read_motd_bytes()
    {
        let offset = offset_shift;
        offset_shift += motd.len() as u64;
        let _ = write_message(
            &mut send,
            &OxMessage::SessionData {
                offset,
                is_stderr: false,
                compressed_zstd: false,
                payload: motd,
            },
        )
        .await;
    }

    let (shell_assist_enabled, nested_passthrough_enabled, max_history) =
        if let Some((enabled, nested, max_h)) = pre_shell_assist {
            (
                enabled && ctx.conn.capabilities.shell_assist,
                nested,
                (max_h as usize).max(1),
            )
        } else {
            (false, false, 1000)
        };
    let assist_cfg = ShellAssistSessionConfig {
        is_pty,
        initial_size,
        shell_assist_enabled: is_pty && shell_assist_enabled,
        nested_passthrough_enabled: is_pty && nested_passthrough_enabled,
        max_history,
        default_cwd: cwd,
        user_home_dir: Some(ctx.account.home_dir.clone()),
        user_uid: Some(ctx.account.uid),
        user_gid: Some(ctx.account.gid),
        enable_zstd: ctx.conn.capabilities.zstd_compression,
        bandwidth_tier: connection_bandwidth_tier(&ctx.conn),
    };

    let mut assist = ShellAssistController::new(assist_cfg);
    assist.set_allow_screen_diff(ctx.conn.capabilities.screen_diff);
    let _ = assist.set_allow_local_shell_assist(ctx.conn.capabilities.shell_assist);
    let _ = assist.set_local_screen_diff_active(screen_diff_enabled);
    if let Some((predict_active, sd_active, sa_active, upstream_sd_active)) = pre_nested_host_config
    {
        let _ = assist.handle_nested_host_config_with_upstream(
            predict_active,
            sd_active,
            sa_active,
            upstream_sd_active,
        );
    } else if is_pty && screen_diff_enabled {
        let _ = assist.handle_nested_host_config(false, true, shell_assist_enabled);
    }

    let ended = bridge_ox_session_attachment_shifted(
        att,
        send,
        recv,
        ctx.conn.capabilities.zstd_compression,
        ctx.persist,
        offset_shift,
        assist,
        false,
        screen_diff_enabled,
    )
    .await;
    if ended {
        let _ = ctx.sessions.terminate(spawned.session_id).await;
        if let Some(pool) = ctx.challenge_pool {
            let _ = pool.revoke_session(spawned.session_id).await;
        }
        let _ = ctx
            .runtime_ctrl_tx
            .send(RuntimeControlCmd::SessionEnded {
                session_id: spawned.session_id,
            })
            .await;
    } else if ctx.persist && ctx.conn.connection().close_reason().is_none() {
        let _ = ctx
            .runtime_ctrl_tx
            .send(RuntimeControlCmd::UnregisterAttachedSession(
                ctx.conn.conn_id,
                spawned.session_id,
            ))
            .await;
    }
}

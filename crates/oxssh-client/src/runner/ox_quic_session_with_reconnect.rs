use super::*;

#[allow(clippy::too_many_arguments)]
pub(super) async fn run_ox_quic_session_with_reconnect(
    client: OxQuicClient,
    args: &CliArgs,
    resolved: &ResolvedHostConfig,
    mut base_params: ConnectParams,
    jump_specs: Vec<JumpConnectSpec>,
    opts: PrimarySessionOptions,
    forward_registry: ForwardRegistryHandle,
    transport_watch_tx: watch::Sender<ClientTransport>,
    aux_stop_rx: watch::Receiver<bool>,
) -> Result<i32> {
    let session_started = Instant::now();
    let server_x25519_pub = client.server_x25519_pub();
    let host_key_fingerprint = peer_host_key_binding(client.connection())
        .ok()
        .map(|b| b.fingerprint_sha256);
    if let Some(saved) = &opts.saved_attach
        && (saved.host_key_fingerprint.is_none()
            || saved.host_key_fingerprint != host_key_fingerprint)
    {
        return Err(OxError::HostKeyMismatch(
            "saved session requires its original SSH host key".into(),
        ));
    }
    // Also pin the in-memory reconnect and background upgrade paths, even
    // when the initial host policy allows trust on first use.
    base_params
        .auth
        .resume_host_fingerprint
        .clone_from(&host_key_fingerprint);

    let InitialOxSession {
        session_id,
        resume_secret,
        mut session_stream,
        is_resumed,
        initial_last_input_seq,
        rich_driver,
        sftp_driver,
    } = open_initial_ox_session(&client, resolved, &opts).await?;
    let term_session_id = if opts.persist_session && opts.allocate_pty {
        current_terminal_session_id()
    } else {
        None
    };
    let clean_restore_args = strip_restore_args(&args.raw_argv);
    let current_exe_path = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("oxssh"));
    let current_cwd = std::env::current_dir().ok();

    let persist_all_metadata =
        |sid: SessionId, secret: &ResumeSecret, x25519_pub: Option<[u8; 32]>, fp: Option<&str>| {
            if !opts.persist_session {
                return;
            }
            save_session_record(&SavedSessionRecord {
                remote_user: Some(resolved.user.clone()),
                host: opts.host.clone(),
                quic_port: opts.quic_port,
                session_id: sid,
                name: opts.attach_name.clone(),
                resume_secret: secret.clone(),
                server_x25519_pub: x25519_pub,
                host_key_fingerprint: fp.map(str::to_owned),
            });
            if let Some(ref tid) = term_session_id {
                save_terminal_session_record(&TerminalSessionRestoreRecord {
                    remote_user: Some(resolved.user.clone()),
                    term_session_id: tid.clone(),
                    host: opts.host.clone(),
                    quic_port: opts.quic_port,
                    session_id: sid,
                    name: opts.attach_name.clone(),
                    resume_secret: secret.clone(),
                    server_x25519_pub: x25519_pub,
                    host_key_fingerprint: fp.map(str::to_owned),
                    oxssh_bin: current_exe_path.clone(),
                    args: clean_restore_args.clone(),
                    cwd: current_cwd.clone(),
                    updated_at_secs: unix_timestamp_secs(),
                });
            }
        };

    // Persist session resume metadata locally (0600) so future `--attach` & macOS reboot
    // restore can resume in 0-RTT.
    persist_all_metadata(
        session_id,
        &resume_secret,
        server_x25519_pub,
        host_key_fingerprint.as_deref(),
    );

    let initial_size = if opts.allocate_pty {
        local_window_size().unwrap_or_default()
    } else {
        WindowSize::default()
    };

    if !is_resumed {
        configure_ox_session_stream(&mut session_stream, &opts).await?;
    } else if opts.allocate_pty {
        let _ = session_stream.window_change(initial_size).await;
    }

    if let Some(driver) = rich_driver {
        let _established = diag::SessionEstablishedGuard::enter();
        let ipc = crate::rich::connect(resolved.rich_transport_fd).await?;
        let (send, recv) = session_stream.into_raw_streams();
        return crate::rich::run(ipc, send, recv, driver, |stderr, bytes| async move {
            use tokio::io::AsyncWriteExt;
            if stderr {
                let mut out = tokio::io::stderr();
                out.write_all(&bytes).await?;
                out.flush().await?;
            } else {
                let mut out = tokio::io::stdout();
                out.write_all(&bytes).await?;
                out.flush().await?;
            }
            Ok(())
        })
        .await;
    }
    crate::rich::decline(resolved.rich_transport_fd).await;

    // Subsystems on `oxssh/1` (e.g. `scp`/`sftp` invoking `oxssh -s -- host sftp`) switch the
    // QUIC stream directly to raw bidirectional bytes after `SubsystemRequest`.
    if opts.is_subsystem {
        let established_guard = diag::SessionEstablishedGuard::enter();
        let (send, recv) = session_stream.into_raw_streams();
        let raw = oxssh_transport::OxByteStream::new(send, recv);
        if let Some(driver) = sftp_driver {
            crate::sftp_bulk::pump(tokio::io::stdin(), tokio::io::stdout(), raw, driver).await?;
            return Ok(0);
        }
        crate::forwards::pump_stdio(
            tokio::io::stdin(),
            tokio::io::stdout(),
            crate::forwards::ForwardedStream::OxQuic(raw),
        )
        .await?;
        drop(established_guard);
        return Ok(0);
    }

    // Flush pre-session setup output and enforce strict post-connect stderr silence unless `-v`
    // / `-E <log_file>` / explicit `RUST_LOG` is active.
    let established_guard = diag::SessionEstablishedGuard::enter();

    // Enter terminal raw mode for the lifetime of an interactive PTY session (RAII restored on exit!).
    let raw_guard = if opts.allocate_pty {
        diag::RawModeDiagGuard::enter()
    } else {
        None
    };

    // Single-owner stdin reader & resize watcher shared seamlessly across auto-reconnects!
    // Spawning the OS stdin thread BEFORE `on_ox_stream_ready` guarantees `Enter ~.` works
    // instantaneously even if initial enhancement setup, reconnects, or writes stall.
    let (stdin_rx, user_disconnect_rx, escape_ctrl) = if opts.stdin_null {
        let (_never_tx, rx) = watch::channel(false);
        (None, rx, None)
    } else {
        let effective_esc = if opts.allocate_pty {
            opts.escape_char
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
    let resize_rx = if opts.allocate_pty {
        Some(spawn_resize_watcher())
    } else {
        None
    };

    let overlay_cleanup = Arc::new(OverlayCleanupFlags::new());

    let active = ActiveOxSession {
        client,
        session_stream,
        session_id,
        resume_secret,
        server_x25519_pub,
        host_key_fingerprint,
        stdin_rx,
        escape_ctrl,
        resize_rx,
        is_resumed,
        initial_size,
        initial_last_input_seq,
    };
    let (shell_tx, shell_rx) = watch::channel(ClientTransport::OxQuic(active.client.clone()));
    if opts.persist_session {
        forward_recovery::supervise(
            base_params.clone(),
            jump_specs.clone(),
            forward_registry.clone(),
            transport_watch_tx.clone(),
            aux_stop_rx.clone(),
            &opts,
        );
        spawn_netmon_migration_task(
            shell_rx,
            base_params.local_bind_addr,
            true,
            aux_stop_rx.clone(),
        );
    }
    let race_outcome = race_with_user_disconnect(
        user_disconnect_rx,
        drive_persistent_session(
            active,
            resolved,
            &base_params,
            &jump_specs,
            &opts,
            &forward_registry,
            &shell_tx,
            &overlay_cleanup,
            persist_all_metadata,
        ),
    )
    .await;
    let teardown_ansi = overlay_cleanup.take_teardown_ansi();
    if !teardown_ansi.is_empty() {
        let _ = write_local_stdout(&teardown_ansi);
    }

    match race_outcome {
        DisconnectRace::UserDisconnect => {
            let _ = write_local_stderr(b"\r\nConnection closed by escape sequence.\r\n");
            drop(raw_guard);
            drop(established_guard);
            if let Some(ref tid) = term_session_id {
                remove_terminal_session_record(tid);
            }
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
            if opts.persist_session {
                remove_saved_session(&opts.host, opts.quic_port, session_id);
            }
            if let Some(ref tid) = term_session_id {
                remove_terminal_session_record(tid);
            }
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
            if let Some(ref tid) = term_session_id {
                remove_terminal_session_record(tid);
            }
            diag_debug1!("Session closed by user escape sequence.");
            Ok(EXIT_CODE_ERROR)
        }
        DisconnectRace::Completed(Ok(SessionExitOutcome::LocalDetached)) => {
            drop(raw_guard);
            drop(established_guard);
            diag_debug1!(
                "Detached from persistent session {} (remote session remains active).",
                session_id
            );
            // macOS reboot / Terminal.app quit / SIGHUP / SIGTERM / revoked TTY:
            // keep remote persistent session alive and keep per-tab restore manifest intact!
            Ok(0)
        }
        DisconnectRace::Completed(Err(err)) => {
            drop(raw_guard);
            drop(established_guard);
            Err(err)
        }
    }
}

use super::*;

#[allow(clippy::too_many_arguments)]
pub(super) async fn drive_ox_session_once(
    client: &OxQuicClient,
    session_id: SessionId,
    resume_secret: &ResumeSecret,
    base_params: &ConnectParams,
    jump_specs: &[JumpConnectSpec],
    session_stream: OxSessionStream,
    opts: &PrimarySessionOptions,
    forward_registry: &ForwardRegistryHandle,
    enhance: &mut InteractiveEnhanceState,
    stdin_rx: &mut Option<mpsc::Receiver<StdinChunk>>,
    escape_ctrl: Option<&Arc<StdinEscapeControl>>,
    resize_rx: &mut Option<mpsc::Receiver<WindowSize>>,
    escape_proc: &mut EscapeProcessor,
    last_acked_offset: &mut u64,
    next_input_seq: &mut u64,
    stdin_eof_sent: &mut bool,
    recent_inputs: &mut RecentInputBuffer,
    current_handoff: &mut Option<SessionHandoffInfo>,
    handoff_watch_tx: &watch::Sender<Option<SessionHandoffInfo>>,
    handoff_watch_rx: watch::Receiver<Option<SessionHandoffInfo>>,
    bytes_sent: &mut u64,
    bytes_received: &mut u64,
) -> Result<OxIoOutcome> {
    let is_direct_connect = jump_specs.is_empty();
    let (writer, mut reader) = session_stream.split();

    // Single unified event channel for all session-scoped async sources, plus a dedicated
    // single-owner `SessionWriter` task so the session loop NEVER blocks on QUIC network writes!
    let (event_tx, mut event_rx) = mpsc::channel::<OxSessionEvent>(256);
    rearm_alert_overlay_on_loop_start(enhance, &event_tx);
    let write_timeout = if opts.persist_session {
        SESSION_WRITE_TIMEOUT
    } else {
        Duration::from_secs(90)
    };
    let (writer_tx, writer_stopped) =
        spawn_session_writer(writer, client.connection().clone(), event_tx.clone(), write_timeout);

    // Dropping `_session_stop_tx` when `drive_ox_session_once` returns immediately halts every
    // session-scoped forwarder task, UDP stall watcher, and UDP upgrade prober.
    let (_session_stop_tx, session_stop_rx) = watch::channel(false);

    // 1. Dedicated non-cancelled remote reader task.
    {
        let tx = event_tx.clone();
        tokio::spawn(async move {
            loop {
                let msg = reader.recv_message().await;
                let stop = matches!(msg, Ok(None) | Err(_));
                if tx.send(OxSessionEvent::RemoteMessage(msg)).await.is_err() || stop {
                    break;
                }
            }
        });
    }

    spawn_session_notifications(
        client,
        session_id,
        forward_registry,
        &event_tx,
        &session_stop_rx,
    );
    // 4. Background UDP stall watcher (requires 3 consecutive missed probes with zero RX progress).
    if should_watch_udp_stall(client, opts.persist_session, base_params.transport_mode) {
        let mut udp_stalled_rx = spawn_udp_stall_watcher(client.clone(), session_stop_rx.clone());
        let tx = event_tx.clone();
        let mut stop = session_stop_rx.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    res = stop.changed() => {
                        if res.is_err() || *stop.borrow() { break; }
                    }
                    res = udp_stalled_rx.changed() => {
                        if res.is_err() {
                            break;
                        }
                        if *udp_stalled_rx.borrow() {
                            let _ = tx.send(OxSessionEvent::UdpStalled).await;
                            break;
                        }
                    }
                }
            }
        });
    }

    // 5. Background UDP upgrade prober while running on TCP `QMUX`.
    if client.is_tcp_qmux()
        && opts.persist_session
        && base_params.transport_mode == TransportMode::Auto
        && is_direct_connect
    {
        let mut udp_upgrade_rx = spawn_udp_upgrade_prober(
            base_params.clone(),
            session_id,
            resume_secret.clone(),
            handoff_watch_rx,
            session_stop_rx.clone(),
        );
        let tx = event_tx.clone();
        let mut stop = session_stop_rx.clone();
        tokio::spawn(async move {
            tokio::select! {
                biased;
                _ = stop.changed() => {}
                maybe_udp = udp_upgrade_rx.recv() => {
                    if let Some(new_udp) = maybe_udp {
                        let _ = tx.send(OxSessionEvent::UdpUpgrade(new_udp)).await;
                    }
                }
            }
        });
    }

    // 8. Flaky-link metrics watch forwarder.
    let flaky_rx = client.flaky_metrics();
    let last_logged_redundancy = flaky_rx.borrow().redundancy_factor;
    let last_logged_high_loss = flaky_rx.borrow().raw_loss_rate >= 0.01;
    let watch_auto_screen_diff = opts.allocate_pty
        && enhance.screen_diff_mode == ScreenDiffMode::Auto
        && client.capabilities().screen_diff;
    if watch_auto_screen_diff
        || enhance.nested_client.is_probe_enabled()
        || diag::current_level().shows_debug2()
    {
        spawn_flaky_metrics_watcher(&flaky_rx, &event_tx, &session_stop_rx);
    }

    let chaff_tx = spawn_session_timers(opts, &event_tx, &session_stop_rx);

    let mut state = LiveSessionIo {
        last_sent_ack: *last_acked_offset,
        pending_tab_gen: 0,
        pending_writes: VecDeque::new(),
        writer_tx: &writer_tx,
        event_tx: &event_tx,
        client,
        session_id,
        jump_specs,
        opts,
        forward_registry,
        enhance,
        escape_ctrl,
        escape_proc,
        last_acked_offset,
        next_input_seq,
        stdin_eof_sent,
        recent_inputs,
        current_handoff,
        handoff_watch_tx,
        bytes_sent,
        bytes_received,
        flaky_rx,
        pending_keyboard: VecDeque::new(),
        chaff_tx,
        last_logged_redundancy,
        last_logged_high_loss,
        watch_auto_screen_diff,
        allow_tcp_qmux_failover: should_failover_to_tcp_qmux(
            base_params.transport_mode,
            opts.tcp_companion,
        ),
        writer_stopped: &writer_stopped,
        writer_stopped_by_peer: false,
        peer_stopped_forced_eof: false,
    };
    let chaff_sender = state.chaff_tx.clone();
    let chaff = chaff_sender.as_ref();
    let loop_res: Result<OxIoOutcome> = 'session: loop {
        state.sync_writer_stopped();
        let can_read_stdin = state.pending_keyboard.is_empty()
            && stdin_rx.is_some()
            && !*state.stdin_eof_sent
            && !state.writer_stopped_by_peer
            && (state.opts.allocate_pty || state.pending_writes.is_empty());
        let nested_timer_dl = state.enhance.nested_client.next_timer_deadline();
        let has_nested_sock = state.enhance.nested_client.has_socket();

        tokio::select! {
            biased;

            // Keep consuming scheduler events while its input channel is full.
            // Blocking inline here would deadlock when both queues fill.
            permit = async { chaff.expect("queued keyboard input requires scheduler").reserve().await },
                if !state.pending_keyboard.is_empty() => {
                let Ok(permit) = permit else {
                    break 'session Err(OxError::Transport("keyboard scheduler closed".into()));
                };
                if let Some(data) = state.pending_keyboard.pop_front() {
                    permit.send(data);
                }
            }

            // Drain any backpressured writes as soon as the dedicated `SessionWriter` frees a slot.
            permit_res = state.writer_tx.reserve(), if !state.pending_writes.is_empty() => {
                match drain_pending_writes(&mut state, &mut event_rx, permit_res) {
                    Ok(Some(outcome)) => break 'session Ok(outcome),
                    Ok(None) => {}
                    Err(err) => break 'session Err(err),
                }
            }

            // Local stdin bytes prioritized first so `Enter ~.` is instantaneous (<1 ms).
            maybe_in = recv_opt(stdin_rx), if can_read_stdin => {
                match handle_session_input(&mut state, stdin_rx, &mut event_rx, maybe_in).await {
                    Ok(Some(outcome)) => break 'session Ok(outcome),
                    Ok(None) => {}
                    Err(err) => break 'session Err(err),
                }
            }

            // Out-of-band `OXSSH_NESTED_SOCK` coordination replies from outer `oxsshd`.
            maybe_sock = state.enhance.nested_client.recv_socket_msg(), if has_nested_sock => {
                if let Some(msg) = maybe_sock {
                    let res = state.enhance.nested_client.handle_socket_message(msg);
                    apply_nested_control_result(&mut state, &res).await;
                }
            }

            // Bounded APC stdin flush / probe timeout / cursor-hide debounce timers.
            _ = async {
                match nested_timer_dl {
                    Some(dl) => tokio::time::sleep_until(tokio::time::Instant::from_std(dl)).await,
                    None => std::future::pending().await,
                }
            }, if nested_timer_dl.is_some() => {
                let timer_out = state.enhance.nested_client.poll_timers();
                if !timer_out.stdout_frames.is_empty() {
                    let _ = write_local_stdout(&timer_out.stdout_frames);
                }
                if !timer_out.flushed_stdin.is_empty() {
                    for ev in state.escape_proc.feed(&timer_out.flushed_stdin) {
                        match handle_session_escape(&mut state, stdin_rx, &mut event_rx, ev).await {
                            Ok(Some(outcome)) => break 'session Ok(outcome),
                            Ok(None) => {}
                            Err(err) => break 'session Err(err),
                        }
                    }
                }
            }

            // Terminal resize events (SIGWINCH / Windows size poll).
            maybe_size = recv_opt(resize_rx), if resize_rx.is_some() => {
                if let Some(size) = maybe_size {
                    state.enhance.on_resize(size);
                    if !*state.stdin_eof_sent && !state.writer_stopped_by_peer {
                        let _ = state.writer_tx.try_send(SessionWriteCmd::WindowChange(size));
                    }
                } else {
                    *resize_rx = None;
                }
            }

            // All session-scoped async events funneled through one unified mpsc channel.
            maybe_ev = event_rx.recv() => {
                match handle_session_event(&mut state, &mut event_rx, maybe_ev) {
                    Ok(Some(outcome)) => break 'session Ok(outcome),
                    Ok(None) => {}
                    Err(err) => break 'session Err(err),
                }
            }
        }
    };
    state.sync_writer_stopped();
    if state.peer_stopped_forced_eof
        && matches!(loop_res, Ok(OxIoOutcome::ReconnectNeeded { .. } | OxIoOutcome::UpgradeTransport(_)))
    {
        *state.stdin_eof_sent = false;
    }
    let _ = drain_pending_cpr_overlay_on_exit(state.enhance, &loop_res, opts.persist_session);
    state.enhance.revert_alert_flash();
    loop_res
}

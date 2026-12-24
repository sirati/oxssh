use super::*;

pub(super) fn spawn_session_notifications(
    client: &OxQuicClient,
    session_id: SessionId,
    forward_registry: &ForwardRegistryHandle,
    event_tx: &mpsc::Sender<OxSessionEvent>,
    session_stop_rx: &watch::Receiver<bool>,
) {
    // 2. Unix SIGHUP / SIGTERM forwarder (macOS Terminal.app quit / system reboot).
    #[cfg(unix)]
    {
        let tx = event_tx.clone();
        let mut stop = session_stop_rx.clone();
        tokio::spawn(async move {
            let mut sighup =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()).ok();
            let mut sigterm =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
            let hup_fut = async {
                match sighup.as_mut() {
                    Some(s) => {
                        let _ = s.recv().await;
                    }
                    None => std::future::pending::<()>().await,
                }
            };
            let term_fut = async {
                match sigterm.as_mut() {
                    Some(s) => {
                        let _ = s.recv().await;
                    }
                    None => std::future::pending::<()>().await,
                }
            };
            tokio::select! {
                biased;
                _ = stop.changed() => {}
                _ = hup_fut => {
                    let _ = tx.send(OxSessionEvent::SignalDetach).await;
                }
                _ = term_fut => {
                    let _ = tx.send(OxSessionEvent::SignalDetach).await;
                }
            }
        });
    }

    // 3. SessionHandoff watch forwarder.
    {
        let tx = event_tx.clone();
        let mut handoff_rx = client.session_handoff_rx();
        let c = client.clone();
        let mut stop = session_stop_rx.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    res = stop.changed() => {
                        if res.is_err() || *stop.borrow() {
                            break;
                        }
                    }
                    res = handoff_rx.changed() => {
                        if res.is_err() {
                            break;
                        }
                        if let Some(h) = c.session_handoff(session_id)
                            && tx.send(OxSessionEvent::SessionHandoff(h)).await.is_err()
                        {
                            break;
                        }
                    }
                }
            }
        });
    }

    // 6. Server GracefulRestartNotice forwarder.
    {
        let tx = event_tx.clone();
        let mut restart_rx = client.graceful_restart_rx();
        let mut stop = session_stop_rx.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    res = stop.changed() => {
                        if res.is_err() || *stop.borrow() {
                            break;
                        }
                    }
                    res = restart_rx.changed() => {
                        if res.is_err() {
                            break;
                        }
                        let maybe_retry = *restart_rx.borrow();
                        if let Some(retry_ms) = maybe_retry {
                            let _ = tx.send(OxSessionEvent::GracefulRestart(retry_ms)).await;
                            break;
                        }
                    }
                }
            }
        });
    }

    // 7. Server SystemNotice broadcast forwarder.
    {
        let tx = event_tx.clone();
        let mut notice_rx = client.system_notice_rx();
        let mut stop = session_stop_rx.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    res = stop.changed() => {
                        if res.is_err() || *stop.borrow() {
                            break;
                        }
                    }
                    res = notice_rx.recv() => {
                        match res {
                            Ok(notice) => {
                                if tx.send(OxSessionEvent::SystemNotice(notice)).await.is_err() {
                                    break;
                                }
                            }
                            Err(broadcast::error::RecvError::Lagged(skipped)) => {
                                debug!(skipped, "system notice receiver lagged");
                            }
                            Err(broadcast::error::RecvError::Closed) => break,
                        }
                    }
                }
            }
        });
    }

    // 7b. Structured non-transient forwarding alert forwarder.
    {
        let tx = event_tx.clone();
        let mut alert_rx = forward_registry.subscribe_notices();
        let mut stop = session_stop_rx.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    res = stop.changed() => {
                        if res.is_err() || *stop.borrow() {
                            break;
                        }
                    }
                    res = alert_rx.recv() => {
                        match res {
                            Ok(notice) => {
                                if tx.send(OxSessionEvent::ClientAlert(notice)).await.is_err() {
                                    break;
                                }
                            }
                            Err(broadcast::error::RecvError::Lagged(skipped)) => {
                                debug!(skipped, "forwarding alert receiver lagged");
                            }
                            Err(broadcast::error::RecvError::Closed) => break,
                        }
                    }
                }
            }
        });
    }
}

pub(super) fn describe_disconnect(client: &OxQuicClient, err: Option<&OxError>) -> Option<String> {
    if let Some(close) = client.connection().close_reason() {
        Some(format!("QUIC connection closed: {close}"))
    } else {
        err.map(|e| format!("session stream error: {e}"))
    }
}

pub(super) fn disconnect_error(client: &OxQuicClient, fallback: OxError) -> OxError {
    disconnect_error_from_reason(client.connection().close_reason(), fallback)
}

pub(super) fn disconnect_error_from_reason(
    close_reason: Option<quinn::ConnectionError>,
    fallback: OxError,
) -> OxError {
    match close_reason {
        Some(reason) => OxError::Transport(format!("QUIC connection closed: {reason}")),
        None => fallback,
    }
}

// Enqueue a session write preserving FIFO order and smooth backpressure (so bulk piped
// uploads like `nix copy`/`scp`/`rsync` pause stdin cleanly when the writer queue fills
// instead of aborting, while genuine stalls still time out inside `SessionWriter`).
pub(super) fn enqueue_write<T>(
    writer_tx: &mpsc::Sender<T>,
    pending_writes: &mut VecDeque<T>,
    cmd: T,
) -> std::result::Result<(), OxError> {
    if pending_writes.is_empty() {
        match writer_tx.try_send(cmd) {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Full(cmd)) => {
                pending_writes.push_back(cmd);
                Ok(())
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                Err(OxError::Transport("session writer closed".into()))
            }
        }
    } else {
        if writer_tx.is_closed() {
            return Err(OxError::Transport("session writer closed".into()));
        }
        pending_writes.push_back(cmd);
        Ok(())
    }
}

pub(super) fn enqueue_session_write(
    state: &mut LiveSessionIo<'_>,
    cmd: SessionWriteCmd,
) -> std::result::Result<(), OxError> {
    if state.writer_stopped_by_peer || *state.stdin_eof_sent {
        return Ok(());
    }
    enqueue_write(state.writer_tx, &mut state.pending_writes, cmd)
}

pub(super) fn arm_pending_tab_timer(
    pending_tab_gen: &mut u64,
    event_tx: &mpsc::Sender<OxSessionEvent>,
) {
    *pending_tab_gen = pending_tab_gen.saturating_add(1);
    let gen_id = *pending_tab_gen;
    let tx = event_tx.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(150)).await;
        let _ = tx.send(OxSessionEvent::PendingTabTimeout(gen_id)).await;
    });
}

pub(super) fn spawn_flaky_metrics_watcher(
    flaky_rx: &watch::Receiver<FlakyMetrics>,
    event_tx: &mpsc::Sender<OxSessionEvent>,
    session_stop_rx: &watch::Receiver<bool>,
) {
    let tx = event_tx.clone();
    let mut metrics_rx = flaky_rx.clone();
    let mut stop = session_stop_rx.clone();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                res = stop.changed() => {
                    if res.is_err() || *stop.borrow() {
                        break;
                    }
                }
                res = metrics_rx.changed() => {
                    if res.is_err() {
                        break;
                    }
                    let m = *metrics_rx.borrow();
                    if tx.try_send(OxSessionEvent::FlakyMetrics(m)).is_err() && tx.is_closed() {
                        break;
                    }
                }
            }
        }
    });
}

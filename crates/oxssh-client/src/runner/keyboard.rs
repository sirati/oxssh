use super::*;

// Typed bytes, search handoffs, and deferred completion controls must share
// one FIFO. Only the scheduler output can bypass the scheduler itself.
pub(super) fn queue_keyboard(
    state: &mut LiveSessionIo<'_>,
    event_rx: &mut mpsc::Receiver<OxSessionEvent>,
    payload: Vec<u8>,
) -> Result<Option<OxIoOutcome>> {
    if payload.is_empty() || state.writer_stopped_by_peer || *state.stdin_eof_sent {
        return Ok(None);
    }
    if let Some(tx) = &state.chaff_tx {
        enqueue_write(tx, &mut state.pending_keyboard, payload)?;
        return Ok(None);
    }
    write_keyboard(state, event_rx, payload)
}

pub(super) fn write_keyboard(
    state: &mut LiveSessionIo<'_>,
    event_rx: &mut mpsc::Receiver<OxSessionEvent>,
    payload: Vec<u8>,
) -> Result<Option<OxIoOutcome>> {
    if state.writer_stopped_by_peer || *state.stdin_eof_sent {
        return Ok(None);
    }
    *state.bytes_sent = state.bytes_sent.saturating_add(payload.len() as u64);
    let seq = *state.next_input_seq;
    *state.next_input_seq = state.next_input_seq.saturating_add(1);
    state.recent_inputs.push(seq, payload.clone());
    if enqueue_session_write(state, SessionWriteCmd::Input { seq, payload }).is_err() {
        return handle_writer_closed(state, event_rx);
    }
    Ok(None)
}

pub(super) fn drain_pending_writes(
    state: &mut LiveSessionIo<'_>,
    event_rx: &mut mpsc::Receiver<OxSessionEvent>,
    permit_res: std::result::Result<mpsc::Permit<'_, SessionWriteCmd>, mpsc::error::SendError<()>>,
) -> Result<Option<OxIoOutcome>> {
    match permit_res {
        Ok(permit) => {
            if let Some(cmd) = state.pending_writes.pop_front() {
                permit.send(cmd);
            }
            while let Some(next_cmd) = state.pending_writes.pop_front() {
                match state.writer_tx.try_send(next_cmd) {
                    Ok(()) => {}
                    Err(mpsc::error::TrySendError::Full(cmd)) => {
                        state.pending_writes.push_front(cmd);
                        break;
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        return handle_writer_closed(state, event_rx);
                    }
                }
            }
            Ok(None)
        }
        Err(_) => handle_writer_closed(state, event_rx),
    }
}

pub(super) enum WriterClosedDrain {
    Outcome(Box<OxIoOutcome>),
    StoppedByPeer { remote_eof: bool },
    ProtocolError(OxError),
    Disconnect(OxError),
}

pub(super) fn drain_writer_closed_events<F>(
    event_rx: &mut mpsc::Receiver<OxSessionEvent>,
    close_reason: Option<quinn::ConnectionError>,
    fallback: OxError,
    mut on_remote_msg: F,
) -> WriterClosedDrain
where
    F: FnMut(OxMessage) -> Result<Option<OxIoOutcome>>,
{
    let mut write_failed: Option<OxError> = None;
    let mut read_failed: Option<OxError> = None;
    let mut stopped_by_peer = false;
    let mut remote_eof = false;
    while let Ok(ev) = event_rx.try_recv() {
        match ev {
            OxSessionEvent::WriteFailed(err) => {
                write_failed.get_or_insert(err);
            }
            OxSessionEvent::WriterStoppedByPeer => {
                stopped_by_peer = true;
            }
            OxSessionEvent::RemoteMessage(Err(err)) => {
                read_failed.get_or_insert(err);
            }
            OxSessionEvent::RemoteMessage(Ok(None)) => {
                remote_eof = true;
            }
            OxSessionEvent::RemoteMessage(Ok(Some(msg))) => match on_remote_msg(msg) {
                Ok(Some(outcome)) => return WriterClosedDrain::Outcome(Box::new(outcome)),
                Ok(None) => {}
                Err(err) => return WriterClosedDrain::ProtocolError(err),
            },
            _ => {}
        }
    }
    if stopped_by_peer && write_failed.is_none() && read_failed.is_none() && close_reason.is_none()
    {
        return WriterClosedDrain::StoppedByPeer { remote_eof };
    }
    let best = write_failed.or(read_failed).unwrap_or(fallback);
    WriterClosedDrain::Disconnect(disconnect_error_from_reason(close_reason, best))
}

#[cfg(test)]
pub(super) fn drain_disconnect_error(
    event_rx: &mut mpsc::Receiver<OxSessionEvent>,
    close_reason: Option<quinn::ConnectionError>,
    fallback: OxError,
) -> OxError {
    match drain_writer_closed_events(event_rx, close_reason, fallback, |_| Ok(None)) {
        WriterClosedDrain::Disconnect(err) | WriterClosedDrain::ProtocolError(err) => err,
        WriterClosedDrain::Outcome(_) | WriterClosedDrain::StoppedByPeer { .. } => {
            OxError::Transport("session ended".into())
        }
    }
}

pub(super) fn handle_writer_closed(
    state: &mut LiveSessionIo<'_>,
    event_rx: &mut mpsc::Receiver<OxSessionEvent>,
) -> Result<Option<OxIoOutcome>> {
    handle_writer_closed_with_fallback(
        state,
        event_rx,
        OxError::Transport("session writer closed".into()),
    )
}

pub(super) fn handle_writer_closed_with_fallback(
    state: &mut LiveSessionIo<'_>,
    event_rx: &mut mpsc::Receiver<OxSessionEvent>,
    fallback: OxError,
) -> Result<Option<OxIoOutcome>> {
    let close_reason = state.client.connection().close_reason();
    match drain_writer_closed_events(event_rx, close_reason.clone(), fallback, |msg| {
        match apply_remote_message(state, msg)? {
            RemoteMessageStep::Outcome(outcome) => Ok(Some(*outcome)),
            RemoteMessageStep::Continue | RemoteMessageStep::QueueKeyboard(_) => Ok(None),
        }
    }) {
        WriterClosedDrain::Outcome(outcome) => Ok(Some(*outcome)),
        WriterClosedDrain::StoppedByPeer { remote_eof } => {
            state.mark_writer_stopped_by_peer();
            if remote_eof {
                return handle_session_message(state, event_rx, Ok(None));
            }
            Ok(None)
        }
        WriterClosedDrain::ProtocolError(err) => Err(err),
        WriterClosedDrain::Disconnect(err) => {
            if let Some(ref reason) = close_reason {
                diag_debug1!("OxQuic session writer closed (QUIC close_reason={reason}): {err}");
            } else {
                diag_debug1!("OxQuic session writer closed: {err}");
            }
            if state.opts.persist_session {
                return Ok(Some(OxIoOutcome::ReconnectNeeded {
                    retry_after: None,
                    reason: describe_disconnect(state.client, Some(&err)),
                    prefer_tcp_qmux: false,
                }));
            }
            Err(err)
        }
    }
}

pub(super) fn handle_event_channel_closed(
    close_reason: Option<quinn::ConnectionError>,
    persist_session: bool,
) -> Result<Option<OxIoOutcome>> {
    if let Some(reason) = close_reason {
        if persist_session {
            return Ok(Some(OxIoOutcome::ReconnectNeeded {
                retry_after: None,
                reason: Some(format!("QUIC connection closed: {reason}")),
                prefer_tcp_qmux: false,
            }));
        }
        return Err(disconnect_error_from_reason(
            Some(reason),
            OxError::Transport("session event channel closed".into()),
        ));
    }
    Ok(Some(OxIoOutcome::Exited(0)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn full_scheduler_preserves_control_sequence_and_typeahead_order() {
        let (tx, mut rx) = mpsc::channel(1);
        let mut pending = VecDeque::new();
        enqueue_write(&tx, &mut pending, b"before\r".to_vec()).unwrap();
        enqueue_write(&tx, &mut pending, b"\x15ssh ho\t".to_vec()).unwrap();
        assert_eq!(rx.recv().await.unwrap(), b"before\r");
        // Even when capacity returns, new keystrokes may not bypass the backlog.
        enqueue_write(&tx, &mut pending, b"st\r".to_vec()).unwrap();
        assert!(rx.try_recv().is_err());
        assert_eq!(pending.pop_front().unwrap(), b"\x15ssh ho\t");
        assert_eq!(pending.pop_front().unwrap(), b"st\r");
        assert!(pending.is_empty());
    }

    #[tokio::test]
    async fn drain_writer_closed_distinguishes_peer_stop_from_connection_loss() {
        let (tx, mut rx) = mpsc::channel::<OxSessionEvent>(8);
        tx.send(OxSessionEvent::WriterStoppedByPeer).await.unwrap();
        assert!(matches!(
            drain_writer_closed_events(
                &mut rx,
                None,
                OxError::Transport("session writer closed".into()),
                |_| Ok(None),
            ),
            WriterClosedDrain::StoppedByPeer { remote_eof: false }
        ));

        let close = quinn::ConnectionError::TimedOut;
        let (tx2, mut rx2) = mpsc::channel::<OxSessionEvent>(8);
        tx2.send(OxSessionEvent::WriterStoppedByPeer).await.unwrap();
        assert!(matches!(
            drain_writer_closed_events(
                &mut rx2,
                Some(close),
                OxError::Transport("session writer closed".into()),
                |_| Ok(None),
            ),
            WriterClosedDrain::Disconnect(OxError::Transport(ref s)) if s.contains("timed out")
        ));
    }
}

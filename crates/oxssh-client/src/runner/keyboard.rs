use super::*;

// Typed bytes, search handoffs, and deferred completion controls must share
// one FIFO. Only the scheduler output can bypass the scheduler itself.
pub(super) fn queue_keyboard(
    state: &mut LiveSessionIo<'_>,
    payload: Vec<u8>,
) -> Result<Option<OxIoOutcome>> {
    if payload.is_empty() {
        return Ok(None);
    }
    if let Some(tx) = &state.chaff_tx {
        enqueue_write(tx, &mut state.pending_keyboard, payload)?;
        return Ok(None);
    }
    write_keyboard(state, payload)
}

pub(super) fn write_keyboard(
    state: &mut LiveSessionIo<'_>,
    payload: Vec<u8>,
) -> Result<Option<OxIoOutcome>> {
    *state.bytes_sent = state.bytes_sent.saturating_add(payload.len() as u64);
    let seq = *state.next_input_seq;
    *state.next_input_seq = state.next_input_seq.saturating_add(1);
    state.recent_inputs.push(seq, payload.clone());
    if let Err(err) = enqueue_write(
        state.writer_tx,
        &mut state.pending_writes,
        SessionWriteCmd::Input { seq, payload },
    ) {
        return Ok(Some(OxIoOutcome::ReconnectNeeded {
            retry_after: None,
            reason: describe_disconnect(state.client, Some(&err)),
            prefer_tcp_qmux: false,
        }));
    }
    Ok(None)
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
}

use super::*;

pub(super) async fn bridge_ox_session_attachment(
    att: SessionAttachment,
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    enable_zstd: bool,
    persist: bool,
) {
    bridge_ox_session_attachment_shifted(
        att,
        send,
        recv,
        enable_zstd,
        persist,
        0,
        ShellAssistController::new(ShellAssistSessionConfig::default()),
    )
    .await;
}

pub(super) async fn dispatch_shell_assist_outputs(
    out: ShellAssistOutputs,
    att: &SessionAttachment,
    send: &mut quinn::SendStream,
    enable_zstd: bool,
    timers: &mut AssistTimers<'_>,
) -> bool {
    if out.set_probe_suppression == Some(true) {
        let _ = att.set_probe_suppression(true).await;
    }
    for raw in out.pty_writes {
        let _ = att.send_raw_pty_input(raw).await;
    }
    if out.set_probe_suppression == Some(false) {
        let _ = att.set_probe_suppression(false).await;
    }
    for msg in out.upstream_messages {
        match encode_shell_assist_payload(&msg, enable_zstd) {
            Ok(wire) => {
                if write_message(send, &wire).await.is_err() {
                    return false;
                }
            }
            Err(err) => {
                warn!(error = %err, "failed encoding ShellAssistPayload");
            }
        }
    }
    if out.cancel_settle_timer {
        *timers.settle_armed = false;
    }
    if let Some(delay) = out.arm_settle_timer {
        *timers.settle_armed = true;
        timers
            .settle_sleep
            .as_mut()
            .reset(tokio::time::Instant::now() + delay);
    }
    if out.cancel_fg_check_timer {
        *timers.fg_check_armed = false;
    }
    if let Some(delay) = out.arm_fg_check_timer {
        let new_dl = tokio::time::Instant::now() + delay;
        if !*timers.fg_check_armed || new_dl < timers.fg_check_sleep.deadline() {
            *timers.fg_check_armed = true;
            timers.fg_check_sleep.as_mut().reset(new_dl);
        }
    }
    true
}

use super::*;

pub(super) async fn replay_session_input(
    resumed_info: &SessionResumedInfo,
    recent_inputs: &mut RecentInputBuffer,
    new_stream: &mut OxSessionStream,
    path: ResumePath,
) {
    if path == ResumePath::Reconnected {
        if resumed_info.truncated {
            if diag::current_level().shows_debug1() {
                diag_debug1!("Reconnected; some output exceeded server replay buffer.");
            } else if diag::has_log_file() {
                diag::write_diag_line(
                    Some("debug1: "),
                    "Reconnected; some output exceeded server replay buffer.",
                );
            }
        }

        // Replay any inputs buffered while UDP was blackholed or during daemon handoff!
        if recent_inputs.has_gap_after(resumed_info.last_input_seq) {
            warn!(
                last_input_seq = resumed_info.last_input_seq,
                earliest_buffered = ?recent_inputs.earliest_seq(),
                "unacked stdin exceeded local replay ring during reconnect"
            );
        }
    }
    let replay = recent_inputs.unacked_after(resumed_info.last_input_seq);
    recent_inputs.prune_up_to(resumed_info.last_input_seq);
    for (seq, payload) in replay {
        match tokio::time::timeout(
            POST_RECONNECT_SETUP_TIMEOUT,
            new_stream.send_input(seq, payload),
        )
        .await
        {
            Ok(Ok(())) => {}
            _ => break,
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn restore_session_transport(
    client: &OxQuicClient,
    session_stream: &mut OxSessionStream,
    opts: &PrimarySessionOptions,
    enhance: &mut InteractiveEnhanceState,
    transport_watch_tx: &watch::Sender<ClientTransport>,
    forward_registry: &ForwardRegistryHandle,
    aux_stop_rx: &watch::Receiver<bool>,
    restore_forwarding: bool,
) {
    // Swap transport atomically across netmon, ControlMaster, and all active forwards!
    let new_transport = ClientTransport::OxQuic(client.clone());
    let _ = transport_watch_tx.send(new_transport.clone());
    let _ = tokio::time::timeout(
        POST_RECONNECT_SETUP_TIMEOUT,
        forward_registry.replace_transport(new_transport.clone()),
    )
    .await;

    if restore_forwarding {
        if opts.forward_agent {
            let _ = tokio::time::timeout(
                POST_RECONNECT_SETUP_TIMEOUT,
                start_agent_forwarding(
                    &new_transport,
                    opts.agent_override.clone(),
                    aux_stop_rx.clone(),
                ),
            )
            .await;
        }
        if let Some(ref x11_cfg) = opts.x11 {
            let _ = tokio::time::timeout(
                POST_RECONNECT_SETUP_TIMEOUT,
                start_x11_forwarding(&new_transport, x11_cfg, aux_stop_rx.clone()),
            )
            .await;
        }
    }
    if opts.allocate_pty {
        let size = local_window_size().unwrap_or_default();
        let _ = tokio::time::timeout(
            POST_RECONNECT_SETUP_TIMEOUT,
            session_stream.window_change(size),
        )
        .await;
        enhance.on_resize(size);
    }
    let _ = tokio::time::timeout(
        POST_RECONNECT_SETUP_TIMEOUT,
        enhance.on_ox_stream_ready(client, session_stream, opts, true),
    )
    .await;
}

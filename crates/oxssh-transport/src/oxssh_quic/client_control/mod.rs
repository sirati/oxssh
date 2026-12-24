use super::*;
use std::ops::ControlFlow;

mod command;
mod inbound;

/// Owned by one task. Only the event loop polls inbound channels; handlers
/// finish in sequence before the next select, preserving wire and reply order.
struct ControlState {
    conn: quinn::Connection,
    handshake_id: HandshakeId,
    current_policy: SplitPolicy,
    endpoint: Option<quinn::Endpoint>,
    adaptive_socket: Option<Arc<AdaptiveRedundancySocket>>,
    loss_feeder: Option<JoinHandle<()>>,
    ctrl_send: quinn::SendStream,
    restart_tx: watch::Sender<Option<u32>>,
    system_notice_tx: broadcast::Sender<SystemNoticeEvent>,
    handoff_tx: watch::Sender<Option<SessionHandoffInfo>>,
    handoffs_tx: watch::Sender<Arc<HashMap<SessionId, SessionHandoffInfo>>>,
    metrics_tx: watch::Sender<FlakyMetrics>,
    socket_watch_tx: watch::Sender<Option<Arc<AdaptiveRedundancySocket>>>,
    bonded_paths_tx: watch::Sender<usize>,
    bonded_sibling_paths_tx: watch::Sender<Vec<BondedPathSnapshot>>,
    tcp_companion_tx: watch::Sender<bool>,
    policy_tx: watch::Sender<SplitPolicy>,
    group_id_tx: watch::Sender<Option<MultipathGroupId>>,
    shutdown_tx: watch::Sender<bool>,
    next_ping_id: u64,
    pending_pings: HashMap<u64, (Instant, oneshot::Sender<Result<Duration>>)>,
    pending_rpcs: VecDeque<PendingControlRpc>,
    keep_alives: Vec<Arc<dyn Any + Send + Sync>>,
    handoffs_map: HashMap<SessionId, SessionHandoffInfo>,
    sock_metrics_rx: Option<watch::Receiver<FlakyMetrics>>,
    multipath: Option<ClientMultipathState>,
}

#[allow(clippy::too_many_arguments)]
pub(super) fn spawn_client_control_actor(
    conn: quinn::Connection,
    handshake_id: HandshakeId,
    current_policy: SplitPolicy,
    endpoint: Option<quinn::Endpoint>,
    adaptive_socket: Option<Arc<AdaptiveRedundancySocket>>,
    loss_feeder: Option<JoinHandle<()>>,
    ctrl_send: quinn::SendStream,
    ctrl_recv: quinn::RecvStream,
    mut cmd_rx: mpsc::Receiver<ClientControlCmd>,
    restart_tx: watch::Sender<Option<u32>>,
    system_notice_tx: broadcast::Sender<SystemNoticeEvent>,
    handoff_tx: watch::Sender<Option<SessionHandoffInfo>>,
    handoffs_tx: watch::Sender<Arc<HashMap<SessionId, SessionHandoffInfo>>>,
    metrics_tx: watch::Sender<FlakyMetrics>,
    socket_watch_tx: watch::Sender<Option<Arc<AdaptiveRedundancySocket>>>,
    bonded_paths_tx: watch::Sender<usize>,
    bonded_sibling_paths_tx: watch::Sender<Vec<BondedPathSnapshot>>,
    tcp_companion_tx: watch::Sender<bool>,
    policy_tx: watch::Sender<SplitPolicy>,
    group_id_tx: watch::Sender<Option<MultipathGroupId>>,
    shutdown_tx: watch::Sender<bool>,
) {
    tokio::spawn(async move {
        let sock_metrics_rx = adaptive_socket.as_ref().map(|s| s.subscribe_metrics());
        let mut state = ControlState {
            conn,
            handshake_id,
            current_policy,
            endpoint,
            adaptive_socket,
            loss_feeder,
            ctrl_send,
            restart_tx,
            system_notice_tx,
            handoff_tx,
            handoffs_tx,
            metrics_tx,
            socket_watch_tx,
            bonded_paths_tx,
            bonded_sibling_paths_tx,
            tcp_companion_tx,
            policy_tx,
            group_id_tx,
            shutdown_tx,
            next_ping_id: 1,
            pending_pings: HashMap::new(),
            pending_rpcs: VecDeque::new(),
            keep_alives: Vec::new(),
            handoffs_map: HashMap::new(),
            sock_metrics_rx,
            multipath: None,
        };
        let (mut ctrl_in_rx, ctrl_reader_task) = spawn_ox_message_reader(ctrl_recv);
        loop {
            tokio::select! {
                biased;

                maybe_cmd = cmd_rx.recv() => {
                    let Some(cmd) = maybe_cmd else { break; };
                    if state.command(cmd).await.is_break() { break; }
                }

                // Inbound server control messages (processed before outbound stripes so ACKs/Pongs never starve).
                maybe_inbound = ctrl_in_rx.recv() => {
                    let Some(inbound) = maybe_inbound else { break; };
                    if state.inbound(inbound).await.is_break() { break; }
                }

                // Outbound multipath stripe frames scheduled onto the primary path.
                maybe_stripe = async {
                    match state.multipath.as_mut() {
                        Some(mp) => mp.primary_out_rx.recv().await,
                        None => std::future::pending().await,
                    }
                } => {
                    if let (Some(frame), Some(mp)) = (maybe_stripe, state.multipath.as_ref()) {
                        let msg = OxMessage::MultipathStripe {
                            group_id: mp.group_id.0,
                            stripe_seq: frame.stripe_seq,
                            stream_id: frame.stream_id,
                            flags: frame.flags,
                            payload: frame.payload.to_vec(),
                        };
                        if write_message(&mut state.ctrl_send, &msg).await.is_err() {
                            break;
                        }
                    }
                }

                // Forward live FlakyMetrics updates from the current AdaptiveRedundancySocket.
                res = async {
                    match state.sock_metrics_rx.as_mut() {
                        Some(rx) => rx.changed().await,
                        None => std::future::pending().await,
                    }
                } => {
                    if res.is_ok()
                        && let Some(ref rx) = state.sock_metrics_rx
                    {
                        state.metrics_tx.send_replace(*rx.borrow());
                    } else {
                        state.sock_metrics_rx = None;
                    }
                }
            }
        }

        ctrl_reader_task.abort();
        // Fail any pending callers cleanly on control stream teardown.
        for (_, (_, reply)) in state.pending_pings.drain() {
            let _ = reply.send(Err(OxError::Transport("control stream closed".into())));
        }
        for pending in state.pending_rpcs.drain(..) {
            let err = OxError::Transport("control stream closed".into());
            match pending {
                PendingControlRpc::ListSessions(r) => {
                    let _ = r.send(Err(err));
                }
                PendingControlRpc::ChannelResponse(r) => {
                    let _ = r.send(Err(err));
                }
                PendingControlRpc::MultipathGroupGrant(r) => {
                    let _ = r.send(Err(err));
                }
                PendingControlRpc::ZeroRttChallengeReplenish(r) => {
                    let _ = r.send(Err(err));
                }
            }
        }
        if let Some(mp) = state.multipath.take() {
            mp.primary_metrics_task.abort();
            let _ = mp.bond.shutdown().await;
            drop(mp.active_siblings);
        }
        state.bonded_paths_tx.send_replace(0);
        state.bonded_sibling_paths_tx.send_replace(Vec::new());
        state.tcp_companion_tx.send_replace(false);
        if let Some(feeder) = state.loss_feeder.take() {
            feeder.abort();
        }
        let _ = state.shutdown_tx.send(true);
        // Keep-alives and endpoint drop here once the control actor exits.
        drop(state.keep_alives);
        drop(state.endpoint);
    });
}

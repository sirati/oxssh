use super::*;

async fn await_link(
    hub: &mpsc::WeakSender<HubCmd>,
    id: SessionId,
) -> Option<oneshot::Receiver<OxByteStream>> {
    let tx = hub.upgrade()?;
    let (reply, rx) = oneshot::channel();
    tx.send(HubCmd::AwaitLink { id, reply }).await.ok()?;
    Some(rx)
}

pub(super) async fn serve(
    mut open: Open,
    hub: mpsc::WeakSender<HubCmd>,
    _alive: watch::Sender<bool>,
    revoked: std::sync::Arc<std::sync::atomic::AtomicBool>,
    grant_rx: watch::Receiver<Option<SessionId>>,
    mut cancel_rx: watch::Receiver<bool>,
) {
    let lease_id = open.req.id;
    let mut state = ReplayStream::default();
    let prep_cancel = cancel_rx.clone();
    let prepared = tokio::select! {
        biased;
        res = cancel_rx.wait_for(|v| *v) => {
            if res.is_ok() {
                revoked.store(true, std::sync::atomic::Ordering::Release);
            }
            return;
        }
        res = tokio::time::timeout(
            Duration::from_secs(20),
            prepare(&mut open, hub.clone(), grant_rx, prep_cancel),
        ) => res,
    };
    let (mut socket, port) = match prepared {
            Ok(Ok(pair)) => pair,
            _ => {
                if let Some(tx) = hub.upgrade() {
                    let (reply_tx, reply_rx) = oneshot::channel();
                    if tx
                        .send(HubCmd::Close {
                            id: lease_id,
                            reply: reply_tx,
                        })
                        .await
                        .is_ok()
                        && let Ok(Some(wire)) = reply_rx.await
                    {
                        reject(wire);
                    }
                }
                return;
            }
        };
    let kind = match open.req.kind {
        LeaseKind::Listen { .. } => "reverse-listener",
        LeaseKind::Accepted => "reverse-stream",
        LeaseKind::Connect => "stream",
    };
    let mut endpoint = open.req.endpoint.clone();
    if let ForwardEndpoint::Tcp { port: bound, .. } = &mut endpoint
        && let Some(port) = port
    {
        *bound = port;
    }
    let mut registration = oxssh_platform::inventory::Registration::track_as(
        open.auth.uid,
        format!(
            "incoming {kind} {} from {}",
            oxssh_config::format_forward_endpoint(&endpoint),
            open.peer
        ),
        false,
        (&endpoint).into(),
    );
    let mark = registration.activity();
    let drive = async {
        let mut current: Option<OxByteStream> = None;
        let mut next_rx: Option<oneshot::Receiver<OxByteStream>> = None;
        loop {
            let mut wire = if let Some(w) = current.take() {
                w
            } else {
                let rx = match next_rx.take() {
                    Some(rx) => rx,
                    None => match await_link(&hub, lease_id).await {
                        Some(rx) => rx,
                        None => return,
                    },
                };
                match tokio::time::timeout(DETACHED, rx).await {
                    Ok(Ok(w)) => w,
                    _ => return,
                }
            };
            mark(false);
            let mut preempt_rx = match next_rx.take() {
                Some(rx) => rx,
                None => match await_link(&hub, lease_id).await {
                    Some(rx) => rx,
                    None => return,
                },
            };
            // A newer authenticated attachment preempts even a half-open old path.
            tokio::select! {
                biased;
                next = &mut preempt_rx => {
                    match next {
                        Ok(w) => current = Some(w),
                        Err(_) => return,
                    }
                }
                result = async {
                    reply(&mut wire, true, port).await.ok()?;
                    state.attach(&mut socket, &mut wire).await.ok()
                } => {
                    if result.is_some() {
                        return;
                    }
                    mark(true);
                    next_rx = Some(preempt_rx);
                }
            }
        }
    };
    tokio::select! {
        biased;
        _ = registration.cancelled() => revoked.store(true, std::sync::atomic::Ordering::Release),
        res = cancel_rx.wait_for(|v| *v) => {
            if res.is_ok() {
                revoked.store(true, std::sync::atomic::Ordering::Release);
            }
        }
        _ = drive => {}
    }
}

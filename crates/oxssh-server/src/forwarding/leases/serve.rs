use super::*;

pub(super) async fn serve(
    mut open: Open,
    hub: mpsc::WeakSender<Open>,
    mut links: mpsc::Receiver<OxByteStream>,
    revoked: std::sync::Arc<std::sync::atomic::AtomicBool>,
) {
    let mut state = ReplayStream::default();
    let (mut socket, port) =
        match tokio::time::timeout(Duration::from_secs(20), prepare(&mut open, hub)).await {
            Ok(Ok(pair)) => pair,
            _ => {
                if let Ok(wire) = links.try_recv() {
                    reject(wire);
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
        let mut current = None;
        loop {
            let mut wire = match current.take() {
                Some(w) => w,
                None => match tokio::time::timeout(DETACHED, links.recv()).await {
                    Ok(Some(w)) => w,
                    _ => return,
                },
            };
            mark(false);
            // A newer authenticated attachment preempts even a half-open old path.
            tokio::select! {
                biased;
                next = links.recv() => {
                    if next.is_none() { return; }
                    current = next;
                }
                result = async {
                    reply(&mut wire, true, port).await.ok()?;
                    state.attach(&mut socket, &mut wire).await.ok()
                } => if result.is_some() { return; } else {mark(true);}
            }
        }
    };
    tokio::select! {
        biased;
        _ = registration.cancelled() => revoked.store(true,std::sync::atomic::Ordering::Release),
        _ = drive => {}
    }
}

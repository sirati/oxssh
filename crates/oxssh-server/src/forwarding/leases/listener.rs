use super::*;

enum Listener {
    Tcp(TcpListener),
    #[cfg(unix)]
    Unix(tokio::net::UnixListener, StreamLocalListenerGuard),
}

impl Listener {
    async fn accept(&self) -> std::io::Result<Endpoint> {
        match self {
            Self::Tcp(l) => {
                let (stream, _) = l.accept().await?;
                let _ = stream.set_nodelay(true);
                Ok(Box::new(stream))
            }
            #[cfg(unix)]
            Self::Unix(l, _guard) => Ok(Box::new(l.accept().await?.0)),
        }
    }
}

pub(super) async fn prepare(
    open: &mut Open,
    hub: mpsc::WeakSender<HubCmd>,
    grant_rx: watch::Receiver<Option<SessionId>>,
    mut cancel_rx: watch::Receiver<bool>,
) -> Result<(Endpoint, Option<u16>)> {
    if let Some(stream) = open.accepted.take() {
        return Ok((stream, None));
    }
    let req = &open.req;
    let auth = &open.auth;
    let (listener, port) = match (&req.kind, &req.endpoint) {
        (LeaseKind::Connect, ForwardEndpoint::Tcp { host, port }) => {
            let tcp = TcpStream::connect((host.as_str(), *port)).await?;
            let _ = tcp.set_nodelay(true);
            return Ok((Box::new(tcp), None));
        }
        #[cfg(unix)]
        (LeaseKind::Connect, ForwardEndpoint::Unix(path)) => {
            verify_streamlocal_connect(path, auth.uid, auth.gid)?;
            return Ok((Box::new(tokio::net::UnixStream::connect(path).await?), None));
        }
        (LeaseKind::Listen { .. }, ForwardEndpoint::Tcp { port, .. }) => {
            let host = auth
                .bind
                .as_deref()
                .ok_or_else(|| OxError::Config("missing bind host".into()))?;
            let l = TcpListener::bind((host, *port)).await?;
            let port = l.local_addr()?.port();
            (Listener::Tcp(l), Some(port))
        }
        #[cfg(unix)]
        (LeaseKind::Listen { mask, unlink }, ForwardEndpoint::Unix(path)) => {
            let (l, socket_path, identity) = super::super::streamlocal::bind_unix(
                path.to_str()
                    .ok_or_else(|| OxError::Config("invalid socket path".into()))?,
                auth.uid,
                auth.gid,
                *mask,
                *unlink,
            )?;
            let guard = StreamLocalListenerGuard {
                stop_tx: watch::channel(false).0,
                socket_path,
                identity,
            };
            (Listener::Unix(l, guard), None)
        }
        _ => return Err(OxError::Config("invalid forward operation".into())),
    };
    // This small resumable control stream carries only one-time accepted
    // socket capabilities. Every data flow has its own QUIC stream and window.
    let (stream, mut control) = tokio::io::duplex(4096);
    let user = open.user.clone();
    let peer = open.peer;
    let endpoint = req.endpoint.clone();
    let auth = auth.clone();
    tokio::spawn(async move {
        let mut cancel = [0];
        loop {
            let socket = tokio::select! {
                biased;
                _ = cancel_rx.wait_for(|v| *v) => return,
                _ = control.read(&mut cancel) => return,
                res = listener.accept() => match res { Ok(s) => s, Err(_) => return }
            };
            let Some(tx) = hub.upgrade() else {
                return;
            };
            let req = ForwardLease {
                id: SessionId(rand::random()),
                secret: ResumeSecret(rand::random()),
                generation: 0,
                endpoint: endpoint.clone(),
                kind: LeaseKind::Accepted,
            };
            let msg = Open {
                peer,
                user: user.clone(),
                req: req.clone(),
                auth: auth.clone(),
                grant_id: *grant_rx.borrow(),
                wire: None,
                accepted: Some(socket),
            };
            if *cancel_rx.borrow() {
                return;
            }
            if tx.send(HubCmd::Open(msg)).await.is_err()
                || control.write_all(&req.id.0).await.is_err()
                || control.write_all(&req.secret.0).await.is_err()
            {
                return;
            }
        }
    });
    Ok((Box::new(stream), port))
}

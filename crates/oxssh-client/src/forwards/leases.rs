//! Per-flow attachments. The consumer sees one duplex stream for its entire life.
use super::*;
use oxssh_core::{ResumeSecret, SessionId};
use oxssh_proto::{ForwardLease, LeaseKind};
use oxssh_transport::replay_stream::ReplayStream;
use tokio::io::DuplexStream;

type Links = watch::Receiver<ForwardConnector>;

fn request(endpoint: ForwardEndpoint, kind: LeaseKind) -> ForwardLease {
    ForwardLease {
        id: SessionId(rand::random()),
        secret: ResumeSecret(rand::random()),
        generation: 0,
        endpoint,
        kind,
    }
}

pub(super) async fn attach(
    client: &OxQuicClient,
    req: &ForwardLease,
) -> Result<(OxByteStream, Option<u16>)> {
    let (send, recv) = client
        .connection()
        .open_bi()
        .await
        .map_err(|e| OxError::Transport(e.to_string()))?;
    let mut wire = OxByteStream::new(send, recv);
    wire.set_priority(oxssh_core::StreamPriority::Forward);
    write_message(
        &mut wire,
        &OxMessage::ForwardLease {
            request: req.clone(),
        },
    )
    .await?;
    match read_message(&mut wire).await? {
        OxMessage::ChannelResponse {
            ok: true,
            bound_port,
            ..
        } => Ok((wire, bound_port)),
        OxMessage::ChannelResponse {
            ok: false, message, ..
        } => Err(OxError::PermissionDenied(message)),
        _ => Err(OxError::Protocol(
            "invalid forward attachment response".into(),
        )),
    }
}

fn current(links: &mut Links) -> Option<OxQuicClient> {
    match &*links.borrow_and_update() {
        ForwardConnector::Transport(t) => t.as_ox_quic().cloned(),
        _ => None,
    }
}

async fn start(
    mut links: Links,
    mut req: ForwardLease,
    mut shutdown: watch::Receiver<bool>,
    listener_stop: Option<watch::Sender<bool>>,
    socks: bool,
) -> Result<(DuplexStream, Option<u16>)> {
    let client = current(&mut links)
        .ok_or_else(|| OxError::Transport("no native forwarding link".into()))?;
    let (mut wire, port) = attach(&client, &req).await?;
    let (stream, mut socket) = tokio::io::duplex(256 * 1024);
    tokio::spawn(async move {
        let kind = if matches!(req.kind, LeaseKind::Accepted) {
            "reverse-stream"
        } else {
            "stream"
        };
        let mut registration = listener_stop.is_none().then(|| {
            oxssh_platform::inventory::Registration::track_as(
                oxssh_platform::current_euid(),
                format!(
                    "outgoing {kind} {} via {}",
                    oxssh_config::format_forward_endpoint(&req.endpoint),
                    client.connection().remote_address()
                ),
                false,
                if socks {
                    oxssh_platform::inventory::Service::Socks
                } else {
                    (&req.endpoint).into()
                },
            )
        });
        let mark = registration.as_ref().map(|reg| reg.activity());
        let mut release = req.clone();
        let mut live = links.clone();
        let drive = async {
            let mut replay = ReplayStream::default();
            loop {
                if let Some(mark) = &mark {
                    mark(false);
                }
                tokio::select! {
                    biased;
                    changed = links.changed() => if changed.is_err() { return; },
                    result = replay.attach(&mut socket, &mut wire) => {
                        if result.is_ok() { return; }
                        if let Some(mark) = &mark { mark(true); }
                        // A per-stream administrative close may leave QUIC
                        // healthy. Recheck that lease without waiting for a redial.
                        let alive = matches!(&*links.borrow(), ForwardConnector::Transport(t)
                            if t.as_ox_quic().is_some_and(|c| c.connection().close_reason().is_none()));
                        if alive {
                            tokio::time::sleep(Duration::from_millis(100)).await;
                        } else if links.changed().await.is_err() {
                            return;
                        }
                    }
                }
                loop {
                    let Some(next) = current(&mut links) else {
                        return;
                    };
                    if let Some(mark) = &mark {
                        mark(true);
                    }
                    req.generation += 1;
                    let result = tokio::select! {
                        changed = links.changed() => {
                            if changed.is_err() { return; }
                            continue;
                        }
                        result = attach(&next,&req) => result,
                    };
                    match result {
                        Ok((new_wire, _)) => {
                            wire = new_wire;
                            break;
                        }
                        Err(OxError::PermissionDenied(reason)) => {
                            if reason == "forward stopped locally"
                                && let Some(ref stop) = listener_stop
                            {
                                stop.send_replace(true);
                            }
                            warn!("forwarding peer no longer holds the original socket");
                            return;
                        }
                        Err(_) => {
                            if links.changed().await.is_err() {
                                return;
                            }
                        }
                    }
                }
            }
        };
        tokio::select! {
            biased;
            _ = async {
                tokio::select! {
                    _=shutdown.wait_for(|done|*done)=>{},
                    _=async{if let Some(reg)=&mut registration {reg.cancelled().await;} else {std::future::pending::<()>().await;}}=>{}
                }
            } => {
                if let Some(client) = current(&mut live) {
                    release.generation=u64::MAX;
                    let _ = tokio::time::timeout(Duration::from_secs(2),attach(&client,&release)).await;
                }
            }
            _ = drive => {}
        }
    });
    Ok((stream, port))
}

pub(super) async fn direct(
    mut links: Links,
    endpoint: ForwardEndpoint,
    origin: &str,
    port: u16,
    resumable: Option<watch::Receiver<bool>>,
    socks: bool,
) -> Result<ForwardedStream> {
    if let Some(stop) = resumable {
        while current(&mut links).is_some_and(|c| c.connection().close_reason().is_some()) {
            links
                .changed()
                .await
                .map_err(|_| OxError::Transport("forwarding stopped".into()))?;
        }
        let (stream, _) = start(
            links,
            request(endpoint, LeaseKind::Connect),
            stop,
            None,
            socks,
        )
        .await?;
        return Ok(ForwardedStream::Resumable(stream));
    }
    let connector = links.borrow().clone();
    match endpoint {
        ForwardEndpoint::Tcp { host, port: target } => {
            connector.open_direct_tcp(&host, target, origin, port).await
        }
        ForwardEndpoint::Unix(path) => connector.open_streamlocal(&path.to_string_lossy()).await,
        ForwardEndpoint::Udp { .. } => Err(OxError::Config("stream cannot forward to UDP".into())),
    }
}

impl ForwardRegistryActor {
    pub(super) async fn leased_listener(
        &self,
        id: ForwardId,
        spec: ForwardSpec,
        bind: ForwardEndpoint,
        target: Option<ForwardEndpoint>,
    ) -> Result<ManagedForward> {
        let links = self.connector_tx.subscribe();
        let lease = request(
            bind.clone(),
            LeaseKind::Listen {
                mask: self.options.stream_local_bind_mask,
                unlink: self.options.stream_local_bind_unlink,
            },
        );
        let shutdown = self.lease_stop.subscribe();
        let (stop_tx, mut stop) = watch::channel(false);
        let (mut stream, port) = start(
            links.clone(),
            lease.clone(),
            shutdown.clone(),
            Some(stop_tx.clone()),
            target.is_none(),
        )
        .await?;
        let bound_addr = match &bind {
            ForwardEndpoint::Tcp { host, .. } => format!(
                "{host}:{}",
                port.ok_or_else(|| OxError::Protocol("missing reverse port".into()))?
            ),
            ForwardEndpoint::Unix(path) => path.display().to_string(),
            _ => unreachable!(),
        };
        let active_conns = Arc::new(AtomicUsize::new(0));
        let conns = active_conns.clone();
        tokio::spawn(async move {
            loop {
                let mut id = SessionId([0; 16]);
                let mut secret = ResumeSecret([0; 32]);
                tokio::select! {
                    biased;
                    _ = stop.changed() => break,
                    result = async {
                        stream.read_exact(&mut id.0).await?;
                        stream.read_exact(&mut secret.0).await
                    } => if result.is_err() { break; }
                }
                let req = ForwardLease {
                    id,
                    secret,
                    generation: 1,
                    endpoint: bind.clone(),
                    kind: LeaseKind::Accepted,
                };
                let links = links.clone();
                let target = target.clone();
                let shutdown = shutdown.clone();
                let guard = ActiveConnGuard::enter(conns.clone());
                tokio::spawn(async move {
                    let _guard = guard;
                    let Ok((socket, _)) = start(links, req, shutdown, None, target.is_none()).await
                    else {
                        return;
                    };
                    if let Some(target) = target {
                        pump_reverse_target(ForwardedStream::Resumable(socket), target).await;
                    } else {
                        let _ = serve_socks_stream(
                            socket,
                            SocketAddr::from(([127, 0, 0, 1], 0)),
                            dial_local_tcp_for_reverse_socks,
                        )
                        .await;
                    }
                });
            }
        });
        Ok(ManagedForward {
            id,
            spec,
            bound_addr,
            stop_tx,
            active_conns,
            remote_cancel: RemoteCancelHook::Lease(lease),
            local_unix_cleanup: None,
        })
    }
}

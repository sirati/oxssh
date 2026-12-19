//! Own the application sockets independently of connection-scoped handlers.
use super::*;
use oxssh_core::{ForwardEndpoint, ResumeSecret, SessionId};
use oxssh_proto::{ForwardLease, LeaseKind};
use oxssh_transport::{OxByteStream, replay_stream::ReplayStream};
use std::time::Duration;

const DETACHED: Duration = Duration::from_secs(24 * 60 * 60);
const MAX_PER_USER: usize = 256;
const MAX_TOTAL: usize = 2048;

trait Socket: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Socket for T {}
type Endpoint = Box<dyn Socket>;

#[derive(Clone, PartialEq)]
pub(crate) struct Authority {
    uid: u32,
    gid: u32,
    bind: Option<String>,
}

pub(crate) fn authorize(
    pol: ForwardingPolicy<'_>,
    req: &ForwardLease,
    account: &crate::UserAccountSummary,
) -> Result<Authority> {
    let size = match &req.endpoint {
        ForwardEndpoint::Tcp { host, .. } | ForwardEndpoint::Udp { host, .. } => host.len(),
        ForwardEndpoint::Unix(path) => path.as_os_str().len(),
    };
    if size > 4096 {
        return Err(OxError::Config("forward endpoint too long".into()));
    }
    let local = req.kind == LeaseKind::Connect;
    let mut auth = Authority {
        uid: account.uid,
        gid: account.gid,
        bind: None,
    };
    match &req.endpoint {
        ForwardEndpoint::Tcp { host, port } if local => pol.check_local_tcp(host, *port)?,
        ForwardEndpoint::Tcp { host, port } => {
            pol.check_remote_tcp(host, *port)?;
            auth.bind = Some(pol.resolve_bind_host(host));
        }
        #[cfg(unix)]
        ForwardEndpoint::Unix(_) if can_serve_user_streamlocal(account.uid) => {
            if local {
                pol.check_local_streamlocal()?;
            } else {
                pol.check_remote_streamlocal()?;
            }
        }
        _ => {
            return Err(OxError::PermissionDenied(
                "unsupported forwarding endpoint".into(),
            ));
        }
    }
    Ok(auth)
}

pub(crate) struct Hub(mpsc::Sender<Open>);
struct Open {
    peer: SocketAddr,
    user: String,
    req: ForwardLease,
    auth: Authority,
    wire: Option<OxByteStream>,
    accepted: Option<Endpoint>,
}

struct Lease {
    revoked: std::sync::Arc<std::sync::atomic::AtomicBool>,
    user: String,
    req: ForwardLease,
    auth: Authority,
    tx: mpsc::Sender<OxByteStream>,
}

impl Lease {
    fn permits(&self, user: &str, auth: &Authority, req: &ForwardLease) -> bool {
        self.user == user
            && &self.auth == auth
            && self.req.id == req.id
            && self.req.secret == req.secret
            && self.req.kind == req.kind
            && self.req.endpoint == req.endpoint
            && self.req.generation < req.generation
    }
}

async fn reply(wire: &mut OxByteStream, ok: bool, bound_port: Option<u16>) -> Result<()> {
    write_message(
        wire,
        &OxMessage::ChannelResponse {
            ok,
            bound_port,
            message: if ok {
                String::new()
            } else {
                "forward unavailable".into()
            },
        },
    )
    .await
}

fn reject(mut stream: OxByteStream) {
    tokio::spawn(async move {
        let _ = reply(&mut stream, false, None).await;
        let _ = stream.finish();
    });
}

impl Hub {
    pub(crate) fn spawn() -> Self {
        let (tx, mut rx) = mpsc::channel::<Open>(128);
        let weak = tx.downgrade();
        tokio::spawn(async move {
            let mut leases = HashMap::<SessionId, Lease>::new();
            let mut revoked = std::collections::VecDeque::new();
            while let Some(mut open) = rx.recv().await {
                leases.retain(|id, entry| {
                    if entry.revoked.load(std::sync::atomic::Ordering::Acquire) {
                        if revoked.len() >= MAX_TOTAL {
                            revoked.pop_front();
                        }
                        revoked.push_back(*id);
                        false
                    } else {
                        !entry.tx.is_closed()
                    }
                });
                if revoked.contains(&open.req.id) {
                    if let Some(mut wire) = open.wire.take() {
                        tokio::spawn(async move {
                            let _ = write_message(
                                &mut wire,
                                &OxMessage::ChannelResponse {
                                    ok: false,
                                    bound_port: None,
                                    message: "forward stopped locally".into(),
                                },
                            )
                            .await;
                            let _ = wire.finish();
                        });
                    }
                    continue;
                }
                let req = &open.req;
                if let Some(old) = leases.get_mut(&req.id) {
                    if let Some(wire) = open.wire {
                        if old.permits(&open.user, &open.auth, req) {
                            if req.generation == u64::MAX {
                                leases.remove(&req.id);
                                tokio::spawn(async move {
                                    let mut wire = wire;
                                    let _ = reply(&mut wire, true, None).await;
                                    let _ = wire.finish();
                                });
                            } else if old.tx.try_send(wire).is_ok() {
                                old.req.generation = req.generation;
                            }
                        } else {
                            reject(wire);
                        }
                    }
                    continue;
                }
                if req.generation != 0
                    || (req.kind == LeaseKind::Accepted) != open.accepted.is_some()
                    || leases.len() >= MAX_TOTAL
                    || leases
                        .values()
                        .filter(|l| l.auth.uid == open.auth.uid)
                        .count()
                        >= MAX_PER_USER
                {
                    if let Some(wire) = open.wire {
                        reject(wire);
                    }
                    continue;
                }
                let (tx, links) = mpsc::channel(2);
                if let Some(wire) = open.wire.take() {
                    let _ = tx.try_send(wire);
                }
                let revoked = std::sync::Arc::default();
                leases.insert(
                    req.id,
                    Lease {
                        revoked: std::sync::Arc::clone(&revoked),
                        user: open.user.clone(),
                        req: req.clone(),
                        auth: open.auth.clone(),
                        tx,
                    },
                );
                tokio::spawn(serve(open, weak.clone(), links, revoked));
            }
        });
        Self(tx)
    }

    pub(crate) fn open(
        &self,
        user: String,
        peer: SocketAddr,
        req: ForwardLease,
        wire: OxByteStream,
        auth: Option<Authority>,
    ) {
        let Some(auth) = auth else {
            reject(wire);
            return;
        };
        if let Err(e) = self.0.try_send(Open {
            peer,
            user,
            req,
            wire: Some(wire),
            accepted: None,
            auth,
        }) && let Some(wire) = e.into_inner().wire
        {
            reject(wire);
        }
    }
}

mod serve;
use serve::serve;
mod listener;
use listener::prepare;

#[cfg(test)]
mod tests;

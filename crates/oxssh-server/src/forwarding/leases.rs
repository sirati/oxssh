//! Own the application sockets independently of connection-scoped handlers.
use super::*;
use oxssh_core::{ForwardEndpoint, ResumeSecret, SessionId};
use oxssh_proto::{ForwardLease, LeaseKind};
use oxssh_transport::{OxByteStream, replay_stream::ReplayStream};
use std::time::Duration;
use tokio::sync::oneshot;

const DETACHED: Duration = Duration::from_secs(24 * 60 * 60);
const MAX_PER_USER: usize = 256;
const MAX_TOTAL: usize = 2048;

trait Socket: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Socket for T {}
type Endpoint = Box<dyn Socket>;

mod authorize;
pub(crate) use authorize::{Authority, authorize};

pub(crate) struct Hub(mpsc::Sender<HubCmd>);

#[allow(clippy::large_enum_variant)]
enum HubCmd {
    Open(Open),
    AwaitLink {
        id: SessionId,
        reply: oneshot::Sender<OxByteStream>,
    },
    Close {
        id: SessionId,
        reply: oneshot::Sender<Option<OxByteStream>>,
    },
    RevokeGrant {
        grant_id: SessionId,
    },
}

struct Open {
    peer: SocketAddr,
    user: String,
    req: ForwardLease,
    auth: Authority,
    grant_id: Option<SessionId>,
    wire: Option<OxByteStream>,
    accepted: Option<Endpoint>,
}

struct Lease {
    revoked: std::sync::Arc<std::sync::atomic::AtomicBool>,
    grant_id: watch::Sender<Option<SessionId>>,
    cancel: watch::Sender<bool>,
    user: String,
    req: ForwardLease,
    auth: Authority,
    slot: LatestSlot<OxByteStream>,
    alive: watch::Receiver<bool>,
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

    fn is_alive(&self) -> bool {
        self.alive.has_changed().is_ok()
    }

    fn handoff(&mut self, wire: OxByteStream) {
        let _superseded = self.slot.deliver(wire);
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
        let (tx, mut rx) = mpsc::channel::<HubCmd>(128);
        let weak = tx.downgrade();
        tokio::spawn(async move {
            let mut leases = HashMap::<SessionId, Lease>::new();
            let mut revoked = std::collections::VecDeque::new();
            let mut revoked_grants = std::collections::VecDeque::new();
            while let Some(cmd) = rx.recv().await {
                leases.retain(|id, entry| {
                    if entry.revoked.load(std::sync::atomic::Ordering::Acquire) {
                        if revoked.len() >= MAX_TOTAL {
                            revoked.pop_front();
                        }
                        revoked.push_back(*id);
                        false
                    } else {
                        entry.is_alive()
                    }
                });
                match cmd {
                    HubCmd::AwaitLink { id, reply: tx_link } => {
                        if let Some(entry) = leases.get_mut(&id) {
                            entry.slot.await_next(tx_link);
                        }
                    }
                    HubCmd::Close { id, reply: tx_wire } => {
                        let pending = leases.remove(&id).and_then(|mut l| l.slot.take_pending());
                        let _ = tx_wire.send(pending);
                    }
                    HubCmd::RevokeGrant { grant_id } => {
                        if !revoked_grants.contains(&grant_id) {
                            if revoked_grants.len() >= MAX_TOTAL {
                                revoked_grants.pop_front();
                            }
                            revoked_grants.push_back(grant_id);
                        }
                        let mut cancelled = Vec::new();
                        leases.retain(|id, entry| {
                            if *entry.grant_id.borrow() == Some(grant_id) {
                                entry.revoked.store(true, std::sync::atomic::Ordering::Release);
                                let _ = entry.cancel.send(true);
                                cancelled.push(*id);
                                false
                            } else {
                                true
                            }
                        });
                        for id in cancelled {
                            if revoked.len() >= MAX_TOTAL {
                                revoked.pop_front();
                            }
                            revoked.push_back(id);
                        }
                    }
                    HubCmd::Open(mut open) => {
                        if open.grant_id.is_some_and(|gid| revoked_grants.contains(&gid)) {
                            drop(open.accepted.take());
                            if let Some(wire) = open.wire.take() {
                                reject(wire);
                            }
                            continue;
                        }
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
                                    } else {
                                        old.req.generation = req.generation;
                                        old.grant_id.send_replace(open.grant_id);
                                        old.handoff(wire);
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
                        let (alive_tx, alive_rx) = watch::channel(true);
                        let (grant_tx, grant_rx) = watch::channel(open.grant_id);
                        let (cancel_tx, cancel_rx) = watch::channel(false);
                        let initial_wire = open.wire.take();
                        let revoked_flag = std::sync::Arc::default();
                        leases.insert(
                            req.id,
                            Lease {
                                revoked: std::sync::Arc::clone(&revoked_flag),
                                grant_id: grant_tx,
                                cancel: cancel_tx,
                                user: open.user.clone(),
                                req: req.clone(),
                                auth: open.auth.clone(),
                                slot: LatestSlot::new(initial_wire),
                                alive: alive_rx,
                            },
                        );
                        tokio::spawn(serve(open, weak.clone(), alive_tx, revoked_flag, grant_rx, cancel_rx));
                    }
                }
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
        grant_id: Option<SessionId>,
    ) {
        let Some(auth) = auth else {
            reject(wire);
            return;
        };
        if let Err(e) = self.0.try_send(HubCmd::Open(Open {
            peer,
            user,
            req,
            wire: Some(wire),
            accepted: None,
            auth,
            grant_id,
        })) && let HubCmd::Open(mut open) = e.into_inner()
            && let Some(wire) = open.wire.take()
        {
            reject(wire);
        }
    }

    pub(crate) fn revoke_grant(&self, grant_id: SessionId) {
        if let Err(mpsc::error::TrySendError::Full(cmd)) =
            self.0.try_send(HubCmd::RevokeGrant { grant_id })
        {
            let tx = self.0.clone();
            tokio::spawn(async move {
                let _ = tx.send(cmd).await;
            });
        }
    }
}

mod slot;
use slot::LatestSlot;
mod serve;
use serve::serve;
mod listener;
use listener::prepare;

#[cfg(test)]
mod tests;

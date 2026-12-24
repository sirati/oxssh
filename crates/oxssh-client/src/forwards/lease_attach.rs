//! Initial blocking attachment helper for resumable forwarding leases.
//!
//! When QUIC is momentarily unstable, blackholed, or reconnecting, `attach_initial`
//! blocks cleanly on `links.changed()` (or `shutdown`) and retries on the replacement
//! `OxQuicClient` rather than dropping a local TCP socket. Only explicit
//! `OxError::PermissionDenied` or `shutdown` terminates immediately.

use super::*;
use oxssh_core::{ResumeSecret, SessionId};
use oxssh_proto::{ForwardLease, LeaseKind};

pub(super) type Links = watch::Receiver<ForwardConnector>;

pub(super) fn current(links: &mut Links) -> Option<OxQuicClient> {
    match &*links.borrow_and_update() {
        ForwardConnector::Transport(t) => t.as_ox_quic().cloned(),
        _ => None,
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
    oxssh_proto::write_forward_lease(&mut wire, req).await?;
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

/// Block cleanly across transport instability/reconnects during initial lease attachment,
/// advancing `req.generation` on retry so a lost `ChannelResponse { ok: true }` reattaches
/// cleanly instead of failing with `forward unavailable`. For `Connect`/`Listen`, if the
/// server never received `generation == 0`, transparently falls back to a fresh lease ID.
pub(super) async fn attach_initial(
    links: &mut Links,
    req: &mut ForwardLease,
    shutdown: &mut watch::Receiver<bool>,
) -> Result<(OxByteStream, Option<u16>, OxQuicClient)> {
    let mut attempted = false;
    loop {
        if *shutdown.borrow() {
            return Err(OxError::Transport("forwarding stopped".into()));
        }
        let client = loop {
            let Some(c) = current(links) else {
                return Err(OxError::Transport("no native forwarding link".into()));
            };
            if c.connection().close_reason().is_none() {
                break c;
            }
            tokio::select! {
                biased;
                _ = shutdown.wait_for(|done| *done) => {
                    return Err(OxError::Transport("forwarding stopped".into()));
                }
                changed = links.changed() => {
                    if changed.is_err() {
                        return Err(OxError::Transport("forwarding stopped".into()));
                    }
                }
            }
        };

        if attempted {
            req.generation = req.generation.saturating_add(1).min(u64::MAX - 1);
        }
        attempted = true;

        let res = tokio::select! {
            biased;
            _ = shutdown.wait_for(|done| *done) => {
                return Err(OxError::Transport("forwarding stopped".into()));
            }
            changed = links.changed() => {
                if changed.is_err() {
                    return Err(OxError::Transport("forwarding stopped".into()));
                }
                continue;
            }
            res = attach(&client, req) => res,
        };

        match res {
            Ok((wire, port)) => return Ok((wire, port, client)),
            Err(OxError::PermissionDenied(msg)) => {
                // If an initial `Connect`/`Listen` retry probed `generation >= 1` to recover
                // from a possibly-lost `ChannelResponse` and the server rejected it because
                // `generation == 0` never arrived, fall back to a fresh `(id, secret, gen=0)`.
                if req.kind != LeaseKind::Accepted && req.generation > 0 {
                    debug!(
                        error = %msg,
                        generation = req.generation,
                        "prior initial lease generation not found on server; minting fresh lease"
                    );
                    req.id = SessionId(rand::random());
                    req.secret = ResumeSecret(rand::random());
                    req.generation = 0;
                    attempted = false;
                    continue;
                }
                return Err(OxError::PermissionDenied(msg));
            }
            Err(err) => {
                // Transient transport/IO error while QUIC is unstable or reconnecting:
                // wait for the replacement link (or shutdown) and retry transparently.
                debug!(
                    error = %err,
                    generation = req.generation,
                    "initial forward lease attach failed on unstable transport; waiting for replacement link"
                );
                tokio::select! {
                    biased;
                    _ = shutdown.wait_for(|done| *done) => {
                        return Err(OxError::Transport("forwarding stopped".into()));
                    }
                    changed = links.changed() => {
                        if changed.is_err() {
                            return Err(OxError::Transport("forwarding stopped".into()));
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
#[path = "lease_attach_tests.rs"]
mod tests;
#[cfg(test)]
#[path = "lease_attach_retry_tests.rs"]
mod retry_tests;

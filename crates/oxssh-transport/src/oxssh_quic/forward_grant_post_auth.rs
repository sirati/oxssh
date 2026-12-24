//! Post-auth `ForwardGrantCtrl` (`Mint`/`Revoke`) and `ForwardGrantBind` stream handlers
//! with atomic pre-flight failure-budget reservation, DDoS auth-fail accounting, and uniform
//! failure delay.

use super::*;

/// Maximum failed post-auth `ForwardGrantBind` / `ForwardGrantCtrl::Revoke` attempts per
/// connection before closing the connection.
const MAX_FORWARD_GRANT_FAILURES_PER_CONN: u32 = 5;

/// Lock-free atomic budget capping both committed failures and concurrent in-flight
/// `Bind`/`Revoke` evaluations to `MAX_FORWARD_GRANT_FAILURES_PER_CONN` per connection.
///
/// Layout: high 32 bits = committed failures, low 32 bits = in-flight evaluations.
pub(super) struct GrantFailureBudget(AtomicU64);

pub(super) struct GrantFailureReservation<'a> {
    budget: &'a GrantFailureBudget,
    armed: bool,
}

impl GrantFailureBudget {
    pub(super) fn new() -> Self {
        Self(AtomicU64::new(0))
    }

    pub(super) fn limit_reached(&self) -> bool {
        ((self.0.load(Ordering::Acquire) >> 32) as u32) >= MAX_FORWARD_GRANT_FAILURES_PER_CONN
    }

    pub(super) fn try_reserve(&self) -> Option<GrantFailureReservation<'_>> {
        let mut cur = self.0.load(Ordering::Acquire);
        loop {
            let committed = (cur >> 32) as u32;
            let in_flight = cur as u32;
            if committed.saturating_add(in_flight) >= MAX_FORWARD_GRANT_FAILURES_PER_CONN {
                return None;
            }
            match self
                .0
                .compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => {
                    return Some(GrantFailureReservation {
                        budget: self,
                        armed: true,
                    });
                }
                Err(actual) => cur = actual,
            }
        }
    }
}

impl GrantFailureReservation<'_> {
    fn commit_failure(mut self) -> bool {
        self.armed = false;
        // Atomically: committed += 1, in_flight -= 1 (guaranteed in_flight >= 1 while armed).
        let prev = self
            .budget
            .0
            .fetch_add((1u64 << 32).wrapping_sub(1), Ordering::AcqRel);
        ((prev >> 32) as u32).saturating_add(1) >= MAX_FORWARD_GRANT_FAILURES_PER_CONN
    }

    fn release_success(mut self) {
        self.armed = false;
        self.budget.0.fetch_sub(1, Ordering::AcqRel);
    }
}

impl Drop for GrantFailureReservation<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.budget.0.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

impl OxQuicServer {
    async fn penalize_post_auth_grant_failure(
        &self,
        conn_h: &OxServerConnectionHandle,
        ddos: &DdosHandle,
        started: tokio::time::Instant,
    ) {
        let _ = ddos.record_auth_fail(conn_h.peer_addr.ip()).await;
        tokio::time::sleep_until(auth_failure_deadline(
            started,
            self.config.auth_failure_floor,
        ))
        .await;
    }

    async fn close_after_grant_throttle(&self, conn_h: &OxServerConnectionHandle) {
        tokio::time::sleep(Duration::from_millis(25)).await;
        conn_h.conn.close(
            quinn::VarInt::from_u32(OXSSH_APP_ERR_AUTH_FAILED),
            b"too many failed forward grant attempts",
        );
    }

    pub(super) async fn handle_forward_grant_ctrl(
        &self,
        conn_h: &OxServerConnectionHandle,
        ddos: &DdosHandle,
        grant_failures: &GrantFailureBudget,
        ctrl: ForwardGrantCtrl,
        mut send: quinn::SendStream,
    ) {
        set_stream_priority(&send, StreamPriority::Control);
        let started = tokio::time::Instant::now();
        let is_revoke = matches!(ctrl, ForwardGrantCtrl::Revoke { .. });
        let reservation = if is_revoke {
            match grant_failures.try_reserve() {
                Some(r) => Some(r),
                None => {
                    self.penalize_post_auth_grant_failure(conn_h, ddos, started)
                        .await;
                    let _ = write_forward_grant_reply(
                        &mut send,
                        &ForwardGrantReply {
                            ok: false,
                            grant_id: None,
                            grant_secret: None,
                            message: "too many failed forward grant attempts".into(),
                        },
                    )
                    .await;
                    let _ = send.finish();
                    if grant_failures.limit_reached() {
                        self.close_after_grant_throttle(conn_h).await;
                    }
                    return;
                }
            }
        } else {
            None
        };
        let op = match ctrl {
            ForwardGrantCtrl::Mint => ForwardGrantOp::Mint,
            ForwardGrantCtrl::Revoke {
                grant_id,
                grant_secret,
            } => ForwardGrantOp::Revoke {
                grant_id,
                grant_secret,
            },
            _ => {
                let _ = write_forward_grant_reply(
                    &mut send,
                    &ForwardGrantReply {
                        ok: false,
                        grant_id: None,
                        grant_secret: None,
                        message: "unsupported forward grant control operation".into(),
                    },
                )
                .await;
                let _ = send.finish();
                return;
            }
        };
        let reply = self.dispatch_forward_grant_op(conn_h, op).await;
        let should_close = match reservation {
            Some(res) if reply.ok => {
                res.release_success();
                false
            }
            Some(res) => {
                let reached = res.commit_failure();
                self.penalize_post_auth_grant_failure(conn_h, ddos, started)
                    .await;
                reached
            }
            None => false,
        };
        let _ = write_forward_grant_reply(&mut send, &reply).await;
        let _ = send.finish();
        if should_close {
            self.close_after_grant_throttle(conn_h).await;
        }
    }

    pub(super) async fn handle_forward_grant_bind(
        &self,
        conn_h: &OxServerConnectionHandle,
        ddos: &DdosHandle,
        grant_failures: &GrantFailureBudget,
        bind: ForwardGrantBind,
        mut send: quinn::SendStream,
    ) {
        set_stream_priority(&send, StreamPriority::Control);
        let started = tokio::time::Instant::now();
        let Some(reservation) = grant_failures.try_reserve() else {
            self.penalize_post_auth_grant_failure(conn_h, ddos, started)
                .await;
            let _ = write_message(
                &mut send,
                &OxMessage::ChannelResponse {
                    ok: false,
                    bound_port: None,
                    message: "too many failed forward grant attempts".into(),
                },
            )
            .await;
            let _ = send.finish();
            if grant_failures.limit_reached() {
                self.close_after_grant_throttle(conn_h).await;
            }
            return;
        };
        let reply = self
            .dispatch_forward_grant_op(
                conn_h,
                ForwardGrantOp::Bind {
                    grant_id: bind.grant_id,
                    grant_secret: bind.grant_secret,
                },
            )
            .await;
        let should_close = if reply.ok {
            reservation.release_success();
            false
        } else {
            let reached = reservation.commit_failure();
            self.penalize_post_auth_grant_failure(conn_h, ddos, started)
                .await;
            reached
        };
        let _ = write_message(
            &mut send,
            &OxMessage::ChannelResponse {
                ok: reply.ok,
                bound_port: None,
                message: reply.message,
            },
        )
        .await;
        let _ = send.finish();
        if should_close {
            self.close_after_grant_throttle(conn_h).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grant_failure_budget_caps_concurrent_burst_and_releases_successes() {
        let budget = GrantFailureBudget::new();
        let mut reserved = Vec::new();
        for _ in 0..10 {
            if let Some(r) = budget.try_reserve() {
                reserved.push(r);
            }
        }
        assert_eq!(reserved.len(), MAX_FORWARD_GRANT_FAILURES_PER_CONN as usize);
        assert!(!budget.limit_reached());

        // Releasing one success frees a slot immediately without counting as a failure.
        reserved.pop().unwrap().release_success();
        let extra = budget.try_reserve().expect("slot freed after success");
        assert!(budget.try_reserve().is_none());
        reserved.push(extra);

        // Committing 4 failures leaves limit_reached() false; 5th trips it!
        for r in reserved.drain(..4) {
            assert!(!r.commit_failure());
        }
        assert!(!budget.limit_reached());
        assert!(reserved.pop().unwrap().commit_failure());
        assert!(budget.limit_reached());
        assert!(budget.try_reserve().is_none());
    }
}

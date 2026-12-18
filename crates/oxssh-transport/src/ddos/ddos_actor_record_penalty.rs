use super::*;

impl DdosActor {
    pub(super) fn handle_record_penalty(
        &mut self,
        peer_ip: IpAddr,
        kind: PenaltyKind,
    ) -> PenaltyStatus {
        let bucket = PeerBucket::from(peer_ip);
        let exempt = self.is_exempt(peer_ip);
        if exempt || !self.config.penalties.enabled {
            return PenaltyStatus {
                bucket,
                exempt,
                blocked: false,
                remaining: Duration::ZERO,
                offense_count: 0,
            };
        }

        let delta_secs = match kind {
            PenaltyKind::AuthFail => self.config.penalties.authfail_secs,
            PenaltyKind::NoAuth => self.config.penalties.noauth_secs,
            PenaltyKind::GraceTimeout => self.config.penalties.grace_timeout_secs,
            PenaltyKind::Crash => self.config.penalties.crash_secs,
        };
        let delta = Duration::from_secs(delta_secs);
        let now = Instant::now();

        if delta.is_zero() {
            let (blocked, remaining, offense_count) = match self.penalties.get(&bucket) {
                Some(e) if e.expires_at > now => (
                    e.blocked,
                    e.expires_at.saturating_duration_since(now),
                    e.offense_count,
                ),
                _ => (false, Duration::ZERO, 0),
            };
            return PenaltyStatus {
                bucket,
                exempt: false,
                blocked,
                remaining,
                offense_count,
            };
        }

        let max_dur = Duration::from_secs(self.config.penalties.max_secs.max(1));
        let min_dur = Duration::from_secs(self.config.penalties.min_secs).min(max_dur);

        if let Some(entry) = self.penalties.get_mut(&bucket) {
            let existing = if entry.expires_at > now {
                entry.expires_at.saturating_duration_since(now)
            } else {
                entry.blocked = false;
                Duration::ZERO
            };
            let new_rem = existing.saturating_add(delta).min(max_dur);
            entry.expires_at = now + new_rem;
            entry.offense_count = entry.offense_count.saturating_add(1);
            let ceil_secs = (new_rem.as_nanos().saturating_add(999_999_999)) / 1_000_000_000;
            if ceil_secs >= min_dur.as_secs() as u128 {
                entry.blocked = true;
            }
            return PenaltyStatus {
                bucket,
                exempt: false,
                blocked: entry.blocked,
                remaining: new_rem,
                offense_count: entry.offense_count,
            };
        }

        // New bucket: enforce table capacity caps (`max_sources4` / `max_sources6`).
        if self.is_table_overflowing(bucket, now) {
            match self.config.penalties.overflow_mode {
                PenaltyOverflowMode::Deny => {
                    return PenaltyStatus {
                        bucket,
                        exempt: false,
                        blocked: true,
                        remaining: min_dur,
                        offense_count: 1,
                    };
                }
                PenaltyOverflowMode::Permissive => {
                    // Evict oldest expiring entry of the same IP family.
                    let victim = self
                        .penalties
                        .iter()
                        .filter(|(b, _)| {
                            matches!(
                                (b, bucket),
                                (PeerBucket::V4(_), PeerBucket::V4(_))
                                    | (PeerBucket::V6Prefix64(_), PeerBucket::V6Prefix64(_))
                            )
                        })
                        .min_by_key(|(_, e)| e.expires_at)
                        .map(|(&b, _)| b);
                    if let Some(v) = victim {
                        self.remove_penalty_bucket(v);
                    }
                }
            }
        }

        let new_rem = delta.min(max_dur);
        let blocked = new_rem >= min_dur;
        self.penalties.insert(
            bucket,
            BucketPenalty {
                expires_at: now + new_rem,
                blocked,
                offense_count: 1,
            },
        );
        match bucket {
            PeerBucket::V4(_) => self.v4_count += 1,
            PeerBucket::V6Prefix64(_) => self.v6_count += 1,
        }

        PenaltyStatus {
            bucket,
            exempt: false,
            blocked,
            remaining: new_rem,
            offense_count: 1,
        }
    }

    pub(super) fn snapshot_metrics(&self) -> DdosMetrics {
        let now = Instant::now();
        let blocked_buckets = self
            .penalties
            .values()
            .filter(|e| e.blocked && e.expires_at > now)
            .count();
        DdosMetrics {
            active_startups: self.active_global_actor,
            tracked_v4_buckets: self.v4_count,
            tracked_v6_buckets: self.v6_count,
            blocked_buckets,
            require_quic_retry: self.active_global_actor > self.retry_threshold,
            total_rejected_penalties: self.total_rejected_penalties,
            total_rejected_startups: self.total_rejected_startups,
        }
    }

    pub(super) fn publish_metrics(&self) {
        self.metrics_tx.send_replace(self.snapshot_metrics());
    }
}

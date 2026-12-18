use super::*;

impl MultipathGroupTable {
    pub fn new(cfg: MultipathGroupConfig) -> Self {
        Self {
            cfg: MultipathGroupConfig {
                max_paths_per_group: cfg.max_paths_per_group.max(1),
                max_groups: cfg.max_groups.max(1),
                max_skew_ms: cfg.max_skew_ms,
                max_replay_entries: cfg.max_replay_entries.max(1),
            },
            by_handshake: HashMap::new(),
            groups: HashMap::new(),
            group_order: VecDeque::new(),
            seen_joins: HashMap::new(),
            replay_expiry: VecDeque::new(),
        }
    }

    pub fn with_defaults() -> Self {
        Self::new(MultipathGroupConfig::default())
    }

    pub(super) fn gc_replays(&mut self, now_ms: u64) {
        // A future-dated join can remain valid through arrival + 2 * skew, inclusive.
        let retention = self.cfg.max_skew_ms.saturating_mul(2);
        while let Some(&(ts, key)) = self.replay_expiry.front() {
            if now_ms.saturating_sub(ts) <= retention {
                break;
            }
            self.replay_expiry.pop_front();
            if let Some(&recorded_ts) = self.seen_joins.get(&key)
                && recorded_ts == ts
            {
                self.seen_joins.remove(&key);
            }
        }
    }

    pub(super) fn evict_oldest_group_if_full(&mut self) {
        while self.groups.len() >= self.cfg.max_groups {
            let Some(oldest_gid) = self.group_order.pop_front() else {
                break;
            };
            if let Some(removed) = self.groups.remove(&oldest_gid) {
                self.by_handshake.remove(&removed.handshake_id);
            }
        }
    }

    /// Admit a primary or sibling path presenting a signed [`MultipathJoinPacket`].
    ///
    /// - On first valid arrival for `handshake_id`, creates a new group bound to `group_secret`
    ///   and returns [`JoinOutcome::Primary`].
    /// - On subsequent distinct path arrivals for the same `handshake_id`, verifies against the
    ///   group's stored `group_secret` (and ensures `group_secret` matches) and admits the path
    ///   as [`JoinOutcome::JoinedSibling`].
    /// - Invalid MACs, secret mismatches, or expired timestamps return [`JoinOutcome::AuthFailed`].
    /// - Exact `(group_id, path_id, attempt_idx)` replays or already-live duplicate `path_id`s
    ///   return [`JoinOutcome::ReplayRejected`].
    pub fn admit_path(
        &mut self,
        packet: &MultipathJoinPacket,
        group_secret: &[u8; 32],
        identity: PathIdentity,
        now_ms: u64,
    ) -> JoinOutcome {
        if identity.path_id != packet.path_id {
            return JoinOutcome::AuthFailed;
        }

        if packet
            .verify(group_secret, now_ms, self.cfg.max_skew_ms)
            .is_err()
        {
            return JoinOutcome::AuthFailed;
        }

        self.gc_replays(now_ms);
        let replay_key = (packet.group_id, packet.path_id, packet.attempt_idx);

        if let Some(&existing_gid) = self.by_handshake.get(&packet.handshake_id) {
            if existing_gid != packet.group_id {
                return JoinOutcome::AuthFailed;
            }
            let Some(group) = self.groups.get_mut(&existing_gid) else {
                return JoinOutcome::AuthFailed;
            };

            // Constant-time secret binding check against the group's authoritative secret.
            if blake3::Hash::from_bytes(group.group_secret)
                != blake3::Hash::from_bytes(*group_secret)
            {
                return JoinOutcome::AuthFailed;
            }

            if self.seen_joins.contains_key(&replay_key)
                || self.seen_joins.len() >= self.cfg.max_replay_entries
            {
                return JoinOutcome::ReplayRejected;
            }

            // Reject duplicate active/live path_id; allow re-joining only if previously marked Dead.
            if let Some(existing_path) = group.paths.get(&packet.path_id) {
                if existing_path.state != PathState::Dead {
                    return JoinOutcome::ReplayRejected;
                }
            } else if group.paths.len() >= self.cfg.max_paths_per_group {
                // Reclaim a dead record before admitting a distinct replacement.
                if let Some(dead) = group
                    .paths
                    .iter()
                    .find_map(|(&id, path)| (path.state == PathState::Dead).then_some(id))
                {
                    group.paths.remove(&dead);
                } else {
                    return JoinOutcome::GroupFull {
                        group_id: existing_gid,
                        max_paths: self.cfg.max_paths_per_group,
                    };
                }
            }

            self.seen_joins.insert(replay_key, now_ms);
            self.replay_expiry.push_back((now_ms, replay_key));

            group.paths.insert(
                packet.path_id,
                PathRecord {
                    identity,
                    state: PathState::Active,
                    attempt_idx: packet.attempt_idx,
                    joined_at_ms: now_ms,
                },
            );

            return JoinOutcome::JoinedSibling {
                group_id: existing_gid,
                path_id: packet.path_id,
                active_paths: group.active_count(),
            };
        }

        // Prevent hijacking an existing group_id under a different handshake_id.
        if self.groups.contains_key(&packet.group_id) {
            return JoinOutcome::AuthFailed;
        }

        // Reject replay of a join packet from a previously closed group within the window.
        if self.seen_joins.contains_key(&replay_key)
            || self.seen_joins.len() >= self.cfg.max_replay_entries
        {
            return JoinOutcome::ReplayRejected;
        }

        self.evict_oldest_group_if_full();

        self.seen_joins.insert(replay_key, now_ms);
        self.replay_expiry.push_back((now_ms, replay_key));

        let mut paths = HashMap::with_capacity(self.cfg.max_paths_per_group.min(8));
        paths.insert(
            packet.path_id,
            PathRecord {
                identity,
                state: PathState::Active,
                attempt_idx: packet.attempt_idx,
                joined_at_ms: now_ms,
            },
        );

        let entry = GroupEntry {
            group_id: packet.group_id,
            handshake_id: packet.handshake_id,
            group_secret: *group_secret,
            paths,
            created_at_ms: now_ms,
        };
        self.by_handshake
            .insert(packet.handshake_id, packet.group_id);
        self.groups.insert(packet.group_id, entry);
        self.group_order.push_back(packet.group_id);

        JoinOutcome::Primary {
            group_id: packet.group_id,
            path_id: packet.path_id,
        }
    }

    /// Admit a sibling path to an ALREADY-CREATED group using the group's stored secret.
    pub fn admit_sibling(
        &mut self,
        packet: &MultipathJoinPacket,
        identity: PathIdentity,
        now_ms: u64,
    ) -> JoinOutcome {
        let Some(&gid) = self.by_handshake.get(&packet.handshake_id) else {
            return JoinOutcome::AuthFailed;
        };
        let Some(secret) = self.groups.get(&gid).map(|g| g.group_secret) else {
            return JoinOutcome::AuthFailed;
        };
        self.admit_path(packet, &secret, identity, now_ms)
    }

    /// Update the operational state of a bonded path.
    pub fn set_path_state(
        &mut self,
        group_id: MultipathGroupId,
        path_id: PathId,
        state: PathState,
    ) -> bool {
        if let Some(group) = self.groups.get_mut(&group_id)
            && let Some(rec) = group.paths.get_mut(&path_id)
        {
            rec.state = state;
            return true;
        }
        false
    }

    /// Remove a path from a group.
    pub fn remove_path(&mut self, group_id: MultipathGroupId, path_id: PathId) -> bool {
        if let Some(group) = self.groups.get_mut(&group_id) {
            return group.paths.remove(&path_id).is_some();
        }
        false
    }

    /// Close and remove an entire multipath group (anti-replay records remain until expiry).
    pub fn close_group(&mut self, group_id: MultipathGroupId) -> bool {
        if let Some(removed) = self.groups.remove(&group_id) {
            self.by_handshake.remove(&removed.handshake_id);
            self.group_order.retain(|gid| *gid != group_id);
            return true;
        }
        false
    }

    pub fn get_group(&self, group_id: MultipathGroupId) -> Option<GroupSnapshot> {
        self.groups.get(&group_id).map(GroupEntry::snapshot)
    }

    pub fn lookup_by_handshake(&self, handshake_id: HandshakeId) -> Option<GroupSnapshot> {
        let gid = self.by_handshake.get(&handshake_id)?;
        self.groups.get(gid).map(GroupEntry::snapshot)
    }

    pub fn group_count(&self) -> usize {
        self.groups.len()
    }
}

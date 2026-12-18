use super::*;

impl MultipathGroupRegistry {
    /// Spawn the lock-free multipath group registry actor with default configuration.
    pub fn spawn_default() -> MultipathGroupHandle {
        Self::spawn(MultipathGroupConfig::default())
    }

    /// Spawn the lock-free multipath group registry actor with explicit configuration.
    pub fn spawn(cfg: MultipathGroupConfig) -> MultipathGroupHandle {
        let (tx, mut rx) = mpsc::channel::<GroupCmd>(2048);
        let mut table = MultipathGroupTable::new(cfg);

        tokio::spawn(async move {
            while let Some(cmd) = rx.recv().await {
                match cmd {
                    GroupCmd::Admit {
                        packet,
                        group_secret,
                        identity,
                        now_ms,
                        reply,
                    } => {
                        let out = table.admit_path(&packet, &group_secret, identity, now_ms);
                        let _ = reply.send(out);
                    }
                    GroupCmd::AdmitSibling {
                        packet,
                        identity,
                        now_ms,
                        reply,
                    } => {
                        let out = table.admit_sibling(&packet, identity, now_ms);
                        let _ = reply.send(out);
                    }
                    GroupCmd::SetPathState {
                        group_id,
                        path_id,
                        state,
                        reply,
                    } => {
                        let _ = reply.send(table.set_path_state(group_id, path_id, state));
                    }
                    GroupCmd::RemovePath {
                        group_id,
                        path_id,
                        reply,
                    } => {
                        let _ = reply.send(table.remove_path(group_id, path_id));
                    }
                    GroupCmd::CloseGroup { group_id, reply } => {
                        let _ = reply.send(table.close_group(group_id));
                    }
                    GroupCmd::GetGroup { group_id, reply } => {
                        let _ = reply.send(table.get_group(group_id));
                    }
                    GroupCmd::LookupByHandshake {
                        handshake_id,
                        reply,
                    } => {
                        let _ = reply.send(table.lookup_by_handshake(handshake_id));
                    }
                    GroupCmd::GroupCount { reply } => {
                        let _ = reply.send(table.group_count());
                    }
                }
            }
        });

        MultipathGroupHandle { tx }
    }
}

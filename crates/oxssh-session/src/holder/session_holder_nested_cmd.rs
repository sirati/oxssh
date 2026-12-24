use super::*;

impl SessionHolder {
    pub(super) fn handle_nested_cmd(&mut self, cmd: HolderCmd) {
        match cmd {
            HolderCmd::NestedConnOpened { conn_id, reply_tx } => {
                self.on_nested_conn_opened(conn_id, reply_tx);
            }
            HolderCmd::NestedConnMsg { conn_id, payload } => {
                self.on_nested_conn_msg(conn_id, payload);
            }
            HolderCmd::NestedConnClosed { conn_id } => {
                self.on_nested_conn_closed(conn_id);
            }
            HolderCmd::GetNestedState { reply } => {
                let _ = reply.send(self.nested_hops.clone());
            }
            HolderCmd::SetNestedState { hops, reply } => {
                self.on_set_nested_state(hops);
                let _ = reply.send(());
            }
            HolderCmd::SendNestedReply {
                conn_id,
                payload,
                reply,
            } => {
                let _ = reply.send(self.on_send_nested_reply(conn_id, payload));
            }
            HolderCmd::ReplayUnackedNestedBeacons { client_id, reply } => {
                self.on_replay_unacked_nested_beacons(client_id);
                let _ = reply.send(());
            }
            _ => {}
        }
    }

    pub(super) fn on_nested_conn_opened(
        &mut self,
        conn_id: u64,
        reply_tx: mpsc::Sender<Vec<u8>>,
    ) {
        self.nested_conns.insert(
            conn_id,
            NestedConnState {
                reply_tx,
                last_beacon: None,
                acked: false,
            },
        );
    }

    pub(super) fn on_nested_conn_msg(&mut self, conn_id: u64, payload: Vec<u8>) {
        if let Some(conn) = self.nested_conns.get_mut(&conn_id)
            && is_client_beacon_json(&payload)
        {
            conn.last_beacon = Some(payload.clone());
            conn.acked = false;
        }
        self.push_event_matching(SessionEvent::NestedSocketMsg { conn_id, payload }, |_| true);
    }

    pub(super) fn on_nested_conn_closed(&mut self, conn_id: u64) {
        self.nested_conns.remove(&conn_id);
        if let Some(pos) = self
            .nested_hops
            .iter()
            .position(|h| h.conn_id == Some(conn_id))
        {
            self.nested_hops.truncate(pos);
        }
        self.push_event_matching(SessionEvent::NestedSocketClosed { conn_id }, |_| true);
    }

    pub(super) fn on_set_nested_state(&mut self, mut hops: Vec<NestedHopEntry>) {
        // Prune any hop belonging to a socket connection that already disconnected concurrently.
        if let Some(dead_pos) = hops.iter().position(|h| {
            h.conn_id
                .is_some_and(|cid| !self.nested_conns.contains_key(&cid))
        }) {
            hops.truncate(dead_pos);
        }
        self.nested_hops = hops;
    }

    pub(super) fn on_send_nested_reply(&mut self, conn_id: u64, payload: Vec<u8>) -> Result<()> {
        let Some(conn) = self.nested_conns.get_mut(&conn_id) else {
            return Ok(());
        };
        if is_server_ack_json(&payload) {
            conn.acked = true;
        }
        let _ = conn.reply_tx.try_send(payload);
        Ok(())
    }

    pub(super) fn on_replay_unacked_nested_beacons(&mut self, client_id: u64) {
        let pending: Vec<(u64, Vec<u8>)> = self
            .nested_conns
            .iter()
            .filter_map(|(&cid, st)| {
                if !st.acked {
                    st.last_beacon.clone().map(|b| (cid, b))
                } else {
                    None
                }
            })
            .collect();
        for (conn_id, payload) in pending {
            self.push_event_matching(
                SessionEvent::NestedSocketMsg { conn_id, payload },
                |c| c.client_id == client_id,
            );
        }
    }
}

fn is_client_beacon_json(payload: &[u8]) -> bool {
    payload
        .windows(b"\"client_beacon\"".len())
        .any(|w| w == b"\"client_beacon\"")
}

fn is_server_ack_json(payload: &[u8]) -> bool {
    payload
        .windows(b"\"server_ack\"".len())
        .any(|w| w == b"\"server_ack\"")
}

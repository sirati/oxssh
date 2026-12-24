use super::*;

impl OxServerRuntime {
    pub(super) fn quic_streamlocal_open(
        &mut self,
        conn: OxServerConnectionHandle,
        socket_path: String,
        recv: quinn::RecvStream,
        responder: oxssh_transport::OxChannelResponder,
    ) {
        if let Some(entry) = self.ox_conns.get(&conn.conn_id)
            && can_serve_user_streamlocal(entry.account.uid)
        {
            let perms = entry.bound_permissions.as_ref().unwrap_or(&conn.permissions);
            let pol = ForwardingPolicy::new(&entry.effective, perms);
            if entry.forward_grant_bound.is_some() {
                let cancel = Some(entry.conn.subscribe_forward_cancel());
                crate::forwarding::spawn_ox_streamlocal_open_cancellable(
                    pol,
                    socket_path,
                    entry.account.uid,
                    entry.account.gid,
                    recv,
                    responder,
                    cancel,
                );
            } else {
                spawn_ox_streamlocal_open(
                    pol,
                    socket_path,
                    entry.account.uid,
                    entry.account.gid,
                    recv,
                    responder,
                );
            }
        } else {
            tokio::spawn(async move {
                responder.reject("not authenticated").await;
            });
        }
    }

    pub(super) fn quic_streamlocal_listen(
        &mut self,
        conn: OxServerConnectionHandle,
        socket_path: String,
        bind_mask: u32,
        unlink: bool,
        reply: oneshot::Sender<oxssh_transport::OxControlReply>,
    ) {
        let res = if let Some(entry) = self.ox_conns.get_mut(&conn.conn_id)
            && can_serve_user_streamlocal(entry.account.uid)
        {
            let perms = entry
                .bound_permissions
                .as_ref()
                .unwrap_or(&conn.permissions)
                .clone();
            let pol = ForwardingPolicy::new(&entry.effective, &perms);
            let (uid, gid) = (entry.account.uid, entry.account.gid);
            handle_ox_streamlocal_listen(
                pol,
                &mut entry.forwards,
                conn,
                socket_path,
                uid,
                gid,
                bind_mask,
                unlink,
            )
        } else {
            oxssh_transport::OxControlReply::reject("not authenticated")
        };
        let _ = reply.send(res);
    }

    pub(super) fn quic_streamlocal_cancel(
        &mut self,
        conn: OxServerConnectionHandle,
        socket_path: String,
        reply: oneshot::Sender<oxssh_transport::OxControlReply>,
    ) {
        let res = if let Some(entry) = self.ox_conns.get_mut(&conn.conn_id) {
            handle_ox_streamlocal_cancel(&mut entry.forwards, &socket_path)
        } else {
            oxssh_transport::OxControlReply::reject("not authenticated")
        };
        let _ = reply.send(res);
    }

    pub(super) fn quic_agent_forward_request(
        &mut self,
        conn: OxServerConnectionHandle,
        reply: oneshot::Sender<oxssh_transport::OxControlReply>,
    ) {
        if conn.is_forward_grant_only() {
            let _ = reply.send(oxssh_transport::OxControlReply::reject(
                "forward-grant connection cannot request agent forwarding",
            ));
            return;
        }
        let res = if let Some(entry) = self.ox_conns.get_mut(&conn.conn_id) {
            let perms = entry
                .bound_permissions
                .as_ref()
                .unwrap_or(&conn.permissions)
                .clone();
            let pol = ForwardingPolicy::new(&entry.effective, &perms);
            let uid = entry.account.uid;
            handle_ox_agent_forward(pol, &mut entry.forwards, conn, uid)
        } else {
            oxssh_transport::OxControlReply::reject("not authenticated")
        };
        let _ = reply.send(res);
    }

    pub(super) async fn quic_x11_forward_request(
        &mut self,
        conn: OxServerConnectionHandle,
        single_connection: bool,
        auth_protocol: String,
        auth_cookie: String,
        screen_number: u32,
        reply: oneshot::Sender<oxssh_transport::OxControlReply>,
    ) {
        if conn.is_forward_grant_only() {
            let _ = reply.send(oxssh_transport::OxControlReply::reject(
                "forward-grant connection cannot request X11 forwarding",
            ));
            return;
        }
        let res = if let Some(entry) = self.ox_conns.get_mut(&conn.conn_id) {
            let perms = entry
                .bound_permissions
                .as_ref()
                .unwrap_or(&conn.permissions)
                .clone();
            let pol = ForwardingPolicy::new(&entry.effective, &perms);
            handle_ox_x11_forward(
                pol,
                &mut entry.forwards,
                conn,
                single_connection,
                auth_protocol,
                auth_cookie,
                screen_number,
            )
            .await
        } else {
            oxssh_transport::OxControlReply::reject("not authenticated")
        };
        let _ = reply.send(res);
    }
}

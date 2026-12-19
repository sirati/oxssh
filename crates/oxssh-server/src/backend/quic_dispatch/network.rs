use super::*;

impl OxServerRuntime {
    pub(super) fn quic_direct_tcp_open(
        &mut self,
        conn: OxServerConnectionHandle,
        target_host: String,
        target_port: u16,
        recv: quinn::RecvStream,
        responder: oxssh_transport::OxChannelResponder,
    ) {
        if let Some(entry) = self.ox_conns.get(&conn.conn_id) {
            let pol = ForwardingPolicy::new(&entry.effective, &conn.permissions);
            spawn_ox_direct_tcp_owned(
                Some(entry.account.uid),
                pol,
                target_host,
                target_port,
                recv,
                responder,
            );
        } else {
            tokio::spawn(async move {
                responder.reject("not authenticated").await;
            });
        }
    }

    pub(super) async fn quic_reverse_tcp_listen(
        &mut self,
        conn: OxServerConnectionHandle,
        bind_host: String,
        bind_port: u16,
        reply: oneshot::Sender<oxssh_transport::OxControlReply>,
    ) {
        let res = if let Some(entry) = self.ox_conns.get_mut(&conn.conn_id) {
            let perms = conn.permissions.clone();
            let pol = ForwardingPolicy::new(&entry.effective, &perms);
            handle_ox_reverse_tcp_listen_owned(
                Some(entry.account.uid),
                pol,
                &mut entry.forwards,
                conn,
                bind_host,
                bind_port,
            )
            .await
        } else {
            oxssh_transport::OxControlReply::reject("not authenticated")
        };
        let _ = reply.send(res);
    }

    pub(super) fn quic_reverse_tcp_cancel(
        &mut self,
        conn: OxServerConnectionHandle,
        bind_host: String,
        bind_port: u16,
        reply: oneshot::Sender<oxssh_transport::OxControlReply>,
    ) {
        let res = if let Some(entry) = self.ox_conns.get_mut(&conn.conn_id) {
            handle_ox_reverse_tcp_cancel(&mut entry.forwards, &bind_host, bind_port)
        } else {
            oxssh_transport::OxControlReply::reject("not authenticated")
        };
        let _ = reply.send(res);
    }

    pub(super) fn quic_direct_udp_open(
        &mut self,
        conn: OxServerConnectionHandle,
        target_host: String,
        target_port: u16,
        responder: oxssh_transport::OxUdpChannelResponder,
    ) {
        if let Some(entry) = self.ox_conns.get(&conn.conn_id) {
            let pol = ForwardingPolicy::new(&entry.effective, &conn.permissions);
            spawn_ox_direct_udp_owned(
                Some(entry.account.uid),
                pol,
                target_host,
                target_port,
                responder,
            );
        } else {
            tokio::spawn(async move {
                responder.reject("not authenticated").await;
            });
        }
    }

    pub(super) async fn quic_reverse_udp_listen(
        &mut self,
        conn: OxServerConnectionHandle,
        channel_id: u32,
        bind_host: String,
        bind_port: u16,
        responder: oxssh_transport::OxUdpChannelResponder,
    ) {
        if let Some(entry) = self.ox_conns.get_mut(&conn.conn_id) {
            let pol = ForwardingPolicy::new(&entry.effective, &conn.permissions);
            handle_ox_reverse_udp_listen_owned(
                Some(entry.account.uid),
                pol,
                &mut entry.forwards,
                channel_id,
                bind_host,
                bind_port,
                responder,
            )
            .await;
        } else {
            responder.reject("not authenticated").await;
        }
    }

    pub(super) fn quic_reverse_udp_cancel(
        &mut self,
        conn: OxServerConnectionHandle,
        channel_id: u32,
        reply: oneshot::Sender<oxssh_transport::OxControlReply>,
    ) {
        let res = if let Some(entry) = self.ox_conns.get_mut(&conn.conn_id) {
            handle_ox_reverse_udp_cancel(&mut entry.forwards, channel_id)
        } else {
            oxssh_transport::OxControlReply::reject("not authenticated")
        };
        let _ = reply.send(res);
    }

    pub(super) fn quic_tunnel_open(
        &mut self,
        conn: OxServerConnectionHandle,
        mode: oxssh_core::TunnelMode,
        unit: Option<u32>,
        recv: quinn::RecvStream,
        responder: oxssh_transport::OxChannelResponder,
    ) {
        if let Some(entry) = self.ox_conns.get(&conn.conn_id) {
            let pol = ForwardingPolicy::new(&entry.effective, &conn.permissions);
            spawn_ox_tunnel_open(pol, mode, unit, recv, responder);
        } else {
            tokio::spawn(async move {
                responder.reject("not authenticated").await;
            });
        }
    }
}

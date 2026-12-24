use super::*;

mod attach_state;
mod connection;
mod forwarding;
mod grants;
mod network;
mod resume;
mod sessions;

impl OxServerRuntime {
    pub(super) fn handle_lease(&self, open: oxssh_transport::oxssh_quic::LeaseOpen) {
        let Some(entry) = self.ox_conns.get(&open.connection) else {
            return;
        };
        let conn = &entry.conn;
        let forward_allowed = conn.scoped_session_id.is_none() || entry.forward_grant_bound.is_some();
        let allowed = if forward_allowed && conn.connection().stable_id() == open.transport_id {
            let perms = entry.bound_permissions.as_ref().unwrap_or(&conn.permissions);
            let policy = ForwardingPolicy::new(&entry.effective, perms);
            crate::forwarding::leases::authorize(policy, &open.request, &entry.account).ok()
        } else {
            None
        };
        let grant_id = match conn.connection_scope() {
            oxssh_transport::oxssh_quic::ConnectionScope::ForwardGrant(gid) => Some(gid),
            oxssh_transport::oxssh_quic::ConnectionScope::SessionResume(_) => entry.forward_grant_bound,
            _ => None,
        };
        self.leases.open(
            conn.username.clone(),
            conn.peer_addr,
            open.request,
            open.stream,
            allowed,
            grant_id,
        );
    }

    pub(super) async fn handle_ox_event(&mut self, event: OxServerEvent) {
        match event {
            OxServerEvent::ZeroRttResumeCheck {
                username,
                peer_addr,
                session_id,
                resume_secret,
                last_acked_offset: _,
                reply,
            } => {
                let outcome = self
                    .verify_session_resume(&username, peer_addr.ip(), session_id, resume_secret)
                    .await;
                let _ = reply.send(outcome);
            }
            OxServerEvent::Authenticated {
                conn,
                zero_rtt_fresh: _,
                resumed_session: _,
            } => self.quic_authenticated(conn).await,
            OxServerEvent::ExtensionNegotiate {
                conn,
                extensions,
                reply,
            } => self.quic_extension_negotiate(conn, extensions, reply),
            OxServerEvent::BulkSidecarAttached {
                conn_id,
                username,
                sidecar,
                max_rx_ram_bytes,
                group_id,
            } => self.quic_bulk_sidecar_attached(
                conn_id,
                username,
                sidecar,
                max_rx_ram_bytes,
                group_id,
            ),
            OxServerEvent::RichTransportOpen { mut send, .. } => {
                // A free-standing stream has no authenticated command binding.
                tokio::spawn(async move {
                    let _ = write_message(
                        &mut send,
                        &OxMessage::RichTransportAck {
                            accepted: false,
                            max_rx_ram: 0,
                            message: "use a session-bound sidecar".into(),
                        },
                    )
                    .await;
                    let _ = send.finish();
                });
            }
            OxServerEvent::TrustedRelayOpen {
                ref conn,
                ref target_host,
                target_port,
                ref ticket,
                ..
            } => {
                let mut limit = 0;
                if let Some(entry) = self.ox_conns.get(&conn.conn_id)
                    && conn.connection_scope() == oxssh_transport::oxssh_quic::ConnectionScope::FullAccount
                    && entry.effective.permit_bulk_relay
                {
                    let policy = ForwardingPolicy::new(&entry.effective, &conn.permissions);
                    let allowed = if ticket.first().copied().unwrap_or_default() > 0 {
                        policy.check_local_tcp(target_host, target_port)
                    } else {
                        policy.check_local_udp(target_host, target_port)
                    };
                    if allowed.is_ok() {
                        limit = u64::from(entry.effective.relay_custody_ram_mb) << 20;
                    }
                }
                tokio::spawn(oxssh_transport::serve_trusted_relay(event, limit));
            }
            OxServerEvent::SessionOpen {
                conn,
                name,
                persist,
                mut send,
                recv,
            } => {
                if conn.is_forward_grant_only() {
                    tokio::spawn(async move {
                        let _ = write_message(
                            &mut send,
                            &OxMessage::ErrorNotice {
                                code: 403,
                                message: "forward-grant connection cannot open sessions".into(),
                            },
                        )
                        .await;
                        let _ = send.finish();
                    });
                    return;
                }
                self.quic_session_open(conn, name, persist, send, recv)
                    .await
            }
            OxServerEvent::SessionResume {
                conn,
                session_id,
                resume_secret,
                last_acked_offset,
                mut send,
                recv,
            } => {
                if conn.is_forward_grant_only() {
                    tokio::spawn(async move {
                        let _ = write_message(
                            &mut send,
                            &OxMessage::ErrorNotice {
                                code: 403,
                                message: "forward-grant connection cannot resume sessions".into(),
                            },
                        )
                        .await;
                        let _ = send.finish();
                    });
                    return;
                }
                self.quic_session_resume(
                    conn,
                    session_id,
                    resume_secret,
                    last_acked_offset,
                    send,
                    recv,
                )
                .await
            }
            OxServerEvent::SessionList { conn, reply } => {
                if conn.is_forward_grant_only() {
                    let _ = reply.send(Vec::new());
                    return;
                }
                self.quic_session_list(conn, reply);
            }
            OxServerEvent::SessionEnd { conn, session_id } => {
                if conn.is_forward_grant_only() {
                    return;
                }
                self.quic_session_end(conn, session_id);
            }
            OxServerEvent::DirectTcpOpen {
                conn,
                target_host,
                target_port,
                recv,
                responder,
                ..
            }
            | OxServerEvent::StdioForwardOpen {
                conn,
                target_host,
                target_port,
                recv,
                responder,
            } => self.quic_direct_tcp_open(conn, target_host, target_port, recv, responder),
            OxServerEvent::ReverseTcpListen {
                conn,
                bind_host,
                bind_port,
                reply,
            } => {
                self.quic_reverse_tcp_listen(conn, bind_host, bind_port, reply)
                    .await
            }
            OxServerEvent::ReverseTcpCancel {
                conn,
                bind_host,
                bind_port,
                reply,
            } => self.quic_reverse_tcp_cancel(conn, bind_host, bind_port, reply),
            OxServerEvent::DirectUdpOpen {
                conn,
                target_host,
                target_port,
                responder,
                ..
            }
            | OxServerEvent::ProxyJumpUdpOpen {
                conn,
                target_host,
                target_port,
                responder,
                ..
            } => self.quic_direct_udp_open(conn, target_host, target_port, responder),
            OxServerEvent::ReverseUdpListen {
                conn,
                channel_id,
                bind_host,
                bind_port,
                responder,
            } => {
                self.quic_reverse_udp_listen(conn, channel_id, bind_host, bind_port, responder)
                    .await
            }
            OxServerEvent::ReverseUdpCancel {
                conn,
                channel_id,
                reply,
            } => self.quic_reverse_udp_cancel(conn, channel_id, reply),
            OxServerEvent::StreamLocalOpen {
                conn,
                socket_path,
                recv,
                responder,
            } => self.quic_streamlocal_open(conn, socket_path, recv, responder),
            OxServerEvent::StreamLocalListen {
                conn,
                socket_path,
                bind_mask,
                unlink,
                reply,
            } => self.quic_streamlocal_listen(conn, socket_path, bind_mask, unlink, reply),
            OxServerEvent::StreamLocalCancel {
                conn,
                socket_path,
                reply,
            } => self.quic_streamlocal_cancel(conn, socket_path, reply),
            OxServerEvent::AgentForwardRequest { conn, reply } => {
                self.quic_agent_forward_request(conn, reply)
            }
            OxServerEvent::X11ForwardRequest {
                conn,
                single_connection,
                auth_protocol,
                auth_cookie,
                screen_number,
                reply,
            } => {
                self.quic_x11_forward_request(
                    conn,
                    single_connection,
                    auth_protocol,
                    auth_cookie,
                    screen_number,
                    reply,
                )
                .await
            }
            OxServerEvent::TunnelOpen {
                conn,
                mode,
                unit,
                recv,
                responder,
            } => self.quic_tunnel_open(conn, mode, unit, recv, responder),
            OxServerEvent::Disconnected { conn_id, .. } => {
                self.quic_disconnected(conn_id).await;
            }
        }
    }
}

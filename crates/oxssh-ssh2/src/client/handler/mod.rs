use super::*;

mod host_key;
impl client::Handler for OxClientHandler {
    type Error = russh::Error;

    async fn auth_banner(
        &mut self,
        banner: &str,
        _session: &mut client::Session,
    ) -> std::result::Result<(), Self::Error> {
        self.banner_tx.send_replace(Some(banner.to_owned()));
        Ok(())
    }

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> std::result::Result<bool, Self::Error> {
        self.verify_host_key(server_public_key).await
    }
    async fn kex_done(
        &mut self,
        _shared_secret: Option<&[u8]>,
        names: &russh::Names,
        session: &mut client::Session,
    ) -> std::result::Result<(), Self::Error> {
        if self.require_post_quantum && !is_post_quantum_kex(&names.kex) {
            self.record_host_key_error(OxError::Crypto(format!(
                "server negotiated non-post-quantum KEX '{}', violating require_post_quantum",
                names.kex.as_ref()
            )));
            return Err(russh::Error::Kex);
        }
        let remote_raw = String::from_utf8_lossy(session.remote_sshid())
            .trim()
            .to_owned();
        let remote_sshid = (!remote_raw.is_empty()).then_some(remote_raw);
        let negotiated = NegotiatedAlgorithms::from_russh_names(names);
        debug!(
            target: "oxssh_diag::d2",
            "SSHv2 KEX done: remote={} kex={} hostkey={} cipher={}/{} mac={}/{} strict_kex={} pq={}",
            remote_sshid.as_deref().unwrap_or("unknown"),
            negotiated.kex,
            negotiated.host_key_algorithm,
            negotiated.client_to_server_cipher,
            negotiated.server_to_client_cipher,
            negotiated.client_to_server_mac,
            negotiated.server_to_client_mac,
            if negotiated.strict_kex { "yes" } else { "no" },
            if negotiated.is_post_quantum { "yes" } else { "no" },
        );
        let info = HandshakeInfo {
            negotiated,
            server_host_key: self.verified_host_key.clone(),
            remote_sshid,
            host_key_status: self.host_key_status.clone(),
        };
        self.handshake_tx.send_replace(Some(info));
        Ok(())
    }

    async fn server_channel_open_forwarded_tcpip(
        &mut self,
        channel: Channel<client::Msg>,
        connected_address: &str,
        connected_port: u32,
        originator_address: &str,
        originator_port: u32,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> std::result::Result<(), Self::Error> {
        let Ok(cport) = u16::try_from(connected_port) else {
            reply
                .reject(ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        };
        let oport = u16::try_from(originator_port).unwrap_or(0);
        let ev = InboundChannelEvent::ForwardedTcpip {
            connected_address: connected_address.to_owned(),
            connected_port: cport,
            originator_address: originator_address.to_owned(),
            originator_port: oport,
            channel,
            reply,
        };
        if self.inbound_tx.send(ev).await.is_err() {
            debug!("inbound router closed while handling forwarded-tcpip");
        }
        Ok(())
    }

    async fn server_channel_open_forwarded_streamlocal(
        &mut self,
        channel: Channel<client::Msg>,
        socket_path: &str,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> std::result::Result<(), Self::Error> {
        let ev = InboundChannelEvent::ForwardedStreamLocal {
            socket_path: socket_path.to_owned(),
            channel,
            reply,
        };
        if self.inbound_tx.send(ev).await.is_err() {
            debug!("inbound router closed while handling forwarded-streamlocal");
        }
        Ok(())
    }

    async fn server_channel_open_agent_forward(
        &mut self,
        channel: Channel<client::Msg>,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> std::result::Result<(), Self::Error> {
        if !self.allow_agent_forward {
            reply
                .reject(ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        }
        let ev = InboundChannelEvent::AgentForward { channel, reply };
        if self.inbound_tx.send(ev).await.is_err() {
            debug!("inbound router closed while handling auth-agent@openssh.com");
        }
        Ok(())
    }

    async fn server_channel_open_x11(
        &mut self,
        channel: Channel<client::Msg>,
        originator_address: &str,
        originator_port: u32,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> std::result::Result<(), Self::Error> {
        if !self.allow_x11_forward {
            reply
                .reject(ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        }
        let oport = u16::try_from(originator_port).unwrap_or(0);
        let ev = InboundChannelEvent::X11 {
            originator_address: originator_address.to_owned(),
            originator_port: oport,
            channel,
            reply,
        };
        if self.inbound_tx.send(ev).await.is_err() {
            debug!("inbound router closed while handling x11");
        }
        Ok(())
    }

    async fn disconnected(
        &mut self,
        reason: client::DisconnectReason<Self::Error>,
    ) -> std::result::Result<(), Self::Error> {
        match reason {
            client::DisconnectReason::ReceivedDisconnect(info) => {
                self.disconnect_tx
                    .send_replace(Some(format!("{:?}: {}", info.reason_code, info.message)));
                Ok(())
            }
            client::DisconnectReason::Error(e) => {
                self.disconnect_tx.send_replace(Some(e.to_string()));
                Err(e)
            }
        }
    }
}

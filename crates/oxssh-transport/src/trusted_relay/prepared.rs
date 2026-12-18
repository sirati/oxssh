use super::*;

impl Prepared {
    pub(crate) async fn connect(self) -> Result<Connection> {
        let ab: [u8; 32] = rand::random();
        let b = &self.route.bastion;
        let mut ticket = vec![self.route.links, u8::from(self.pq)];
        ticket.extend(self.pin);
        ticket.extend(self.secret);
        ticket.extend(ab);
        let (_tx, _rx, _grant) = b
            .open_trusted_relay(
                rand::random(),
                &self.route.host,
                self.route.port,
                ticket,
                16 * 1024 * 1024,
            )
            .await?;
        let ep = b
            .endpoint
            .clone()
            .ok_or_else(|| OxError::Unsupported("no relay endpoint".into()))?;
        tokio::time::timeout(
            DIAL,
            dial(
                &ep,
                b.connection().remote_address(),
                b.peer_leaf_cert_sha256()?,
                self.pq,
                ab,
                b.is_tcp_qmux(),
                None,
                b.adaptive_socket(),
            ),
        )
        .await
        .map_err(|_| OxError::Timeout("trusted upstream".into()))?
    }
}

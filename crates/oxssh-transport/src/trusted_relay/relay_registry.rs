use super::*;

impl RelayRegistry {
    pub fn spawn() -> Self {
        let (tx, mut rx) = mpsc::channel(64);
        tokio::spawn(async move {
            let mut pending = HashMap::<[u8; 32], Pending>::new();
            while let Some(req) = rx.recv().await {
                let now = Instant::now();
                pending.retain(|_, p| p.expires > now && !p.sender.is_closed());
                match req {
                    Request::Register(secret, reply) => {
                        let id = *blake3::hash(&secret).as_bytes();
                        if pending.len() >= 1024 || pending.contains_key(&id) {
                            let _ = reply.send(None);
                            continue;
                        }
                        let (sender, receiver) = watch::channel(None);
                        pending.insert(
                            id,
                            Pending {
                                secret,
                                sender,
                                expires: now + TTL,
                            },
                        );
                        let _ = reply.send(Some(receiver));
                    }
                    Request::Attach(id, mac, exporter, conn, reply) => {
                        let valid = pending.get(&id).is_some_and(|p| {
                            hmac::verify(
                                &hmac::Key::new(hmac::HMAC_SHA256, p.secret.as_slice()),
                                &[LEG, &exporter].concat(),
                                &mac,
                            )
                            .is_ok()
                        });
                        let sent = valid
                            && pending
                                .remove(&id)
                                .is_some_and(|p| p.sender.send(Some(conn)).is_ok());
                        let _ = reply.send(sent);
                    }
                }
            }
        });
        Self(tx)
    }
    pub(super) async fn register(&self, secret: [u8; 32]) -> Result<LegReceiver> {
        let (tx, rx) = oneshot::channel();
        let _ = self.0.send(Request::Register(secret, tx)).await;
        rx.await
            .ok()
            .flatten()
            .ok_or_else(|| OxError::PermissionDenied("relay grant unavailable".into()))
    }
    pub async fn attach(&self, ticket: &[u8], conn: &Connection) -> bool {
        if ticket.len() != 64 {
            return false;
        }
        let Ok(exporter) = export_oxssh_auth_secret(conn) else {
            return false;
        };
        let (tx, rx) = oneshot::channel();
        let _ = self
            .0
            .send(Request::Attach(
                ticket[..32].try_into().unwrap(),
                ticket[32..].try_into().unwrap(),
                exporter,
                conn.clone(),
                tx,
            ))
            .await;
        rx.await.unwrap_or(false)
    }
}

use super::*;

impl ServerChallengePoolHandle {
    /// SSH host identity used for proof verification and vault encryption.
    pub fn host_key_fingerprint(&self) -> &str {
        &self.host_key_fingerprint
    }

    /// Issue `count` fresh single-use forward-secret 0-RTT challenges bound to
    /// `(username, client_ssh_pubkey_openssh, client_device_binding)`.
    pub async fn issue_challenges(
        &self,
        username: impl Into<String>,
        client_ssh_pubkey_openssh: impl Into<String>,
        client_device_binding: [u8; 32],
        count: usize,
    ) -> Result<Vec<IssuedChallenge>> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(ServerPoolCmd::Issue {
                username: username.into(),
                client_ssh_pubkey_openssh: client_ssh_pubkey_openssh.into(),
                client_device_binding,
                count,
                reply,
            })
            .await
            .map_err(|_| OxError::ActorClosed("server challenge pool actor closed".into()))?;
        rx.await
            .map_err(|_| OxError::ActorClosed("server challenge pool dropped reply".into()))?
    }

    /// Issue `count` fresh in-memory-only single-use forward-secret 0-RTT reconnect challenges
    /// strictly scoped to `(username, session_id, resume_secret_digest, client_device_binding)`.
    ///
    /// Session-scoped challenges NEVER touch disk (`zero_rtt_challenges.bin`) and MUST ONLY
    /// authorize resuming `(username, session_id)`.
    pub async fn issue_session_challenges(
        &self,
        username: impl Into<String>,
        session_id: SessionId,
        resume_secret_digest: [u8; 32],
        client_device_binding: [u8; 32],
        count: usize,
    ) -> Result<Vec<IssuedChallenge>> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(ServerPoolCmd::IssueSession {
                username: username.into(),
                session_id,
                resume_secret_digest: Zeroizing::new(resume_secret_digest),
                client_device_binding,
                count,
                reply,
            })
            .await
            .map_err(|_| OxError::ActorClosed("server challenge pool actor closed".into()))?;
        rx.await
            .map_err(|_| OxError::ActorClosed("server challenge pool dropped reply".into()))?
    }

    /// Decrypt, authenticate, verify the mandatory live SSH signature or session proof & device
    /// proof, and apply the single-use + sibling-window state machine to an incoming 0-RTT envelope.
    pub async fn verify_envelope(&self, envelope_bytes: Vec<u8>) -> Result<ChallengeVerifyOutcome> {
        self.verify_envelope_bound(envelope_bytes, None).await
    }

    /// Variant of [`Self::verify_envelope`] enforcing TLS-exporter channel binding
    /// (`tls_auth_secret`) on all `ChallengeScope::GeneralLogin` envelopes when `Some`.
    ///
    /// When `tls_auth_secret` is `Some(secret)`, `GeneralLogin` proofs are strictly verified
    /// against the TLS-bound v3 transcript (`ZERO_RTT_PROOF_TLS_BOUND_DOMAIN`) and never fall
    /// back to unbound v2 signatures. `SessionReconnect` challenges remain unchanged.
    pub async fn verify_envelope_bound(
        &self,
        envelope_bytes: Vec<u8>,
        tls_auth_secret: Option<[u8; 32]>,
    ) -> Result<ChallengeVerifyOutcome> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(ServerPoolCmd::Verify {
                envelope_bytes,
                tls_auth_secret,
                reply,
            })
            .await
            .map_err(|_| OxError::ActorClosed("server challenge pool actor closed".into()))?;
        rx.await
            .map_err(|_| OxError::ActorClosed("server challenge pool dropped reply".into()))?
    }

    /// Immediately zeroize and burn all stored challenges for `username`.
    pub async fn revoke_user(&self, username: impl Into<String>) -> Result<usize> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(ServerPoolCmd::RevokeUser {
                username: username.into(),
                reply,
            })
            .await
            .map_err(|_| OxError::ActorClosed("server challenge pool actor closed".into()))?;
        rx.await
            .map_err(|_| OxError::ActorClosed("server challenge pool dropped reply".into()))?
    }

    /// Immediately zeroize and burn all in-memory session-scoped challenges bound to `session_id`.
    pub async fn revoke_session(&self, session_id: SessionId) -> Result<usize> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(ServerPoolCmd::RevokeSession { session_id, reply })
            .await
            .map_err(|_| OxError::ActorClosed("server challenge pool actor closed".into()))?;
        rx.await
            .map_err(|_| OxError::ActorClosed("server challenge pool dropped reply".into()))
    }

    /// Retrieve current pool counts and lifetime issued/burned counters.
    pub async fn stats(&self) -> Result<ChallengePoolStats> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(ServerPoolCmd::Stats { reply })
            .await
            .map_err(|_| OxError::ActorClosed("server challenge pool actor closed".into()))?;
        rx.await
            .map_err(|_| OxError::ActorClosed("server challenge pool dropped reply".into()))
    }

    /// Gracefully flush and stop the pool actor.
    pub async fn shutdown(&self) -> Result<()> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(ServerPoolCmd::Shutdown { reply })
            .await
            .map_err(|_| OxError::ActorClosed("server challenge pool actor closed".into()))?;
        rx.await
            .map_err(|_| OxError::ActorClosed("server challenge pool dropped reply".into()))?
    }
}

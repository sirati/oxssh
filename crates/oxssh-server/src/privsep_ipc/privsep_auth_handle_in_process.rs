use super::*;

impl PrivsepAuthHandle {
    /// Spawn an in-process single-owner privilege authority actor (zero locks).
    pub fn in_process(cfg: InProcessPrivsepConfig) -> Self {
        let authority = Some(Arc::new(cfg.clone()));
        let (tx, mut rx) = mpsc::channel::<PrivsepActorCmd>(256);
        tokio::spawn(async move {
            while let Some(cmd) = rx.recv().await {
                let cfg_clone = cfg.clone();
                match cmd {
                    PrivsepActorCmd::Request { req, reply } => {
                        tokio::spawn(async move {
                            let res = execute_privileged_request(&cfg_clone, *req).await;
                            let _ = reply.send(res);
                        });
                    }
                    PrivsepActorCmd::ResolveVerifierDirect {
                        username,
                        peer_ip,
                        reply,
                    } => {
                        tokio::spawn(async move {
                            let server_cfg = cfg_clone.config_rx.borrow().clone();
                            let res = resolve_authorized_keys_verifier(
                                &server_cfg,
                                &cfg_clone.overrides,
                                &username,
                                peer_ip,
                                cfg_clone.single_user,
                                cfg_clone.strict_modes,
                            )
                            .await;
                            let _ = reply.send(res);
                        });
                    }
                }
            }
        });
        Self { tx, authority }
    }

    /// Spawn a multiplexed IPC client actor over separate `reader` and `writer` halves
    /// (e.g. stdin/stdout pipes or `UnixStream::into_split()`). Zero locks!
    pub fn over_ipc<R, W>(mut reader: R, mut writer: W) -> Self
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        let (cmd_tx, mut cmd_rx) = mpsc::channel::<PrivsepActorCmd>(256);
        let (wire_out_tx, mut wire_out_rx) = mpsc::channel::<PrivsepFrame<PrivsepRequest>>(256);
        let (wire_in_tx, mut wire_in_rx) = mpsc::channel::<PrivsepFrame<PrivsepResponse>>(256);

        // Writer task (single owner of `writer`).
        tokio::spawn(async move {
            while let Some(frame) = wire_out_rx.recv().await {
                if write_framed(&mut writer, &frame).await.is_err() {
                    break;
                }
            }
        });

        // Reader task (single owner of `reader`).
        tokio::spawn(async move {
            while let Ok(Some(frame)) =
                read_framed::<_, PrivsepFrame<PrivsepResponse>>(&mut reader).await
            {
                if wire_in_tx.send(frame).await.is_err() {
                    break;
                }
            }
        });

        // Single-owner request/response correlation actor (owns `pending: HashMap`, zero locks).
        tokio::spawn(async move {
            let mut next_id: u64 = 1;
            let mut pending: HashMap<u64, PendingIpcWaiter> = HashMap::new();

            loop {
                tokio::select! {
                    biased;
                    maybe_resp = wire_in_rx.recv() => {
                        let Some(frame) = maybe_resp else {
                            break;
                        };
                        if let Some(waiter) = pending.remove(&frame.request_id) {
                            let res = match frame.payload {
                                PrivsepResponse::Error { kind, message } => {
                                    Err(privsep_err_to_ox(kind, message))
                                }
                                ok => Ok(ok),
                            };
                            if let Some(grant) = waiter.complete(res) {
                                // A cancelled login has no connection guard to release its grant.
                                // ID zero is reserved for cleanup and has no pending waiter.
                                if wire_out_tx.send(PrivsepFrame {
                                    request_id: 0,
                                    payload: PrivsepRequest::ReleaseExecGrant(grant),
                                }).await.is_err() { break; }
                            }
                        }
                    }
                    maybe_cmd = cmd_rx.recv(), if pending.len() < 256 => {
                        let Some(cmd) = maybe_cmd else {
                            break;
                        };
                        let id = next_id;
                        next_id = next_id.wrapping_add(1).max(1);
                        let (req, waiter) = match cmd {
                            PrivsepActorCmd::Request { req, reply } => {
                                (*req, PendingIpcWaiter::Raw(reply))
                            }
                            PrivsepActorCmd::ResolveVerifierDirect { username, peer_ip, reply } => (
                                PrivsepRequest::ResolveAuthorizedKeys { username, peer_ip },
                                PendingIpcWaiter::Verifier(reply),
                            ),
                        };
                        pending.insert(id, waiter);
                        if wire_out_tx
                            .send(PrivsepFrame {
                                request_id: id,
                                payload: req,
                            })
                            .await
                            .is_err()
                        {
                            if let Some(w) = pending.remove(&id) {
                                let _ = w.complete(Err(OxError::ActorClosed(
                                    "privsep IPC writer closed".into(),
                                )));
                            }
                            break;
                        }
                    }
                }
            }

            for (_, waiter) in pending {
                let _ = waiter.complete(Err(OxError::ActorClosed(
                    "privsep IPC channel closed".into(),
                )));
            }
        });

        Self {
            tx: cmd_tx,
            authority: None,
        }
    }

    pub(super) async fn send_request(&self, req: PrivsepRequest) -> Result<PrivsepResponse> {
        ask(&self.tx, |reply| PrivsepActorCmd::Request {
            req: Box::new(req),
            reply,
        })
        .await?
    }

    /// Fetch the host public key, SHA-256 fingerprint, and static X25519 public bytes.
    pub async fn host_public_info(&self) -> Result<HostPublicInfo> {
        match self.send_request(PrivsepRequest::GetHostPublicInfo).await? {
            PrivsepResponse::HostPublicInfo(info) => Ok(info),
            other => Err(OxError::Protocol(format!(
                "unexpected privsep response to GetHostPublicInfo: {other:?}"
            ))),
        }
    }

    /// Ask the privileged parent to sign `bytes` under `domain` using the SSH host private key.
    pub async fn sign_host_transcript(
        &self,
        domain: impl Into<String>,
        bytes: Vec<u8>,
    ) -> Result<SignedHostTranscript> {
        match self
            .send_request(PrivsepRequest::SignHostTranscript {
                domain: domain.into(),
                bytes,
            })
            .await?
        {
            PrivsepResponse::SignedHostTranscript(signed) => Ok(signed),
            other => Err(OxError::Protocol(format!(
                "unexpected privsep response to SignHostTranscript: {other:?}"
            ))),
        }
    }

    /// Ask the privileged parent to unseal a 0-RTT envelope using its derived static X25519 secret.
    pub async fn unseal_zero_rtt(&self, envelope: ZeroRttEnvelope) -> Result<EarlyLogin> {
        match self
            .send_request(PrivsepRequest::UnsealZeroRtt { envelope })
            .await?
        {
            PrivsepResponse::UnsealedZeroRtt(pt) => Ok(pt),
            other => Err(OxError::Protocol(format!(
                "unexpected privsep response to UnsealZeroRtt: {other:?}"
            ))),
        }
    }

    /// Ask the privileged parent to verify authentication (enforcing `StrictModes`,
    /// `AllowUsers`/`DenyUsers`/`AllowGroups`/`DenyGroups`, `PermitRootLogin`,
    /// `authorized_keys` + certs + KRL, `AuthorizedKeysCommand`, password, kbd-interactive).
    pub async fn verify_auth(
        &self,
        username: impl Into<String>,
        peer_addr: SocketAddr,
        method: PrivsepAuthMethod,
    ) -> Result<VerifyAuthOutcome> {
        match self
            .send_request(PrivsepRequest::VerifyAuth {
                username: username.into(),
                peer_addr,
                method,
            })
            .await?
        {
            PrivsepResponse::AuthVerified(out) => Ok(out),
            other => Err(OxError::Protocol(format!(
                "unexpected privsep response to VerifyAuth: {other:?}"
            ))),
        }
    }

    /// Resolve an [`AuthorizedKeysVerifier`] and [`EffectiveServerConfig`] for `(username, peer_ip)`.
    pub async fn resolve_authorized_keys(
        &self,
        username: impl Into<String>,
        peer_ip: IpAddr,
    ) -> Result<(Arc<AuthorizedKeysVerifier>, EffectiveServerConfig)> {
        ask(&self.tx, |reply| PrivsepActorCmd::ResolveVerifierDirect {
            username: username.into(),
            peer_ip,
            reply,
        })
        .await?
    }

    /// Resolve effective server config and OS user account metadata for `(username, peer_ip)`.
    pub async fn get_effective_policy(
        &self,
        username: impl Into<String>,
        peer_ip: IpAddr,
    ) -> Result<EffectivePolicyBundle> {
        match self
            .send_request(PrivsepRequest::GetEffectivePolicy {
                username: username.into(),
                peer_ip,
            })
            .await?
        {
            PrivsepResponse::EffectivePolicy(bundle) => Ok(*bundle),
            other => Err(OxError::Protocol(format!(
                "unexpected privsep response to GetEffectivePolicy: {other:?}"
            ))),
        }
    }

    /// Ask the privileged parent to spawn a user session (dropping to user UID/GID and launching
    /// `--session-holder` in subprocess mode or `SessionHolder` in-process).
    pub async fn spawn_session(&self, req: SpawnSessionRequest) -> Result<SpawnedSessionInfo> {
        match self.send_request(PrivsepRequest::SpawnSession(req)).await? {
            PrivsepResponse::SessionSpawned(info) => Ok(info),
            other => Err(OxError::Protocol(format!(
                "unexpected privsep response to SpawnSession: {other:?}"
            ))),
        }
    }
    pub(crate) async fn reserve_exec(
        &self,
        token: &ResumeSecret,
    ) -> Result<(SessionId, ResumeSecret)> {
        match self
            .send_request(PrivsepRequest::ReserveExec(token.clone()))
            .await?
        {
            PrivsepResponse::ExecReserved(id, secret) => Ok((id, secret)),
            _ => Err(OxError::Protocol("invalid parent exec reservation".into())),
        }
    }
}

impl PrivsepAuthHandle {
    pub(crate) async fn release_exec_grant(&self, token: ResumeSecret) {
        let _ = self
            .send_request(PrivsepRequest::ReleaseExecGrant(token))
            .await;
    }
}

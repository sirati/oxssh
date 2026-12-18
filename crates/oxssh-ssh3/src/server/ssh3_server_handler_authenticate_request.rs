use super::*;

impl Ssh3ServerHandler {
    pub(super) fn authenticate_request(
        &self,
        req: &ExtendedConnectRequest,
        conversation_id: &[u8; SSH3_CONVERSATION_ID_LEN],
        peer_addr: SocketAddr,
    ) -> Result<(String, Ssh3AuthMethod, Option<AuthorizedPermissions>)> {
        let auth_val = req
            .headers
            .get("authorization")
            .ok_or_else(|| OxError::AuthFailed("missing Authorization header".into()))?
            .to_str()
            .map_err(|_| OxError::AuthFailed("non-ASCII Authorization header".into()))?;

        let parsed = Ssh3AuthHeader::parse(auth_val)?;
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        match parsed {
            Ssh3AuthHeader::Bearer(token) => {
                // First attempt conversation-bound SSH3 public-key JWT auth.
                let mut jwt_err: Option<OxError> = None;
                let user_hint = peek_ssh3_jwt_claims(&token)
                    .ok()
                    .map(|c| c.effective_username().to_owned());

                let verifier = match &self.config.authorized_keys_for_user {
                    Some(lookup) => user_hint
                        .as_deref()
                        .filter(|user| !user.is_empty())
                        .and_then(|user| lookup(user, peer_addr.ip())),
                    None => self.config.authorized_keys.clone(),
                };

                if let Some(ref ak_verifier) = verifier {
                    match verify_ssh3_jwt_against_authorized_keys(
                        &token,
                        conversation_id,
                        peer_addr.ip(),
                        ak_verifier,
                        now_unix,
                        self.config.jwt_clock_skew_secs,
                        self.config.jwt_max_lifetime_secs,
                    ) {
                        Ok(verified) => {
                            return Ok((
                                verified.username,
                                Ssh3AuthMethod::PublicKeyJwt {
                                    public_key: verified.public_key,
                                },
                                Some(verified.permissions),
                            ));
                        }
                        Err(e) => jwt_err = Some(e),
                    }
                } else if self.config.authorized_keys_for_user.is_some() {
                    // User lookup returned None (unknown/disallowed user): run dummy Ed25519
                    // signature verification so compute work matches a real check.
                    run_dummy_ed25519_jws_verify(&token);
                }

                // Fallback to external OIDC Bearer token verifier if configured.
                if let Some(ref oidc) = self.config.oidc_verifier {
                    let username = oidc(&token, conversation_id)?;
                    return Ok((username, Ssh3AuthMethod::OidcBearer, None));
                }

                Err(jwt_err.unwrap_or_else(|| {
                    OxError::AuthFailed("Bearer token authentication rejected".into())
                }))
            }
            Ssh3AuthHeader::Basic { username, password } => {
                let Some(ref verifier) = self.config.password_verifier else {
                    return Err(OxError::AuthFailed(
                        "HTTP Basic password authentication is disabled".into(),
                    ));
                };
                if verifier(&username, &password, peer_addr.ip()) {
                    Ok((username, Ssh3AuthMethod::BasicPassword, None))
                } else {
                    Err(OxError::AuthFailed("invalid Basic credentials".into()))
                }
            }
        }
    }
}

pub(super) async fn read_first_non_grease_varint(
    recv: &mut quinn::RecvStream,
) -> Result<Option<u64>> {
    loop {
        let Some(v) = tokio::time::timeout(HEADER_READ_TIMEOUT, read_varint_async(recv))
            .await
            .map_err(|_| OxError::Timeout("timed out reading stream frame header".into()))??
        else {
            return Ok(None);
        };
        if is_grease_id(v) {
            tokio::time::timeout(HEADER_READ_TIMEOUT, skip_h3_frame_payload(recv, 64 * 1024))
                .await
                .map_err(|_| OxError::Timeout("timed out skipping GREASE frame".into()))??;
            continue;
        }
        return Ok(Some(v));
    }
}

pub(super) async fn send_simple_status(
    send: &mut quinn::SendStream,
    status: StatusCode,
    extra_header: Option<(&'static str, &'static str)>,
) -> Result<()> {
    let mut resp = ExtendedConnectResponse::new(status);
    if let Some((k, v)) = extra_header {
        resp.headers
            .insert(HeaderName::from_static(k), HeaderValue::from_static(v));
    }
    write_h3_headers_frame(send, &resp.to_header_fields()).await?;
    let _ = send.finish();
    Ok(())
}

pub(super) fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    ct_eq_sha256(a, b)
}

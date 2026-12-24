use super::*;

pub(in super::super) async fn dispatch(
    auth: &PrivsepAuthHandle,
    grants: &mpsc::Sender<Action>,
    req: PrivsepRequest,
) -> Result<PrivsepResponse> {
    let cfg = auth.authority.as_deref().ok_or_else(denied)?;
    match req {
        PrivsepRequest::VerifyAuth {
            username,
            peer_addr,
            method,
        } => {
            let generation = Arc::downgrade(&cfg.config_rx.borrow());
            let presented_key = match &method {
                PrivsepAuthMethod::PublicKey {
                    public_key_openssh,
                    certificate_openssh,
                    ..
                } => Some(
                    certificate_openssh
                        .as_ref()
                        .unwrap_or(public_key_openssh)
                        .clone(),
                ),
                PrivsepAuthMethod::ZeroRttFresh {
                    public_key_openssh, ..
                } => Some(public_key_openssh.clone()),
                _ => None,
            };
            let proof = Proof::from_method(&method);
            let factor = match &method {
                PrivsepAuthMethod::Password { .. } => "password",
                PrivsepAuthMethod::KeyboardInteractive { .. }
                | PrivsepAuthMethod::InteractiveExchange { .. } => "keyboard-interactive",
                _ => "publickey",
            };
            let signature = signature_name(&method);
            let account = crate::auth::resolve_user_account(
                &username,
                cfg.single_user,
                cfg.overrides.allow_virtual_users,
            );
            let probe = matches!(method, PrivsepAuthMethod::PublicKeyProbe { .. });
            let mut out = match method {
                PrivsepAuthMethod::InteractiveExchange { id, responses } => {
                    keyboard::respond(auth, grants, &username, peer_addr, id, responses).await?
                }
                // A custom callback must never bypass the configured PAM provider.
                PrivsepAuthMethod::KeyboardInteractive { .. } if cfg.config_rx.borrow().use_pam => {
                    return Err(denied());
                }
                _ => auth.verify_auth(&username, peer_addr, method).await?,
            };
            if !probe && out.accepted && !out.probe_ok && out.challenge.is_none() {
                let permissions = out.permissions.clone().ok_or_else(denied)?.into();
                let eff = out.effective.as_deref().ok_or_else(denied)?;
                if !eff.login_allowed
                    || !eff.allows_single_auth_method(factor)
                    || (factor == "publickey"
                        && !signature.is_some_and(|s| eff.key_policy.permits_user_signature(&s)))
                    || (eff.use_pam
                        && !crate::backend::login_policy::permitted_account(
                            username.clone(),
                            peer_addr.ip(),
                        )
                        .await)
                {
                    return Err(denied());
                }
                crate::backend::privsep_exec_policy(&username, eff, &permissions)?;
                let policy = auth.get_effective_policy(&username, peer_addr.ip()).await?;
                if &policy.effective != eff || policy.account != account? {
                    return Err(denied());
                }
                let login = Box::new(Login {
                    generation,
                    account: policy.account,
                    presented_key,
                    proof,
                    user: username,
                    peer: peer_addr,
                    permissions,
                });
                login.check_binding(cfg, &login.account)?;
                out.exec_grant = Some(ask(grants, |reply| Action::Issue(login, reply)).await??);
            }
            Ok(PrivsepResponse::AuthVerified(out))
        }
        PrivsepRequest::ReserveExec(token) => {
            let (id, secret) = ask(grants, |reply| Action::Reserve(token, reply)).await??;
            Ok(PrivsepResponse::ExecReserved(id, secret))
        }
        PrivsepRequest::SpawnSession(mut s) => {
            let token = s.exec_grant.take().ok_or_else(denied)?;
            let id = s.session_id.ok_or_else(denied)?;
            let secret = s.resume_secret.clone().ok_or_else(denied)?;
            let login = ask(grants, |reply| Action::Claim(token, id, secret, reply)).await??;
            if s.username != login.user
                || s.pty.is_some()
                || !s.env.is_empty()
                || s.cwd.is_some()
                || s.survival_bind_ip.is_some()
                || s.nested_sock_path.is_some()
                || s.nested_sock_dir.is_some()
            {
                return Err(denied());
            }
            let SpawnCommandSpec::Command(requested) = s.command else {
                return Err(denied());
            };
            let policy = auth
                .get_effective_policy(&login.user, login.peer.ip())
                .await?;
            login.check_binding(cfg, &policy.account)?;
            let eff = &policy.effective;
            if let Some(key) = &login.presented_key {
                let (verifier, current) = auth
                    .resolve_authorized_keys(&login.user, login.peer.ip())
                    .await?;
                let presented = parse_openssh_pubkey(key)?;
                if !current.pubkey_authentication
                    || current != *eff
                    || verifier.authorize(&login.user, &presented, login.peer.ip())?
                        != login.permissions
                {
                    return Err(denied());
                }
            }
            if !eff.login_allowed || policy.account.username != login.user {
                return Err(denied());
            }
            let forced = crate::backend::privsep_exec_policy(&login.user, eff, &login.permissions)?;
            // This child only implements non-PTY exec. Rebuild the environment
            // from parent-owned policy and avoid accepting arbitrary child input.
            s.env = crate::backend::build_session_env(
                eff,
                &login.permissions,
                &policy.account,
                None,
                login.peer,
                None,
                None,
                None,
                &[],
                forced.as_ref().map(|_| requested.as_str()),
                None,
            );
            s.command = SpawnCommandSpec::Command(forced.unwrap_or(requested));
            s.require_ipc = true;
            s.require_post_quantum = eff.require_post_quantum;
            s.idle_timeout_secs = eff.session_timeout_secs;
            s.ring_capacity = DEFAULT_SESSION_RING_BYTES;
            spawn_session_in_parent(cfg, s, Some(&login))
                .await
                .map(PrivsepResponse::SessionSpawned)
        }
        PrivsepRequest::ReleaseExecGrant(secret) => {
            grants
                .send(Action::Release(secret))
                .await
                .map_err(|_| denied())?;
            Ok(PrivsepResponse::ExecGrantReleased)
        }
        PrivsepRequest::SignHostTranscript {
            ref domain,
            ref bytes,
        } if domain != TLS_CERT_BINDING_DOMAIN || bytes.len() != 32 => Err(denied()),
        other => auth.send_request(other).await,
    }
}

// The public key alone does not distinguish RSA-SHA2 signature variants.
// The parent has already verified the full signature before using this name.
pub(super) fn signature_name(method: &PrivsepAuthMethod) -> Option<String> {
    use ssh_key::{
        SshSig,
        encoding::{Decode, Decoder},
    };
    let (blob, key_text) = match method {
        PrivsepAuthMethod::PublicKey {
            public_key_openssh,
            certificate_openssh,
            signature_blob,
            ..
        } => (
            signature_blob,
            certificate_openssh
                .as_deref()
                .unwrap_or(public_key_openssh.as_str()),
        ),
        PrivsepAuthMethod::ZeroRttFresh {
            public_key_openssh,
            signature_blob,
            ..
        } => (signature_blob, public_key_openssh.as_str()),
        _ => return None,
    };
    let presented = parse_openssh_pubkey(key_text).ok()?;
    let mut decoder = Decoder::new(blob.as_slice()).ok()?;
    let signature = SshSig::decode(&mut decoder).ok()?;
    let algorithm = decoder.finish(signature).ok()?.algorithm();
    Some(if presented.key_data().is_certificate() {
        algorithm.to_certificate_type()
    } else {
        algorithm.as_str().to_owned()
    })
}

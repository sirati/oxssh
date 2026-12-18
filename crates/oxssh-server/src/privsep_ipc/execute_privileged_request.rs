use super::*;

// ============================================================================
// Core Privileged Request Execution (Runs Strictly Inside Parent / In-Process)
// ============================================================================

pub(super) async fn execute_privileged_request(
    cfg: &InProcessPrivsepConfig,
    req: PrivsepRequest,
) -> Result<PrivsepResponse> {
    let server_cfg = cfg.config_rx.borrow().clone();

    match req {
        PrivsepRequest::GetHostPublicInfo => Ok(PrivsepResponse::HostPublicInfo(HostPublicInfo {
            host_public_key_openssh: cfg.host_key.openssh_public_key()?,
            host_fingerprint_sha256: cfg.host_key.fingerprint_sha256().to_owned(),
            x25519_public_bytes: cfg.host_key.x25519_public_bytes(),
        })),
        PrivsepRequest::SignHostTranscript { domain, bytes } => {
            let sshsig = cfg
                .host_key
                .private_key()
                .sign(&domain, HashAlg::Sha512, &bytes)
                .map_err(|e| OxError::Crypto(format!("host key transcript sign failed: {e}")))?;
            let signature_blob = sshsig
                .encode_vec()
                .map_err(|e| OxError::Crypto(format!("failed encoding host SSHSIG: {e}")))?;
            Ok(PrivsepResponse::SignedHostTranscript(
                SignedHostTranscript {
                    signature_blob,
                    host_public_key_openssh: cfg.host_key.openssh_public_key()?,
                    host_fingerprint_sha256: cfg.host_key.fingerprint_sha256().to_owned(),
                },
            ))
        }
        PrivsepRequest::UnsealZeroRtt { envelope } => {
            let pt = open_zero_rtt(&envelope, cfg.host_key.x25519_secret_bytes())?;
            Ok(PrivsepResponse::UnsealedZeroRtt(pt.into()))
        }
        PrivsepRequest::VerifyAuth {
            username,
            peer_addr,
            method,
        } => {
            let outcome =
                verify_auth_in_parent(cfg, &server_cfg, &username, peer_addr, method).await?;
            Ok(PrivsepResponse::AuthVerified(outcome))
        }
        PrivsepRequest::ResolveAuthorizedKeys { username, peer_ip } => {
            let (bundle, eff) = resolve_authorized_keys_bundle(
                &server_cfg,
                &cfg.overrides,
                &username,
                peer_ip,
                cfg.single_user,
                cfg.strict_modes,
            )
            .await?;
            Ok(PrivsepResponse::AuthorizedKeys {
                bundle,
                effective: Box::new(eff),
            })
        }
        PrivsepRequest::CheckResumeAccount { username, peer_ip } => {
            let (effective, account) = resolve_effective_policy(
                &server_cfg,
                &username,
                peer_ip,
                cfg.single_user,
                cfg.overrides.allow_virtual_users,
            )?;
            if !effective.login_allowed
                || (effective.use_pam
                    && !crate::backend::login_policy::permitted_account(username, peer_ip).await)
                || !Arc::ptr_eq(&server_cfg, &cfg.config_rx.borrow())
            {
                return Err(OxError::AuthFailed(GENERIC_AUTH_FAILED_MSG.into()));
            }
            Ok(PrivsepResponse::EffectivePolicy(Box::new(
                EffectivePolicyBundle { effective, account },
            )))
        }
        PrivsepRequest::GetEffectivePolicy { username, peer_ip } => {
            let (effective, account) = resolve_effective_policy(
                &server_cfg,
                &username,
                peer_ip,
                cfg.single_user,
                cfg.overrides.allow_virtual_users,
            )?;
            Ok(PrivsepResponse::EffectivePolicy(Box::new(
                EffectivePolicyBundle { effective, account },
            )))
        }
        PrivsepRequest::ExecIo(..)
        | PrivsepRequest::ReserveExec(_)
        | PrivsepRequest::ReleaseExecGrant(_) => {
            Err(OxError::Protocol("invalid grant context".into()))
        }
        PrivsepRequest::SpawnSession(spawn_req) => {
            let spawned = spawn_session_in_parent(cfg, spawn_req, None).await?;
            Ok(PrivsepResponse::SessionSpawned(spawned))
        }
    }
}

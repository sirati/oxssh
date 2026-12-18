//! Password and keyboard-interactive verification by the privileged parent.
use super::*;

pub(super) async fn password(
    cfg: &InProcessPrivsepConfig,
    server_cfg: &ServerConfig,
    username: &str,
    peer_ip: IpAddr,
    password: String,
) -> Result<VerifyAuthOutcome> {
    match verify_password(
        server_cfg,
        &cfg.overrides,
        username,
        Zeroizing::new(password),
        peer_ip,
        cfg.single_user,
    )
    .await?
    {
        Some((perms, eff)) => Ok(VerifyAuthOutcome {
            exec_grant: None,
            accepted: true,
            probe_ok: false,
            message: "password authenticated".into(),
            permissions: Some(WireAuthorizedPermissions::from(&perms)),
            effective: Some(Box::new(eff)),
            challenge: None,
        }),
        None => Ok(VerifyAuthOutcome {
            exec_grant: None,
            accepted: false,
            probe_ok: false,
            message: GENERIC_AUTH_FAILED_MSG.into(),
            permissions: None,
            effective: None,
            challenge: None,
        }),
    }
}

pub(super) async fn keyboard_interactive(
    cfg: &InProcessPrivsepConfig,
    server_cfg: &ServerConfig,
    username: &str,
    peer_ip: IpAddr,
    responses: Vec<String>,
) -> Result<VerifyAuthOutcome> {
    let Ok((eff, _)) = resolve_effective_policy(
        server_cfg,
        username,
        peer_ip,
        cfg.single_user,
        cfg.overrides.allow_virtual_users,
    ) else {
        tracing::debug!(user = %username, %peer_ip, "privsep keyboard-interactive user lookup failed");
        return Ok(VerifyAuthOutcome {
            exec_grant: None,
            accepted: false,
            probe_ok: false,
            message: GENERIC_AUTH_FAILED_MSG.into(),
            permissions: None,
            effective: None,
            challenge: None,
        });
    };
    if !eff.login_allowed || !eff.kbd_interactive_authentication {
        tracing::debug!(user = %username, %peer_ip, "privsep keyboard-interactive disabled by policy");
        return Ok(VerifyAuthOutcome {
            exec_grant: None,
            accepted: false,
            probe_ok: false,
            message: GENERIC_AUTH_FAILED_MSG.into(),
            permissions: None,
            effective: Some(Box::new(eff)),
            challenge: None,
        });
    }
    if let Some(ref kbd) = cfg.overrides.kbd_interactive_verifier {
        match kbd(username.to_owned(), peer_ip, responses).await? {
            OxKbdStep::Accept(perms) => Ok(VerifyAuthOutcome {
                exec_grant: None,
                accepted: true,
                probe_ok: false,
                message: "keyboard-interactive authenticated".into(),
                permissions: Some(WireAuthorizedPermissions::from(&perms)),
                effective: Some(Box::new(eff)),
                challenge: None,
            }),
            OxKbdStep::Challenge {
                name,
                instruction,
                prompts,
            } => Ok(VerifyAuthOutcome {
                exec_grant: None,
                accepted: false,
                probe_ok: false,
                message: "challenge issued".into(),
                permissions: None,
                effective: Some(Box::new(eff)),
                challenge: Some(PrivsepAuthChallenge {
                    name,
                    instruction,
                    prompts,
                }),
            }),
            OxKbdStep::Reject => Ok(VerifyAuthOutcome {
                exec_grant: None,
                accepted: false,
                probe_ok: false,
                message: GENERIC_AUTH_FAILED_MSG.into(),
                permissions: None,
                effective: Some(Box::new(eff)),
                challenge: None,
            }),
        }
    } else {
        tracing::debug!(user = %username, %peer_ip, "no keyboard-interactive backend configured");
        Ok(VerifyAuthOutcome {
            exec_grant: None,
            accepted: false,
            probe_ok: false,
            message: GENERIC_AUTH_FAILED_MSG.into(),
            permissions: None,
            effective: Some(Box::new(eff)),
            challenge: None,
        })
    }
}

//! The privileged UDP-only server keeps PAM handles outside the network
//! child. Attempts are isolated even when they share a username and address.
use super::*;
use crate::backend::login_policy::{interactive::Exchange, keyboard_enabled};

pub(in crate::privsep_ipc) struct Pending {
    start: Instant,
    user: String,
    peer: SocketAddr,
    generation: std::sync::Weak<ServerConfig>,
    exchange: Exchange,
}

impl Pending {
    pub(super) fn live(&self) -> bool {
        self.start.elapsed() < Duration::from_secs(120)
    }
}

pub(super) async fn respond(
    authority: &PrivsepAuthHandle,
    grants: &mpsc::Sender<Action>,
    user: &str,
    peer: SocketAddr,
    id: ResumeSecret,
    responses: Vec<String>,
) -> Result<VerifyAuthOutcome> {
    let cfg = authority.authority.as_ref().ok_or_else(denied)?;
    let generation = Arc::downgrade(&cfg.config_rx.borrow());
    let eff = authority
        .get_effective_policy(user, peer.ip())
        .await?
        .effective;
    if !eff.use_pam {
        return authority
            .verify_auth(
                user,
                peer,
                PrivsepAuthMethod::KeyboardInteractive { responses },
            )
            .await;
    }
    let mut outcome = VerifyAuthOutcome {
        accepted: false,
        probe_ok: false,
        message: GENERIC_AUTH_FAILED_MSG.into(),
        permissions: None,
        effective: Some(Box::new(eff.clone())),
        challenge: None,
        exec_grant: None,
    };
    if !keyboard_enabled(&eff, user) || !eff.allows_single_auth_method("keyboard-interactive") {
        return Ok(outcome);
    }
    let prior = ask(grants, |reply| Action::TakePrompt(id.clone(), reply)).await?;
    let (pending, answers) = if responses.is_empty() {
        (
            Pending {
                start: Instant::now(),
                user: user.to_owned(),
                peer,
                generation,
                exchange: Exchange::new(),
            },
            None,
        )
    } else {
        let Some(p) =
            prior.filter(|p| p.user == user && p.peer == peer && p.generation.ptr_eq(&generation))
        else {
            return Ok(outcome);
        };
        (p, Some(responses))
    };
    match pending
        .exchange
        .answer(user.to_owned(), peer.ip(), answers)
        .await
    {
        OxKbdStep::Challenge {
            name,
            instruction,
            prompts,
        } => {
            ask(grants, |reply| Action::SavePrompt(id, pending, reply)).await??;
            outcome.challenge = Some(PrivsepAuthChallenge {
                name,
                instruction,
                prompts,
            });
        }
        OxKbdStep::Accept(perms) => {
            outcome.accepted = true;
            outcome.message = "keyboard-interactive authenticated".into();
            outcome.permissions = Some(WireAuthorizedPermissions::from(&perms));
        }
        OxKbdStep::Reject => {}
    }
    Ok(outcome)
}

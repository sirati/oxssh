//! Server-side login gates shared by the SSH transports. A protocol without
//! partial success can only satisfy a complete single-method alternative.
use super::*;
use oxssh_ssh2::server::{ConnectionAuth, ConnectionAuthFactory, PasswordVerifier};
use oxssh_ssh3::{Ssh3AuthMethod, server::LoginVerifier};
use oxssh_transport::{OxKbdInteractiveFactory, OxLoginMethod, OxLoginVerifier};
pub(crate) mod interactive;
use interactive::Exchange;

pub(crate) fn keyboard_enabled(eff: &EffectiveServerConfig, user: &str) -> bool {
    eff.login_allowed
        && eff.kbd_interactive_authentication
        && eff.use_pam
        && (user != "root" || eff.permit_root_login == PermitRootLogin::Yes)
}

pub(super) fn allows_any_password(cfg: &ServerConfig) -> bool {
    cfg.password_authentication
        || cfg
            .match_blocks
            .iter()
            .any(|m| m.password_authentication == Some(true))
}

pub(super) fn allows_any_kbd(cfg: &ServerConfig) -> bool {
    cfg.kbd_interactive_authentication
        || cfg
            .match_blocks
            .iter()
            .any(|m| m.kbd_interactive_authentication == Some(true))
}

/// Compute the `oxssh/1` authentication methods advertised to `(username, peer_ip)`.
/// Deliberately ignores `eff.login_allowed` and OS user existence so pre-auth
/// queries cannot act as a username-enumeration oracle (matching OpenSSH `auth_none`).
pub(crate) fn allowed_ox_auth_methods(
    cfg: &ServerConfig,
    username: &str,
    peer_ip: IpAddr,
    has_kbd_override: bool,
) -> Vec<String> {
    let groups = lookup_user_group_names(username);
    let group_refs: Vec<&str> = groups.iter().map(String::as_str).collect();
    let eff = cfg.resolve_for_login(username, &group_refs, peer_ip);
    let mut methods = Vec::new();
    if eff.pubkey_authentication && eff.allows_single_auth_method("publickey") {
        methods.push("publickey".to_owned());
    }
    if eff.kbd_interactive_authentication
        && (eff.use_pam || has_kbd_override)
        && (username != "root" || eff.permit_root_login == PermitRootLogin::Yes)
        && eff.allows_single_auth_method("keyboard-interactive")
    {
        methods.push("keyboard-interactive".to_owned());
    }
    if eff.allows_password_for(username) && eff.allows_single_auth_method("password") {
        methods.push("password".to_owned());
    }
    methods
}

pub(super) fn spawn_auth_methods_actor(
    config_rx: watch::Receiver<Arc<ServerConfig>>,
    has_kbd_override: bool,
) -> mpsc::Sender<oxssh_transport::AuthMethodsQueryRequest> {
    let (tx, mut rx) = mpsc::channel::<oxssh_transport::AuthMethodsQueryRequest>(128);
    tokio::spawn(async move {
        while let Some(req) = rx.recv().await {
            let cfg = config_rx.borrow().clone();
            let methods =
                allowed_ox_auth_methods(&cfg, &req.username, req.peer_ip, has_kbd_override);
            let _ = req.reply.send(methods);
        }
    });
    tx
}

pub(crate) async fn permitted_account(user: String, peer: IpAddr) -> bool {
    tokio::task::spawn_blocking(move || crate::pam::account(&user, peer).is_ok())
        .await
        .unwrap_or(false)
}

pub(super) fn ssh2_factory(
    authority: PrivsepAuthHandle,
    password: Option<PasswordVerifier>,
) -> ConnectionAuthFactory {
    Arc::new(move |_, _| {
        let exchange = Exchange::new();
        let authority = authority.clone();
        let keyboard = Arc::new(move |user: String, _: String, peer, answers| {
            let exchange = exchange.clone();
            let authority = authority.clone();
            Box::pin(async move {
                let policy = authority.get_effective_policy(&user, peer).await?;
                if !keyboard_enabled(&policy.effective, &user) {
                    return Ok(KbdInteractiveStep::Reject);
                }
                Ok(match exchange.answer(user, peer, answers).await {
                    OxKbdStep::Accept(perms) => KbdInteractiveStep::Accept(perms),
                    OxKbdStep::Reject => KbdInteractiveStep::Reject,
                    OxKbdStep::Challenge {
                        name,
                        instruction,
                        prompts,
                    } => KbdInteractiveStep::Prompt {
                        name,
                        instructions: instruction,
                        prompts,
                    },
                })
            })
                as Pin<Box<dyn std::future::Future<Output = Result<KbdInteractiveStep>> + Send>>
        });
        ConnectionAuth {
            password: password.clone(),
            kbd_interactive: Some(keyboard),
            account: Some(Arc::new(move |user, peer| {
                Box::pin(async move { Ok(permitted_account(user, peer).await) })
            })),
        }
    })
}

pub(super) fn quic_interactive(authority: PrivsepAuthHandle) -> OxKbdInteractiveFactory {
    Arc::new(move || {
        let exchange = Exchange::new();
        let authority = authority.clone();
        Arc::new(move |user, peer, answers| {
            let exchange = exchange.clone();
            let authority = authority.clone();
            Box::pin(async move {
                let eff = authority.get_effective_policy(&user, peer).await?.effective;
                if !keyboard_enabled(&eff, &user)
                    || !eff.allows_single_auth_method("keyboard-interactive")
                {
                    return Ok(OxKbdStep::Reject);
                }
                let responses = (!answers.is_empty()).then_some(answers);
                Ok(exchange.answer(user, peer, responses).await)
            })
        })
    })
}

pub(super) fn quic_verifier(authority: PrivsepAuthHandle) -> OxLoginVerifier {
    Arc::new(move |user, peer, kind| {
        let authority = authority.clone();
        Box::pin(async move {
            let eff = authority.get_effective_policy(&user, peer).await?.effective;
            let allowed = match kind {
                OxLoginMethod::PublicKey {
                    signature_algorithm,
                } => {
                    eff.pubkey_authentication
                        && eff.allows_single_auth_method("publickey")
                        && signature_algorithm
                            .is_some_and(|alg| eff.key_policy.permits_user_signature(&alg))
                }
                OxLoginMethod::Password => {
                    eff.allows_password_for(&user) && eff.allows_single_auth_method("password")
                }
                OxLoginMethod::KeyboardInteractive => {
                    eff.kbd_interactive_authentication
                        && (user != "root" || eff.permit_root_login == PermitRootLogin::Yes)
                        && eff.allows_single_auth_method("keyboard-interactive")
                }
                // Resume secrets authorize only reattachment to the existing session.
                OxLoginMethod::Resume(_) => true,
            };
            Ok(eff.login_allowed
                && allowed
                && (!eff.use_pam || permitted_account(user, peer).await))
        })
    })
}

pub(super) fn ssh3_verifier(
    rx: watch::Receiver<Arc<ServerConfig>>,
    single_user: bool,
    virtual_users: bool,
) -> LoginVerifier {
    Arc::new(move |user, peer, method| {
        let cfg = rx.borrow().clone();
        let Ok((eff, _)) =
            crate::auth::resolve_effective_policy(&cfg, user, peer, single_user, virtual_users)
        else {
            return false;
        };
        let allowed = match method {
            Ssh3AuthMethod::BasicPassword => {
                eff.allows_password_for(user) && eff.allows_single_auth_method("password")
            }
            Ssh3AuthMethod::PublicKeyJwt { public_key } => {
                let alg = public_key.algorithm();
                // The SSH3 JWS implementation only accepts RS256 for RSA.
                let name = if matches!(alg, ssh_key::Algorithm::Rsa { .. }) {
                    "rsa-sha2-256"
                } else {
                    alg.as_str()
                };
                eff.pubkey_authentication
                    && eff.allows_single_auth_method("publickey")
                    && eff.key_policy.permits_user_signature(name)
            }
            Ssh3AuthMethod::OidcBearer => false,
        };
        eff.login_allowed
            && allowed
            && (!eff.use_pam || crate::pam::account(user, peer).is_ok())
            && Arc::ptr_eq(&cfg, &rx.borrow())
    })
}

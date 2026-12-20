use super::*;

mod local_keys;
mod public_keys;
impl ClientActor {
    pub(super) async fn do_auth_sequence(&mut self, cfg: &Ssh2AuthConfig) -> Result<AuthSummary> {
        let user = &cfg.username;

        // 1. Initial "none" probe to discover server-supported methods (matches OpenSSH).
        let mut allowed_methods: Option<Vec<MethodKind>> = match self.do_auth_none(user).await? {
            AuthOutcome::Success => {
                return Ok(AuthSummary {
                    username: user.clone(),
                    method: "none".into(),
                    key_fingerprint: None,
                });
            }
            AuthOutcome::PartialSuccess { remaining_methods }
            | AuthOutcome::Rejected { remaining_methods } => {
                debug!(
                    target: "oxssh_diag::d1",
                    "Authentications that can continue: {}",
                    format_method_kinds(&remaining_methods)
                );
                Some(remaining_methods)
            }
        };

        // A successful factor can make any method eligible, including a
        // second distinct public key. Bound the number of authentication
        // rounds even if the peer keeps replying with partial success.
        let mut used = Vec::new();
        let order = self.auth_policy.order.clone();
        'round: for _ in 0..32 {
            for method in &order {
                if !method_allowed(&allowed_methods, *method) {
                    continue;
                }
                let (name, outcome) = match method {
                    MethodKind::PublicKey if cfg.pubkey_auth => {
                        let prior_keys = used.len();
                        if let Some(summary) = self
                            .public_key_round(cfg, &mut allowed_methods, &mut used)
                            .await?
                        {
                            return Ok(summary);
                        }
                        if used.len() != prior_keys {
                            continue 'round;
                        }
                        continue;
                    }
                    MethodKind::KeyboardInteractive
                        if cfg.kbd_interactive_auth && !cfg.batch_mode =>
                    {
                        let Some(callback) = &cfg.kbd_interactive_handler else {
                            continue;
                        };
                        debug!(target:"oxssh_diag::d1", "Next authentication method: keyboard-interactive");
                        (
                            "keyboard-interactive",
                            self.do_auth_kbd_interactive(
                                user,
                                cfg.kbd_interactive_submethods.clone(),
                                callback,
                            )
                            .await?,
                        )
                    }
                    MethodKind::Password if cfg.password_auth => {
                        debug!(target:"oxssh_diag::d1", "Next authentication method: password");
                        let pw = if let Some(password) = &cfg.password {
                            Some(password.clone())
                        } else if !cfg.batch_mode
                            && let Some(provider) = &cfg.password_provider
                        {
                            provider(user.clone(), self.target_host.clone()).await
                        } else {
                            None
                        };
                        let Some(password) = pw else {
                            continue;
                        };
                        ("password", self.do_auth_password(user, &password).await?)
                    }
                    _ => continue,
                };
                match outcome {
                    AuthOutcome::Success => {
                        return Ok(AuthSummary {
                            username: user.clone(),
                            method: name.into(),
                            key_fingerprint: None,
                        });
                    }
                    AuthOutcome::PartialSuccess { remaining_methods } => {
                        allowed_methods = Some(remaining_methods);
                        continue 'round;
                    }
                    AuthOutcome::Rejected { remaining_methods } => {
                        if !remaining_methods.is_empty() {
                            allowed_methods = Some(remaining_methods);
                        }
                    }
                }
            }
            break;
        }
        let msg = match allowed_methods {
            Some(ref methods) if !methods.is_empty() => {
                format!("Permission denied ({}).", format_method_kinds(methods))
            }
            Some(_) => "Permission denied (no supported authentication methods).".to_owned(),
            None => format!("all configured SSH authentication methods failed for user '{user}'"),
        };
        Err(OxError::AuthFailed(msg))
    }
}

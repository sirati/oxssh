use super::*;

impl Ssh2ServerHandler {
    pub(super) async fn handle_authentication_banner(
        &mut self,
    ) -> Result<Option<String>, russh::Error> {
        let nologin = self.check_nologin("__nologin_probe__");
        match (self.banner.as_deref(), nologin) {
            (Some(b), Some(nl)) => Ok(Some(format!("{b}\n{nl}\n"))),
            (Some(b), None) => Ok(Some(b.clone())),
            (None, Some(nl)) => Ok(Some(format!("{nl}\n"))),
            (None, None) => Ok(None),
        }
    }

    pub(super) async fn handle_auth_none(&mut self, user: &str) -> Result<Auth, russh::Error> {
        let started = tokio::time::Instant::now();
        if self.is_auth_limit_reached(None) {
            return Err(russh::Error::Disconnect);
        }
        if !self.auth.allow_none {
            if let Some(delay) = self.auth_rejection_time_initial
                && !delay.is_zero()
            {
                tokio::time::sleep_until(started + delay).await;
            }
            return Ok(Auth::Reject {
                proceed_with_methods: Some(self.auth.advertised_methods()),
                partial_success: false,
            });
        }
        if self.check_nologin(user).is_some() {
            return Ok(Auth::reject());
        }
        let eff = self.resolve_policy(user);
        if self.is_auth_limit_reached(eff.as_ref()) {
            return Err(russh::Error::Disconnect);
        }
        if let Some(ref e) = eff
            && (!e.login_allowed || (user == "root" && e.permit_root_login != PermitRootLogin::Yes))
        {
            return self.record_auth_failure(started, eff.as_ref()).await;
        }
        self.authenticated_user = Some(user.to_owned());
        self.permissions = Some(default_authorized_permissions());
        self.effective_policy = eff;
        Ok(Auth::Accept)
    }

    pub(super) async fn handle_auth_password(
        &mut self,
        user: &str,
        password: &str,
    ) -> Result<Auth, russh::Error> {
        let started = tokio::time::Instant::now();
        let eff = self.resolve_policy(user);
        if self.is_auth_limit_reached(eff.as_ref()) {
            return Err(russh::Error::Disconnect);
        }
        if self.check_nologin(user).is_some() {
            return self.record_auth_failure(started, eff.as_ref()).await;
        }
        let Some(ref verifier) = self.auth.password else {
            return self.record_auth_failure(started, eff.as_ref()).await;
        };
        if let Some(ref e) = eff
            && (!e.login_allowed || !e.allows_password_for(user))
        {
            return self.record_auth_failure(started, eff.as_ref()).await;
        }

        let pw = Zeroizing::new(password.to_owned());
        match verifier(user.to_owned(), pw, self.peer_ip()).await {
            Ok(Some(perms)) => {
                self.authenticated_user = Some(user.to_owned());
                self.permissions = Some(perms);
                self.effective_policy = eff;
                Ok(Auth::Accept)
            }
            Ok(None) => self.record_auth_failure(started, eff.as_ref()).await,
            Err(_) => {
                warn!(conn = %self.conn_id, user, "password verifier error");
                self.record_auth_failure(started, eff.as_ref()).await
            }
        }
    }

    pub(super) async fn handle_auth_keyboard_interactive<'a>(
        &'a mut self,
        user: &str,
        submethods: &str,
        response: Option<server::Response<'a>>,
    ) -> Result<Auth, russh::Error> {
        let started = tokio::time::Instant::now();
        let eff = self.resolve_policy(user);
        if self.is_auth_limit_reached(eff.as_ref()) {
            return Err(russh::Error::Disconnect);
        }
        if self.check_nologin(user).is_some() {
            return self.record_auth_failure(started, eff.as_ref()).await;
        }
        let Some(ref verifier) = self.auth.kbd_interactive else {
            return self.record_auth_failure(started, eff.as_ref()).await;
        };
        if let Some(ref e) = eff
            && (!e.login_allowed
                || !e.kbd_interactive_authentication
                || (user == "root" && e.permit_root_login != PermitRootLogin::Yes))
        {
            return self.record_auth_failure(started, eff.as_ref()).await;
        }

        // Never normalize distinct invalid byte sequences to the same credential.
        let answers = match response
            .map(|resp| {
                resp.map(|b| std::str::from_utf8(&b).map(str::to_owned))
                    .collect::<std::result::Result<Vec<_>, _>>()
            })
            .transpose()
        {
            Ok(answers) => answers,
            Err(_) => return self.record_auth_failure(started, eff.as_ref()).await,
        };

        match verifier(
            user.to_owned(),
            submethods.to_owned(),
            self.peer_ip(),
            answers,
        )
        .await
        {
            Ok(KbdInteractiveStep::Accept(perms)) => {
                self.authenticated_user = Some(user.to_owned());
                self.permissions = Some(perms);
                self.effective_policy = eff;
                Ok(Auth::Accept)
            }
            Ok(KbdInteractiveStep::Reject) => self.record_auth_failure(started, eff.as_ref()).await,
            Ok(KbdInteractiveStep::Prompt {
                name,
                instructions,
                prompts,
            }) => {
                let prompts: Vec<(Cow<'static, str>, bool)> = prompts
                    .into_iter()
                    .map(|(p, echo)| (Cow::Owned(p), echo))
                    .collect();
                Ok(Auth::Partial {
                    name: Cow::Owned(name),
                    instructions: Cow::Owned(instructions),
                    prompts: Cow::Owned(prompts),
                })
            }
            Err(_) => {
                warn!(conn = %self.conn_id, user, "keyboard-interactive verifier error");
                self.record_auth_failure(started, eff.as_ref()).await
            }
        }
    }

    pub(super) async fn handle_auth_succeeded(
        &mut self,
        session: &mut server::Session,
    ) -> Result<(), russh::Error> {
        let user = self.authenticated_user.clone().unwrap_or_default();
        if let Some(nologin_msg) = self.check_nologin(&user) {
            let _ = session.debug(true, &nologin_msg, "en");
            let _ = session.disconnect(Disconnect::NoMoreAuthMethodsAvailable, &nologin_msg, "en");
            return Err(russh::Error::Disconnect);
        }
        let permissions = self
            .permissions
            .clone()
            .unwrap_or_else(default_authorized_permissions);
        let remote_sshid = String::from_utf8_lossy(session.remote_sshid()).into_owned();
        let ev = Ssh2ServerEvent::Authenticated {
            conn_id: self.conn_id,
            user,
            peer_addr: self.peer_addr,
            remote_sshid,
            permissions,
            effective_policy: self.effective_policy.clone().map(Box::new),
            session_handle: session.handle(),
        };
        if self.event_tx.send(ev).await.is_err() {
            return Err(russh::Error::Disconnect);
        }
        Ok(())
    }
}

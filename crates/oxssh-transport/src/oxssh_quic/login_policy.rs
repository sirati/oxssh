//! Final account checks and connection-local interactive conversations.
use super::*;
use ssh_key::{
    Algorithm, SshSig,
    encoding::{Decode, Decoder},
};

/// Credential proven by a primary QUIC login. Session resumption only
/// authorizes the named session, never fresh commands or forwarding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OxLoginMethod {
    PublicKey { signature_algorithm: Option<String> },
    Password,
    KeyboardInteractive,
    Resume(SessionId),
}

/// Invoked after credential verification, before sending any authentication
/// success. Errors deny the login without exposing verifier details.
pub type OxLoginVerifier = Arc<
    dyn Fn(String, IpAddr, OxLoginMethod) -> Pin<Box<dyn Future<Output = Result<bool>> + Send>>
        + Send
        + Sync,
>;

/// Allocate a fresh interactive verifier per exchange. The callback may own
/// a PAM conversation, including across multiple challenge/response rounds.
pub type OxKbdInteractiveFactory = Arc<dyn Fn() -> OxKbdInteractiveVerifier + Send + Sync>;

impl OxServerAuth {
    pub fn with_login_verifier(mut self, verifier: OxLoginVerifier) -> Self {
        self.login_verifier = Some(verifier);
        self
    }

    pub fn with_kbd_interactive_factory(mut self, factory: OxKbdInteractiveFactory) -> Self {
        self.kbd_interactive_factory = Some(factory);
        self
    }

    pub(super) async fn permits_login(
        &self,
        user: &str,
        peer: IpAddr,
        method: OxLoginMethod,
    ) -> bool {
        match self.login_verifier.as_ref() {
            None => true,
            Some(check) => matches!(check(user.to_owned(), peer, method).await, Ok(true)),
        }
    }
}

impl OxLoginMethod {
    fn public_key(key: &PublicKey, algorithm: Algorithm) -> Self {
        let name = if key.key_data().is_certificate() {
            algorithm.to_certificate_type()
        } else {
            algorithm.as_str().to_owned()
        };
        Self::PublicKey {
            signature_algorithm: Some(name),
        }
    }

    // Only called after a complete SSHSIG verification. Its algorithm
    // distinguishes RSA-SHA2-256 and RSA-SHA2-512, unlike the stored key.
    pub(super) fn from_envelope(key: &PublicKey, signature: &[u8]) -> Option<Self> {
        let mut decoder = Decoder::new(signature).ok()?;
        let sshsig = SshSig::decode(&mut decoder).ok()?;
        Some(Self::public_key(
            key,
            decoder.finish(sshsig).ok()?.algorithm(),
        ))
    }
}

impl OxMultipathHub {
    /// Register a lock-free actor answering per-`(user, peer_ip)` `oxssh/1` auth method queries.
    pub fn set_auth_methods_handler(&self, tx: mpsc::Sender<AuthMethodsQueryRequest>) {
        self.auth_methods_handler.send_replace(Some(tx));
    }
}

impl OxQuicServer {
    pub(super) async fn allowed_auth_methods(&self, username: &str, peer_ip: IpAddr) -> Vec<String> {
        let auth = &self.config.auth;
        let has_pubkey = !matches!(auth.pubkey, OxPubkeyAuthSource::Disabled);
        let has_kbd = auth.kbd_interactive_factory.is_some() || auth.kbd_interactive.is_some();
        let has_password = auth.password.is_some();

        let handler = self.multipath_hub.auth_methods_handler.borrow().clone();
        if let Some(tx) = handler {
            let (reply_tx, reply_rx) = oneshot::channel();
            if tx
                .send(AuthMethodsQueryRequest {
                    username: username.to_owned(),
                    peer_ip,
                    reply: reply_tx,
                })
                .await
                .is_ok()
                && let Ok(methods) = reply_rx.await
            {
                return methods
                    .into_iter()
                    .filter(|m| match m.as_str() {
                        "publickey" => has_pubkey,
                        "keyboard-interactive" => has_kbd,
                        "password" => has_password,
                        _ => false,
                    })
                    .collect();
            }
            return Vec::new();
        }

        let mut methods = Vec::new();
        if has_pubkey {
            methods.push("publickey".to_owned());
        }
        if has_kbd {
            methods.push("keyboard-interactive".to_owned());
        }
        if has_password {
            methods.push("password".to_owned());
        }
        methods
    }

    pub(super) async fn permits_challenge_key(
        &self,
        key: &PublicKey,
        body: &oxssh_crypto::ForwardSecretZeroRttBody,
        challenge_id: &[u8; 16],
        tls_auth_secret: &[u8; 32],
        peer: IpAddr,
    ) -> bool {
        if self.config.auth.login_verifier.is_none() {
            return true;
        }
        // The challenge pool already authenticated this compact TLS-bound proof. For RSA alone
        // it had to try two hashes; recover the exact verified one.
        let algorithm = match key.algorithm() {
            Algorithm::Rsa { .. } => {
                let Ok(alg) = verified_challenge_algorithm_bound(
                    key,
                    challenge_id,
                    &body.handshake_id,
                    self.config.host_key.fingerprint_sha256(),
                    &body.username,
                    &body.intent,
                    tls_auth_secret,
                    &body.ssh_signature,
                ) else {
                    return false;
                };
                alg
            }
            algorithm => algorithm,
        };
        self.config
            .auth
            .permits_login(
                &body.username,
                peer,
                OxLoginMethod::public_key(key, algorithm),
            )
            .await
    }
}

#[derive(Default)]
pub(super) struct InteractiveLogin {
    pending: Option<(String, usize, OxKbdInteractiveVerifier)>,
}

impl InteractiveLogin {
    pub(super) async fn step(
        &mut self,
        auth: &OxServerAuth,
        user: &str,
        peer: IpAddr,
        responses: Vec<String>,
    ) -> OxKbdStep {
        let verifier = match self.pending.take() {
            Some((name, count, verifier)) if name == user && count == responses.len() => verifier,
            None if responses.is_empty() => {
                if let Some(factory) = &auth.kbd_interactive_factory {
                    factory()
                } else if let Some(verifier) = &auth.kbd_interactive {
                    verifier.clone()
                } else {
                    return OxKbdStep::Reject;
                }
            }
            _ => return OxKbdStep::Reject,
        };
        let Ok(step) = verifier(user.to_owned(), peer, responses).await else {
            return OxKbdStep::Reject;
        };
        if let OxKbdStep::Challenge { ref prompts, .. } = step {
            self.pending = Some((user.to_owned(), prompts.len(), verifier));
        }
        step
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[tokio::test]
    async fn challenge_state_isolation_and_response_count() {
        let created = Arc::new(AtomicUsize::new(0));
        let counter = created.clone();
        let auth = OxServerAuth::authorized_keys(AuthorizedKeysVerifier::new())
            .with_kbd_interactive_factory(Arc::new(move || {
                let id = counter.fetch_add(1, Ordering::Relaxed);
                Arc::new(move |_, _, responses| {
                    Box::pin(async move {
                        Ok(if responses.is_empty() {
                            OxKbdStep::Challenge {
                                name: String::new(),
                                instruction: String::new(),
                                prompts: vec![(id.to_string(), false)],
                            }
                        } else if responses == [id.to_string()] {
                            OxKbdStep::Accept(unrestricted_permissions())
                        } else {
                            OxKbdStep::Reject
                        })
                    })
                })
            }));
        let peer = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
        let mut a = InteractiveLogin::default();
        let mut b = InteractiveLogin::default();
        for login in [&mut a, &mut b] {
            assert!(matches!(
                login.step(&auth, "alice", peer, vec![]).await,
                OxKbdStep::Challenge { .. }
            ));
        }
        assert!(matches!(
            a.step(&auth, "bob", peer, vec!["0".into()]).await,
            OxKbdStep::Reject
        ));
        assert!(matches!(
            a.step(&auth, "alice", peer, vec!["0".into()]).await,
            OxKbdStep::Reject
        ));
        assert!(matches!(
            b.step(&auth, "alice", peer, vec!["1".into()]).await,
            OxKbdStep::Accept(_)
        ));
        assert!(matches!(
            b.step(&auth, "alice", peer, vec!["1".into()]).await,
            OxKbdStep::Reject
        ));
        assert!(matches!(
            a.step(&auth, "alice", peer, vec![]).await,
            OxKbdStep::Challenge { .. }
        ));
        assert!(matches!(
            a.step(&auth, "alice", peer, vec!["2".into(), "more".into()])
                .await,
            OxKbdStep::Reject
        ));
        assert_eq!(created.load(Ordering::Relaxed), 3);
    }

    #[tokio::test]
    async fn verifier_errors_deny_access() {
        let auth = OxServerAuth::authorized_keys(AuthorizedKeysVerifier::new())
            .with_login_verifier(Arc::new(|_, _, _| {
                Box::pin(async { Err(OxError::AuthFailed("unavailable".into())) })
            }));
        let peer = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
        for method in [
            OxLoginMethod::Password,
            OxLoginMethod::KeyboardInteractive,
            OxLoginMethod::Resume(SessionId([0; 16])),
        ] {
            assert!(!auth.permits_login("alice", peer, method).await);
        }
    }
}

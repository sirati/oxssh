//! Direct hardware authentication. The SSH request is still constructed by
//! russh and signed only after the server accepts the unsigned identity offer.
use super::*;
use oxssh_crypto::security_key::{self, PinCallback};
use ssh_key::{Signature, encoding::Encode};

/// Adapt the caller's hidden-input UI for a local hardware prompt. No
/// keyboard-interactive protocol exchange is opened for a security key PIN.
/// Batch mode never prompts, even if a callback was supplied.
pub fn security_key_pin_callback(
    callback: Option<KbdInteractiveCallback>,
    batch_mode: bool,
) -> Option<PinCallback> {
    if batch_mode {
        return None;
    }
    let callback = callback?;
    Some(Arc::new(move |remaining| {
        let callback = callback.clone();
        Box::pin(async move {
            let prompt = match remaining {
                Some(0) => return None,
                Some(n) => format!("Enter PIN for local authenticator ({n} attempts left): "),
                None => "Enter PIN for local authenticator: ".to_owned(),
            };
            let challenge = KbdInteractiveChallenge {
                name: "OxSSH local security key".to_owned(),
                instructions: "Only the local authenticator receives this PIN.".to_owned(),
                prompts: vec![KbdInteractivePrompt {
                    prompt,
                    echo: false,
                }],
            };
            let mut replies = Zeroizing::new(callback(challenge).await?);
            if replies.len() != 1 {
                return None;
            }
            replies.pop().map(Zeroizing::new)
        })
    }))
}

struct HardwareSigner<'a> {
    key: &'a PrivateKey,
    pin: Option<PinCallback>,
}

enum SigningFailure {
    Disconnected,
    Unavailable,
}

impl From<russh::SendError> for SigningFailure {
    fn from(_: russh::SendError) -> Self {
        Self::Disconnected
    }
}

impl russh::Signer for HardwareSigner<'_> {
    type Error = SigningFailure;

    async fn auth_sign(
        &mut self,
        identity: &AgentIdentity,
        hash_alg: Option<HashAlg>,
        mut data: Vec<u8>,
    ) -> std::result::Result<Vec<u8>, Self::Error> {
        if hash_alg.is_some()
            || identity.public_key().key_data() != self.key.public_key().key_data()
        {
            return Err(SigningFailure::Unavailable);
        }
        let signature = security_key::sign(self.key, &data, self.pin.clone())
            .await
            .map_err(|_| SigningFailure::Unavailable)?;
        if signature.algorithm() != self.key.algorithm() {
            return Err(SigningFailure::Unavailable);
        }
        append_signature(&mut data, &signature)?;
        Ok(data)
    }
}

// russh::Signer returns the original request followed by one SSH string.
// Signature::encode places SK flags and counter outside the inner signature.
fn append_signature(
    data: &mut Vec<u8>,
    signature: &Signature,
) -> std::result::Result<(), SigningFailure> {
    signature
        .encode_prefixed(data)
        .map_err(|_| SigningFailure::Unavailable)
}

pub(super) async fn authenticate(
    handle: &mut client::Handle<OxClientHandler>,
    user: &str,
    key: &PrivateKey,
    certificate: Option<Certificate>,
    pin: Option<PinCallback>,
) -> Result<AuthOutcome> {
    let mut signer = HardwareSigner { key, pin };
    let result = if let Some(cert) = certificate {
        validate_certificate_keys(&cert)?;
        if !cert.cert_type().is_user() || cert.public_key() != key.public_key().key_data() {
            return Err(OxError::AuthFailed(
                "security key certificate mismatch".into(),
            ));
        }
        handle
            .authenticate_certificate_with(user, cert, None, &mut signer)
            .await
    } else {
        handle
            .authenticate_publickey_with(user, key.public_key().clone(), None, &mut signer)
            .await
    };
    match result {
        Ok(auth) => Ok(AuthOutcome::from_russh(auth)),
        Err(SigningFailure::Disconnected) => Err(OxError::Transport(
            "SSH session closed during security key authentication".into(),
        )),
        Err(SigningFailure::Unavailable) => {
            debug!("Security key unavailable or signing declined");
            Ok(AuthOutcome::Rejected {
                remaining_methods: Vec::new(),
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ssh_key::Algorithm;

    #[test]
    fn signing_appends_the_exact_ssh_string_including_flags_and_counter() {
        let mut raw = vec![0x42; 64];
        raw.extend_from_slice(&[0x05, 0, 0, 0, 7]);
        let sig = Signature::new(Algorithm::SkEd25519, raw).unwrap();
        let mut data = b"request".to_vec();
        assert!(append_signature(&mut data, &sig).is_ok());
        let alg = b"sk-ssh-ed25519@openssh.com";
        let mut expected = b"request".to_vec();
        expected.extend_from_slice(&((alg.len() + 8 + 69) as u32).to_be_bytes());
        expected.extend_from_slice(&(alg.len() as u32).to_be_bytes());
        expected.extend_from_slice(alg);
        expected.extend_from_slice(&64u32.to_be_bytes());
        expected.extend_from_slice(sig.as_bytes());
        assert_eq!(data, expected);

        let mut p256_raw = Vec::with_capacity(77);
        for byte in [0x11u8, 0x22u8] {
            p256_raw.extend_from_slice(&32u32.to_be_bytes());
            p256_raw.extend_from_slice(&[byte; 32]);
        }
        p256_raw.extend_from_slice(&[0x01, 0, 0, 0, 9]);
        let p256_sig = Signature::new(Algorithm::SkEcdsaSha2NistP256, p256_raw).unwrap();
        let mut p256_data = b"req".to_vec();
        assert!(append_signature(&mut p256_data, &p256_sig).is_ok());
        let p256_alg = b"sk-ecdsa-sha2-nistp256@openssh.com";
        let mut p256_expected = b"req".to_vec();
        p256_expected.extend_from_slice(&((p256_alg.len() + 8 + 77) as u32).to_be_bytes());
        p256_expected.extend_from_slice(&(p256_alg.len() as u32).to_be_bytes());
        p256_expected.extend_from_slice(p256_alg);
        p256_expected.extend_from_slice(&72u32.to_be_bytes());
        p256_expected.extend_from_slice(p256_sig.as_bytes());
        assert_eq!(p256_data, p256_expected);
    }

    #[tokio::test]
    async fn local_pin_prompt_is_hidden_and_not_used_in_batch_mode() {
        let cb: KbdInteractiveCallback = Arc::new(|challenge| {
            Box::pin(async move {
                assert!(challenge.name.contains("local"));
                assert_eq!(challenge.prompts.len(), 1);
                assert!(!challenge.prompts[0].echo);
                Some(vec!["fixture".into()])
            })
        });
        assert!(security_key_pin_callback(Some(cb.clone()), true).is_none());
        let pin = security_key_pin_callback(Some(cb), false).unwrap();
        assert!(pin(Some(0)).await.is_none());
        assert_eq!(pin(None).await.unwrap().as_str(), "fixture");
        assert_eq!(pin(Some(3)).await.unwrap().as_str(), "fixture");

        let cancel: KbdInteractiveCallback = Arc::new(|_| Box::pin(async { None }));
        let pin = security_key_pin_callback(Some(cancel), false).unwrap();
        assert!(pin(None).await.is_none());
    }

    #[tokio::test]
    async fn malformed_local_pin_responses_are_discarded() {
        let cb: KbdInteractiveCallback =
            Arc::new(|_| Box::pin(async { Some(vec!["one".into(), "two".into()]) }));
        let pin = security_key_pin_callback(Some(cb), false).unwrap();
        assert!(pin(None).await.is_none());
    }
}

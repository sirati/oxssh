use super::*;

use oxssh_crypto::security_key;

/// Never reuse a signature across TLS exporters, usernames or host identities.
/// A server may accept both certificate and raw-key probes for one token.
/// Those forms share the same subject and the exact same signed transcript.
pub(super) struct IdentityProofs<'a> {
    auth: &'a OxAuthConfig,
    exporter: &'a [u8; 32],
    host: &'a str,
    hardware: HashMap<String, Option<Zeroizing<Vec<u8>>>>,
}

impl<'a> IdentityProofs<'a> {
    pub(super) fn new(auth: &'a OxAuthConfig, exporter: &'a [u8; 32], host: &'a str) -> Self {
        Self {
            auth,
            exporter,
            host,
            hardware: HashMap::new(),
        }
    }

    async fn sign(&mut self, key: &PrivateKey, fingerprint: &str) -> Result<Option<Vec<u8>>> {
        if !security_key::is_security_key(key) {
            return sign_tls_binding(key, self.exporter, self.host, &self.auth.username).map(Some);
        }
        let pin = oxssh_ssh2::security_key_pin_callback(
            self.auth.kbd_interactive_handler.clone(),
            self.auth.batch_mode,
        );
        let data = Zeroizing::new(tls_binding_signed_data(
            self.exporter,
            self.host,
            &self.auth.username,
        )?);
        Ok(self
            .hardware_once(fingerprint, async {
                let signature = security_key::sign(key, &data, pin).await?;
                build_tls_binding_sshsig(key.public_key(), signature)
            })
            .await)
    }

    async fn hardware_once(
        &mut self,
        fingerprint: &str,
        sign: impl Future<Output = Result<Vec<u8>>>,
    ) -> Option<Vec<u8>> {
        let cached = match self.hardware.entry(fingerprint.to_owned()) {
            std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
            std::collections::hash_map::Entry::Vacant(entry) => {
                // A PIN cancellation or device error must not prompt again
                // for this same key when we try its other representation.
                let proof = match sign.await {
                    Ok(bytes) => Some(Zeroizing::new(bytes)),
                    Err(_) => {
                        debug!(target:"oxssh_diag::d2","Local security key signing unavailable");
                        None
                    }
                };
                entry.insert(proof)
            }
        };
        cached.as_ref().map(|bytes| bytes.to_vec())
    }
}

/// Probe the server with `PublicKeyProbe` first; only sign the TLS-bound transcript if accepted.
/// Returns `Ok(Some(server_x25519_pub))` on auth success, `Ok(None)` if this key was rejected.
pub(super) async fn try_pubkey_auth_one(
    send: &mut quinn::SendStream,
    recv: &mut quinn::RecvStream,
    proofs: &mut IdentityProofs<'_>,
    label: &str,
    private_key: &PrivateKey,
    certificate: Option<&Certificate>,
) -> Result<Option<Option<[u8; 32]>>> {
    let username = proofs.auth.username.as_str();
    validate_private_key(private_key)?;
    let alg = private_key.public_key().algorithm().to_string();
    let fp = ssh_fingerprint_sha256(private_key.public_key());
    let cert_tag = if certificate.is_some() { " cert" } else { "" };
    let public_key_openssh = format_openssh_pubkey(private_key.public_key())?;
    let certificate_openssh = match certificate {
        Some(cert) => {
            validate_certificate_keys(cert)?;
            if !cert.cert_type().is_user()
                || cert.public_key() != private_key.public_key().key_data()
            {
                return Ok(None);
            }
            Some(
                cert.to_openssh()
                    .map_err(|e| OxError::Crypto(format!("failed to encode user cert: {e}")))?,
            )
        }
        None => None,
    };

    debug!(
        target: "oxssh_diag::d1",
        "Offering public key: {} {} {}{}",
        label,
        alg,
        fp,
        cert_tag
    );

    // Step 1: PublicKeyProbe (avoids unnecessary FIDO2 touch / signing work for rejected keys).
    write_message(
        send,
        &OxMessage::AuthRequest {
            username: username.to_owned(),
            method: AuthMethodPayload::PublicKeyProbe {
                public_key_openssh: public_key_openssh.clone(),
                certificate_openssh: certificate_openssh.clone(),
            },
        },
    )
    .await?;

    if !probe_accepted(read_message(recv).await?)? {
        debug!(
            target: "oxssh_diag::d2",
            "Server rejected key: {} {} {}{}", label, alg, fp, cert_tag
        );
        return Ok(None);
    }
    debug!(
        target: "oxssh_diag::d1",
        "Server accepts key: {} {} {}{}", label, alg, fp, cert_tag
    );

    // Step 2: Sign TLS-exporter-bound transcript and submit `PublicKey`.
    let Some(signature_blob) = proofs.sign(private_key, &fp).await? else {
        return Ok(None);
    };
    write_message(
        send,
        &OxMessage::AuthRequest {
            username: username.to_owned(),
            method: AuthMethodPayload::PublicKey {
                public_key_openssh,
                certificate_openssh,
                signature_blob,
            },
        },
    )
    .await?;

    match read_message(recv).await? {
        OxMessage::AuthResult {
            ok: true,
            key_accepted_probe: false,
            server_x25519_pub,
            ..
        } => Ok(Some(server_x25519_pub)),
        OxMessage::AuthResult { ok: false, .. } => {
            debug!(
                target: "oxssh_diag::d2",
                "Server rejected signature for key: {} {} {}{}",
                label,
                alg,
                fp,
                cert_tag
            );
            Ok(None)
        }
        _ => Err(OxError::Protocol(
            "expected AuthResult after public key signature".into(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn malformed_token_is_skipped_before_prompting_and_does_not_block_software() {
        let software = HostKeyPair::generate_ed25519("fallback").unwrap();
        let mut auth = OxAuthConfig::new("alice");
        auth.kbd_interactive_handler = Some(Arc::new(|_| panic!("unexpected PIN prompt")));
        let mut proofs = IdentityProofs::new(&auth, &[7; 32], "host");
        // The application is deliberately not in the SSH namespace. No USB
        // access is possible or needed in this test.
        let public = ssh_key::public::SkEd25519::new(
            *software.public_key().key_data().ed25519().unwrap(),
            "example.org",
        );
        let token = PrivateKey::new(
            ssh_key::private::KeypairData::SkEd25519(
                ssh_key::private::SkEd25519::new(public, 1, [1; 16]).unwrap(),
            ),
            "token",
        )
        .unwrap();
        let fp = ssh_fingerprint_sha256(token.public_key());
        assert!(proofs.sign(&token, &fp).await.unwrap().is_none());
        let signed = proofs
            .sign(software.private_key(), software.fingerprint_sha256())
            .await
            .unwrap()
            .unwrap();
        verify_tls_binding(software.public_key(), &[7; 32], "host", "alice", &signed).unwrap();
    }

    #[tokio::test]
    async fn one_hardware_operation_per_accepted_identity_and_connection() {
        let auth = OxAuthConfig::new("alice");
        let mut proofs = IdentityProofs::new(&auth, &[7; 32], "host");
        // An accepted probe followed by a cancelled PIN prompt skips the
        // redundant offer, but not another available credential.
        assert_eq!(
            proofs
                .hardware_once("first", async {
                    Err(OxError::AuthFailed("cancelled".into()))
                })
                .await,
            None
        );
        assert_eq!(
            proofs
                .hardware_once("first", async { panic!("unexpected repeat prompt") })
                .await,
            None
        );
        assert_eq!(
            proofs.hardware_once("second", async { Ok(vec![3]) }).await,
            Some(vec![3])
        );
        assert_eq!(
            proofs
                .hardware_once("second", async { panic!("duplicate signature") })
                .await,
            Some(vec![3])
        );
        let mut next = IdentityProofs::new(&auth, &[8; 32], "host");
        assert_eq!(
            next.hardware_once("second", async { Ok(vec![5]) }).await,
            Some(vec![5])
        );
    }
}

use super::*;

/// Probe the server with `PublicKeyProbe` first; only sign the TLS-bound transcript if accepted.
/// Returns `Ok(Some(server_x25519_pub))` on auth success, `Ok(None)` if this key was rejected.
#[allow(clippy::too_many_arguments)]
pub(super) async fn try_pubkey_auth_one(
    send: &mut quinn::SendStream,
    recv: &mut quinn::RecvStream,
    username: &str,
    label: &str,
    private_key: &PrivateKey,
    certificate: Option<&Certificate>,
    exporter_secret: &[u8; 32],
    host_key_fp: &str,
) -> Result<Option<Option<[u8; 32]>>> {
    validate_private_key(private_key)?;
    let alg = private_key.public_key().algorithm().to_string();
    let fp = ssh_fingerprint_sha256(private_key.public_key());
    let cert_tag = if certificate.is_some() { " cert" } else { "" };
    let public_key_openssh = format_openssh_pubkey(private_key.public_key())?;
    let certificate_openssh = match certificate {
        Some(cert) => {
            validate_certificate_keys(cert)?;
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
    let signature_blob = sign_tls_binding(private_key, exporter_secret, host_key_fp, username)?;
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
        other => Err(OxError::Protocol(format!(
            "expected AuthResult after PublicKey signature, got {other:?}"
        ))),
    }
}

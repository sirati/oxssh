use super::*;

impl OxQuicServer {
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn answer_key_probe(
        &self,
        conn: &quinn::Connection,
        ctrl_send: &mut quinn::SendStream,
        peer_addr: SocketAddr,
        effective_user: &str,
        public_key_openssh: &str,
        certificate_openssh: Option<&str>,
        probe_count: usize,
        started: tokio::time::Instant,
    ) -> Result<()> {
        let probe_floor = self
            .config
            .auth_failure_floor
            .min(PUBKEY_PROBE_REJECT_FLOOR);
        if probe_count > MAX_PUBKEY_PROBES_PER_CONN {
            debug!(
                %peer_addr,
                user = %effective_user,
                probe_count,
                "unsigned PublicKeyProbe per-connection cap exceeded"
            );
            if !probe_floor.is_zero() {
                tokio::time::sleep_until(started + probe_floor).await;
            }
            let _ = write_message(
                ctrl_send,
                &OxMessage::AuthResult {
                    ok: false,
                    key_accepted_probe: false,
                    message: GENERIC_AUTH_FAILED_MSG.into(),
                    server_x25519_pub: None,
                },
            )
            .await;
            conn.close(
                quinn::VarInt::from_u32(OXSSH_APP_ERR_AUTH_FAILED),
                GENERIC_AUTH_FAILED_MSG.as_bytes(),
            );
            return Err(OxError::AuthFailed(GENERIC_AUTH_FAILED_MSG.into()));
        }

        let accepted = self
            .authorize_presented_pubkey(
                effective_user,
                peer_addr.ip(),
                public_key_openssh,
                certificate_openssh,
            )
            .await
            .is_ok();
        if !accepted && !probe_floor.is_zero() {
            tokio::time::sleep_until(started + probe_floor).await;
        }
        write_message(
            ctrl_send,
            &OxMessage::AuthResult {
                ok: false,
                key_accepted_probe: accepted,
                message: if accepted {
                    "public key probe accepted".into()
                } else {
                    GENERIC_AUTH_FAILED_MSG.into()
                },
                server_x25519_pub: None,
            },
        )
        .await?;
        Ok(())
    }

    pub(super) async fn verify_presented_key(
        &self,
        peer_addr: SocketAddr,
        effective_user: &str,
        presented_openssh: &str,
        signature_blob: &[u8],
        exporter_secret: &[u8; 32],
        host_fp: &str,
    ) -> Option<(AuthorizedPermissions, String, OxLoginMethod)> {
        let peer_ip = peer_addr.ip();
        // Always resolve verifier, parse presented key, check authorization, AND
        // execute signature verification without early returns.
        let verifier_res = self.resolve_pubkey_verifier(effective_user, peer_ip).await;
        let parsed_res = parse_openssh_pubkey(presented_openssh);
        let authz_res = match (&verifier_res, &parsed_res) {
            (Ok(verifier), Ok(pk)) => verifier.authorize(effective_user, pk, peer_ip),
            (Err(e), _) => Err(OxError::AuthFailed(e.to_string())),
            (_, Err(e)) => Err(OxError::AuthFailed(e.to_string())),
        };

        let sig_res = match &parsed_res {
            Ok(pk) => {
                verify_tls_binding(pk, exporter_secret, host_fp, effective_user, signature_blob)
            }
            Err(_) => {
                let dummy_pk = dummy_ed25519_public_key();
                let dummy_sig = dummy_tls_binding_signature();
                let _ = std::hint::black_box(verify_tls_binding(
                    &dummy_pk,
                    &[0u8; 32],
                    "SHA256:dummy",
                    "dummy",
                    &dummy_sig,
                ));
                Err(OxError::AuthFailed("invalid public key".into()))
            }
        };

        let policy_ok = verifier_res.is_ok();
        let key_ok = parsed_res.is_ok();
        let authz_ok = authz_res.is_ok();
        let sig_ok = sig_res.is_ok();
        let all_ok = policy_ok & key_ok & authz_ok & sig_ok;

        if all_ok {
            let (Ok(presented_key), Ok(permissions)) = (parsed_res, authz_res) else {
                unreachable!("all_ok implies parsed_res and authz_res are Ok");
            };
            if !permissions.accepts_verified_sshsig(&presented_key, signature_blob) {
                return None;
            }
            let pk_fp = ssh_fingerprint_sha256(&presented_key);
            return Some((
                permissions,
                pk_fp,
                OxLoginMethod::from_envelope(&presented_key, signature_blob)?,
            ));
        }
        debug!(
            %peer_addr,
            user = %effective_user,
            verifier_err = ?verifier_res.err(),
            parse_err = ?parsed_res.err(),
            authz_err = ?authz_res.err(),
            sig_err = ?sig_res.err(),
            "public key auth rejected"
        );
        None
    }
}

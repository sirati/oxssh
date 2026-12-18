use super::*;

/// Validate an OpenSSH user certificate against trusted CA public keys, checking:
/// - `CertType::User`
/// - Subject and CA algorithm strength (rejecting DSA / RSA < 2048)
/// - CA signature & validity window (`valid_after <= now_unix < valid_before`)
/// - Principal match (against `allowed_principals` if provided, else `username`).
///   Only a per-account CA entry without a principal restriction accepts an empty list.
/// - Critical options (`force-command`, `source-address`, `verify-required`), **rejecting any
///   unrecognized critical option fail-closed**
/// - Extensions (`permit-pty`, `permit-port-forwarding`, `permit-agent-forwarding`,
///   `permit-X11-forwarding`, `permit-user-rc`, `no-touch-required`)
/// - Intersection with optional `authorized_keys` `cert-authority` line options.
pub fn validate_user_certificate(
    cert: &Certificate,
    username: &str,
    peer_ip: IpAddr,
    now_unix: u64,
    trusted_cas: &[PublicKey],
    allowed_principals: Option<&[String]>,
    ak_options: Option<&AuthorizedKeyOptions>,
) -> Result<AuthorizedPermissions> {
    if cert.cert_type() != CertType::User {
        return Err(OxError::AuthFailed(
            "expected OpenSSH user certificate, got host certificate".into(),
        ));
    }

    let ca_fps: Vec<ssh_key::Fingerprint> = trusted_cas
        .iter()
        .map(|k| k.key_data().fingerprint(HashAlg::Sha256))
        .collect();

    verify_certificate_signature_and_validity(cert, now_unix, &ca_fps)?;

    // Only an unrestricted per-account CA entry can authorize a wildcard certificate.
    if cert.valid_principals().is_empty() && (allowed_principals.is_some() || ak_options.is_none())
    {
        return Err(OxError::AuthFailed(
            "user certificate requires explicit principals".into(),
        ));
    }
    if !cert.valid_principals().is_empty() {
        let matched = match allowed_principals {
            Some(list) => cert
                .valid_principals()
                .iter()
                .any(|p| list.iter().any(|allowed| allowed == p)),
            None => cert.valid_principals().iter().any(|p| p == username),
        };
        if !matched {
            return Err(OxError::AuthFailed(format!(
                "user certificate principals {:?} do not authorize user {username:?}",
                cert.valid_principals()
            )));
        }
    }

    // Critical options (fail-closed: ANY unknown critical option rejects the certificate!).
    let mut cert_force_command: Option<String> = None;
    let mut cert_verify_required = false;

    for (name, value) in cert.critical_options().iter() {
        match name.as_str() {
            "force-command" => {
                if value.is_empty() {
                    return Err(OxError::AuthFailed(
                        "empty force-command critical option in certificate".into(),
                    ));
                }
                cert_force_command = Some(value.clone());
            }
            "source-address" => {
                let list = SourceAddressList::parse(value, false).map_err(|e| {
                    OxError::AuthFailed(format!(
                        "invalid source-address critical option in certificate: {e}"
                    ))
                })?;
                if !list.matches(peer_ip) {
                    return Err(OxError::AuthFailed(format!(
                        "peer IP {peer_ip} denied by certificate source-address={value:?}"
                    )));
                }
            }
            "verify-required" => {
                cert_verify_required = true;
            }
            unknown => {
                return Err(OxError::AuthFailed(format!(
                    "unrecognized critical option in user certificate: {unknown:?}"
                )));
            }
        }
    }

    // Extensions: opt-in per OpenSSH PROTOCOL.certkeys (unknown extensions are ignored).
    let exts = cert.extensions();
    let cert_pty = exts.contains_key("permit-pty");
    let cert_port_fwd = exts.contains_key("permit-port-forwarding");
    let cert_agent_fwd = exts.contains_key("permit-agent-forwarding");
    let cert_x11_fwd = exts.contains_key("permit-X11-forwarding");
    let cert_user_rc = exts.contains_key("permit-user-rc");
    let cert_no_touch = exts.contains_key("no-touch-required");

    // Combine with `authorized_keys` options by strict intersection (fail-closed on conflicting commands).
    let (
        force_command,
        allow_pty,
        allow_port_forwarding,
        allow_agent_forwarding,
        allow_x11_forwarding,
        allow_user_rc,
        permit_open,
        permit_listen,
        environment,
        no_touch_required,
        verify_required,
    ) = match ak_options {
        Some(opts) => {
            let cmd = match (&opts.command, &cert_force_command) {
                (Some(a), Some(b)) if a != b => {
                    return Err(OxError::AuthFailed(
                        "conflicting force-command between authorized_keys and certificate".into(),
                    ));
                }
                (Some(a), _) => Some(a.clone()),
                (None, Some(b)) => Some(b.clone()),
                (None, None) => None,
            };
            (
                cmd,
                opts.allow_pty && cert_pty,
                opts.allow_port_forwarding && cert_port_fwd,
                opts.allow_agent_forwarding && cert_agent_fwd,
                opts.allow_x11_forwarding && cert_x11_fwd,
                opts.allow_user_rc && cert_user_rc,
                opts.permit_open.clone(),
                opts.permit_listen.clone(),
                opts.environment.clone(),
                opts.no_touch_required || cert_no_touch,
                opts.verify_required || cert_verify_required,
            )
        }
        None => (
            cert_force_command,
            cert_pty,
            cert_port_fwd,
            cert_agent_fwd,
            cert_x11_fwd,
            cert_user_rc,
            None,
            None,
            Vec::new(),
            cert_no_touch,
            cert_verify_required,
        ),
    };

    Ok(AuthorizedPermissions {
        force_command,
        allow_pty,
        allow_port_forwarding,
        allow_agent_forwarding,
        allow_x11_forwarding,
        allow_user_rc,
        permit_open,
        permit_listen,
        environment,
        no_touch_required,
        verify_required,
        cert_key_id: Some(cert.key_id().to_owned()),
        cert_serial: Some(cert.serial()),
    })
}

pub(super) fn check_entry_constraints(
    options: &AuthorizedKeyOptions,
    peer_ip: IpAddr,
    now_unix: u64,
) -> Result<()> {
    if let Some(expiry) = options.expiry_time
        && now_unix >= expiry
    {
        return Err(OxError::AuthFailed(format!(
            "authorized_keys entry expired at unix={expiry} (now={now_unix})"
        )));
    }
    for from_list in &options.from {
        if !from_list.matches(peer_ip) {
            return Err(OxError::AuthFailed(format!(
                "peer IP {peer_ip} denied by authorized_keys from= restriction"
            )));
        }
    }
    Ok(())
}

pub(super) fn permissions_from_options(opts: &AuthorizedKeyOptions) -> AuthorizedPermissions {
    AuthorizedPermissions {
        force_command: opts.command.clone(),
        allow_pty: opts.allow_pty,
        allow_port_forwarding: opts.allow_port_forwarding,
        allow_agent_forwarding: opts.allow_agent_forwarding,
        allow_x11_forwarding: opts.allow_x11_forwarding,
        allow_user_rc: opts.allow_user_rc,
        permit_open: opts.permit_open.clone(),
        permit_listen: opts.permit_listen.clone(),
        environment: opts.environment.clone(),
        no_touch_required: opts.no_touch_required,
        verify_required: opts.verify_required,
        cert_key_id: None,
        cert_serial: None,
    }
}

// ============================================================================
// Quote-aware fail-closed `authorized_keys` line parser
// ============================================================================

/// Parse a single non-empty, non-comment OpenSSH `authorized_keys` line.
///
/// Enforces fail-closed semantics: any unrecognized option, malformed quoting, invalid CIDR/date,
/// or disallowed key algorithm (DSA, RSA < 2048, raw certificate) returns an `Err`.
pub fn parse_authorized_keys_line(line: &str) -> Result<AuthorizedKeyEntry> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return Err(OxError::Config(
            "empty or comment authorized_keys line".into(),
        ));
    }

    // Check if the line starts directly with an SSH key algorithm identifier (no options).
    let first_ws_token = trimmed.split_whitespace().next().unwrap_or("");
    let (options, key_part) = if is_known_ssh_key_type(first_ws_token) {
        (AuthorizedKeyOptions::default(), trimmed)
    } else {
        let (opts_str, rest) = split_options_and_key(trimmed)?;
        let opts = parse_options_list(opts_str)?;
        (opts, rest)
    };

    let public_key = parse_openssh_pubkey(key_part)?;
    if public_key.key_data().is_certificate() {
        return Err(OxError::Config(
            "raw certificates are not valid authorized_keys entries; use cert-authority with CA key"
                .into(),
        ));
    }

    let key_digest = compute_key_data_digest(public_key.key_data());
    Ok(AuthorizedKeyEntry {
        options,
        public_key,
        key_digest,
    })
}

pub(super) fn is_known_ssh_key_type(token: &str) -> bool {
    matches!(
        token,
        "ssh-ed25519"
            | "ssh-rsa"
            | "ssh-dss"
            | "ecdsa-sha2-nistp256"
            | "ecdsa-sha2-nistp384"
            | "ecdsa-sha2-nistp521"
            | "sk-ssh-ed25519@openssh.com"
            | "sk-ecdsa-sha2-nistp256@openssh.com"
            | "ssh-mldsa44-ed25519"
            | "ssh-mldsa87-p384"
    ) || Algorithm::new_certificate(token).is_ok()
}

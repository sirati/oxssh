use super::*;

/// Build an [`AuthorizedKeysVerifier`] for `(username, peer_ip)` enforcing policy,
/// `StrictModes`, `TrustedUserCAKeys`, `RevokedKeys`/KRL, and `AuthorizedKeysCommand`.
///
/// Does NOT early-return an error for unknown or disallowed users: returns an empty verifier
/// (zero entries, zero trusted CAs, so authorization always fails closed) paired with a denied
/// `EffectiveServerConfig` so callers still execute key parsing and signature verification work.
pub async fn resolve_authorized_keys_verifier(
    config: &ServerConfig,
    overrides: &ServerAuthOverrides,
    username: &str,
    peer_ip: IpAddr,
    single_user: bool,
    strict_modes: bool,
) -> Result<(Arc<AuthorizedKeysVerifier>, EffectiveServerConfig)> {
    let policy_res = resolve_effective_policy(
        config,
        username,
        peer_ip,
        single_user,
        overrides.allow_virtual_users,
    );

    let (eff, account) = match policy_res {
        Ok((eff, account)) => (eff, Some(account)),
        Err(err) => {
            tracing::debug!(
                user = %username,
                %peer_ip,
                error = %err,
                "user resolution failed during authorized_keys lookup; returning empty verifier"
            );
            let mut denied_eff = config.resolve_for_login(username, &[], peer_ip);
            denied_eff.login_allowed = false;
            return Ok((Arc::new(AuthorizedKeysVerifier::new()), denied_eff));
        }
    };

    if !eff.login_allowed || !eff.pubkey_authentication {
        tracing::debug!(
            user = %username,
            %peer_ip,
            login_allowed = eff.login_allowed,
            pubkey_auth = eff.pubkey_authentication,
            deny_reason = ?eff.deny_reason,
            "policy denied public key auth; returning empty verifier"
        );
        return Ok((Arc::new(AuthorizedKeysVerifier::new()), eff));
    }

    let account = account.expect("account is Some when policy resolution succeeded");

    if let Some(ref static_verifier) = overrides.static_authorized_keys {
        let (ca_lines, revoked_bytes) = load_ca_and_revoked(&eff)?;
        if ca_lines.is_empty() && revoked_bytes.is_none() && eff.key_policy == Default::default() {
            return Ok((Arc::clone(static_verifier), eff));
        }
        let mut cloned = (**static_verifier).clone();
        if !ca_lines.is_empty() {
            let mut cas = Vec::with_capacity(ca_lines.len());
            for line in &ca_lines {
                cas.push(parse_openssh_pubkey(line)?);
            }
            cloned = cloned.with_trusted_user_cas(cas)?;
        }
        if let Some(ref bytes) = revoked_bytes {
            cloned = cloned.with_revoked_keys(RevokedKeys::parse_bytes(bytes)?);
        }
        return Ok((
            Arc::new(key_policy::attach(cloned, &eff, account, strict_modes)?),
            eff,
        ));
    }

    let mut raw_lines = read_authorized_keys_files(&eff, &account, strict_modes);
    if let Ok(Some(cmd_out)) = run_authorized_keys_command(&eff, &account, strict_modes).await {
        raw_lines.push_str(&cmd_out);
        if !raw_lines.ends_with('\n') {
            raw_lines.push('\n');
        }
    }

    let (trusted_ca_lines, revoked_bytes) = load_ca_and_revoked(&eff)?;
    let bundle = AuthorizedKeysBundle {
        raw_lines,
        trusted_ca_lines,
        revoked_bytes,
    };
    let verifier = key_policy::attach(bundle.into_verifier()?, &eff, account, strict_modes)?;
    Ok((Arc::new(verifier), eff))
}

/// Resolve an [`AuthorizedKeysBundle`] (serializable across the privsep IPC channel).
///
/// Returns an empty bundle (zero keys, zero CAs) for unknown or disallowed users instead of
/// early-returning an error so callers execute uniform key/signature verification work.
pub async fn resolve_authorized_keys_bundle(
    config: &ServerConfig,
    overrides: &ServerAuthOverrides,
    username: &str,
    peer_ip: IpAddr,
    single_user: bool,
    strict_modes: bool,
) -> Result<(AuthorizedKeysBundle, EffectiveServerConfig)> {
    let policy_res = resolve_effective_policy(
        config,
        username,
        peer_ip,
        single_user,
        overrides.allow_virtual_users,
    );

    let (eff, account) = match policy_res {
        Ok((eff, account)) => (eff, Some(account)),
        Err(err) => {
            tracing::debug!(
                user = %username,
                %peer_ip,
                error = %err,
                "user resolution failed during authorized_keys bundle lookup; returning empty bundle"
            );
            let mut denied_eff = config.resolve_for_login(username, &[], peer_ip);
            denied_eff.login_allowed = false;
            return Ok((
                AuthorizedKeysBundle {
                    raw_lines: String::new(),
                    trusted_ca_lines: Vec::new(),
                    revoked_bytes: None,
                },
                denied_eff,
            ));
        }
    };

    if !eff.login_allowed || !eff.pubkey_authentication {
        tracing::debug!(
            user = %username,
            %peer_ip,
            login_allowed = eff.login_allowed,
            pubkey_auth = eff.pubkey_authentication,
            "policy denied public key auth; returning empty bundle"
        );
        return Ok((
            AuthorizedKeysBundle {
                raw_lines: String::new(),
                trusted_ca_lines: Vec::new(),
                revoked_bytes: None,
            },
            eff,
        ));
    }

    let account = account.expect("account is Some when policy resolution succeeded");

    if eff.key_policy != Default::default() {
        return Err(OxError::Config(
            "key policy cannot be exported as a raw authorized_keys bundle".into(),
        ));
    }
    let mut raw_lines = if let Some(ref static_v) = overrides.static_authorized_keys {
        // A static verifier has no lossless text export. Never turn restricted
        // entries into bare keys or discard a revocation attached to the verifier.
        let mut out = String::new();
        for entry in static_v.entries() {
            if entry.options != oxssh_crypto::AuthorizedKeyOptions::default() {
                return Err(OxError::Config(
                    "static key options cannot be exported over privsep IPC".into(),
                ));
            }
            if static_v
                .authorize(username, &entry.public_key, peer_ip)
                .is_ok()
            {
                out.push_str(&oxssh_crypto::format_openssh_pubkey(&entry.public_key)?);
                out.push('\n');
            }
        }
        out
    } else {
        read_authorized_keys_files(&eff, &account, strict_modes)
    };

    if overrides.static_authorized_keys.is_none()
        && let Ok(Some(cmd_out)) = run_authorized_keys_command(&eff, &account, strict_modes).await
    {
        raw_lines.push_str(&cmd_out);
        if !raw_lines.ends_with('\n') {
            raw_lines.push('\n');
        }
    }

    let (trusted_ca_lines, revoked_bytes) = load_ca_and_revoked(&eff)?;
    Ok((
        AuthorizedKeysBundle {
            raw_lines,
            trusted_ca_lines,
            revoked_bytes,
        },
        eff,
    ))
}

/// Synchronous `authorized_keys` lookup for SSH3's synchronous `AuthorizedKeysLookup` hook.
///
/// Safe to call from both `current_thread` and `multi_thread` Tokio runtimes without locks.
/// Returns an empty `AuthorizedKeysVerifier` for unknown/disallowed users so SSH3 JWT
/// verification still executes dummy Ed25519 signature verification work.
pub fn resolve_authorized_keys_sync(
    config: &ServerConfig,
    overrides: &ServerAuthOverrides,
    username: &str,
    peer_ip: IpAddr,
    single_user: bool,
    strict_modes: bool,
) -> Option<AuthorizedKeysVerifier> {
    let Ok((eff, account)) = resolve_effective_policy(
        config,
        username,
        peer_ip,
        single_user,
        overrides.allow_virtual_users,
    ) else {
        return Some(AuthorizedKeysVerifier::new());
    };
    if !eff.login_allowed || !eff.pubkey_authentication {
        return Some(AuthorizedKeysVerifier::new());
    }

    let (ca_lines, revoked_bytes) = load_ca_and_revoked(&eff).ok()?;
    if let Some(ref static_v) = overrides.static_authorized_keys {
        let mut v = (**static_v).clone();
        if !ca_lines.is_empty() {
            let cas: Vec<PublicKey> = ca_lines
                .iter()
                .filter_map(|l| parse_openssh_pubkey(l).ok())
                .collect();
            v = v.with_trusted_user_cas(cas).ok()?;
        }
        if let Some(ref bytes) = revoked_bytes {
            v = v.with_revoked_keys(RevokedKeys::parse_bytes(bytes).ok()?);
        }
        return key_policy::attach(v, &eff, account, strict_modes).ok();
    }

    let raw_lines = read_authorized_keys_files(&eff, &account, strict_modes);
    let bundle = AuthorizedKeysBundle {
        raw_lines,
        trusted_ca_lines: ca_lines,
        revoked_bytes,
    };
    key_policy::attach(bundle.into_verifier().ok()?, &eff, account, strict_modes).ok()
}

pub(super) fn password_auth_enabled_in_config(config: &ServerConfig) -> bool {
    config.password_authentication
        || config
            .match_blocks
            .iter()
            .any(|m| m.password_authentication == Some(true))
}

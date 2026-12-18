use super::*;

/// Verify a password login against `EffectiveServerConfig`, optional programmatic override,
/// and (on Unix when running privileged) `/etc/shadow` SHA-256 (`$5$`) / SHA-512 (`$6$`).
pub async fn verify_password(
    config: &ServerConfig,
    overrides: &ServerAuthOverrides,
    username: &str,
    password: Zeroizing<String>,
    peer_ip: IpAddr,
    single_user: bool,
) -> Result<Option<(AuthorizedPermissions, EffectiveServerConfig)>> {
    let pw_enabled = password_auth_enabled_in_config(config);

    let (eff, _account) = match resolve_effective_policy(
        config,
        username,
        peer_ip,
        single_user,
        overrides.allow_virtual_users,
    ) {
        Ok(pair) => pair,
        Err(err) => {
            tracing::debug!(
                user = %username,
                %peer_ip,
                error = %err,
                "password auth user lookup failed"
            );
            if pw_enabled {
                let _ = std::hint::black_box(verify_shadow_crypt_hash(
                    password.as_bytes(),
                    DUMMY_SHADOW_SHA512_HASH,
                ));
            }
            return Ok(None);
        }
    };

    if !eff.login_allowed || !eff.allows_password_for(username) {
        tracing::debug!(
            user = %username,
            %peer_ip,
            login_allowed = eff.login_allowed,
            "password auth denied by policy"
        );
        if pw_enabled || eff.password_authentication {
            let _ = std::hint::black_box(verify_shadow_crypt_hash(
                password.as_bytes(),
                DUMMY_SHADOW_SHA512_HASH,
            ));
        }
        return Ok(None);
    }

    // Never fall through to a shadow hash or another verifier after a PAM
    // denial. PAM may require additional authentication or reject an account.
    if eff.use_pam {
        let user = username.to_owned();
        let accepted = tokio::task::spawn_blocking(move || {
            crate::pam::authenticate(&user, peer_ip, &password).is_ok()
        })
        .await
        .unwrap_or(false);
        return Ok(accepted.then(|| (default_authorized_permissions(), eff)));
    }

    if let Some(ref verifier) = overrides.password_verifier {
        return match verifier(username.to_owned(), password, peer_ip).await? {
            Some(perms) => Ok(Some((perms, eff))),
            None => Ok(None),
        };
    }

    if let Some(ref sync_verifier) = overrides.sync_password_verifier {
        if sync_verifier(username, &password) {
            return Ok(Some((default_authorized_permissions(), eff)));
        }
        return Ok(None);
    }

    #[cfg(unix)]
    {
        if verify_unix_shadow_password(username, &password) {
            return Ok(Some((default_authorized_permissions(), eff)));
        }
    }

    Ok(None)
}

/// Synchronous password verification helper for SSH3 HTTP Basic auth.
pub fn verify_password_sync(
    config: &ServerConfig,
    overrides: &ServerAuthOverrides,
    username: &str,
    password: &str,
    peer_ip: IpAddr,
    single_user: bool,
) -> bool {
    let pw_enabled = password_auth_enabled_in_config(config);

    let Ok((eff, _)) = resolve_effective_policy(
        config,
        username,
        peer_ip,
        single_user,
        overrides.allow_virtual_users,
    ) else {
        if pw_enabled {
            let _ = std::hint::black_box(verify_shadow_crypt_hash(
                password.as_bytes(),
                DUMMY_SHADOW_SHA512_HASH,
            ));
        }
        return false;
    };
    if !eff.login_allowed || !eff.allows_password_for(username) {
        if pw_enabled || eff.password_authentication {
            let _ = std::hint::black_box(verify_shadow_crypt_hash(
                password.as_bytes(),
                DUMMY_SHADOW_SHA512_HASH,
            ));
        }
        return false;
    }
    if !eff.allows_single_auth_method("password") {
        return false;
    }
    if eff.use_pam {
        return crate::pam::authenticate(username, peer_ip, password).is_ok();
    }
    if let Some(ref sync_v) = overrides.sync_password_verifier {
        return sync_v(username, password);
    }
    #[cfg(unix)]
    {
        verify_unix_shadow_password(username, password)
    }
    #[cfg(not(unix))]
    {
        let _ = password;
        false
    }
}

pub(super) fn is_supported_shadow_crypt_hash(hash: &str) -> bool {
    if hash.is_empty() || hash.starts_with('!') || hash.starts_with('*') {
        return false;
    }
    let Some(rest) = hash.strip_prefix('$') else {
        return false;
    };
    let Some((alg, after_alg)) = rest.split_once('$') else {
        return false;
    };
    if alg != "5" && alg != "6" {
        return false;
    }
    let after_rounds = if let Some(r_rest) = after_alg.strip_prefix("rounds=") {
        let Some((r_str, rem)) = r_rest.split_once('$') else {
            return false;
        };
        if r_str.parse::<usize>().is_err() {
            return false;
        }
        rem
    } else {
        after_alg
    };
    after_rounds.contains('$')
}

/// Scan an entire `/etc/shadow` buffer without `break`, selecting either the matching eligible
/// `$5$`/`$6$` hash or [`DUMMY_SHADOW_SHA512_HASH`], always executing `verify_shadow_crypt_hash`,
/// and returning `eligible & hash_ok`.
pub(super) fn verify_shadow_content(content: Option<&str>, username: &str, password: &str) -> bool {
    let mut selected_hash: &str = DUMMY_SHADOW_SHA512_HASH;
    let mut eligible = false;

    if let Some(text) = content {
        for line in text.lines() {
            let mut parts = line.split(':');
            let user = parts.next().unwrap_or("");
            let hash = parts.next().unwrap_or("");
            let user_matches = ct_eq_bytes(user.as_bytes(), username.as_bytes());
            let hash_supported = is_supported_shadow_crypt_hash(hash);
            if user_matches & hash_supported & !eligible {
                selected_hash = hash;
                eligible = true;
            }
        }
    }

    let hash_ok = verify_shadow_crypt_hash(password.as_bytes(), selected_hash);
    eligible & hash_ok
}

use super::*;

impl UserAccountSummary {
    pub fn to_user_identity(&self) -> UserIdentity {
        UserIdentity {
            username: self.username.clone(),
            uid: self.uid,
            gid: self.gid,
            supplementary_gids: self.supplementary_gids.clone(),
            home_dir: self.home_dir.clone(),
            shell: self.shell.clone(),
        }
    }
}

/// Look up Unix group names for `username` by inspecting `UserIdentity` + `/etc/group`.
pub fn lookup_user_group_names(username: &str) -> Vec<String> {
    #[cfg(unix)]
    {
        let identity = UserIdentity::lookup(username).ok();
        let gids: Vec<u32> = identity
            .as_ref()
            .map(|id| {
                let mut v = id.supplementary_gids.clone();
                if !v.contains(&id.gid) {
                    v.push(id.gid);
                }
                v
            })
            .unwrap_or_default();

        let mut names = Vec::new();
        if let Ok(content) = std::fs::read_to_string("/etc/group") {
            for line in content.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    continue;
                }
                let mut parts = trimmed.split(':');
                let Some(group_name) = parts.next() else {
                    continue;
                };
                let _passwd = parts.next();
                let gid = parts.next().and_then(|s| s.parse::<u32>().ok());
                let members = parts.next().unwrap_or("");
                let matched_gid = gid.is_some_and(|g| gids.contains(&g));
                let matched_member = members
                    .split(',')
                    .any(|m| !m.is_empty() && m.trim() == username);
                if (matched_gid || matched_member) && !names.iter().any(|n| n == group_name) {
                    names.push(group_name.to_owned());
                }
            }
        }
        names
    }
    #[cfg(not(unix))]
    {
        let _ = username;
        Vec::new()
    }
}

#[cfg(unix)]
pub(super) fn reject_root_alias(
    request: &str,
    resolved: &str,
    uid: u32,
    virtual_accounts: bool,
) -> Result<()> {
    if !virtual_accounts && uid == 0 && (request != "root" || resolved != "root") {
        return Err(OxError::PermissionDenied(
            "UID zero aliases are not permitted".into(),
        ));
    }
    Ok(())
}

/// Resolve an OS user account for authentication and session launch.
pub fn resolve_user_account(
    username: &str,
    single_user: bool,
    allow_virtual_users: bool,
) -> Result<UserAccountSummary> {
    if username.is_empty() || username.contains('\0') {
        return Err(OxError::AuthFailed("invalid empty username".into()));
    }

    if single_user {
        let current = UserIdentity::current()?;
        #[cfg(unix)]
        reject_root_alias(
            username,
            &current.username,
            current.uid,
            allow_virtual_users,
        )?;
        if !allow_virtual_users && current.username != username {
            return Err(OxError::AuthFailed(format!(
                "single-user mode only permits user '{}', rejected '{username}'",
                current.username
            )));
        }
        let groups = lookup_user_group_names(&current.username);
        return Ok(UserAccountSummary {
            username: username.to_owned(),
            uid: current.uid,
            gid: current.gid,
            supplementary_gids: current.supplementary_gids,
            home_dir: current.home_dir,
            shell: current.shell,
            groups,
        });
    }

    match UserIdentity::lookup(username) {
        Ok(id) => {
            #[cfg(unix)]
            reject_root_alias(username, &id.username, id.uid, allow_virtual_users)?;
            let euid = oxssh_platform::current_euid();
            if euid != 0 && euid != id.uid {
                return Err(OxError::PermissionDenied(
                    "unprivileged server cannot assume another user identity".into(),
                ));
            }
            let groups = lookup_user_group_names(&id.username);
            Ok(UserAccountSummary {
                username: id.username,
                uid: id.uid,
                gid: id.gid,
                supplementary_gids: id.supplementary_gids,
                home_dir: id.home_dir,
                shell: id.shell,
                groups,
            })
        }
        Err(err) if allow_virtual_users => {
            let current = UserIdentity::current().map_err(|_| err)?;
            let groups = lookup_user_group_names(&current.username);
            Ok(UserAccountSummary {
                username: username.to_owned(),
                uid: current.uid,
                gid: current.gid,
                supplementary_gids: current.supplementary_gids,
                home_dir: current.home_dir,
                shell: current.shell,
                groups,
            })
        }
        Err(err) => Err(err),
    }
}

/// Resolve effective server configuration and user account for `(username, peer_ip)`.
pub fn resolve_effective_policy(
    config: &ServerConfig,
    username: &str,
    peer_ip: IpAddr,
    single_user: bool,
    allow_virtual_users: bool,
) -> Result<(EffectiveServerConfig, UserAccountSummary)> {
    let account = resolve_user_account(username, single_user, allow_virtual_users)?;
    let group_refs: Vec<&str> = account.groups.iter().map(String::as_str).collect();
    let eff = config.resolve_for_login(username, &group_refs, peer_ip);
    Ok((eff, account))
}

/// Enforce `PermitRootLogin::ForcedCommandsOnly` after key/certificate authorization.
pub fn enforce_root_forced_command_policy(
    username: &str,
    eff: &EffectiveServerConfig,
    perms: &AuthorizedPermissions,
) -> Result<()> {
    if username == "root"
        && eff.permit_root_login == PermitRootLogin::ForcedCommandsOnly
        && eff
            .force_command
            .as_deref()
            .is_none_or(|cmd| cmd.trim().is_empty() || cmd.trim().eq_ignore_ascii_case("none"))
        && perms.force_command.is_none()
    {
        return Err(OxError::AuthFailed(
            "root login requires a forced command (PermitRootLogin forced-commands-only)".into(),
        ));
    }
    Ok(())
}

impl AuthorizedKeysBundle {
    /// Materialize a validated [`AuthorizedKeysVerifier`] from this bundle.
    pub fn into_verifier(self) -> Result<AuthorizedKeysVerifier> {
        let mut verifier = AuthorizedKeysVerifier::parse(&self.raw_lines);
        if !self.trusted_ca_lines.is_empty() {
            let mut cas = Vec::with_capacity(self.trusted_ca_lines.len());
            for line in &self.trusted_ca_lines {
                cas.push(parse_openssh_pubkey(line)?);
            }
            verifier = verifier.with_trusted_user_cas(cas)?;
        }
        if let Some(ref bytes) = self.revoked_bytes {
            let revoked = RevokedKeys::parse_bytes(bytes)?;
            verifier = verifier.with_revoked_keys(revoked);
        }
        Ok(verifier)
    }
}

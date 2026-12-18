//! Resolve client host trust inputs without touching the network or running helpers.
use super::*;

pub(super) fn resolve(options: &mut BTreeMap<String, String>, ctx: &TokenContext) -> Result<()> {
    if let Some(size) = options.get("requiredrsasize") {
        let bits = size
            .parse::<u32>()
            .map_err(|_| OxError::Config("invalid RequiredRSASize".into()))?;
        if bits < 1024 {
            return Err(OxError::Config(
                "RequiredRSASize must be at least 1024".into(),
            ));
        }
    }
    if let Some(list) = options.get("casignaturealgorithms") {
        let names = list.strip_prefix(['+', '-', '^']).unwrap_or(list);
        if names.split(',').any(str::is_empty) {
            return Err(OxError::Config("empty CA signature algorithm".into()));
        }
    }
    if let Some(path) = options.get_mut("revokedhostkeys")
        && !path.eq_ignore_ascii_case("none")
    {
        *path = expand_path_tokens(path, ctx)?
            .into_os_string()
            .into_string()
            .map_err(|_| OxError::Config("RevokedHostKeys path is not UTF-8".into()))?;
    }
    if let Some(cmd) = options.get_mut("knownhostscommand")
        && !cmd.eq_ignore_ascii_case("none")
    {
        let args = split_config_tokens(cmd)?;
        let program = args
            .first()
            .ok_or_else(|| OxError::Config("empty KnownHostsCommand".into()))?;
        // Never allow the target, user or presented key to choose an executable.
        if program.is_empty()
            || program.contains('%') && !program.starts_with("%d/")
            || program.strip_prefix("%d/").is_some_and(|s| s.contains('%'))
        {
            return Err(OxError::Config(
                "KnownHostsCommand requires a fixed program".into(),
            ));
        }
        let mut expanded = String::new();
        let mut chars = cmd.chars();
        while let Some(c) = chars.next() {
            if c != '%' {
                expanded.push(c);
                continue;
            }
            let t = chars
                .next()
                .ok_or_else(|| OxError::Config("trailing % in KnownHostsCommand".into()))?;
            if "HIKft%".contains(t) {
                expanded.push('%');
                expanded.push(t);
            } else {
                // Expand safe static fields once. Quote percent signs so target
                // values are never reparsed as key-dependent substitutions.
                let value = crate::tokens::expand_command(&format!("%{t}"), ctx)?;
                expanded.push_str(&value.replace('%', "%%"));
            }
        }
        *cmd = expanded;
    }
    if options
        .get("checkhostip")
        .is_some_and(|s| !s.eq_ignore_ascii_case("no"))
        && options
            .get("knownhostscommand")
            .is_some_and(|s| !s.eq_ignore_ascii_case("none"))
    {
        return Err(OxError::Config(
            "KnownHostsCommand with CheckHostIP requires unsupported address lookups".into(),
        ));
    }
    Ok(())
}

impl ResolvedHostConfig {
    /// Return the helper's argument vector, retaining key-dependent tokens.
    pub fn known_hosts_command_args(&self) -> Result<Option<Vec<String>>> {
        self.compat_options
            .get("knownhostscommand")
            .filter(|s| !s.eq_ignore_ascii_case("none"))
            .map(|s| split_config_tokens(s))
            .transpose()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn host_trust_tokens_and_argument_boundaries() {
        let cfg = ClientConfigLoader::empty()
            .with_home_dir("/tmp/host-check")
            .with_cli_options([
                "KnownHostsCommand=/bin/lookup '%n %h' %k %I %H %K %t %f %%",
                "HostName=target",
                "HostKeyAlias=alias",
                "RevokedHostKeys=~/deny",
                "RequiredRSASize=3072",
            ])
            .resolve("original")
            .unwrap();
        assert_eq!(
            cfg.known_hosts_command_args().unwrap().unwrap(),
            [
                "/bin/lookup",
                "original target",
                "alias",
                "%I",
                "%H",
                "%K",
                "%t",
                "%f",
                "%%"
            ]
        );
        assert_eq!(
            cfg.compat_options["revokedhostkeys"],
            "/tmp/host-check/deny"
        );
    }

    #[test]
    fn reject_invalid_policy_and_host_selected_executable() {
        for option in [
            "RequiredRSASize=10",
            "RequiredRSASize=not-a-number",
            "KnownHostsCommand=%h",
            "KnownHostsCommand=/usr/bin/%K",
            "KnownHostsCommand=/bin/echo %Z",
            "CASignatureAlgorithms=ssh-ed25519,",
        ] {
            assert!(
                ClientConfigLoader::empty()
                    .with_cli_options([option])
                    .resolve("example")
                    .is_err(),
                "{option}"
            );
        }
    }
}

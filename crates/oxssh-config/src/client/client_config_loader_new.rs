use super::*;

impl Default for ClientConfigLoader {
    fn default() -> Self {
        Self::new()
    }
}

impl ClientConfigLoader {
    /// Creates a loader using standard OxSSH and OpenSSH file locations:
    /// `~/.config/oxssh/config`, `~/.ssh/config`, and `/etc/ssh/ssh_config`.
    pub fn new() -> Self {
        Self {
            config_file: None,
            oxssh_config_path: Some(paths::config_dir().join("config")),
            user_config_path: Some(paths::ssh_dir().join("config")),
            system_config_path: Some(default_system_ssh_config_path()),
            inline_configs: Vec::new(),
            cli_options: Vec::new(),
            cli_overrides: CliOverrides::default(),
            local_user: None,
            local_uid: None,
            local_hostname: None,
            home_dir: None,
            allow_match_exec: true,
        }
    }

    /// Creates a loader with no default disk config files (useful for in-memory parsing/tests).
    pub fn empty() -> Self {
        Self {
            config_file: None,
            oxssh_config_path: None,
            user_config_path: None,
            system_config_path: None,
            inline_configs: Vec::new(),
            cli_options: Vec::new(),
            cli_overrides: CliOverrides::default(),
            local_user: None,
            local_uid: None,
            local_hostname: None,
            home_dir: None,
            allow_match_exec: true,
        }
    }

    /// Sets `-F <file>` (causes default oxssh/user/system config files to be skipped;
    /// `-F none` skips all config files).
    pub fn with_config_file(mut self, path: impl Into<PathBuf>) -> Self {
        self.config_file = Some(path.into());
        self
    }

    /// Overrides `~/.config/oxssh/config` path (or disables it with `None`).
    pub fn with_oxssh_config(mut self, path: Option<PathBuf>) -> Self {
        self.oxssh_config_path = path;
        self
    }

    /// Overrides `~/.ssh/config` path (or disables it with `None`).
    pub fn with_user_config(mut self, path: Option<PathBuf>) -> Self {
        self.user_config_path = path;
        self
    }

    /// Overrides `/etc/ssh/ssh_config` path (or disables it with `None`).
    pub fn with_system_config(mut self, path: Option<PathBuf>) -> Self {
        self.system_config_path = path;
        self
    }

    /// Appends an in-memory configuration text with an associated base directory for `Include`.
    pub fn with_inline_config(
        mut self,
        base_dir: impl Into<PathBuf>,
        content: impl Into<String>,
    ) -> Self {
        self.inline_configs.push((base_dir.into(), content.into()));
        self
    }

    /// Adds `-o Key=Value` option strings (evaluated in order before config files).
    pub fn with_cli_options<I, S>(mut self, opts: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.cli_options.extend(opts.into_iter().map(Into::into));
        self
    }

    /// Sets dedicated CLI flag overrides (highest precedence).
    pub fn with_cli_overrides(mut self, overrides: CliOverrides) -> Self {
        self.cli_overrides = overrides;
        self
    }

    /// Overrides local username (`%u` / `Match localuser`).
    pub fn with_local_user(mut self, user: impl Into<String>) -> Self {
        self.local_user = Some(user.into());
        self
    }

    /// Overrides local UID (`%i`).
    pub fn with_local_uid(mut self, uid: u32) -> Self {
        self.local_uid = Some(uid);
        self
    }

    /// Overrides local hostname (`%l` / `%L`).
    pub fn with_local_hostname(mut self, host: impl Into<String>) -> Self {
        self.local_hostname = Some(host.into());
        self
    }

    /// Overrides home directory (`%d` / `~`).
    pub fn with_home_dir(mut self, home: impl Into<PathBuf>) -> Self {
        self.home_dir = Some(home.into());
        self
    }

    /// Enables or disables `Match exec` command execution.
    pub fn with_allow_match_exec(mut self, allow: bool) -> Self {
        self.allow_match_exec = allow;
        self
    }

    /// Resolves configuration for `target_host` using the system DNS resolver.
    pub fn resolve(&self, target_host: &str) -> Result<ResolvedHostConfig> {
        self.resolve_with_resolver(target_host, &SystemHostnameResolver)
    }

    /// Resolves configuration for `target_host` using a custom [`HostnameResolver`].
    pub fn resolve_with_resolver(
        &self,
        target_host: &str,
        resolver: &dyn HostnameResolver,
    ) -> Result<ResolvedHostConfig> {
        let env = EvalEnv {
            local_user: self.local_user.clone().unwrap_or_else(detect_local_user),
            local_uid: self.local_uid.unwrap_or_else(detect_local_uid),
            local_hostname: self
                .local_hostname
                .clone()
                .unwrap_or_else(detect_local_hostname),
            home_dir: self
                .home_dir
                .clone()
                .or_else(dirs::home_dir)
                .unwrap_or_else(|| PathBuf::from(".")),
            allow_match_exec: self.allow_match_exec,
        };

        let sources = self.collect_sources(&env.home_dir)?;

        // Build base state from CLI overrides and `-o` options (highest precedence).
        let mut base = PartialClientConfig::default();
        base.apply_cli_overrides(&self.cli_overrides);
        for opt_line in &self.cli_options {
            let mut dummy_flags = PassFlags::default();
            apply_directive_line(
                opt_line,
                &mut base,
                true,
                &PassContext {
                    original_host: target_host,
                    match_host: target_host,
                    is_final: false,
                    env: &env,
                },
                &mut dummy_flags,
                None,
                &mut Vec::new(),
                0,
            )?;
        }

        // Pass 1: initial resolution.
        let mut pass1_flags = PassFlags::default();
        let pass1 = evaluate_sources(
            &base,
            &sources,
            &PassContext {
                original_host: target_host,
                match_host: target_host,
                is_final: false,
                env: &env,
            },
            &mut pass1_flags,
        )?;

        // Canonicalization check between Pass 1 and Pass 2.
        let canon_mode = pass1.canonicalize_hostname.unwrap_or_default();
        let has_proxy = pass1.proxy_jump.as_ref().is_some_and(|j| !j.is_empty())
            || pass1.proxy_command.as_ref().is_some_and(|c| c.is_some());

        let should_canonicalize = match canon_mode {
            CanonicalizeHostname::No => false,
            CanonicalizeHostname::Yes => !has_proxy,
            CanonicalizeHostname::Always => true,
        };

        let mut match_host = target_host.to_string();
        if let Some(template) = &pass1.hostname {
            match_host = expand_hostname_tokens(template, target_host)?;
        }

        if should_canonicalize {
            let candidate = match_host.clone();
            let max_dots = pass1.canonicalize_max_dots.unwrap_or(1);
            let domains = pass1.canonical_domains.as_deref().unwrap_or(&[]);
            let fallback_local = pass1.canonicalize_fallback_local.unwrap_or(true);

            let is_ip = candidate.parse::<IpAddr>().is_ok();
            let dot_count = candidate.matches('.').count() as u32;

            if !is_ip && !candidate.ends_with('.') && dot_count <= max_dots && !domains.is_empty() {
                let mut found = None;
                for domain in domains {
                    let clean_domain = domain.trim_start_matches('.');
                    if clean_domain.is_empty() {
                        continue;
                    }
                    let fqdn = format!("{candidate}.{clean_domain}");
                    if resolver.resolves(&fqdn) {
                        found = Some(fqdn);
                        break;
                    }
                }
                if let Some(fqdn) = found {
                    match_host = fqdn;
                } else if !fallback_local {
                    return Err(OxError::Config(format!(
                        "could not resolve hostname '{candidate}' in CanonicalDomains"
                    )));
                }
            }
        }

        // A final pass only fills unset options. Clearing the first pass would
        // discard Host-alias restrictions and let earlier Match final clauses
        // replace policy already selected on the initial pass.
        let mut current = pass1;
        // Freeze the expanded HostName so a template such as %h.example
        // cannot be expanded twice, and re-match Host against the result.
        current.hostname = Some("%h".into());
        if should_canonicalize || pass1_flags.saw_final_match {
            current = evaluate_sources(
                &current,
                &sources,
                &PassContext {
                    original_host: target_host,
                    match_host: &match_host,
                    is_final: true,
                    env: &env,
                },
                &mut PassFlags::default(),
            )?;
        }
        check_trust_options(&current.compat_options)?;
        current.finalize(target_host, &match_host, &env)
    }
}

use super::*;

impl ServerConfig {
    /// Validates configuration invariants (used by `oxsshd -t`).
    pub fn validate(&self) -> Result<()> {
        self.validate_auth_policy()?;
        if !(1..=4096).contains(&self.relay_custody_ram_mb)
            || self
                .match_blocks
                .iter()
                .filter_map(|m| m.relay_custody_ram_mb)
                .any(|mb| !(1..=4096).contains(&mb))
        {
            return Err(OxError::Config(
                "RelayCustodyRamMb must be in 1..=4096".into(),
            ));
        }
        if !self.udp_enabled && !self.tcp_enabled {
            return Err(OxError::Config(
                "at least one of udp_enabled or tcp_enabled must be true".into(),
            ));
        }
        if self.ipv6_only && self.listen_addrs.iter().any(SocketAddr::is_ipv4) {
            return Err(OxError::Config(
                "IPv4 listener with IPv6-only policy".into(),
            ));
        }
        if self.listen_addrs.is_empty() {
            return Err(OxError::Config(
                "listen_addrs must contain at least one socket address".into(),
            ));
        }
        if self.max_startups.start == 0 {
            return Err(OxError::Config("max_startups.start must be >= 1".into()));
        }
        if self.max_startups.rate > 100 {
            return Err(OxError::Config("max_startups.rate must be 0..=100".into()));
        }
        if self.max_startups.full < self.max_startups.start {
            return Err(OxError::Config(
                "max_startups.full must be >= max_startups.start".into(),
            ));
        }
        if self.max_startups_per_ip == 0 {
            return Err(OxError::Config("max_startups_per_ip must be >= 1".into()));
        }
        if self.max_connections == 0 {
            return Err(OxError::Config("max_connections must be >= 1".into()));
        }
        if self.max_auth_tries == 0 {
            return Err(OxError::Config("max_auth_tries must be >= 1".into()));
        }
        if let Some(ref cmd) = self.authorized_keys_command {
            let trimmed = cmd.trim();
            if !trimmed.eq_ignore_ascii_case("none") {
                if !Path::new(trimmed).is_absolute() {
                    return Err(OxError::Config(format!(
                        "authorized_keys_command '{trimmed}' must be an absolute path"
                    )));
                }
                if self
                    .authorized_keys_command_user
                    .as_deref()
                    .is_none_or(|u| u.trim().is_empty())
                {
                    return Err(OxError::Config(
                        "authorized_keys_command requires authorized_keys_command_user".into(),
                    ));
                }
            }
        }
        if let Some(ref chroot) = self.chroot_directory {
            let s = chroot.to_string_lossy();
            if !s.eq_ignore_ascii_case("none") && !chroot.is_absolute() {
                return Err(OxError::Config(format!(
                    "chroot_directory '{}' must be an absolute path",
                    chroot.display()
                )));
            }
        }
        if !self.ssh3_url_path.starts_with('/') {
            return Err(OxError::Config(format!(
                "ssh3_url_path '{}' must start with '/'",
                self.ssh3_url_path
            )));
        }
        if self.privsep_user.trim().is_empty() {
            return Err(OxError::Config("privsep_user must not be empty".into()));
        }
        if !(MIN_ZERO_RTT_SIBLING_WINDOW_MS..=MAX_ZERO_RTT_SIBLING_WINDOW_MS)
            .contains(&self.zero_rtt_sibling_window_ms)
        {
            return Err(OxError::Config(format!(
                "zero_rtt_sibling_window_ms {} must be in {}..={}",
                self.zero_rtt_sibling_window_ms,
                MIN_ZERO_RTT_SIBLING_WINDOW_MS,
                MAX_ZERO_RTT_SIBLING_WINDOW_MS
            )));
        }
        if !(MIN_ZERO_RTT_CHALLENGE_POOL_SIZE..=MAX_ZERO_RTT_CHALLENGE_POOL_SIZE)
            .contains(&self.zero_rtt_challenge_pool_size)
        {
            return Err(OxError::Config(format!(
                "zero_rtt_challenge_pool_size {} must be in {}..={}",
                self.zero_rtt_challenge_pool_size,
                MIN_ZERO_RTT_CHALLENGE_POOL_SIZE,
                MAX_ZERO_RTT_CHALLENGE_POOL_SIZE
            )));
        }
        if !(1..=4096).contains(&self.relay_custody_ram_mb) {
            return Err(OxError::Config(format!(
                "relay_custody_ram_mb {} must be in 1..=4096",
                self.relay_custody_ram_mb
            )));
        }
        if self.x11_display_offset > 60_000 {
            return Err(OxError::Config(format!(
                "x11_display_offset {} is out of range",
                self.x11_display_offset
            )));
        }
        if self.per_source_penalties.enabled
            && self.per_source_penalties.max_secs < self.per_source_penalties.min_secs
        {
            return Err(OxError::Config(
                "per_source_penalties.max_secs must be >= min_secs".into(),
            ));
        }
        for entry in &self.per_source_penalty_exempt_list {
            validate_address_pattern(entry)?;
        }
        validate_permit_open_list(&self.permit_open)?;
        validate_permit_listen_list(&self.permit_listen)?;

        for (idx, block) in self.match_blocks.iter().enumerate() {
            if !block.has_criteria() {
                return Err(OxError::Config(format!(
                    "match block #{idx} must specify at least one of all, user, group, or address"
                )));
            }
            if let Some(ref addrs) = block.address {
                for a in addrs {
                    validate_address_pattern(a)?;
                }
            }
            if let Some(ref po) = block.permit_open {
                validate_permit_open_list(po)?;
            }
            if let Some(ref pl) = block.permit_listen {
                validate_permit_listen_list(pl)?;
            }
            if let Some(ref cmd) = block.authorized_keys_command {
                let trimmed = cmd.trim();
                if !trimmed.eq_ignore_ascii_case("none") && !Path::new(trimmed).is_absolute() {
                    return Err(OxError::Config(format!(
                        "match block #{idx} authorized_keys_command '{trimmed}' must be an absolute path"
                    )));
                }
            }
            if let Some(ref chroot) = block.chroot_directory {
                let s = chroot.to_string_lossy();
                if !s.eq_ignore_ascii_case("none") && !chroot.is_absolute() {
                    return Err(OxError::Config(format!(
                        "match block #{idx} chroot_directory '{}' must be an absolute path",
                        chroot.display()
                    )));
                }
            }
        }

        Ok(())
    }

    /// Dumps the global effective server configuration in `sshd -T` format.
    pub fn dump_effective(&self) -> String {
        let mut eff = self.base_effective();
        if eff.disable_forwarding {
            eff.allow_tcp_forwarding = AllowForwarding::No;
            eff.allow_udp_forwarding = AllowForwarding::No;
            eff.allow_stream_local_forwarding = AllowForwarding::No;
            eff.allow_agent_forwarding = false;
            eff.x11_forwarding = false;
            eff.permit_tunnel = PermitTunnel::No;
        }
        eff.dump_effective()
    }

    pub(super) fn base_effective(&self) -> EffectiveServerConfig {
        EffectiveServerConfig {
            listen_addrs: self.listen_addrs.clone(),
            udp_enabled: self.udp_enabled,
            tcp_enabled: self.tcp_enabled,
            host_keys: self.host_keys.clone(),
            host_certificates: self.host_certificates.clone(),
            trusted_user_ca_keys: self.trusted_user_ca_keys.clone(),
            revoked_keys: self.revoked_keys.clone(),
            authorized_keys_files: self.authorized_keys_files.clone(),
            authorized_keys_command: self.authorized_keys_command.clone(),
            authorized_keys_command_user: self.authorized_keys_command_user.clone(),
            allow_users: self.allow_users.clone(),
            deny_users: self.deny_users.clone(),
            allow_groups: self.allow_groups.clone(),
            deny_groups: self.deny_groups.clone(),
            permit_root_login: self.permit_root_login,
            password_authentication: self.password_authentication,
            pubkey_authentication: self.pubkey_authentication,
            kbd_interactive_authentication: self.kbd_interactive_authentication,
            use_pam: self.use_pam,
            refuse_connection: self.refuse_connection,
            authentication_methods: self.authentication_methods.clone(),
            key_policy: self.key_policy.clone(),
            allow_tcp_forwarding: self.allow_tcp_forwarding,
            allow_udp_forwarding: self.allow_udp_forwarding,
            allow_stream_local_forwarding: self.allow_stream_local_forwarding,
            allow_agent_forwarding: self.allow_agent_forwarding,
            gateway_ports: self.gateway_ports,
            x11_forwarding: self.x11_forwarding,
            x11_display_offset: self.x11_display_offset,
            x11_use_localhost: self.x11_use_localhost,
            permit_tunnel: self.permit_tunnel,
            permit_tty: self.permit_tty,
            permit_open: self.permit_open.clone(),
            permit_listen: self.permit_listen.clone(),
            extra_permit_open: Vec::new(),
            extra_permit_listen: Vec::new(),
            disable_forwarding: self.disable_forwarding,
            force_command: self.force_command.clone(),
            chroot_directory: self.chroot_directory.clone(),
            banner: self.banner.clone(),
            print_motd: self.print_motd,
            accept_env: self.accept_env.clone(),
            set_env: self.set_env.clone(),
            subsystems: self.subsystems.clone(),
            max_startups: self.max_startups,
            max_startups_per_ip: self.max_startups_per_ip,
            max_connections: self.max_connections,
            max_sessions: self.max_sessions,
            max_auth_tries: self.max_auth_tries,
            login_grace_time_secs: self.login_grace_time_secs,
            per_source_penalties: self.per_source_penalties.clone(),
            per_source_penalty_exempt_list: self.per_source_penalty_exempt_list.clone(),
            session_timeout_secs: self.session_timeout_secs,
            zero_rtt_sibling_window_ms: self.zero_rtt_sibling_window_ms,
            zero_rtt_challenge_pool_size: self.zero_rtt_challenge_pool_size,
            permit_bulk_relay: self.permit_bulk_relay,
            relay_custody_ram_mb: self.relay_custody_ram_mb,
            permit_rich_transport: self.permit_rich_transport,
            require_post_quantum: self.require_post_quantum,
            ssh3_enabled: self.ssh3_enabled,
            ssh3_url_path: self.ssh3_url_path.clone(),
            privsep_user: self.privsep_user.clone(),
            login_allowed: true,
            deny_reason: None,
        }
    }
}

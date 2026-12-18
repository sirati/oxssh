use super::*;

impl PartialClientConfig {
    pub(super) fn finalize(
        self,
        original_host: &str,
        match_host: &str,
        env: &EvalEnv,
    ) -> Result<ResolvedHostConfig> {
        let hostname = match self.hostname {
            Some(ref template) => expand_hostname_tokens(template, match_host)?,
            None => match_host.to_string(),
        };
        let user = self.user.unwrap_or_else(|| env.local_user.clone());
        let port = self.port.unwrap_or(DEFAULT_OXSSH_PORT);
        let proxy_jump = self.proxy_jump.unwrap_or_default();
        let jump_host = if proxy_jump.is_empty() {
            None
        } else {
            Some(
                proxy_jump
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(","),
            )
        };
        let tunnel_device = self.tunnel_device.unwrap_or_default();

        let token_ctx = TokenContext {
            remote_host: hostname.clone(),
            original_host: original_host.to_string(),
            remote_port: port,
            remote_user: user.clone(),
            local_user: env.local_user.clone(),
            local_uid: env.local_uid,
            local_hostname: env.local_hostname.clone(),
            home_dir: env.home_dir.clone(),
            host_key_alias: self.host_key_alias.clone(),
            jump_host,
            tunnel_device: tunnel_device.local.map(|n| format!("tun{n}")),
        };

        let identity_files = if self.identity_files.is_empty() && !self.identity_files_explicit_none
        {
            // Match OpenSSH's default search order. Explicit IdentityFile
            // entries (including "none") suppress these defaults.
            [
                "id_rsa",
                "id_ecdsa",
                "id_ecdsa_sk",
                "id_ed25519",
                "id_ed25519_sk",
                "id_mldsa44_ed25519",
            ]
            .map(|name| env.home_dir.join(".ssh").join(name))
            .into()
        } else {
            self.identity_files
                .iter()
                .map(|p| expand_path_tokens(p, &token_ctx))
                .collect::<Result<Vec<_>>>()?
        };

        let certificate_files = self
            .certificate_files
            .iter()
            .map(|p| expand_path_tokens(p, &token_ctx))
            .collect::<Result<Vec<_>>>()?;

        let identity_agent = match self.identity_agent {
            None => IdentityAgent::Default,
            Some(IdentityAgentRaw::Disabled) => IdentityAgent::Disabled,
            Some(IdentityAgentRaw::SshAuthSock) => IdentityAgent::SshAuthSock,
            Some(IdentityAgentRaw::Path(p)) => {
                IdentityAgent::Path(expand_path_tokens(&p, &token_ctx)?)
            }
        };

        let forward_agent = match self.forward_agent {
            None | Some(ForwardAgentRaw::No) => ForwardAgent::No,
            Some(ForwardAgentRaw::Yes) => ForwardAgent::Yes,
            Some(ForwardAgentRaw::EnvVar(v)) => ForwardAgent::EnvVar(v),
            Some(ForwardAgentRaw::Path(p)) => {
                ForwardAgent::Path(expand_path_tokens(&p, &token_ctx)?)
            }
        };

        let gateway_ports = self.gateway_ports.unwrap_or(false);
        let clear_all_forwardings = self.clear_all_forwardings.unwrap_or(false);

        let expand_forwards = |list: Vec<PendingForward>| -> Result<Vec<ForwardSpec>> {
            if clear_all_forwardings {
                return Ok(Vec::new());
            }
            let mut out = Vec::with_capacity(list.len());
            for item in list {
                let spec = finalize_forward_spec(
                    item.spec,
                    item.bind_implicit && gateway_ports,
                    &token_ctx,
                )?;
                if !out.contains(&spec) {
                    out.push(spec);
                }
            }
            Ok(out)
        };

        let local_forwards = expand_forwards(self.local_forwards)?;
        let remote_forwards = expand_forwards(self.remote_forwards)?;
        let dynamic_forwards = expand_forwards(self.dynamic_forwards)?;

        let proxy_command = match self.proxy_command.flatten() {
            Some(cmd) => Some(crate::tokens::expand_command(&cmd, &token_ctx)?),
            None => None,
        };
        let remote_command = match self.remote_command.flatten() {
            Some(cmd) => Some(crate::tokens::expand_command(&cmd, &token_ctx)?),
            None => None,
        };
        let local_command = match self.local_command.flatten() {
            Some(cmd) => Some(crate::tokens::expand_command(&cmd, &token_ctx)?),
            None => None,
        };
        let control_path = match self.control_path.flatten() {
            Some(raw) => Some(expand_path_tokens(&raw, &token_ctx)?),
            None => None,
        };

        let user_known_hosts_files = match self.user_known_hosts_files {
            Some(paths) => paths
                .iter()
                .map(|p| expand_path_tokens(p, &token_ctx))
                .collect::<Result<Vec<_>>>()?,
            None => vec![
                env.home_dir.join(".ssh").join("known_hosts"),
                env.home_dir.join(".ssh").join("known_hosts2"),
            ],
        };

        let global_known_hosts_files = match self.global_known_hosts_files {
            Some(paths) => paths
                .iter()
                .map(|p| expand_path_tokens(p, &token_ctx))
                .collect::<Result<Vec<_>>>()?,
            None => vec![
                PathBuf::from("/etc/ssh/ssh_known_hosts"),
                PathBuf::from("/etc/ssh/ssh_known_hosts2"),
            ],
        };

        let mut compat_options = self.compat_options;
        host_trust::resolve(&mut compat_options, &token_ctx)?;
        let mut cfg = ResolvedHostConfig {
            original_host: original_host.to_string(),
            hostname,
            user,
            port,
            identity_files,
            certificate_files,
            identity_agent,
            identities_only: self.identities_only.unwrap_or(false),
            forward_agent,
            local_forwards,
            remote_forwards,
            dynamic_forwards,
            stdio_forward: self.stdio_forward,
            clear_all_forwardings,
            gateway_ports,
            exit_on_forward_failure: self.exit_on_forward_failure.unwrap_or(false),
            proxy_jump,
            proxy_command,
            request_tty: self.request_tty.unwrap_or_default(),
            remote_command,
            local_command,
            permit_local_command: self.permit_local_command.unwrap_or(false),
            send_env: self.send_env,
            set_env: self.set_env,
            strict_host_key_checking: self.strict_host_key_checking.unwrap_or_default(),
            user_known_hosts_files,
            global_known_hosts_files,
            hash_known_hosts: self.hash_known_hosts.unwrap_or(false),
            host_key_alias: self.host_key_alias,
            control_master: self.control_master.unwrap_or_default(),
            control_path,
            control_persist: self.control_persist.unwrap_or_default(),
            escape_char: self.escape_char.unwrap_or_default(),
            address_family: self.address_family.unwrap_or_default(),
            bind_address: self.bind_address.flatten(),
            bind_interface: self.bind_interface.flatten(),
            connect_timeout_secs: self.connect_timeout_secs.flatten(),
            connection_attempts: self.connection_attempts.unwrap_or(1),
            server_alive_interval_secs: self.server_alive_interval_secs.unwrap_or(0),
            server_alive_count_max: self.server_alive_count_max.unwrap_or(3),
            batch_mode: self.batch_mode.unwrap_or(false),
            password_authentication: self.password_authentication.unwrap_or(true),
            pubkey_authentication: self.pubkey_authentication.unwrap_or_default(),
            kbd_interactive_authentication: self.kbd_interactive_authentication.unwrap_or(true),
            forward_x11: self.forward_x11.unwrap_or(false),
            forward_x11_trusted: self.forward_x11_trusted.unwrap_or(false),
            forward_x11_timeout_secs: self.forward_x11_timeout_secs.unwrap_or(1200),
            xauth_location: self
                .xauth_location
                .unwrap_or_else(|| PathBuf::from("/usr/bin/xauth")),
            tunnel: self.tunnel.unwrap_or_default(),
            tunnel_device,
            compression: self.compression.unwrap_or(false),
            obscure_keystroke_timing: self.obscure_keystroke_timing.unwrap_or_default(),
            stream_local_bind_mask: self.stream_local_bind_mask.unwrap_or(0o0177),
            stream_local_bind_unlink: self.stream_local_bind_unlink.unwrap_or(false),
            fork_after_authentication: self.fork_after_authentication.unwrap_or(false),
            stdin_null: self.stdin_null.unwrap_or(false),
            session_type: self.session_type.unwrap_or_default(),
            tag: self.tag,
            log_level: self.log_level.unwrap_or_default(),
            ignore_unknown: self.ignore_unknown,
            refuse_connection: self.refuse_connection.unwrap_or(false),
            add_keys_to_agent: self.add_keys_to_agent.unwrap_or_default(),
            canonicalize_hostname: self.canonicalize_hostname.unwrap_or_default(),
            canonical_domains: self.canonical_domains.unwrap_or_default(),
            canonicalize_max_dots: self.canonicalize_max_dots.unwrap_or(1),
            canonicalize_fallback_local: self.canonicalize_fallback_local.unwrap_or(true),
            transport_mode: self.transport_mode.unwrap_or_default(),
            quic_port: self.quic_port,
            udpmux_links: self.udpmux_links.unwrap_or(DEFAULT_UDPMUX_LINKS),
            redundancy_mode: self.redundancy_mode.unwrap_or_default(),
            persist_session_explicit: self.persist_session.is_some(),
            persist_session: self.persist_session.unwrap_or(false),
            restore_session: self.restore_session.flatten(),
            zero_rtt_explicit: self.zero_rtt.is_some(),
            zero_rtt: self.zero_rtt.unwrap_or(false),
            url_path: self
                .url_path
                .unwrap_or_else(|| DEFAULT_SSH3_URL_PATH.to_string()),
            screen_diff: self.screen_diff.unwrap_or_default(),
            predictive_echo: self.predictive_echo.unwrap_or_default(),
            predict_underline: self.predict_underline.unwrap_or(true),
            predict_threshold_ms: self
                .predict_threshold_ms
                .unwrap_or(DEFAULT_PREDICT_THRESHOLD_MS),
            shell_assist: self.shell_assist.unwrap_or(false),
            shell_assist_max_history: self
                .shell_assist_max_history
                .unwrap_or(DEFAULT_SHELL_ASSIST_MAX_HISTORY),
            nested_terminal_passthrough: self.nested_terminal_passthrough.unwrap_or(false),
            alt_hostnames: self.alt_hostnames,
            multipath: self.multipath.unwrap_or_default(),
            require_post_quantum: self.require_post_quantum.unwrap_or(false),
            tcp_companion: self.tcp_companion.unwrap_or_default(),
            trusted_proxy_jump: self.trusted_proxy_jump,
            rich_transport_fd: self.rich_transport_fd.flatten(),
            bulk_ram_mb: self.bulk_ram_mb.unwrap_or(DEFAULT_BULK_RAM_MB),
            sftp_bulk: self.sftp_bulk.flatten().unwrap_or(false),
            sftp_bulk_auto: self.sftp_bulk.flatten().is_none(),
            compat_options,
        };
        authentication::apply(&mut cfg)?;
        Ok(cfg)
    }
}

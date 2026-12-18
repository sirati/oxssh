use super::*;

impl ClientConfigLoader {
    pub(super) fn collect_sources(&self, home_dir: &Path) -> Result<Vec<ConfigSource>> {
        let mut sources = Vec::new();

        for (base_dir, text) in &self.inline_configs {
            sources.push(ConfigSource::Inline {
                base_dir: base_dir.clone(),
                content: text.clone(),
            });
        }

        if let Some(ref custom) = self.config_file {
            if custom == Path::new("none") {
                return Ok(sources);
            }
            let expanded = expand_tilde(&custom.to_string_lossy(), home_dir);
            if !expanded.exists() {
                return Err(OxError::Config(format!(
                    "configuration file '{}' does not exist",
                    expanded.display()
                )));
            }
            sources.push(ConfigSource::File(expanded));
            return Ok(sources);
        }

        for path in [
            &self.oxssh_config_path,
            &self.user_config_path,
            &self.system_config_path,
        ]
        .into_iter()
        .flatten()
        {
            let expanded = expand_tilde(&path.to_string_lossy(), home_dir);
            if expanded.is_file() {
                sources.push(ConfigSource::File(expanded));
            }
        }

        Ok(sources)
    }
}

/// Convenience function resolving `target_host` from standard config locations.
pub fn resolve_host_config(target_host: &str) -> Result<ResolvedHostConfig> {
    ClientConfigLoader::new().resolve(target_host)
}

/// Convenience function resolving `target_host` purely from an in-memory `ssh_config` string.
pub fn resolve_from_str(config_str: &str, target_host: &str) -> Result<ResolvedHostConfig> {
    ClientConfigLoader::empty()
        .with_inline_config(PathBuf::from("."), config_str)
        .resolve(target_host)
}

/// Formats a [`ResolvedHostConfig`] in `ssh -G` lowercase `option value` format.
#[allow(non_snake_case)]
pub fn format_ssh_G(cfg: &ResolvedHostConfig) -> String {
    let mut out = String::with_capacity(2048);
    let yn = |b: bool| if b { "yes" } else { "no" };

    out.push_str(&format!("hostname {}\n", cfg.hostname));
    out.push_str(&format!("user {}\n", cfg.user));
    out.push_str(&format!("port {}\n", cfg.port));
    out.push_str(&format!("addressfamily {}\n", cfg.address_family));
    out.push_str(&format!("batchmode {}\n", yn(cfg.batch_mode)));
    out.push_str(&format!("canonicalizehostname {}\n", cfg.canonicalize_hostname));
    out.push_str(&format!("canonicalizemaxdots {}\n", cfg.canonicalize_max_dots));
    out.push_str(&format!(
        "canonicalizefallbacklocal {}\n",
        yn(cfg.canonicalize_fallback_local)
    ));
    if !cfg.canonical_domains.is_empty() {
        out.push_str(&format!("canonicaldomains {}\n", cfg.canonical_domains.join(" ")));
    }
    out.push_str(&format!(
        "clearallforwardings {}\n",
        yn(cfg.clear_all_forwardings)
    ));
    out.push_str(&format!("compression {}\n", yn(cfg.compression)));
    out.push_str(&format!("connectionattempts {}\n", cfg.connection_attempts));
    if let Some(t) = cfg.connect_timeout_secs {
        out.push_str(&format!("connecttimeout {t}\n"));
    }
    out.push_str(&format!("controlmaster {}\n", cfg.control_master));
    out.push_str(&format!(
        "controlpath {}\n",
        cfg.control_path
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "none".into())
    ));
    out.push_str(&format!("controlpersist {}\n", cfg.control_persist));
    out.push_str(&format!("escapechar {}\n", cfg.escape_char));
    out.push_str(&format!(
        "exitonforwardfailure {}\n",
        yn(cfg.exit_on_forward_failure)
    ));
    out.push_str(&format!(
        "forkafterauthentication {}\n",
        yn(cfg.fork_after_authentication)
    ));
    out.push_str(&format!("forwardagent {}\n", cfg.forward_agent));
    out.push_str(&format!("forwardx11 {}\n", yn(cfg.forward_x11)));
    out.push_str(&format!("forwardx11trusted {}\n", yn(cfg.forward_x11_trusted)));
    out.push_str(&format!("forwardx11timeout {}\n", cfg.forward_x11_timeout_secs));
    out.push_str(&format!("gatewayports {}\n", yn(cfg.gateway_ports)));
    out.push_str(&format!("hashknownhosts {}\n", yn(cfg.hash_known_hosts)));
    if let Some(ref alias) = cfg.host_key_alias {
        out.push_str(&format!("hostkeyalias {alias}\n"));
    }
    out.push_str(&format!("identitiesonly {}\n", yn(cfg.identities_only)));
    out.push_str(&format!("identityagent {}\n", cfg.identity_agent));
    out.push_str(&format!(
        "kbdinteractiveauthentication {}\n",
        yn(cfg.kbd_interactive_authentication)
    ));
    out.push_str(&format!("loglevel {}\n", cfg.log_level));
    out.push_str(&format!(
        "obscurekeystroketiming {}\n",
        cfg.obscure_keystroke_timing
    ));
    out.push_str(&format!(
        "passwordauthentication {}\n",
        yn(cfg.password_authentication)
    ));
    out.push_str(&format!("permitlocalcommand {}\n", yn(cfg.permit_local_command)));
    out.push_str(&format!("pubkeyauthentication {}\n", cfg.pubkey_authentication));
    out.push_str(&format!("refuseconnection {}\n", yn(cfg.refuse_connection)));
    out.push_str(&format!("requesttty {}\n", cfg.request_tty));
    out.push_str(&format!(
        "serveraliveinterval {}\n",
        cfg.server_alive_interval_secs
    ));
    out.push_str(&format!("serveralivecountmax {}\n", cfg.server_alive_count_max));
    out.push_str(&format!("sessiontype {}\n", cfg.session_type));
    out.push_str(&format!("stdinnull {}\n", yn(cfg.stdin_null)));
    out.push_str(&format!(
        "streamlocalbindmask {:04o}\n",
        cfg.stream_local_bind_mask
    ));
    out.push_str(&format!(
        "streamlocalbindunlink {}\n",
        yn(cfg.stream_local_bind_unlink)
    ));
    out.push_str(&format!(
        "stricthostkeychecking {}\n",
        cfg.strict_host_key_checking
    ));
    out.push_str(&format!("tunnel {}\n", cfg.tunnel));
    out.push_str(&format!("tunneldevice {}\n", cfg.tunnel_device));
    out.push_str(&format!("xauthlocation {}\n", cfg.xauth_location.display()));
    out.push_str(&format!("addkeystoagent {}\n", cfg.add_keys_to_agent));

    if let Some(ref b) = cfg.bind_address {
        out.push_str(&format!("bindaddress {b}\n"));
    }
    if let Some(ref b) = cfg.bind_interface {
        out.push_str(&format!("bindinterface {b}\n"));
    }
    if let Some(ref tag) = cfg.tag {
        out.push_str(&format!("tag {tag}\n"));
    }
    if !cfg.proxy_jump.is_empty() {
        let joined: Vec<String> = cfg.proxy_jump.iter().map(ToString::to_string).collect();
        out.push_str(&format!("proxyjump {}\n", joined.join(",")));
    }
    if let Some(ref pc) = cfg.proxy_command {
        out.push_str(&format!("proxycommand {pc}\n"));
    }
    if let Some(ref rc) = cfg.remote_command {
        out.push_str(&format!("remotecommand {rc}\n"));
    }
    if let Some(ref lc) = cfg.local_command {
        out.push_str(&format!("localcommand {lc}\n"));
    }
    for id in &cfg.identity_files {
        out.push_str(&format!("identityfile {}\n", id.display()));
    }
    for cert in &cfg.certificate_files {
        out.push_str(&format!("certificatefile {}\n", cert.display()));
    }
    if !cfg.user_known_hosts_files.is_empty() {
        let joined: Vec<String> = cfg
            .user_known_hosts_files
            .iter()
            .map(|p| p.display().to_string())
            .collect();
        out.push_str(&format!("userknownhostsfile {}\n", joined.join(" ")));
    } else {
        out.push_str("userknownhostsfile none\n");
    }
    if !cfg.global_known_hosts_files.is_empty() {
        let joined: Vec<String> = cfg
            .global_known_hosts_files
            .iter()
            .map(|p| p.display().to_string())
            .collect();
        out.push_str(&format!("globalknownhostsfile {}\n", joined.join(" ")));
    } else {
        out.push_str("globalknownhostsfile none\n");
    }
    for f in &cfg.local_forwards {
        out.push_str(&format!("localforward {}\n", format_forward_spec(f)));
    }
    for f in &cfg.remote_forwards {
        out.push_str(&format!("remoteforward {}\n", format_forward_spec(f)));
    }
    for f in &cfg.dynamic_forwards {
        out.push_str(&format!("dynamicforward {}\n", format_forward_spec(f)));
    }
    for pat in &cfg.send_env {
        out.push_str(&format!("sendenv {pat}\n"));
    }
    for (k, v) in &cfg.set_env {
        out.push_str(&format!("setenv {k}={v}\n"));
    }
    if !cfg.ignore_unknown.is_empty() {
        out.push_str(&format!("ignoreunknown {}\n", cfg.ignore_unknown.join(",")));
    }

    for key in ALGORITHMS {
        if let Some(value) = cfg.compat_options.get(key) {
            out.push_str(&format!("{key} {value}\n"));
        }
    }

    // OxSSH extensions
    out.push_str(&format!(
        "transportmode {}\n",
        format_transport_mode(cfg.transport_mode)
    ));
    if let Some(qp) = cfg.quic_port {
        out.push_str(&format!("quicport {qp}\n"));
    }
    out.push_str(&format!("udpmuxlinks {}\n", cfg.udpmux_links));
    out.push_str(&format!("redundancymode {}\n", cfg.redundancy_mode));
    out.push_str(&format!("persistsession {}\n", yn(cfg.persist_session)));
    if let Some(ref rs) = cfg.restore_session {
        out.push_str(&format!("restoresession {rs}\n"));
    }
    out.push_str(&format!("zerortt {}\n", yn(cfg.zero_rtt)));
    out.push_str(&format!("urlpath {}\n", cfg.url_path));
    out.push_str(&format!("screendiff {}\n", cfg.screen_diff));
    out.push_str(&format!("predictiveecho {}\n", cfg.predictive_echo));
    out.push_str(&format!("predictunderline {}\n", yn(cfg.predict_underline)));
    out.push_str(&format!("predictthresholdms {}\n", cfg.predict_threshold_ms));
    out.push_str(&format!("shellassist {}\n", yn(cfg.shell_assist)));
    out.push_str(&format!(
        "shellassistmaxhistory {}\n",
        cfg.shell_assist_max_history
    ));
    out.push_str(&format!(
        "nestedterminalpassthrough {}\n",
        yn(cfg.nested_terminal_passthrough)
    ));
    if !cfg.alt_hostnames.is_empty() {
        out.push_str(&format!("hostnames {}\n", cfg.alt_hostnames.join(",")));
    }
    out.push_str(&format!("multipath {}\n", cfg.multipath));
    out.push_str(&format!("requirepostquantum {}\n", yn(cfg.require_post_quantum)));
    out.push_str(&format!("tcpcompanion {}\n", cfg.tcp_companion));
    out.push_str(&format!(
        "sftpbulk {}\n",
        if cfg.sftp_bulk_auto {
            "auto"
        } else {
            yn(cfg.sftp_bulk)
        }
    ));
    out.push_str(&format!("bulkrammb {}\n", cfg.bulk_ram_mb));
    if let Some(fd) = cfg.rich_transport_fd {
        out.push_str(&format!("richtransportfd {fd}\n"));
    }
    for (pat, trusted) in &cfg.trusted_proxy_jump {
        out.push_str(&format!("trustedproxyjump {pat} {}\n", yn(*trusted)));
    }

    out
}

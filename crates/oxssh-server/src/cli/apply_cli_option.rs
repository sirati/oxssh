use super::*;

/// Apply a single OpenSSH-style `-o Option=Value` or `-o "Option Value"` override onto `cfg`.
pub fn apply_cli_option(cfg: &mut ServerConfig, spec: &str) -> Result<()> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err(OxError::Config("empty -o option".into()));
    }

    let (raw_key, raw_val) = split_option_pair(trimmed).ok_or_else(|| {
        OxError::Config(format!(
            "invalid -o option '{trimmed}': expected Key=Value or 'Key Value'"
        ))
    })?;
    let key = raw_key.trim().to_ascii_lowercase();
    if cfg.apply_auth_directive(&key, raw_val.trim())? {
        return Ok(());
    }
    let val = unquote(raw_val.trim());
    let tokens: Vec<String> = split_tokens(&val);
    let first = || -> Result<&str> {
        tokens
            .first()
            .map(String::as_str)
            .ok_or_else(|| OxError::Config(format!("missing value for -o {raw_key}")))
    };

    match key.as_str() {
        "addressfamily" => apply_address_family(cfg, &first()?.to_ascii_lowercase())?,
        "port" => {
            let port: u16 = first()?
                .parse()
                .map_err(|_| OxError::Config(format!("invalid Port '{val}'")))?;
            let mut ips: Vec<IpAddr> = Vec::new();
            for a in &cfg.listen_addrs {
                if !ips.contains(&a.ip()) {
                    ips.push(a.ip());
                }
            }
            if ips.is_empty() {
                ips.push(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
            }
            cfg.listen_addrs = ips
                .into_iter()
                .map(|ip| SocketAddr::new(ip, port))
                .collect();
        }
        "listenaddress" => {
            let sa = parse_listen_addr(
                first()?,
                cfg.listen_addrs.first().map(|a| a.port()).unwrap_or(22),
            )?;
            cfg.listen_addrs = vec![sa];
        }
        "udpenabled" => cfg.udp_enabled = parse_bool(first()?)?,
        "tcpenabled" => cfg.tcp_enabled = parse_bool(first()?)?,
        "hostkey" => cfg.host_keys.push(PathBuf::from(val)),
        "hostcertificate" => cfg.host_certificates.push(PathBuf::from(val)),
        "trustedusercakeys" => {
            cfg.trusted_user_ca_keys = if val.eq_ignore_ascii_case("none") {
                None
            } else {
                Some(PathBuf::from(val))
            };
        }
        "revokedkeys" => {
            cfg.revoked_keys = if val.eq_ignore_ascii_case("none") {
                None
            } else {
                Some(PathBuf::from(val))
            };
        }
        "authorizedkeysfile" => {
            if tokens.len() == 1 && tokens[0].eq_ignore_ascii_case("none") {
                cfg.authorized_keys_files.clear();
            } else {
                cfg.authorized_keys_files = tokens;
            }
        }
        "authorizedkeyscommand" => {
            cfg.authorized_keys_command = if val.eq_ignore_ascii_case("none") {
                None
            } else {
                Some(val)
            };
        }
        "authorizedkeyscommanduser" => {
            cfg.authorized_keys_command_user = if val.eq_ignore_ascii_case("none") {
                None
            } else {
                Some(val)
            };
        }
        "allowusers" => cfg.allow_users = tokens,
        "denyusers" => cfg.deny_users = tokens,
        "allowgroups" => cfg.allow_groups = tokens,
        "denygroups" => cfg.deny_groups = tokens,
        "permitrootlogin" => cfg.permit_root_login = PermitRootLogin::parse_str(first()?)?,
        "passwordauthentication" => cfg.password_authentication = parse_bool(first()?)?,
        "pubkeyauthentication" => cfg.pubkey_authentication = parse_bool(first()?)?,
        "kbdinteractiveauthentication" | "challengeresponseauthentication" => {
            cfg.kbd_interactive_authentication = parse_bool(first()?)?;
        }
        "usepam" => cfg.use_pam = parse_bool(first()?)?,
        "allowtcpforwarding" => cfg.allow_tcp_forwarding = AllowForwarding::parse_str(first()?)?,
        "allowudpforwarding" => cfg.allow_udp_forwarding = AllowForwarding::parse_str(first()?)?,
        "allowstreamlocalforwarding" => {
            cfg.allow_stream_local_forwarding = AllowForwarding::parse_str(first()?)?;
        }
        "allowagentforwarding" => cfg.allow_agent_forwarding = parse_bool(first()?)?,
        "gatewayports" => cfg.gateway_ports = ServerGatewayPorts::parse_str(first()?)?,
        "x11forwarding" => cfg.x11_forwarding = parse_bool(first()?)?,
        "x11displayoffset" => {
            cfg.x11_display_offset = first()?
                .parse()
                .map_err(|_| OxError::Config(format!("invalid X11DisplayOffset '{val}'")))?;
        }
        "x11uselocalhost" => cfg.x11_use_localhost = parse_bool(first()?)?,
        "permittunnel" => cfg.permit_tunnel = PermitTunnel::parse_str(first()?)?,
        "permittty" => cfg.permit_tty = parse_bool(first()?)?,
        "permitopen" => cfg.permit_open = tokens,
        "permitlisten" => cfg.permit_listen = tokens,
        "disableforwarding" => cfg.disable_forwarding = parse_bool(first()?)?,
        "forcecommand" => {
            cfg.force_command = if val.eq_ignore_ascii_case("none") {
                None
            } else {
                Some(val)
            };
        }
        "chrootdirectory" => {
            cfg.chroot_directory = if val.eq_ignore_ascii_case("none") {
                None
            } else {
                Some(PathBuf::from(val))
            };
        }
        "banner" => {
            cfg.banner = if val.eq_ignore_ascii_case("none") {
                None
            } else {
                Some(PathBuf::from(val))
            };
        }
        "printmotd" => cfg.print_motd = parse_bool(first()?)?,
        "acceptenv" => {
            if tokens.len() == 1 && tokens[0].eq_ignore_ascii_case("none") {
                cfg.accept_env.clear();
            } else {
                cfg.accept_env.extend(tokens);
            }
        }
        "setenv" => {
            for tok in tokens {
                if tok.eq_ignore_ascii_case("none") {
                    cfg.set_env.clear();
                } else if let Some((k, v)) = tok.split_once('=') {
                    cfg.set_env.insert(k.to_owned(), v.to_owned());
                } else {
                    return Err(OxError::Config(format!(
                        "invalid SetEnv entry '{tok}': expected KEY=VALUE"
                    )));
                }
            }
        }
        "subsystem" => {
            let mut parts = val.splitn(2, char::is_whitespace);
            let name = parts
                .next()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| OxError::Config("Subsystem missing name".into()))?;
            let cmd = parts
                .next()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| OxError::Config("Subsystem missing command".into()))?;
            cfg.subsystems.insert(name.to_owned(), cmd.to_owned());
        }
        "maxstartups" => cfg.max_startups = MaxStartups::parse_str(first()?)?,
        "persourcemaxstartups" => {
            cfg.max_startups_per_ip = first()?
                .parse()
                .map_err(|_| OxError::Config(format!("invalid PerSourceMaxStartups '{val}'")))?;
        }
        "maxconnections" => {
            cfg.max_connections = first()?
                .parse()
                .map_err(|_| OxError::Config(format!("invalid MaxConnections '{val}'")))?;
        }
        "maxsessions" => {
            cfg.max_sessions = first()?
                .parse()
                .map_err(|_| OxError::Config(format!("invalid MaxSessions '{val}'")))?;
        }
        "maxauthtries" => {
            cfg.max_auth_tries = first()?
                .parse()
                .map_err(|_| OxError::Config(format!("invalid MaxAuthTries '{val}'")))?;
        }
        "logingracetime" => cfg.login_grace_time_secs = parse_ssh_duration(first()?)?,
        "persourcepenalties" => {
            cfg.per_source_penalties = PenaltyConfig::parse_sshd_tokens(&tokens)?;
        }
        "persourcepenaltyexemptlist" => {
            if tokens.len() == 1 && tokens[0].eq_ignore_ascii_case("none") {
                cfg.per_source_penalty_exempt_list.clear();
            } else {
                cfg.per_source_penalty_exempt_list = tokens
                    .into_iter()
                    .flat_map(|t| {
                        t.split(',')
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(ToOwned::to_owned)
                            .collect::<Vec<_>>()
                    })
                    .collect();
            }
        }
        "sessiontimeout" => cfg.session_timeout_secs = parse_ssh_duration(first()?)?,
        "requirepostquantum" => cfg.require_post_quantum = parse_bool(first()?)?,
        "ssh3enabled" => cfg.ssh3_enabled = parse_bool(first()?)?,
        "ssh3urlpath" => cfg.ssh3_url_path = first()?.to_owned(),
        "privsepuser" => cfg.privsep_user = first()?.to_owned(),
        other => {
            return Err(OxError::Config(format!("unsupported -o option '{other}'")));
        }
    }

    Ok(())
}

/// Validate server config and configured host keys / certs / CAs / KRL (`oxsshd -t`).
pub fn run_test_mode(cli: &OxsshdCli) -> Result<()> {
    let (cfg, algorithms) = load_and_apply_config_with_algorithms(cli)?;
    cfg.validate()?;
    crate::algorithms::preflight(&cfg, &algorithms, true)?;
    validate_crypto_files(&cfg)?;
    Ok(())
}

/// Load, validate, and dump effective server configuration (`oxsshd -T` / `oxsshd -T -C ...`).
pub fn run_dump_effective_mode(cli: &OxsshdCli) -> Result<String> {
    let (cfg, algorithms) = load_and_apply_config_with_algorithms(cli)?;
    cfg.validate()?;
    let transport = if cli.dump_config {
        crate::algorithms::describe_without_keys(&cfg, &algorithms)?
    } else {
        crate::algorithms::preflight(&cfg, &algorithms, false)?
    };

    let mut output = if let Some(ref spec) = cli.connection_spec {
        let mut ctx = parse_sshd_connection_spec(spec)?;
        let invalid = spec
            .split(',')
            .any(|p| p.trim().eq_ignore_ascii_case("invalid-user"));
        if !invalid && ctx.groups.is_empty() && !ctx.user.is_empty() {
            ctx.groups = crate::auth::lookup_user_group_names(&ctx.user);
        }
        let group_refs: Vec<&str> = ctx.groups.iter().map(String::as_str).collect();
        let eff = cfg.resolve_for_login(&ctx.user, &group_refs, ctx.addr);
        eff.dump_effective()
    } else {
        cfg.dump_effective()
    };
    output.push_str(&transport);
    Ok(format_dump(cli, &cfg, output))
}

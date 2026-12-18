use super::*;

impl SshdConfigParser {
    pub(super) fn apply_match_directive(&mut self, lower: &str, rest: &str) -> Result<()> {
        let block = self
            .current_match
            .as_mut()
            .expect("apply_match_directive called with active Match block");
        let tokens = || split_config_tokens(rest);
        let first = || -> Result<String> {
            let toks = tokens()?;
            toks.into_iter()
                .next()
                .ok_or_else(|| OxError::Config(format!("missing argument for '{lower}'")))
        };

        match lower {
            "trustedusercakeys" => {
                block
                    .trusted_user_ca_keys
                    .get_or_insert(PathBuf::from(first()?));
            }
            "revokedkeys" => {
                block.revoked_keys.get_or_insert(PathBuf::from(first()?));
            }
            "authorizedkeysfile" => {
                if block.authorized_keys_files.is_none() {
                    let toks = tokens()?;
                    if toks.len() == 1 && toks[0].eq_ignore_ascii_case("none") {
                        block.authorized_keys_files = Some(Vec::new());
                    } else {
                        block.authorized_keys_files = Some(toks);
                    }
                }
            }
            "authorizedkeyscommand" => {
                block
                    .authorized_keys_command
                    .get_or_insert_with(|| unquote_single_value(rest));
            }
            "authorizedkeyscommanduser" => {
                block.authorized_keys_command_user.get_or_insert(first()?);
            }
            "allowusers" => {
                block
                    .allow_users
                    .get_or_insert_with(Vec::new)
                    .extend(tokens()?);
            }
            "denyusers" => {
                block
                    .deny_users
                    .get_or_insert_with(Vec::new)
                    .extend(tokens()?);
            }
            "allowgroups" => {
                block
                    .allow_groups
                    .get_or_insert_with(Vec::new)
                    .extend(tokens()?);
            }
            "denygroups" => {
                block
                    .deny_groups
                    .get_or_insert_with(Vec::new)
                    .extend(tokens()?);
            }
            "permitrootlogin" => {
                if block.permit_root_login.is_none() {
                    block.permit_root_login = Some(PermitRootLogin::parse_str(&first()?)?);
                }
            }
            "passwordauthentication" => {
                if block.password_authentication.is_none() {
                    block.password_authentication = Some(parse_bool_option(&first()?)?);
                }
            }
            "pubkeyauthentication" => {
                if block.pubkey_authentication.is_none() {
                    block.pubkey_authentication = Some(parse_bool_option(&first()?)?);
                }
            }
            "kbdinteractiveauthentication" | "challengeresponseauthentication" => {
                if block.kbd_interactive_authentication.is_none() {
                    block.kbd_interactive_authentication = Some(parse_bool_option(&first()?)?);
                }
            }
            "allowtcpforwarding" => {
                if block.allow_tcp_forwarding.is_none() {
                    block.allow_tcp_forwarding = Some(AllowForwarding::parse_str(&first()?)?);
                }
            }
            "allowudpforwarding" => {
                if block.allow_udp_forwarding.is_none() {
                    block.allow_udp_forwarding = Some(AllowForwarding::parse_str(&first()?)?);
                }
            }
            "allowstreamlocalforwarding" => {
                if block.allow_stream_local_forwarding.is_none() {
                    block.allow_stream_local_forwarding =
                        Some(AllowForwarding::parse_str(&first()?)?);
                }
            }
            "allowagentforwarding" => {
                if block.allow_agent_forwarding.is_none() {
                    block.allow_agent_forwarding = Some(parse_bool_option(&first()?)?);
                }
            }
            "gatewayports" => {
                if block.gateway_ports.is_none() {
                    block.gateway_ports = Some(ServerGatewayPorts::parse_str(&first()?)?);
                }
            }
            "x11forwarding" => {
                if block.x11_forwarding.is_none() {
                    block.x11_forwarding = Some(parse_bool_option(&first()?)?);
                }
            }
            "x11displayoffset" => {
                if block.x11_display_offset.is_none() {
                    block.x11_display_offset = Some(first()?.parse().map_err(|_| {
                        OxError::Config(format!("invalid X11DisplayOffset '{rest}'"))
                    })?);
                }
            }
            "x11uselocalhost" => {
                if block.x11_use_localhost.is_none() {
                    block.x11_use_localhost = Some(parse_bool_option(&first()?)?);
                }
            }
            "permittunnel" => {
                if block.permit_tunnel.is_none() {
                    block.permit_tunnel = Some(PermitTunnel::parse_str(&first()?)?);
                }
            }
            "permittty" => {
                if block.permit_tty.is_none() {
                    block.permit_tty = Some(parse_bool_option(&first()?)?);
                }
            }
            "permitopen" => {
                if block.permit_open.is_none() {
                    block.permit_open = Some(tokens()?);
                }
            }
            "permitlisten" => {
                if block.permit_listen.is_none() {
                    block.permit_listen = Some(tokens()?);
                }
            }
            "disableforwarding" => {
                if block.disable_forwarding.is_none() {
                    block.disable_forwarding = Some(parse_bool_option(&first()?)?);
                }
            }
            "forcecommand" => {
                block
                    .force_command
                    .get_or_insert_with(|| unquote_single_value(rest));
            }
            "chrootdirectory" => {
                block
                    .chroot_directory
                    .get_or_insert(PathBuf::from(first()?));
            }
            "banner" => {
                block.banner.get_or_insert(PathBuf::from(first()?));
            }
            "printmotd" => {
                if block.print_motd.is_none() {
                    block.print_motd = Some(parse_bool_option(&first()?)?);
                }
            }
            "acceptenv" => {
                let toks = tokens()?;
                let list = block.accept_env.get_or_insert_with(Vec::new);
                if toks.len() == 1 && toks[0].eq_ignore_ascii_case("none") {
                    list.clear();
                } else {
                    list.extend(toks);
                }
            }
            "setenv" => {
                let map = block.set_env.get_or_insert_with(BTreeMap::new);
                for tok in tokens()? {
                    if tok.eq_ignore_ascii_case("none") {
                        map.clear();
                        continue;
                    }
                    let Some((k, v)) = tok.split_once('=') else {
                        return Err(OxError::Config(format!("invalid SetEnv '{tok}'")));
                    };
                    map.entry(k.to_string()).or_insert_with(|| v.to_string());
                }
            }
            "maxsessions" => {
                if block.max_sessions.is_none() {
                    block.max_sessions =
                        Some(first()?.parse().map_err(|_| {
                            OxError::Config(format!("invalid MaxSessions '{rest}'"))
                        })?);
                }
            }
            "maxauthtries" => {
                if block.max_auth_tries.is_none() {
                    block.max_auth_tries =
                        Some(first()?.parse().map_err(|_| {
                            OxError::Config(format!("invalid MaxAuthTries '{rest}'"))
                        })?);
                }
            }
            "sessiontimeout" => {
                if block.session_timeout_secs.is_none() {
                    block.session_timeout_secs = Some(parse_ssh_duration(&first()?)?);
                }
            }
            "requirepostquantum" => {
                if block.require_post_quantum.is_none() {
                    block.require_post_quantum = Some(parse_bool_option(&first()?)?);
                }
            }
            "permitbulkrelay" => {
                if block.permit_bulk_relay.is_none() {
                    block.permit_bulk_relay = Some(parse_bool_option(&first()?)?);
                }
            }
            "relaycustodyrammb" => {
                if block.relay_custody_ram_mb.is_none() {
                    block.relay_custody_ram_mb = Some(first()?.parse().map_err(|_| {
                        OxError::Config(format!("invalid RelayCustodyRamMb '{rest}'"))
                    })?);
                }
            }
            "permitrichtransport" => {
                if block.permit_rich_transport.is_none() {
                    block.permit_rich_transport = Some(parse_bool_option(&first()?)?);
                }
            }
            other => openssh::unsupported(other, rest)?,
        }
        Ok(())
    }
}

use super::*;
pub(super) fn apply(state: &mut PartialClientConfig, option: &Directive<'_>) -> Result<bool> {
    let rest = option.rest;
    match option.key {
        "hostname" => {
            let v = option.single()?;
            if state.hostname.is_none() {
                state.hostname = Some(v);
            }
        }
        "user" => {
            let v = option.single()?;
            if state.user.is_none() {
                state.user = Some(v);
            }
        }
        "port" => {
            let v = option.single()?;
            let p: u16 = v
                .parse()
                .map_err(|_| OxError::Config(format!("invalid Port '{v}'")))?;
            if p == 0 {
                return Err(OxError::Config("Port must be in range 1..=65535".into()));
            }
            if state.port.is_none() {
                state.port = Some(p);
            }
        }
        "proxyjump" => {
            let jumps = parse_jump_hosts(&option.single()?)?;
            if state.proxy_jump.is_none() && state.proxy_command.is_none() {
                state.proxy_jump = Some(jumps);
            }
        }
        "proxycommand" => {
            let v = unquote_single_value(rest);
            if state.proxy_command.is_none() && state.proxy_jump.as_ref().is_none_or(Vec::is_empty)
            {
                if v.eq_ignore_ascii_case("none") {
                    state.proxy_command = Some(None);
                } else {
                    state.proxy_command = Some(Some(v));
                }
            }
        }
        "controlmaster" => {
            let v = option.single()?;
            let parsed = match v.to_ascii_lowercase().as_str() {
                "no" | "false" => ControlMaster::No,
                "yes" | "true" => ControlMaster::Yes,
                "ask" => ControlMaster::Ask,
                "auto" => ControlMaster::Auto,
                "autoask" => ControlMaster::AutoAsk,
                _ => return Err(OxError::Config(format!("invalid ControlMaster '{v}'"))),
            };
            state.control_master.get_or_insert(parsed);
        }
        "controlpath" => {
            let v = option.single()?;
            if state.control_path.is_none() {
                if v.eq_ignore_ascii_case("none") {
                    state.control_path = Some(None);
                } else {
                    state.control_path = Some(Some(v));
                }
            }
        }
        "controlpersist" => {
            let v = option.single()?;
            let parsed = match v.to_ascii_lowercase().as_str() {
                "no" | "false" => ControlPersist::No,
                "yes" | "true" => ControlPersist::Yes,
                _ => {
                    let secs = parse_ssh_duration(&v)?;
                    if secs == 0 {
                        ControlPersist::Yes
                    } else {
                        ControlPersist::Seconds(secs)
                    }
                }
            };
            state.control_persist.get_or_insert(parsed);
        }
        "addressfamily" => {
            let v = option.single()?;
            let parsed = match v.to_ascii_lowercase().as_str() {
                "any" => AddressFamily::Any,
                "inet" => AddressFamily::Inet,
                "inet6" => AddressFamily::Inet6,
                _ => return Err(OxError::Config(format!("invalid AddressFamily '{v}'"))),
            };
            state.address_family.get_or_insert(parsed);
        }
        "bindaddress" => {
            let v = option.single()?;
            if state.bind_address.is_none() {
                if v.eq_ignore_ascii_case("none") {
                    state.bind_address = Some(None);
                } else {
                    state.bind_address = Some(Some(v));
                }
            }
        }
        "bindinterface" => {
            let v = option.single()?;
            if state.bind_interface.is_none() {
                if v.eq_ignore_ascii_case("none") {
                    state.bind_interface = Some(None);
                } else {
                    state.bind_interface = Some(Some(v));
                }
            }
        }
        "connecttimeout" => {
            let v = option.single()?;
            if state.connect_timeout_secs.is_none() {
                if v.eq_ignore_ascii_case("none") {
                    state.connect_timeout_secs = Some(None);
                } else {
                    let secs = parse_ssh_duration(&v)?;
                    state.connect_timeout_secs = Some(Some(secs));
                }
            }
        }
        "connectionattempts" => {
            let v = option.single()?;
            let n: u32 = v
                .parse()
                .map_err(|_| OxError::Config(format!("invalid ConnectionAttempts '{v}'")))?;
            if n == 0 {
                return Err(OxError::Config("ConnectionAttempts must be >= 1".into()));
            }
            state.connection_attempts.get_or_insert(n);
        }
        "serveraliveinterval" => {
            let v = option.single()?;
            let secs = parse_ssh_duration(&v)?;
            state.server_alive_interval_secs.get_or_insert(secs);
        }
        "serveralivecountmax" => {
            let v = option.single()?;
            let n: u32 = v
                .parse()
                .map_err(|_| OxError::Config(format!("invalid ServerAliveCountMax '{v}'")))?;
            state.server_alive_count_max.get_or_insert(n);
        }
        "canonicalizehostname" => {
            let v = option.single()?;
            let parsed = match v.to_ascii_lowercase().as_str() {
                "no" | "false" => CanonicalizeHostname::No,
                "yes" | "true" => CanonicalizeHostname::Yes,
                "always" => CanonicalizeHostname::Always,
                _ => {
                    return Err(OxError::Config(format!(
                        "invalid CanonicalizeHostname '{v}'"
                    )));
                }
            };
            state.canonicalize_hostname.get_or_insert(parsed);
        }
        "canonicaldomains" => {
            let tokens = split_config_tokens(rest)?;
            if state.canonical_domains.is_none() {
                if tokens.len() == 1 && tokens[0].eq_ignore_ascii_case("none") {
                    state.canonical_domains = Some(Vec::new());
                } else {
                    state.canonical_domains = Some(tokens);
                }
            }
        }
        "canonicalizemaxdots" => {
            let v = option.single()?;
            let n: u32 = v
                .parse()
                .map_err(|_| OxError::Config(format!("invalid CanonicalizeMaxDots '{v}'")))?;
            state.canonicalize_max_dots.get_or_insert(n);
        }
        "canonicalizefallbacklocal" => {
            let b = parse_bool_option(&option.single()?)?;
            state.canonicalize_fallback_local.get_or_insert(b);
        }
        _ => return Ok(false),
    }
    Ok(true)
}

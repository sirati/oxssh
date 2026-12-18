use super::*;
pub(super) fn apply(state: &mut SshdConfigParser, option: &Directive<'_>) -> Result<bool> {
    let rest = option.rest;
    match option.key {
        "port" => {
            let p: u16 = option
                .first()?
                .parse()
                .map_err(|_| OxError::Config(format!("invalid Port '{rest}'")))?;
            if p == 0 {
                return Err(OxError::Config("Port must be 1..=65535".into()));
            }
            state.ports.push(p);
        }
        "listenaddress" => {
            let spec = parse_sshd_listen_address(&option.first()?)?;
            state.listen_specs.push(spec);
        }
        "addressfamily" => {
            if state.address_family.is_none() {
                state.address_family = Some(match option.first()?.to_ascii_lowercase().as_str() {
                    "any" => SshdAddrFamily::Any,
                    "inet" => SshdAddrFamily::Inet,
                    "inet6" => SshdAddrFamily::Inet6,
                    other => {
                        return Err(OxError::Config(format!("invalid AddressFamily '{other}'")));
                    }
                });
            }
        }
        "udpenabled" => {
            if !state.global_set.udp_enabled {
                state.cfg.udp_enabled = parse_bool_option(&option.first()?)?;
                state.global_set.udp_enabled = true;
            }
        }
        "tcpenabled" => {
            if !state.global_set.tcp_enabled {
                state.cfg.tcp_enabled = parse_bool_option(&option.first()?)?;
                state.global_set.tcp_enabled = true;
            }
        }
        "hostkey" => {
            state.host_keys.push(PathBuf::from(option.first()?));
        }
        "hostcertificate" => {
            state.host_certificates.push(PathBuf::from(option.first()?));
        }
        "privsepuser" => {
            if !state.global_set.privsep_user {
                state.cfg.privsep_user = option.first()?;
                state.global_set.privsep_user = true;
            }
        }
        _ => return Ok(false),
    }
    Ok(true)
}

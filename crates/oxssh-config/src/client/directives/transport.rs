use super::*;
pub(super) fn apply(state: &mut PartialClientConfig, option: &Directive<'_>) -> Result<bool> {
    let rest = option.rest;
    match option.key {
        "transportmode" => {
            let v = option.single()?;
            let parsed = parse_transport_mode(&v)?;
            state.transport_mode.get_or_insert(parsed);
        }
        "quicport" => {
            let v = option.single()?;
            let p: u16 = v
                .parse()
                .map_err(|_| OxError::Config(format!("invalid QuicPort '{v}'")))?;
            if p == 0 {
                return Err(OxError::Config(
                    "QuicPort must be in range 1..=65535".into(),
                ));
            }
            state.quic_port.get_or_insert(p);
        }
        "udpmuxlinks" => {
            let v = option.single()?;
            let n: usize = v
                .parse()
                .map_err(|_| OxError::Config(format!("invalid UdpMuxLinks '{v}'")))?;
            if n == 0 {
                return Err(OxError::Config("UdpMuxLinks must be >= 1".into()));
            }
            state.udpmux_links.get_or_insert(n);
        }
        "redundancymode" => {
            let v = option.single()?;
            let parsed = parse_redundancy_mode(&v)?;
            state.redundancy_mode.get_or_insert(parsed);
        }
        "persistsession" => {
            let b = parse_bool_option(&option.single()?)?;
            state.persist_session.get_or_insert(b);
        }
        "restoresession" => {
            let v = option.single()?;
            if state.restore_session.is_none() {
                if v.eq_ignore_ascii_case("none") || v.eq_ignore_ascii_case("no") {
                    state.restore_session = Some(None);
                } else {
                    state.restore_session = Some(Some(v));
                }
            }
        }
        "zerortt" => {
            let b = parse_bool_option(&option.single()?)?;
            state.zero_rtt.get_or_insert(b);
        }
        "urlpath" => {
            let v = option.single()?;
            if state.url_path.is_none() {
                state.url_path = Some(v);
            }
        }
        "hostnames" | "althostname" => {
            let tokens = split_config_tokens(rest)?;
            for tok in tokens {
                for item in tok.split(',') {
                    let trimmed = item.trim();
                    if trimmed.eq_ignore_ascii_case("none") {
                        state.alt_hostnames.clear();
                    } else if !trimmed.is_empty()
                        && !state.alt_hostnames.iter().any(|x| x == trimmed)
                    {
                        state.alt_hostnames.push(trimmed.to_owned());
                    }
                }
            }
        }
        "multipath" => {
            let v = option.single()?;
            let parsed = parse_multipath_mode(&v)?;
            state.multipath.get_or_insert(parsed);
        }
        "requirepostquantum" => {
            let b = parse_bool_option(&option.single()?)?;
            state.require_post_quantum.get_or_insert(b);
        }
        "tcpcompanion" => {
            let v = option.single()?;
            let parsed = parse_tcp_companion_mode(&v)?;
            state.tcp_companion.get_or_insert(parsed);
        }
        "trustedproxyjump" => {
            let tokens = split_config_tokens(rest)?;
            match tokens.as_slice() {
                [single] => {
                    if single.eq_ignore_ascii_case("none") {
                        state.trusted_proxy_jump.push(("*".to_string(), false));
                    } else if let Some((pat, flag)) = single.rsplit_once(':') {
                        let b = parse_bool_option(flag)?;
                        state.trusted_proxy_jump.push((pat.to_string(), b));
                    } else {
                        let b = parse_bool_option(single)?;
                        state.trusted_proxy_jump.push(("*".to_string(), b));
                    }
                }
                [pattern, flag] => {
                    let b = parse_bool_option(flag)?;
                    state.trusted_proxy_jump.push((pattern.clone(), b));
                }
                _ => {
                    return Err(OxError::Config(format!(
                        "invalid TrustedProxyJump '{rest}': expected '<pattern> yes|no' or 'yes|no'"
                    )));
                }
            }
        }
        "richtransportfd" => {
            let v = option.single()?;
            if state.rich_transport_fd.is_none() {
                if v.eq_ignore_ascii_case("none") {
                    state.rich_transport_fd = Some(None);
                } else {
                    let fd: i32 = v
                        .parse()
                        .map_err(|_| OxError::Config(format!("invalid RichTransportFd '{v}'")))?;
                    if fd < 3 {
                        return Err(OxError::Config(format!(
                            "RichTransportFd must be >= 3, got {fd}"
                        )));
                    }
                    state.rich_transport_fd = Some(Some(fd));
                }
            }
        }
        "sftpbulk" => {
            let v = option.single()?;
            let value = if v.eq_ignore_ascii_case("auto") {
                None
            } else {
                Some(parse_bool_option(&v)?)
            };
            state.sftp_bulk.get_or_insert(value);
        }
        "bulkrammb" => {
            let v = option.single()?;
            let mb: u32 = v
                .parse()
                .map_err(|_| OxError::Config(format!("invalid BulkRamMb '{v}'")))?;
            if !(1..=4096).contains(&mb) {
                return Err(OxError::Config(format!(
                    "BulkRamMb must be in 1..=4096, got {mb}"
                )));
            }
            state.bulk_ram_mb.get_or_insert(mb);
        }
        _ => return Ok(false),
    }
    Ok(true)
}

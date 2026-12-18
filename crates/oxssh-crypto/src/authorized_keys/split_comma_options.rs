use super::*;

/// Tokenize comma-separated `name` / `name="value"` options respecting backslash escapes.
pub(super) fn split_comma_options(s: &str) -> Result<Vec<(String, Option<String>)>> {
    let mut out = Vec::new();
    let mut chars = s.chars().peekable();

    while chars.peek().is_some() {
        let mut name = String::new();
        while let Some(&c) = chars.peek() {
            if c == ',' || c == '=' {
                break;
            }
            if c == '"' {
                return Err(OxError::Config(
                    "unexpected quote in authorized_keys option name".into(),
                ));
            }
            name.push(c);
            chars.next();
        }
        if name.is_empty() {
            return Err(OxError::Config(
                "empty option name in authorized_keys".into(),
            ));
        }

        let value = match chars.peek() {
            Some('=') => {
                chars.next(); // consume '='
                if chars.next() != Some('"') {
                    return Err(OxError::Config(format!(
                        "option {name:?} value must be double-quoted"
                    )));
                }
                let mut val = String::new();
                let mut closed = false;
                while let Some(c) = chars.next() {
                    match c {
                        '\\' => {
                            let next = chars.next().ok_or_else(|| {
                                OxError::Config(format!("trailing backslash in option {name:?}"))
                            })?;
                            val.push(next);
                        }
                        '"' => {
                            closed = true;
                            break;
                        }
                        other => val.push(other),
                    }
                }
                if !closed {
                    return Err(OxError::Config(format!(
                        "unterminated quote in option {name:?}"
                    )));
                }
                Some(val)
            }
            Some(',') | None => None,
            _ => unreachable!(),
        };

        out.push((name, value));

        match chars.peek() {
            Some(',') => {
                chars.next();
                if chars.peek().is_none() {
                    return Err(OxError::Config(
                        "trailing comma in authorized_keys options".into(),
                    ));
                }
            }
            None => break,
            Some(unexpected) => {
                return Err(OxError::Config(format!(
                    "unexpected character {unexpected:?} after option value"
                )));
            }
        }
    }

    Ok(out)
}

// ============================================================================
// CIDR, PermitTarget, and expiry-time helpers
// ============================================================================

pub(super) fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    }
}

pub(super) fn parse_source_pattern(body: &str, allow_wildcards: bool) -> Result<SourcePattern> {
    if let Some((addr_str, prefix_str)) = body.split_once('/') {
        let ip: IpAddr = addr_str
            .parse()
            .map_err(|_| OxError::Config(format!("invalid IP in CIDR specification: {body:?}")))?;
        let prefix: u32 = prefix_str
            .parse()
            .map_err(|_| OxError::Config(format!("invalid prefix length in CIDR: {body:?}")))?;
        match ip {
            IpAddr::V4(v4) => {
                if prefix > 32 {
                    return Err(OxError::Config(format!(
                        "IPv4 CIDR prefix {prefix} > 32 in {body:?}"
                    )));
                }
                let mask = if prefix == 0 {
                    0u32
                } else {
                    !0u32 << (32 - prefix)
                };
                Ok(SourcePattern::CidrV4 {
                    network: u32::from(v4) & mask,
                    mask,
                })
            }
            IpAddr::V6(v6) => {
                if prefix > 128 {
                    return Err(OxError::Config(format!(
                        "IPv6 CIDR prefix {prefix} > 128 in {body:?}"
                    )));
                }
                let mask = if prefix == 0 {
                    0u128
                } else {
                    !0u128 << (128 - prefix)
                };
                Ok(SourcePattern::CidrV6 {
                    network: u128::from(v6) & mask,
                    mask,
                })
            }
        }
    } else if let Ok(v4) = body.parse::<Ipv4Addr>() {
        Ok(SourcePattern::CidrV4 {
            network: u32::from(v4),
            mask: !0u32,
        })
    } else if let Ok(v6) = body.parse::<Ipv6Addr>() {
        match v6.to_ipv4_mapped() {
            Some(v4) => Ok(SourcePattern::CidrV4 {
                network: u32::from(v4),
                mask: !0u32,
            }),
            None => Ok(SourcePattern::CidrV6 {
                network: u128::from(v6),
                mask: !0u128,
            }),
        }
    } else if allow_wildcards {
        Ok(SourcePattern::Wildcard(body.to_owned()))
    } else {
        Err(OxError::Config(format!(
            "invalid CIDR/IP address in source-address: {body:?}"
        )))
    }
}

pub(super) fn parse_permit_open(spec: &str) -> Result<PermitTarget> {
    let (host_str, port_str) = split_host_port(spec).ok_or_else(|| {
        OxError::Config(format!(
            "invalid permitopen= target (expected host:port): {spec:?}"
        ))
    })?;
    let host = if host_str == "*" {
        None
    } else if host_str.is_empty() {
        return Err(OxError::Config(format!(
            "empty host in permitopen={spec:?}"
        )));
    } else {
        Some(host_str.to_owned())
    };
    let port = parse_port_or_wildcard(port_str)?;
    Ok(PermitTarget { host, port })
}

pub(super) fn parse_permit_listen(spec: &str) -> Result<PermitTarget> {
    if let Some((host_str, port_str)) = split_host_port(spec) {
        let host = if host_str == "*" || host_str.is_empty() {
            None
        } else {
            Some(host_str.to_owned())
        };
        let port = parse_port_or_wildcard(port_str)?;
        Ok(PermitTarget { host, port })
    } else {
        // Bare port or `*` (matches any bind address on that port).
        let port = parse_port_or_wildcard(spec)?;
        Ok(PermitTarget { host: None, port })
    }
}

pub(super) fn split_host_port(spec: &str) -> Option<(&str, &str)> {
    if let Some(rest) = spec.strip_prefix('[') {
        let close = rest.find(']')?;
        let host = &rest[..close];
        let after = rest[close + 1..].strip_prefix(':')?;
        Some((host, after))
    } else {
        // Must have a single ':' (reject bare IPv6 without brackets).
        let (host, port) = spec.rsplit_once(':')?;
        if host.contains(':') {
            return None;
        }
        Some((host, port))
    }
}

pub(super) fn parse_port_or_wildcard(s: &str) -> Result<Option<u16>> {
    if s == "*" {
        return Ok(None);
    }
    let port: u16 = s
        .parse()
        .map_err(|_| OxError::Config(format!("invalid port in permit option: {s:?}")))?;
    Ok(Some(port))
}

pub(super) fn strip_brackets(s: &str) -> &str {
    s.strip_prefix('[')
        .and_then(|v| v.strip_suffix(']'))
        .unwrap_or(s)
}

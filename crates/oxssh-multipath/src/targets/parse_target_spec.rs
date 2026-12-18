use super::*;

/// Parse a single target specification:
/// - Plain hostname: `tsneo.tailnet.ts.net`
/// - Hostname with port: `tsneo.local:2323`
/// - IPv4 address: `100.110.132.92` or `100.110.132.92:2323`
/// - Bare IPv6 address: `fd7a:115c:a1e0::1`
/// - Bracketed IPv6 (or host) with optional port: `[fd7a:115c:a1e0::1]:2323`, `[::1]`
pub fn parse_target_spec(raw: &str, default_port: u16) -> Result<TargetSpec> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(OxError::Config("empty target specification".into()));
    }

    let default_port_opt = if default_port == 0 {
        None
    } else {
        Some(default_port)
    };

    if let Some(rest) = trimmed.strip_prefix('[') {
        let Some(close_idx) = rest.find(']') else {
            return Err(OxError::Config(format!(
                "unclosed '[' in target specification '{trimmed}'"
            )));
        };
        let host_part = &rest[..close_idx];
        validate_host_part(host_part, true)?;
        let suffix = &rest[close_idx + 1..];
        let port = if suffix.is_empty() {
            default_port_opt
        } else if let Some(port_str) = suffix.strip_prefix(':') {
            Some(parse_nonzero_port(port_str, trimmed)?)
        } else {
            return Err(OxError::Config(format!(
                "unexpected trailing characters after ']' in target '{trimmed}'"
            )));
        };
        return Ok(TargetSpec {
            host: host_part.to_string(),
            port,
            label: None,
        });
    }

    // Bare IPv4 or bare IPv6 (e.g. `100.110.132.92` or `fd7a:115c:a1e0::1`).
    if trimmed.parse::<IpAddr>().is_ok() {
        return Ok(TargetSpec {
            host: trimmed.to_string(),
            port: default_port_opt,
            label: None,
        });
    }

    // IPv4:port (SocketAddr::parse handles `100.110.132.92:2323`).
    if let Ok(sock) = trimmed.parse::<SocketAddr>() {
        if sock.port() == 0 {
            return Err(OxError::Config(format!(
                "port must be non-zero in target '{trimmed}'"
            )));
        }
        return Ok(TargetSpec {
            host: sock.ip().to_string(),
            port: Some(sock.port()),
            label: None,
        });
    }

    let colon_count = trimmed.bytes().filter(|&b| b == b':').count();
    if colon_count == 1 {
        let (host_part, port_str) = trimmed
            .split_once(':')
            .ok_or_else(|| OxError::Config(format!("invalid target '{trimmed}'")))?;
        validate_host_part(host_part, false)?;
        let port = parse_nonzero_port(port_str, trimmed)?;
        return Ok(TargetSpec {
            host: host_part.to_string(),
            port: Some(port),
            label: None,
        });
    }

    if colon_count > 1 {
        return Err(OxError::Config(format!(
            "invalid IPv6 target '{trimmed}' (use '[ipv6]:port' when specifying a port)"
        )));
    }

    validate_host_part(trimmed, false)?;
    Ok(TargetSpec {
        host: trimmed.to_string(),
        port: default_port_opt,
        label: None,
    })
}

pub(super) fn parse_nonzero_port(port_str: &str, full: &str) -> Result<u16> {
    let port = port_str.parse::<u16>().map_err(|_| {
        OxError::Config(format!(
            "invalid port '{port_str}' in target specification '{full}'"
        ))
    })?;
    if port == 0 {
        return Err(OxError::Config(format!(
            "port must be 1..=65535 in target specification '{full}'"
        )));
    }
    Ok(port)
}

pub(super) fn validate_host_part(host: &str, allow_colons: bool) -> Result<()> {
    if host.is_empty() {
        return Err(OxError::Config("empty host in target specification".into()));
    }
    if host.len() > 255 {
        return Err(OxError::Config(format!(
            "host name too long ({} bytes)",
            host.len()
        )));
    }
    if host.contains('[') || host.contains(']') {
        return Err(OxError::Config(format!(
            "unexpected bracket character in host '{host}'"
        )));
    }
    if host.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(OxError::Config(format!(
            "invalid whitespace or control character in host '{host}'"
        )));
    }
    if !allow_colons && host.contains(':') {
        return Err(OxError::Config(format!("unexpected ':' in host '{host}'")));
    }
    // If bracketed with colons, verify it is a valid IPv6 literal (with optional %zone).
    if allow_colons && host.contains(':') {
        let ipv6_core = host.split('%').next().unwrap_or(host);
        if ipv6_core.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(OxError::Config(format!(
                "invalid bracketed IPv6 address '{host}'"
            )));
        }
    }
    Ok(())
}

/// Parse a comma- and/or whitespace-separated list of targets into [`TargetSpec`] entries.
pub fn parse_target_list(raw: &str, default_port: u16) -> Result<Vec<TargetSpec>> {
    let mut specs = Vec::new();
    for token in raw
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|tok| !tok.is_empty())
    {
        specs.push(parse_target_spec(token, default_port)?);
    }
    if specs.is_empty() {
        return Err(OxError::Config("empty target list".into()));
    }
    Ok(specs)
}

/// Deduplicate identical [`SocketAddr`] entries and deterministically interleave
/// IPv6 and IPv4 targets across all `spec_index` targets so dual-stack parallel
/// dialing always attempts both IPv6 and IPv4 across every alias target simultaneously.
pub fn interleave_dual_stack(resolved: Vec<ResolvedTarget>) -> Vec<ResolvedTarget> {
    let mut seen_addrs: HashSet<SocketAddr> = HashSet::with_capacity(resolved.len());
    let mut v6_by_spec: BTreeMap<usize, VecDeque<ResolvedTarget>> = BTreeMap::new();
    let mut v4_by_spec: BTreeMap<usize, VecDeque<ResolvedTarget>> = BTreeMap::new();

    for target in resolved {
        if !seen_addrs.insert(target.addr) {
            continue;
        }
        match target.family {
            AddrFamily::V6 => {
                v6_by_spec
                    .entry(target.spec_index)
                    .or_default()
                    .push_back(target);
            }
            AddrFamily::V4 => {
                v4_by_spec
                    .entry(target.spec_index)
                    .or_default()
                    .push_back(target);
            }
        }
    }

    let mut v6_rr = round_robin_across_specs(v6_by_spec);
    let mut v4_rr = round_robin_across_specs(v4_by_spec);

    let mut out = Vec::with_capacity(v6_rr.len() + v4_rr.len());
    while !v6_rr.is_empty() || !v4_rr.is_empty() {
        if let Some(t) = v6_rr.pop_front() {
            out.push(t);
        }
        if let Some(t) = v4_rr.pop_front() {
            out.push(t);
        }
    }
    out
}

pub(super) fn round_robin_across_specs(
    mut buckets: BTreeMap<usize, VecDeque<ResolvedTarget>>,
) -> VecDeque<ResolvedTarget> {
    let mut result = VecDeque::new();
    let mut keys: Vec<usize> = buckets.keys().copied().collect();
    while !keys.is_empty() {
        let mut next_keys = Vec::with_capacity(keys.len());
        for key in keys {
            if let Some(queue) = buckets.get_mut(&key) {
                if let Some(item) = queue.pop_front() {
                    result.push_back(item);
                }
                if !queue.is_empty() {
                    next_keys.push(key);
                }
            }
        }
        keys = next_keys;
    }
    result
}

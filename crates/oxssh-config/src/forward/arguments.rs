use super::*;

/// Parses a CLI `-L` (`is_remote = false`) or `-R` (`is_remote = true`)
/// forwarding specification, as well as space-separated `LocalForward` /
/// `RemoteForward` specifications.
///
/// Supports:
/// - TCP: `[bind_address:]port:host:hostport`
/// - UDP: `udp:[bind:]port:host:hostport`, `udp://...`, `udp/...`
/// - Unix sockets: `/local.sock:/remote.sock`, `/local.sock:host:port`, `[bind:]port:/remote.sock`, `unix:/path`
/// - Reverse dynamic SOCKS when `is_remote == true`: `[bind_address:]port`
pub fn parse_forward_spec(arg: &str, is_remote: bool) -> Result<ForwardSpec> {
    parse_forward_spec_with_meta(arg, is_remote, false).map(|(spec, _)| spec)
}

/// Internal variant returning `(ForwardSpec, bind_host_was_implicit)`.
pub(crate) fn parse_forward_spec_with_meta(
    arg: &str,
    is_remote: bool,
    force_udp: bool,
) -> Result<(ForwardSpec, bool)> {
    let trimmed = arg.trim();
    if trimmed.is_empty() {
        return Err(OxError::Config("empty forwarding specification".into()));
    }

    // Handle whitespace-separated two-argument form (as used in ssh_config).
    if trimmed.chars().any(char::is_whitespace) {
        let parts = split_config_tokens(trimmed)?;
        return match parts.as_slice() {
            [single] => parse_colon_forward_spec(single, is_remote, force_udp),
            [bind, target] => parse_config_forward(bind, Some(target), is_remote, force_udp),
            _ => Err(OxError::Config(format!(
                "invalid forwarding specification '{arg}': expected 1 or 2 arguments"
            ))),
        };
    }

    parse_colon_forward_spec(trimmed, is_remote, force_udp)
}

/// Parses a `-D [bind_address:]port` dynamic SOCKS5 forwarding specification.
pub fn parse_dynamic_forward(arg: &str) -> Result<ForwardSpec> {
    let (host, port, _) = parse_bind_host_port(arg.trim())?;
    Ok(ForwardSpec::DynamicSocks {
        bind_host: host,
        bind_port: port,
    })
}

/// Parses a `-W host:port` stdio forwarding specification.
pub fn parse_stdio_forward(arg: &str) -> Result<ForwardSpec> {
    let trimmed = arg.trim();
    if trimmed.is_empty() {
        return Err(OxError::Config(
            "empty stdio forward (-W) specification".into(),
        ));
    }
    let fields = split_colon_fields(trimmed)?;
    if fields.len() != 2 {
        return Err(OxError::Config(format!(
            "invalid stdio forward (-W) specification '{arg}': expected host:port"
        )));
    }
    let host = strip_brackets(&fields[0])?;
    if host.is_empty() {
        return Err(OxError::Config(format!(
            "missing target host in stdio forward '{arg}'"
        )));
    }
    let port = parse_port(&fields[1], false)?;
    Ok(ForwardSpec::Stdio {
        target_host: host,
        target_port: port,
    })
}

/// Unified entry point for parsing `-L`, `-R`, `-D`, or `-W` forwarding flags.
pub fn parse_forward_flag(flag: ForwardFlag, arg: &str) -> Result<ForwardSpec> {
    match flag {
        ForwardFlag::Local => parse_forward_spec(arg, false),
        ForwardFlag::Remote => parse_forward_spec(arg, true),
        ForwardFlag::Dynamic => parse_dynamic_forward(arg),
        ForwardFlag::Stdio => parse_stdio_forward(arg),
    }
}

/// Parses a `ssh_config` `LocalForward`, `RemoteForward`, `UdpLocalForward`, or
/// `UdpRemoteForward` directive from its separated `(bind, target)` tokens.
///
/// Returns `(ForwardSpec, bind_host_was_implicit)` so callers can apply
/// `GatewayPorts` promotion when the bind address was omitted.
pub fn parse_config_forward(
    bind_raw: &str,
    target_raw: Option<&str>,
    is_remote: bool,
    force_udp: bool,
) -> Result<(ForwardSpec, bool)> {
    let default_proto = if force_udp {
        TransportProto::Udp
    } else {
        TransportProto::Tcp
    };

    let Some(target_str) = target_raw else {
        if is_remote && !force_udp {
            let (bind_host, bind_port, implicit) = parse_bind_host_port(bind_raw.trim())?;
            return Ok((
                ForwardSpec::ReverseDynamicSocks {
                    bind_host,
                    bind_port,
                },
                implicit,
            ));
        }
        return Err(OxError::Config(format!(
            "missing target endpoint in forward specification '{bind_raw}'"
        )));
    };

    let (bind_ep, bind_proto_explicit, bind_implicit) =
        parse_single_endpoint(bind_raw.trim(), default_proto, true)?;
    let target_default_proto = bind_proto_explicit.unwrap_or(default_proto);
    let (target_ep, _, _) = parse_single_endpoint(target_str.trim(), target_default_proto, false)?;

    let spec = if is_remote {
        ForwardSpec::Remote {
            bind: bind_ep,
            target: target_ep,
        }
    } else {
        ForwardSpec::Local {
            bind: bind_ep,
            target: target_ep,
        }
    };
    Ok((spec, bind_implicit))
}

/// Parses a `-w` / `TunnelDevice` specification (`any`, `any:any`, `0`, `0:1`, `0:any`, `any:2`).
pub fn parse_tunnel_device(arg: &str) -> Result<(Option<u32>, Option<u32>)> {
    let trimmed = arg.trim();
    if trimmed.is_empty() {
        return Err(OxError::Config("empty TunnelDevice specification".into()));
    }
    let parse_unit = |s: &str| -> Result<Option<u32>> {
        if s.eq_ignore_ascii_case("any") || s.is_empty() {
            Ok(None)
        } else {
            s.parse::<u32>()
                .map(Some)
                .map_err(|_| OxError::Config(format!("invalid tunnel device unit '{s}'")))
        }
    };

    if let Some((local, remote)) = trimmed.split_once(':') {
        Ok((parse_unit(local)?, parse_unit(remote)?))
    } else {
        Ok((parse_unit(trimmed)?, None))
    }
}

/// Formats a [`ForwardEndpoint`] into canonical OpenSSH/OxSSH string notation.
pub fn format_forward_endpoint(ep: &ForwardEndpoint) -> String {
    match ep {
        ForwardEndpoint::Tcp { host, port } => format_host_port(host, *port),
        ForwardEndpoint::Udp { host, port } => format!("udp/{}", format_host_port(host, *port)),
        ForwardEndpoint::Unix(path) => path.to_string_lossy().into_owned(),
    }
}

/// Formats a [`ForwardSpec`] into canonical `ssh -G` string notation.
pub fn format_forward_spec(spec: &ForwardSpec) -> String {
    match spec {
        ForwardSpec::Local { bind, target } | ForwardSpec::Remote { bind, target } => {
            format!(
                "{} {}",
                format_forward_endpoint(bind),
                format_forward_endpoint(target)
            )
        }
        ForwardSpec::DynamicSocks {
            bind_host,
            bind_port,
        }
        | ForwardSpec::ReverseDynamicSocks {
            bind_host,
            bind_port,
        } => format_host_port(bind_host, *bind_port),
        ForwardSpec::Stdio {
            target_host,
            target_port,
        } => format_host_port(target_host, *target_port),
    }
}

pub(super) fn format_host_port(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

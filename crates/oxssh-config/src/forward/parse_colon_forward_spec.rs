use super::*;

pub(super) fn parse_colon_forward_spec(
    raw: &str,
    is_remote: bool,
    force_udp: bool,
) -> Result<(ForwardSpec, bool)> {
    let (outer_proto, body) = strip_outer_scheme(raw);
    let default_proto = if force_udp {
        TransportProto::Udp
    } else {
        outer_proto.unwrap_or(TransportProto::Tcp)
    };

    let fields = split_colon_fields(body)?;
    match fields.as_slice() {
        // Reverse dynamic SOCKS: `-R port`
        [only] if is_remote && outer_proto.is_none() && !force_udp => {
            let port = parse_port(only, true)?;
            Ok((
                ForwardSpec::ReverseDynamicSocks {
                    bind_host: "localhost".into(),
                    bind_port: port,
                },
                true,
            ))
        }
        // Two fields:
        // - `/local.sock:/remote.sock`
        // - `8080:/remote.sock`
        // - `-R bind_host:port` (reverse dynamic SOCKS)
        [a, b] => {
            if is_unix_field(a) && is_unix_field(b) {
                let bind = parse_unix_endpoint(a);
                let target = parse_unix_endpoint(b);
                return Ok((make_forward(is_remote, bind, target), false));
            }
            if is_unix_field(b) {
                let (bind_proto, port_str) = strip_endpoint_proto(a, default_proto);
                let port = parse_port(port_str, true)?;
                let bind = make_net_endpoint(bind_proto, "localhost".into(), port);
                let target = parse_unix_endpoint(b);
                return Ok((make_forward(is_remote, bind, target), true));
            }
            if is_remote && outer_proto.is_none() && !force_udp && !is_unix_field(a) {
                let bind_host = normalize_bind_host(a)?;
                let bind_port = parse_port(b, true)?;
                return Ok((
                    ForwardSpec::ReverseDynamicSocks {
                        bind_host,
                        bind_port,
                    },
                    false,
                ));
            }
            Err(OxError::Config(format!(
                "invalid forwarding specification '{raw}'"
            )))
        }
        // Three fields:
        // - `/local.sock:host:port`
        // - `bind_host:bind_port:/remote.sock`
        // - `bind_port:target_host:target_port`
        [a, b, c] => {
            if is_unix_field(a) {
                let bind = parse_unix_endpoint(a);
                let (target_proto, target_host_raw) = strip_endpoint_proto(b, default_proto);
                let target_host = strip_brackets(target_host_raw)?;
                if target_host.is_empty() {
                    return Err(OxError::Config(format!(
                        "missing target host in forward specification '{raw}'"
                    )));
                }
                let target_port = parse_port(c, false)?;
                let target = make_net_endpoint(target_proto, target_host, target_port);
                return Ok((make_forward(is_remote, bind, target), false));
            }
            if is_unix_field(c) {
                let (bind_proto, bind_host_raw) = strip_endpoint_proto(a, default_proto);
                let bind_host = normalize_bind_host(bind_host_raw)?;
                let bind_port = parse_port(b, true)?;
                let bind = make_net_endpoint(bind_proto, bind_host, bind_port);
                let target = parse_unix_endpoint(c);
                return Ok((make_forward(is_remote, bind, target), false));
            }
            let (bind_proto, bind_port_str) = strip_endpoint_proto(a, default_proto);
            let bind_port = parse_port(bind_port_str, true)?;
            let (target_proto, target_host_raw) = strip_endpoint_proto(b, default_proto);
            let target_host = strip_brackets(target_host_raw)?;
            if target_host.is_empty() {
                return Err(OxError::Config(format!(
                    "missing target host in forward specification '{raw}'"
                )));
            }
            let target_port = parse_port(c, false)?;
            let bind = make_net_endpoint(bind_proto, "localhost".into(), bind_port);
            let target = make_net_endpoint(target_proto, target_host, target_port);
            Ok((make_forward(is_remote, bind, target), true))
        }
        // Four fields: `bind_host:bind_port:target_host:target_port`
        [a, b, c, d] => {
            let (bind_proto, bind_host_raw) = strip_endpoint_proto(a, default_proto);
            let bind_host = normalize_bind_host(bind_host_raw)?;
            let bind_port = parse_port(b, true)?;
            let (target_proto, target_host_raw) = strip_endpoint_proto(c, default_proto);
            let target_host = strip_brackets(target_host_raw)?;
            if target_host.is_empty() {
                return Err(OxError::Config(format!(
                    "missing target host in forward specification '{raw}'"
                )));
            }
            let target_port = parse_port(d, false)?;
            let bind = make_net_endpoint(bind_proto, bind_host, bind_port);
            let target = make_net_endpoint(target_proto, target_host, target_port);
            Ok((make_forward(is_remote, bind, target), false))
        }
        _ => Err(OxError::Config(format!(
            "invalid forwarding specification '{raw}'"
        ))),
    }
}

pub(super) fn parse_single_endpoint(
    raw: &str,
    default_proto: TransportProto,
    is_bind: bool,
) -> Result<(ForwardEndpoint, Option<TransportProto>, bool)> {
    if raw.is_empty() {
        return Err(OxError::Config("empty forward endpoint".into()));
    }

    // Explicit `unix://` or `unix:` prefix.
    if let Some(path) = strip_unix_scheme(raw) {
        return Ok((ForwardEndpoint::Unix(PathBuf::from(path)), None, false));
    }

    // Check explicit UDP/TCP scheme before checking `/` for Unix paths.
    let (explicit_proto, rest) = strip_explicit_proto(raw);
    let proto = explicit_proto.unwrap_or(default_proto);

    if explicit_proto.is_none() && looks_like_unix_path(rest) {
        return Ok((ForwardEndpoint::Unix(PathBuf::from(rest)), None, false));
    }

    let fields = split_colon_fields(rest)?;
    match fields.as_slice() {
        [port_str] if is_bind => {
            let port = parse_port(port_str, true)?;
            Ok((
                make_net_endpoint(proto, "localhost".into(), port),
                explicit_proto,
                true,
            ))
        }
        [host_raw, port_str] => {
            let host = if is_bind {
                normalize_bind_host(host_raw)?
            } else {
                let h = strip_brackets(host_raw)?;
                if h.is_empty() {
                    return Err(OxError::Config(format!(
                        "missing host in target endpoint '{raw}'"
                    )));
                }
                h
            };
            let port = parse_port(port_str, is_bind)?;
            Ok((make_net_endpoint(proto, host, port), explicit_proto, false))
        }
        _ => Err(OxError::Config(format!("invalid forward endpoint '{raw}'"))),
    }
}

pub(super) fn parse_bind_host_port(raw: &str) -> Result<(String, u16, bool)> {
    if raw.is_empty() {
        return Err(OxError::Config("empty bind specification".into()));
    }
    let fields = split_colon_fields(raw)?;
    match fields.as_slice() {
        [port_str] => {
            let port = parse_port(port_str, true)?;
            Ok(("localhost".into(), port, true))
        }
        [host_raw, port_str] => {
            let host = normalize_bind_host(host_raw)?;
            let port = parse_port(port_str, true)?;
            Ok((host, port, false))
        }
        _ => Err(OxError::Config(format!(
            "invalid bind address:port specification '{raw}'"
        ))),
    }
}

pub(super) fn make_forward(
    is_remote: bool,
    bind: ForwardEndpoint,
    target: ForwardEndpoint,
) -> ForwardSpec {
    if is_remote {
        ForwardSpec::Remote { bind, target }
    } else {
        ForwardSpec::Local { bind, target }
    }
}

pub(super) fn make_net_endpoint(proto: TransportProto, host: String, port: u16) -> ForwardEndpoint {
    match proto {
        TransportProto::Tcp => ForwardEndpoint::Tcp { host, port },
        TransportProto::Udp => ForwardEndpoint::Udp { host, port },
    }
}

pub(super) fn strip_outer_scheme(s: &str) -> (Option<TransportProto>, &str) {
    let lower = s.to_ascii_lowercase();
    if lower.starts_with("udp://") {
        return (Some(TransportProto::Udp), &s[6..]);
    }
    if lower.starts_with("udp/") {
        return (Some(TransportProto::Udp), &s[4..]);
    }
    if lower.starts_with("udp:") && s[4..].contains(':') {
        return (Some(TransportProto::Udp), &s[4..]);
    }
    if lower.starts_with("tcp://") {
        return (Some(TransportProto::Tcp), &s[6..]);
    }
    if lower.starts_with("tcp/") {
        return (Some(TransportProto::Tcp), &s[4..]);
    }
    if lower.starts_with("tcp:") && s[4..].contains(':') {
        return (Some(TransportProto::Tcp), &s[4..]);
    }
    (None, s)
}

pub(super) fn strip_explicit_proto(s: &str) -> (Option<TransportProto>, &str) {
    let lower = s.to_ascii_lowercase();
    if lower.starts_with("udp://") {
        return (Some(TransportProto::Udp), &s[6..]);
    }
    if lower.starts_with("udp/") {
        return (Some(TransportProto::Udp), &s[4..]);
    }
    if lower.starts_with("udp:") {
        return (Some(TransportProto::Udp), &s[4..]);
    }
    if lower.starts_with("tcp://") {
        return (Some(TransportProto::Tcp), &s[6..]);
    }
    if lower.starts_with("tcp/") {
        return (Some(TransportProto::Tcp), &s[4..]);
    }
    if lower.starts_with("tcp:") {
        return (Some(TransportProto::Tcp), &s[4..]);
    }
    (None, s)
}

pub(super) fn strip_endpoint_proto(s: &str, default: TransportProto) -> (TransportProto, &str) {
    let (explicit, rest) = strip_explicit_proto(s);
    (explicit.unwrap_or(default), rest)
}

pub(super) fn strip_unix_scheme(s: &str) -> Option<&str> {
    let lower = s.to_ascii_lowercase();
    if lower.starts_with("unix://") {
        Some(&s[7..])
    } else if lower.starts_with("unix:") {
        Some(&s[5..])
    } else {
        None
    }
}

pub(super) fn looks_like_unix_path(s: &str) -> bool {
    s.starts_with('/')
        || s.starts_with("./")
        || s.starts_with("../")
        || s.starts_with("~/")
        || s.starts_with('\\')
        || s.contains('/')
}

pub(super) fn is_unix_field(s: &str) -> bool {
    if strip_unix_scheme(s).is_some() {
        return true;
    }
    let (explicit_proto, rest) = strip_explicit_proto(s);
    explicit_proto.is_none() && looks_like_unix_path(rest)
}

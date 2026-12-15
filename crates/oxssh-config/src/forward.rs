//! Parsing and formatting of OpenSSH and OxSSH forwarding specifications
//! (`-L`, `-R`, `-D`, `-W`, `LocalForward`, `RemoteForward`, `DynamicForward`,
//! `UdpLocalForward`, `UdpRemoteForward`, and `-w` tunnel specs).
//!
//! Supports TCP, UDP (`udp:`, `udp://`, `udp/`), Unix domain sockets, IPv6
//! bracketed hosts, wildcard binds (`*`, empty `:port`), and reverse dynamic
//! SOCKS (`-R [bind_address:]port`).

use crate::pattern::split_config_tokens;
use oxssh_core::{ForwardEndpoint, ForwardSpec, OxError, Result};
use std::path::PathBuf;

/// CLI forwarding flag selector for [`parse_forward_flag`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForwardFlag {
    /// `-L` local port/socket forward.
    Local,
    /// `-R` remote port/socket forward or reverse dynamic SOCKS.
    Remote,
    /// `-D` dynamic SOCKS5 forward.
    Dynamic,
    /// `-W` stdio forward.
    Stdio,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TransportProto {
    Tcp,
    Udp,
}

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
        return Err(OxError::Config("empty stdio forward (-W) specification".into()));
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

fn format_host_port(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn parse_colon_forward_spec(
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

fn parse_single_endpoint(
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
        _ => Err(OxError::Config(format!(
            "invalid forward endpoint '{raw}'"
        ))),
    }
}

fn parse_bind_host_port(raw: &str) -> Result<(String, u16, bool)> {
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

fn make_forward(is_remote: bool, bind: ForwardEndpoint, target: ForwardEndpoint) -> ForwardSpec {
    if is_remote {
        ForwardSpec::Remote { bind, target }
    } else {
        ForwardSpec::Local { bind, target }
    }
}

fn make_net_endpoint(proto: TransportProto, host: String, port: u16) -> ForwardEndpoint {
    match proto {
        TransportProto::Tcp => ForwardEndpoint::Tcp { host, port },
        TransportProto::Udp => ForwardEndpoint::Udp { host, port },
    }
}

fn strip_outer_scheme(s: &str) -> (Option<TransportProto>, &str) {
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

fn strip_explicit_proto(s: &str) -> (Option<TransportProto>, &str) {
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

fn strip_endpoint_proto(s: &str, default: TransportProto) -> (TransportProto, &str) {
    let (explicit, rest) = strip_explicit_proto(s);
    (explicit.unwrap_or(default), rest)
}

fn strip_unix_scheme(s: &str) -> Option<&str> {
    let lower = s.to_ascii_lowercase();
    if lower.starts_with("unix://") {
        Some(&s[7..])
    } else if lower.starts_with("unix:") {
        Some(&s[5..])
    } else {
        None
    }
}

fn looks_like_unix_path(s: &str) -> bool {
    s.starts_with('/')
        || s.starts_with("./")
        || s.starts_with("../")
        || s.starts_with("~/")
        || s.starts_with('\\')
        || s.contains('/')
}

fn is_unix_field(s: &str) -> bool {
    if strip_unix_scheme(s).is_some() {
        return true;
    }
    let (explicit_proto, rest) = strip_explicit_proto(s);
    explicit_proto.is_none() && looks_like_unix_path(rest)
}

fn parse_unix_endpoint(s: &str) -> ForwardEndpoint {
    let path = strip_unix_scheme(s).unwrap_or(s);
    ForwardEndpoint::Unix(PathBuf::from(path))
}

fn normalize_bind_host(raw: &str) -> Result<String> {
    let unbracketed = strip_brackets(raw)?;
    if unbracketed.is_empty() || unbracketed == "*" {
        Ok("*".to_string())
    } else {
        Ok(unbracketed)
    }
}

fn strip_brackets(s: &str) -> Result<String> {
    if let Some(inner) = s.strip_prefix('[') {
        if let Some(host) = inner.strip_suffix(']') {
            Ok(host.to_string())
        } else {
            Err(OxError::Config(format!("unclosed bracket in host '{s}'")))
        }
    } else if s.contains(']') {
        Err(OxError::Config(format!("unexpected ']' in host '{s}'")))
    } else {
        Ok(s.to_string())
    }
}

fn parse_port(s: &str, allow_zero: bool) -> Result<u16> {
    let port: u16 = s
        .parse()
        .map_err(|_| OxError::Config(format!("invalid port number '{s}'")))?;
    if !allow_zero && port == 0 {
        return Err(OxError::Config(
            "target port must be in range 1..=65535".into(),
        ));
    }
    Ok(port)
}

/// Splits a colon-delimited forwarding string while preserving `[ipv6]` brackets
/// and inline `udp://`, `tcp://`, `unix://`, `unix:/...`, `udp:host:port` prefixes.
fn split_colon_fields(input: &str) -> Result<Vec<String>> {
    let mut fields = Vec::new();
    let mut current = String::new();
    let mut in_brackets = false;
    let bytes = input.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        let ch = input[i..].chars().next().unwrap();
        let ch_len = ch.len_utf8();

        match ch {
            '[' => {
                in_brackets = true;
                current.push('[');
                i += ch_len;
            }
            ']' => {
                if !in_brackets {
                    return Err(OxError::Config(format!(
                        "unexpected ']' in forwarding specification '{input}'"
                    )));
                }
                in_brackets = false;
                current.push(']');
                i += ch_len;
            }
            ':' if !in_brackets => {
                let lower = current.to_ascii_lowercase();
                let rest = &input[i..];

                // Keep `udp://`, `tcp://`, `unix://` glued to their endpoint token.
                if matches!(lower.as_str(), "udp" | "tcp" | "unix") && rest.starts_with("://") {
                    current.push_str("://");
                    i += 3;
                    continue;
                }

                // Keep `unix:/path`, `unix:./path`, `unix:~/path` glued together.
                if lower == "unix"
                    && rest.len() > 1
                    && matches!(
                        rest.as_bytes()[1],
                        b'/' | b'.' | b'~' | b'\\'
                    )
                {
                    current.push(':');
                    i += 1;
                    continue;
                }

                // Keep `udp:` / `tcp:` glued to target host when another `:` follows outside brackets
                // (e.g. `5353:udp:1.1.1.1:53`), while allowing a host literally named `udp` in `5353:udp:53`.
                if matches!(lower.as_str(), "udp" | "tcp") && has_later_unbracketed_colon(&input[i + 1..]) {
                    current.push(':');
                    i += 1;
                    continue;
                }

                fields.push(std::mem::take(&mut current));
                i += 1;
            }
            _ => {
                current.push(ch);
                i += ch_len;
            }
        }
    }

    if in_brackets {
        return Err(OxError::Config(format!(
            "unclosed '[' in forwarding specification '{input}'"
        )));
    }
    fields.push(current);
    Ok(fields)
}

fn has_later_unbracketed_colon(s: &str) -> bool {
    let mut in_brackets = false;
    for ch in s.chars() {
        match ch {
            '[' => in_brackets = true,
            ']' => in_brackets = false,
            ':' if !in_brackets => return true,
            _ => {}
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_tcp_local_and_remote_forwards() {
        assert_eq!(
            parse_forward_spec("8080:127.0.0.1:80", false).unwrap(),
            ForwardSpec::Local {
                bind: ForwardEndpoint::Tcp {
                    host: "localhost".into(),
                    port: 8080,
                },
                target: ForwardEndpoint::Tcp {
                    host: "127.0.0.1".into(),
                    port: 80,
                },
            }
        );

        assert_eq!(
            parse_forward_spec("*:8080:[2001:db8::1]:443", false).unwrap(),
            ForwardSpec::Local {
                bind: ForwardEndpoint::Tcp {
                    host: "*".into(),
                    port: 8080,
                },
                target: ForwardEndpoint::Tcp {
                    host: "2001:db8::1".into(),
                    port: 443,
                },
            }
        );

        assert_eq!(
            parse_forward_spec(":9090:internal.svc:9000", true).unwrap(),
            ForwardSpec::Remote {
                bind: ForwardEndpoint::Tcp {
                    host: "*".into(),
                    port: 9090,
                },
                target: ForwardEndpoint::Tcp {
                    host: "internal.svc".into(),
                    port: 9000,
                },
            }
        );
    }

    #[test]
    fn parses_udp_prefixes_all_variants() {
        for spec in [
            "udp:5353:1.1.1.1:53",
            "udp://5353:1.1.1.1:53",
            "udp/5353:1.1.1.1:53",
            "udp/5353:udp/1.1.1.1:53",
            "udp://5353:udp://1.1.1.1:53",
            "udp:5353:udp:1.1.1.1:53",
            "udp/5353 1.1.1.1:53",
        ] {
            assert_eq!(
                parse_forward_spec(spec, false).unwrap(),
                ForwardSpec::Local {
                    bind: ForwardEndpoint::Udp {
                        host: "localhost".into(),
                        port: 5353,
                    },
                    target: ForwardEndpoint::Udp {
                        host: "1.1.1.1".into(),
                        port: 53,
                    },
                },
                "failed for spec: {spec}"
            );
        }

        assert_eq!(
            parse_forward_spec("udp://[::1]:5353:[2001:4860:4860::8888]:53", true).unwrap(),
            ForwardSpec::Remote {
                bind: ForwardEndpoint::Udp {
                    host: "::1".into(),
                    port: 5353,
                },
                target: ForwardEndpoint::Udp {
                    host: "2001:4860:4860::8888".into(),
                    port: 53,
                },
            }
        );
    }

    #[test]
    fn parses_unix_socket_forwards() {
        assert_eq!(
            parse_forward_spec("/tmp/local.sock:/var/run/docker.sock", false).unwrap(),
            ForwardSpec::Local {
                bind: ForwardEndpoint::Unix(PathBuf::from("/tmp/local.sock")),
                target: ForwardEndpoint::Unix(PathBuf::from("/var/run/docker.sock")),
            }
        );

        assert_eq!(
            parse_forward_spec("/tmp/local.sock:127.0.0.1:8080", false).unwrap(),
            ForwardSpec::Local {
                bind: ForwardEndpoint::Unix(PathBuf::from("/tmp/local.sock")),
                target: ForwardEndpoint::Tcp {
                    host: "127.0.0.1".into(),
                    port: 8080,
                },
            }
        );

        assert_eq!(
            parse_forward_spec("127.0.0.1:8080:/var/run/docker.sock", false).unwrap(),
            ForwardSpec::Local {
                bind: ForwardEndpoint::Tcp {
                    host: "127.0.0.1".into(),
                    port: 8080,
                },
                target: ForwardEndpoint::Unix(PathBuf::from("/var/run/docker.sock")),
            }
        );

        assert_eq!(
            parse_forward_spec("unix:///tmp/a.sock:unix:/tmp/b.sock", true).unwrap(),
            ForwardSpec::Remote {
                bind: ForwardEndpoint::Unix(PathBuf::from("/tmp/a.sock")),
                target: ForwardEndpoint::Unix(PathBuf::from("/tmp/b.sock")),
            }
        );
    }

    #[test]
    fn parses_dynamic_reverse_dynamic_and_stdio() {
        assert_eq!(
            parse_forward_spec("1080", true).unwrap(),
            ForwardSpec::ReverseDynamicSocks {
                bind_host: "localhost".into(),
                bind_port: 1080,
            }
        );
        assert_eq!(
            parse_forward_spec("[::1]:1080", true).unwrap(),
            ForwardSpec::ReverseDynamicSocks {
                bind_host: "::1".into(),
                bind_port: 1080,
            }
        );
        assert!(parse_forward_spec("1080", false).is_err());

        assert_eq!(
            parse_dynamic_forward("127.0.0.1:1080").unwrap(),
            ForwardSpec::DynamicSocks {
                bind_host: "127.0.0.1".into(),
                bind_port: 1080,
            }
        );
        assert_eq!(
            parse_stdio_forward("[::1]:2222").unwrap(),
            ForwardSpec::Stdio {
                target_host: "::1".into(),
                target_port: 2222,
            }
        );
    }

    #[test]
    fn rejects_invalid_specs() {
        assert!(parse_forward_spec("", false).is_err());
        assert!(parse_forward_spec("8080:example.com:0", false).is_err());
        assert!(parse_forward_spec("[::1:8080:example.com:80", false).is_err());
        assert!(parse_stdio_forward("22").is_err());
    }
}

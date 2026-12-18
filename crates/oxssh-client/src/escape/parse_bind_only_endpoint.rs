use super::*;

pub(super) fn parse_cancel_target(
    arg: &str,
    is_remote: bool,
    is_dynamic: bool,
) -> Result<CancelTarget> {
    if is_dynamic {
        let spec = parse_dynamic_forward(arg)?;
        return match spec {
            ForwardSpec::DynamicSocks {
                bind_host,
                bind_port,
            } => Ok(CancelTarget::DynamicBind {
                bind_host,
                bind_port,
            }),
            other => Ok(CancelTarget::ExactSpec(other)),
        };
    }

    // First try full forward spec (e.g. `-KL 8080:localhost:80` or `-KL udp:5353:8.8.8.8:53`).
    if let Ok(spec) = parse_forward_spec(arg, is_remote) {
        // Note: `-KR 9000` parses as `ReverseDynamicSocks`, which could also mean canceling
        // a remote TCP forward bound on port 9000. Convert single bind-only specs cleanly.
        if is_remote
            && let ForwardSpec::ReverseDynamicSocks {
                bind_host,
                bind_port,
            } = spec
        {
            return Ok(CancelTarget::RemoteBind(ForwardEndpoint::Tcp {
                host: bind_host,
                port: bind_port,
            }));
        }
        return Ok(CancelTarget::ExactSpec(spec));
    }

    // Otherwise parse as a bind endpoint alone (`8080`, `127.0.0.1:8080`, `udp:5353`, `/a.sock`).
    let ep = parse_bind_only_endpoint(arg)?;
    if is_remote {
        Ok(CancelTarget::RemoteBind(ep))
    } else {
        Ok(CancelTarget::LocalBind(ep))
    }
}

pub(super) fn parse_bind_only_endpoint(raw: &str) -> Result<ForwardEndpoint> {
    let trimmed = raw.trim();
    if let Some(p) = trimmed
        .strip_prefix("unix://")
        .or_else(|| trimmed.strip_prefix("unix:"))
    {
        return Ok(ForwardEndpoint::Unix(std::path::PathBuf::from(p)));
    }
    let (is_udp, body) = if let Some(rest) = trimmed
        .strip_prefix("udp://")
        .or_else(|| trimmed.strip_prefix("udp/"))
        .or_else(|| trimmed.strip_prefix("udp:"))
    {
        (true, rest)
    } else {
        (false, trimmed)
    };

    if !is_udp && (body.starts_with('/') || body.starts_with("./") || body.starts_with("../")) {
        return Ok(ForwardEndpoint::Unix(std::path::PathBuf::from(body)));
    }

    // Reuse `parse_dynamic_forward` for `[bind_host:]port` parsing (handles IPv6 brackets, `*`, empty `:port`).
    let ForwardSpec::DynamicSocks {
        bind_host,
        bind_port,
    } = parse_dynamic_forward(body)?
    else {
        return Err(OxError::Config(format!(
            "invalid cancel forward bind endpoint '{raw}'"
        )));
    };

    if is_udp {
        Ok(ForwardEndpoint::Udp {
            host: bind_host,
            port: bind_port,
        })
    } else {
        Ok(ForwardEndpoint::Tcp {
            host: bind_host,
            port: bind_port,
        })
    }
}

use super::*;

pub(super) fn matches_cancel_target(spec: &ForwardSpec, target: &CancelTarget) -> bool {
    match target {
        CancelTarget::ExactSpec(wanted) => spec == wanted,
        CancelTarget::LocalBind(ep) => {
            matches!(spec, ForwardSpec::Local { bind, .. } if bind_matches(bind, ep))
        }
        CancelTarget::RemoteBind(ep) => match spec {
            ForwardSpec::Remote { bind, .. } => bind_matches(bind, ep),
            ForwardSpec::ReverseDynamicSocks {
                bind_host,
                bind_port,
            } => matches!(
                ep,
                ForwardEndpoint::Tcp { host, port }
                if bind_host_matches(bind_host, host) && *bind_port == *port
            ),
            _ => false,
        },
        CancelTarget::DynamicBind {
            bind_host,
            bind_port,
        } => matches!(
            spec,
            ForwardSpec::DynamicSocks { bind_host: h, bind_port: p }
            if bind_host_matches(h, bind_host) && *p == *bind_port
        ),
    }
}

pub(super) fn bind_matches(actual: &ForwardEndpoint, wanted: &ForwardEndpoint) -> bool {
    match (actual, wanted) {
        (
            ForwardEndpoint::Tcp { host: h1, port: p1 },
            ForwardEndpoint::Tcp { host: h2, port: p2 },
        )
        | (
            ForwardEndpoint::Udp { host: h1, port: p1 },
            ForwardEndpoint::Udp { host: h2, port: p2 },
        ) => *p1 == *p2 && bind_host_matches(h1, h2),
        (ForwardEndpoint::Unix(p1), ForwardEndpoint::Unix(p2)) => Path::new(p1) == Path::new(p2),
        _ => false,
    }
}

pub(super) fn bind_host_matches(a: &str, b: &str) -> bool {
    if a == b {
        return true;
    }
    normalize_socket_bind_host(a) == normalize_socket_bind_host(b)
}

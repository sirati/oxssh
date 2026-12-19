use super::*;
use oxssh_config::format_forward_endpoint;

pub(super) fn printable(value: &str) -> String {
    let mut out = String::new();
    for ch in value.chars() {
        if ch.is_control() {
            out.extend(ch.escape_default());
        } else {
            out.push(ch);
        }
    }
    out
}

pub(super) fn forward_line(
    id: u64,
    spec: &ForwardSpec,
    bound: &str,
    count: Option<usize>,
) -> String {
    let (kind, target) = match spec {
        ForwardSpec::Local { target, .. } => ("-L local", format_forward_endpoint(target)),
        ForwardSpec::Remote { target, .. } => ("-R reverse", format_forward_endpoint(target)),
        ForwardSpec::DynamicSocks { .. } => ("-D SOCKS", "dynamic".into()),
        ForwardSpec::ReverseDynamicSocks { .. } => ("-R reverse SOCKS", "dynamic".into()),
        ForwardSpec::Stdio { .. } => ("-W stdio", format_forward_spec(spec)),
    };
    let active = count.map(|n| format!(" ({n} active)")).unwrap_or_default();
    format!(
        "  #{id} {kind} {} -> {}{active}\r\n",
        printable(bound),
        printable(&target)
    )
}

pub(super) fn forward_help(
    registry: &ForwardRegistryHandle,
    opts: &PrimarySessionOptions,
) -> String {
    let mut text = format!(
        "ControlMaster: {}\r\n",
        printable(registry.master.as_deref().unwrap_or("off"))
    );
    let entries = registry.entries();
    let status = if registry
        .reconnecting
        .load(std::sync::atomic::Ordering::Acquire)
    {
        " - reconnecting"
    } else {
        ""
    };
    text.push_str(&format!(
        "Forwards ({}){status}  [{}# full list]\r\n",
        entries.len(),
        opts.escape_char
    ));
    for e in entries {
        text.push_str(&forward_line(
            e.id,
            &e.spec,
            &e.bound_addr,
            Some(e.active_connections),
        ));
    }
    use oxssh_platform::inventory::Service;
    if registry.enabled(Service::Agent) {
        text.push_str("  -A SSH agent requested\r\n");
    }
    if registry.enabled(Service::X11) {
        text.push_str("  -X X11 requested\r\n");
    }
    if registry.enabled(Service::Tunnel)
        && let Some(iface) = &registry.tunnel
    {
        text.push_str(&format!("  -w tunnel {}\r\n", printable(iface)));
    }
    text
}

use super::*;

/// Include listener and CLI state alongside the login-dependent options.
/// Preserve the existing lowercase -T format used by OxSSH consumers. The
/// new -G mode uses OpenSSH's canonical spelling where a keyword exists.
pub(super) fn format_dump(cli: &OxsshdCli, cfg: &ServerConfig, output: String) -> String {
    use std::fmt::Write;
    let mut dump = String::new();
    let mut ports = cli.ports.clone();
    if ports.is_empty() {
        for addr in &cfg.listen_addrs {
            if !ports.contains(&addr.port()) {
                ports.push(addr.port());
            }
        }
    }
    for port in ports {
        let _ = writeln!(dump, "port {port}");
    }
    let family = if cfg.ipv6_only {
        "inet6"
    } else if cfg.listen_addrs.iter().all(SocketAddr::is_ipv4) {
        "inet"
    } else {
        "any"
    };
    let level = match (cli.quiet, cli.verbosity()) {
        (true, _) => "QUIET",
        (_, 0) => "INFO",
        (_, 1) => "DEBUG",
        (_, 2) => "DEBUG2",
        _ => "DEBUG3",
    };
    let _ = writeln!(dump, "addressfamily {family}\nloglevel {level}");
    dump.push_str(&output);
    if !cli.dump_config {
        return dump;
    }
    let mut canonical = String::new();
    for line in dump.lines() {
        let (key, rest) = line.split_once(' ').unwrap_or((line, ""));
        let name = match key {
            "loglevel" => "LogLevel",
            "hostkeyalgorithms" => "HostKeyAlgorithms",
            "ciphers" => "Ciphers",
            "macs" => "MACs",
            "kexalgorithms" => "KexAlgorithms",
            _ => crate::completions::OXSSHD_CONFIG_OPTIONS
                .iter()
                .find(|option| option.name.eq_ignore_ascii_case(key))
                .map_or(key, |option| option.name),
        };
        let _ = writeln!(canonical, "{name} {rest}");
    }
    canonical
}

use super::*;

/// Emit `debug2:` resolved host configuration details and `debug3:` known_hosts/compat metadata.
pub fn log_resolved_config(resolved: &ResolvedHostConfig) {
    if !current_level().shows_debug2() {
        return;
    }
    let yn = |b: bool| if b { "yes" } else { "no" };
    emit_debug2(format_args!(
        "Resolved config: target={} hostname={} user={} port={} quic_port={} transport={} family={}",
        resolved.original_host,
        resolved.hostname,
        resolved.user,
        resolved.port,
        resolved.effective_quic_port(),
        transport_mode_name(resolved.transport_mode),
        resolved.address_family,
    ));
    if !resolved.alt_hostnames.is_empty() {
        emit_debug2(format_args!(
            "Config alt-hosts: {}",
            resolved.alt_hostnames.join(", ")
        ));
    }
    let ids: Vec<String> = resolved
        .identity_files
        .iter()
        .map(|p| p.display().to_string())
        .collect();
    emit_debug2(format_args!(
        "Config auth: pubkey={} agent={} identities_only={} password={} kbd_interactive={} batch={} strict_host_key={}",
        resolved.pubkey_authentication,
        resolved.identity_agent,
        yn(resolved.identities_only),
        yn(resolved.password_authentication),
        yn(resolved.kbd_interactive_authentication),
        yn(resolved.batch_mode),
        resolved.strict_host_key_checking,
    ));
    if !ids.is_empty() {
        emit_debug2(format_args!("Config identity files: {}", ids.join(", ")));
    }
    if !resolved.certificate_files.is_empty() {
        let certs: Vec<String> = resolved
            .certificate_files
            .iter()
            .map(|p| p.display().to_string())
            .collect();
        emit_debug2(format_args!(
            "Config certificate files: {}",
            certs.join(", ")
        ));
    }
    let timeout_str = resolved
        .connect_timeout_secs
        .map(|s| format!("{s}s"))
        .unwrap_or_else(|| "default(30s)".into());
    emit_debug2(format_args!(
        "Config link: timeout={} attempts={} keepalive={}sx{} redundancy={} multipath={} tcp_companion={} udpmux_links={} zero_rtt={} persist={} require_pq={}",
        timeout_str,
        resolved.connection_attempts,
        resolved.server_alive_interval_secs,
        resolved.server_alive_count_max,
        resolved.redundancy_mode,
        resolved.multipath,
        resolved.tcp_companion,
        resolved.udpmux_links,
        yn(resolved.zero_rtt),
        yn(resolved.persist_session),
        yn(resolved.require_post_quantum),
    ));
    if let Some(ref ctl) = resolved.control_path {
        emit_debug2(format_args!(
            "Config control: master={} path={} persist={}",
            resolved.control_master,
            ctl.display(),
            resolved.control_persist,
        ));
    }
    if !resolved.local_forwards.is_empty()
        || !resolved.remote_forwards.is_empty()
        || !resolved.dynamic_forwards.is_empty()
        || !matches!(resolved.forward_agent, oxssh_config::ForwardAgent::No)
        || resolved.forward_x11
        || resolved.tunnel != oxssh_config::TunnelOption::No
    {
        emit_debug2(format_args!(
            "Config forwards: local={} remote={} dynamic={} agent={} x11={} (trusted={}) tunnel={}",
            resolved.local_forwards.len(),
            resolved.remote_forwards.len(),
            resolved.dynamic_forwards.len(),
            resolved.forward_agent,
            yn(resolved.forward_x11),
            yn(resolved.forward_x11_trusted),
            resolved.tunnel,
        ));
    }

    if current_level().shows_debug3() {
        let user_kh: Vec<String> = resolved
            .user_known_hosts_files
            .iter()
            .map(|p| p.display().to_string())
            .collect();
        let global_kh: Vec<String> = resolved
            .global_known_hosts_files
            .iter()
            .map(|p| p.display().to_string())
            .collect();
        emit_debug3(format_args!(
            "Known hosts files: user=[{}] global=[{}] oxssh={}",
            user_kh.join(", "),
            global_kh.join(", "),
            paths::oxssh_known_hosts().display(),
        ));
        if !resolved.compat_options.is_empty() {
            let pairs: Vec<String> = resolved
                .compat_options
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect();
            emit_debug3(format_args!("Compat options: {}", pairs.join(", ")));
        }
    }
}

pub(super) fn transport_mode_name(mode: TransportMode) -> &'static str {
    match mode {
        TransportMode::Auto => "auto",
        TransportMode::Quic => "quic",
        TransportMode::Ssh3 => "ssh3",
        TransportMode::Ssh2Tcp => "ssh2",
        TransportMode::QuicOverUdpMux => "udpmux",
    }
}

/// Keep the executable name when it is a simple word. Command arguments
/// and shell assignments can contain credentials even in verbose mode.
pub(crate) fn command_label(command: &str) -> &str {
    command
        .split_ascii_whitespace()
        .next()
        .filter(|name| {
            name.len() <= 256
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"/_-.".contains(&b))
        })
        .unwrap_or("[REDACTED]")
}

/// Environment names cannot reliably indicate sensitivity. Only expose
/// simple locale and terminal identifiers in verbose authentication logs.
pub fn format_env_for_diag(key: &str, val: &str) -> String {
    let public = matches!(key, "LANG" | "TERM" | "COLORTERM" | "LC_ALL" | "LC_CTYPE")
        && val.len() <= 128
        && val
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.@-".contains(&b));
    let value = if public { val } else { "[REDACTED]" };
    format!("{}={value}", crate::auth_prompt::visible(key))
}

/// Returns `true` if `target` belongs to OxSSH's own workspace crates or diagnostic targets.
pub fn is_oxssh_target(target: &str) -> bool {
    target == "oxssh" || target.starts_with("oxssh::") || target.starts_with("oxssh_")
}

/// Pure event filter predicate for [`OpenSshDiagLayer`] with explicit session/output state.
///
/// Guarantees:
/// - **Post-connect silence**: when `session_established` is `true` and neither verbose logging
///   (`-v` / `LogLevel >= VERBOSE`), `-E <log_file>`, nor explicit `RUST_LOG` is active, EVERY
///   tracing event (including `ERROR` and `WARN` on `oxssh_*` targets) is strictly suppressed.
/// - Third-party crates (`mio`, `quinn_proto`, `quinn_udp`, `rustls`, `h3`, `tokio`, `russh`, ...)
///   are ALWAYS rejected (`false`) by the OpenSSH layer.
/// - `oxssh_diag::d1` is emitted at `>= Verbose` (`-v`, `-vv`, `-vvv`).
/// - `oxssh_diag::d2` is emitted at `>= Debug2` (`-vv`, `-vvv`).
/// - `oxssh_diag::d3` is emitted at `>= Debug3` (`-vvv`).
/// - Fine-grained `oxssh_*` crate `INFO`/`DEBUG` (and `oxssh_client` `TRACE`) events are emitted
///   ONLY at `>= Debug3` (`-vvv`), formatted cleanly as `debug3: ...`.
/// - `oxssh_*` `WARN` events are emitted at `>= Info` (suppressed by `-q` / `QUIET`).
/// - `oxssh_*` `ERROR` events are emitted at `>= Error` (suppressed by `-q` / `QUIET` / `FATAL`).
pub fn should_emit_tracing_event_with_state(
    target: &str,
    level: Level,
    diag_level: DiagLevel,
    session_established: bool,
    has_log_file: bool,
    explicit_rust_log: bool,
) -> bool {
    if session_established && !diag_level.shows_debug1() && !has_log_file && !explicit_rust_log {
        return false;
    }

    match target {
        TARGET_DEBUG1 => diag_level.shows_debug1(),
        TARGET_DEBUG2 => diag_level.shows_debug2(),
        TARGET_DEBUG3 => diag_level.shows_debug3(),
        _ if is_oxssh_target(target) => match level {
            Level::ERROR => diag_level >= DiagLevel::Error,
            Level::WARN => diag_level >= DiagLevel::Info,
            Level::INFO | Level::DEBUG => diag_level.shows_debug3(),
            Level::TRACE => {
                diag_level.shows_debug3()
                    && (target == "oxssh"
                        || target.starts_with("oxssh::")
                        || target.starts_with("oxssh_client"))
            }
        },
        _ => false,
    }
}

/// Pre-session pure event filter predicate for [`OpenSshDiagLayer`].
pub fn should_emit_tracing_event(target: &str, level: Level, diag_level: DiagLevel) -> bool {
    should_emit_tracing_event_with_state(target, level, diag_level, false, false, false)
}

pub(super) fn should_emit_live_tracing_event(target: &str, level: Level) -> bool {
    should_emit_tracing_event_with_state(
        target,
        level,
        current_level(),
        is_session_established(),
        has_log_file(),
        has_explicit_rust_log(),
    )
}

/// Determine the OpenSSH line prefix for a tracing event emitted by [`OpenSshDiagLayer`].
pub fn tracing_event_prefix(target: &str, level: Level) -> &'static str {
    match target {
        TARGET_DEBUG1 => "debug1: ",
        TARGET_DEBUG2 => "debug2: ",
        TARGET_DEBUG3 => "debug3: ",
        _ => match level {
            Level::ERROR => "oxssh: ",
            Level::WARN => "Warning: ",
            Level::INFO | Level::DEBUG | Level::TRACE => "debug3: ",
        },
    }
}

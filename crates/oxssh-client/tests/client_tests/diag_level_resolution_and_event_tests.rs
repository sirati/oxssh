use super::*;

// ============================================================================
// OpenSSH-Parity Verbose Diagnostics (`-v`, `-vv`, `-vvv`, `-o LogLevel=...`, `-E`)
// ============================================================================

#[test]
fn diag_level_resolution_and_event_filtering() {
    use oxssh_client::diag::{
        DiagLevel, TARGET_DEBUG1, TARGET_DEBUG2, TARGET_DEBUG3, format_diag_line,
        format_env_for_diag, is_oxssh_target, parse_cli_option_log_level,
        resolve_effective_log_level, should_emit_tracing_event, tracing_event_prefix,
    };
    use tracing::Level;

    // 1. CLI precedence: `-v`/`-vv`/`-vvv` override `-q` and config `LogLevel`.
    let args_v = CliArgs::parse_from(["-q", "-v", "example.com"]).unwrap();
    assert_eq!(args_v.cli_log_level(), Some(LogLevel::Debug1));
    assert_eq!(resolve_effective_log_level(&args_v, None), LogLevel::Debug1);

    let args_vv = CliArgs::parse_from(["-vv", "example.com"]).unwrap();
    assert_eq!(
        resolve_effective_log_level(&args_vv, None),
        LogLevel::Debug2
    );

    let args_vvv = CliArgs::parse_from(["example.com", "-vvv"]).unwrap();
    assert_eq!(
        resolve_effective_log_level(&args_vvv, None),
        LogLevel::Debug3
    );

    let args_q = CliArgs::parse_from(["-q", "example.com"]).unwrap();
    assert_eq!(resolve_effective_log_level(&args_q, None), LogLevel::Quiet);

    let args_opt = CliArgs::parse_from(["-o", "LogLevel=DEBUG2", "example.com"]).unwrap();
    assert_eq!(
        parse_cli_option_log_level(&args_opt.options),
        Some(LogLevel::Debug2)
    );
    assert_eq!(
        resolve_effective_log_level(&args_opt, None),
        LogLevel::Debug2
    );

    // Config LogLevel applies when no CLI `-v` or `-q` is given.
    let loader =
        ClientConfigLoader::empty().with_inline_config("/tmp", "Host dbg\n  LogLevel DEBUG1\n");
    let args_plain = CliArgs::parse_from(["dbg"]).unwrap();
    let resolved = args_plain.resolve_config_with_loader(loader).unwrap();
    assert_eq!(
        resolve_effective_log_level(&args_plain, Some(&resolved)),
        LogLevel::Debug1
    );

    // 2. Third-party noisy targets are ALWAYS rejected by the OpenSSH layer even at DEBUG3.
    for noisy in [
        "mio::poll",
        "quinn_proto::connection::packet_builder",
        "quinn_udp",
        "rustls::client::hs",
        "h3::proto",
        "tokio::runtime",
        "russh::client",
    ] {
        assert!(!is_oxssh_target(noisy), "unexpected oxssh target: {noisy}");
        for lvl in [
            Level::ERROR,
            Level::WARN,
            Level::INFO,
            Level::DEBUG,
            Level::TRACE,
        ] {
            assert!(
                !should_emit_tracing_event(noisy, lvl, DiagLevel::Debug3),
                "noisy target {noisy} ({lvl}) must be filtered out"
            );
        }
    }

    // 3. OpenSSH debug target gating across levels.
    assert!(!should_emit_tracing_event(
        TARGET_DEBUG1,
        Level::DEBUG,
        DiagLevel::Quiet
    ));
    assert!(!should_emit_tracing_event(
        TARGET_DEBUG1,
        Level::DEBUG,
        DiagLevel::Info
    ));
    assert!(should_emit_tracing_event(
        TARGET_DEBUG1,
        Level::DEBUG,
        DiagLevel::Verbose
    ));
    assert!(should_emit_tracing_event(
        TARGET_DEBUG1,
        Level::DEBUG,
        DiagLevel::Debug1
    ));
    assert!(!should_emit_tracing_event(
        TARGET_DEBUG2,
        Level::DEBUG,
        DiagLevel::Debug1
    ));
    assert!(should_emit_tracing_event(
        TARGET_DEBUG2,
        Level::DEBUG,
        DiagLevel::Debug2
    ));
    assert!(!should_emit_tracing_event(
        TARGET_DEBUG3,
        Level::TRACE,
        DiagLevel::Debug2
    ));
    assert!(should_emit_tracing_event(
        TARGET_DEBUG3,
        Level::TRACE,
        DiagLevel::Debug3
    ));

    // Fine-grained oxssh_* debug events only show at DEBUG3.
    assert!(!should_emit_tracing_event(
        "oxssh_transport::racer",
        Level::DEBUG,
        DiagLevel::Debug2
    ));
    assert!(should_emit_tracing_event(
        "oxssh_transport::racer",
        Level::DEBUG,
        DiagLevel::Debug3
    ));
    assert!(should_emit_tracing_event(
        "oxssh_client::runner",
        Level::TRACE,
        DiagLevel::Debug3
    ));
    assert!(!should_emit_tracing_event(
        "oxssh_transport::racer",
        Level::TRACE,
        DiagLevel::Debug3
    ));
    // Warnings suppressed by QUIET, shown at INFO+.
    assert!(!should_emit_tracing_event(
        "oxssh_client::runner",
        Level::WARN,
        DiagLevel::Quiet
    ));
    assert!(should_emit_tracing_event(
        "oxssh_client::runner",
        Level::WARN,
        DiagLevel::Info
    ));

    assert_eq!(
        tracing_event_prefix(TARGET_DEBUG1, Level::DEBUG),
        "debug1: "
    );
    assert_eq!(
        tracing_event_prefix(TARGET_DEBUG2, Level::DEBUG),
        "debug2: "
    );
    assert_eq!(
        tracing_event_prefix(TARGET_DEBUG3, Level::TRACE),
        "debug3: "
    );
    assert_eq!(
        tracing_event_prefix("oxssh_transport::racer", Level::DEBUG),
        "debug3: "
    );

    // 4. CRLF formatting (raw mode safety) & sensitive env redaction.
    assert_eq!(
        format_diag_line(Some("debug1: "), "line1\nline2\n", true),
        "debug1: line1\r\ndebug1: line2\r\n"
    );
    assert_eq!(
        format_diag_line(Some("debug1: "), "hello", false),
        "debug1: hello\n"
    );
    assert_eq!(
        format_env_for_diag("LANG", "en_US.UTF-8"),
        "LANG=en_US.UTF-8"
    );
    assert_eq!(
        format_env_for_diag("GITHUB_TOKEN", "ghp_secret"),
        "GITHUB_TOKEN=[REDACTED]"
    );
}

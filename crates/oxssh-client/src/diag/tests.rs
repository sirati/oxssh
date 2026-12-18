use super::*;

#[test]
fn verbose_logs_do_not_disclose_command_arguments_or_arbitrary_environment_values() {
    assert_eq!(command_label("tool --key private"), "tool");
    assert_eq!(command_label("CREDENTIAL=private tool"), "[REDACTED]");
    assert_eq!(
        format_env_for_diag("DATABASE_URL", "private"),
        "DATABASE_URL=[REDACTED]"
    );
    assert_eq!(
        format_env_for_diag("LANG", "en_US.UTF-8"),
        "LANG=en_US.UTF-8"
    );
    assert_eq!(format_env_for_diag("TERM", "bad\nline"), "TERM=[REDACTED]");
}

#[test]
fn post_connect_suppresses_all_tracing_without_verbose() {
    let targets = [
        "oxssh",
        "oxssh_client",
        "oxssh_client::runner",
        "oxssh_transport",
        "oxssh_transport::racer",
        "oxssh_session",
        "oxssh_session::holder",
        TARGET_DEBUG1,
        TARGET_DEBUG2,
        TARGET_DEBUG3,
    ];
    let levels = [
        Level::ERROR,
        Level::WARN,
        Level::INFO,
        Level::DEBUG,
        Level::TRACE,
    ];

    for diag_level in [
        DiagLevel::Quiet,
        DiagLevel::Fatal,
        DiagLevel::Error,
        DiagLevel::Info,
    ] {
        for target in targets {
            for level in levels {
                assert!(
                    !should_emit_tracing_event_with_state(
                        target, level, diag_level, true, false, false,
                    ),
                    "expected suppression for target={target} level={level} diag={diag_level:?}",
                );
            }
        }
    }
}

#[test]
fn post_connect_allows_verbose_with_dash_v() {
    assert!(should_emit_tracing_event_with_state(
        TARGET_DEBUG1,
        Level::DEBUG,
        DiagLevel::Debug1,
        true,
        false,
        false,
    ));
    assert!(should_emit_tracing_event_with_state(
        TARGET_DEBUG1,
        Level::DEBUG,
        DiagLevel::Verbose,
        true,
        false,
        false,
    ));
    assert!(should_emit_tracing_event_with_state(
        "oxssh_client::runner",
        Level::WARN,
        DiagLevel::Debug1,
        true,
        false,
        false,
    ));
    assert!(should_emit_tracing_event_with_state(
        "oxssh_transport::racer",
        Level::ERROR,
        DiagLevel::Debug1,
        true,
        false,
        false,
    ));
    // Still respects level gating: debug2/debug3 remain off at `-v` (`Debug1`).
    assert!(!should_emit_tracing_event_with_state(
        TARGET_DEBUG2,
        Level::DEBUG,
        DiagLevel::Debug1,
        true,
        false,
        false,
    ));
}

#[test]
fn post_connect_allows_log_file() {
    assert!(should_emit_tracing_event_with_state(
        "oxssh_client::runner",
        Level::WARN,
        DiagLevel::Info,
        true,
        true,
        false,
    ));
    assert!(should_emit_tracing_event_with_state(
        "oxssh_transport::racer",
        Level::ERROR,
        DiagLevel::Info,
        true,
        true,
        false,
    ));
    // Explicit RUST_LOG also exempts post-connect suppression.
    assert!(should_emit_tracing_event_with_state(
        "oxssh_client::runner",
        Level::WARN,
        DiagLevel::Info,
        true,
        false,
        true,
    ));
}

#[test]
fn session_established_guard_restores_previous_state() {
    let initial = is_session_established();
    set_session_established(false);
    assert!(!is_session_established());

    {
        let outer = SessionEstablishedGuard::enter();
        assert!(is_session_established());
        {
            let inner = SessionEstablishedGuard::enter();
            assert!(is_session_established());
            drop(inner);
        }
        assert!(
            is_session_established(),
            "inner drop must preserve outer established state"
        );
        drop(outer);
    }

    assert!(
        !is_session_established(),
        "outer drop must restore pre-guard state"
    );
    set_session_established(initial);
}

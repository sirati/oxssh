use super::*;

#[test]
fn session_established_guard_suppresses_live_oxssh_warn_and_error_events() {
    assert!(
        !has_log_file(),
        "test binary must not have -E log file active"
    );
    assert!(
        !has_explicit_rust_log(),
        "test binary must not have explicit RUST_LOG installed"
    );

    diag::set_log_level(LogLevel::Info);
    diag::set_session_established(false);

    let emitted = Arc::new(AtomicUsize::new(0));
    let subscriber = tracing_subscriber::registry().with(CountingDiagLayer {
        inner: OpenSshDiagLayer,
        emitted: Arc::clone(&emitted),
    });

    tracing::subscriber::with_default(subscriber, || {
        // Pre-session: WARN and ERROR from oxssh_* crates are enabled at LogLevel::Info.
        tracing::warn!(target: "oxssh_transport::racer", "pre-session warn");
        tracing::error!(target: "oxssh_client::runner", "pre-session error");
        assert_eq!(emitted.load(Ordering::SeqCst), 2);

        // Active session without `-v`: ZERO events leak while `SessionEstablishedGuard` is held!
        {
            let _guard = SessionEstablishedGuard::enter();
            tracing::warn!(
                target: "oxssh_transport::racer",
                "post-connect transport reconnect warning"
            );
            tracing::error!(
                target: "oxssh_transport::oxssh_quic",
                "post-connect transport error"
            );
            tracing::warn!(
                target: "oxssh_client::runner",
                "reconnect attempt failed; retrying"
            );
            tracing::error!(
                target: "oxssh_client::runner",
                "post-connect client error"
            );
            tracing::warn!(
                target: "oxssh_session::holder",
                "post-connect holder warning"
            );
            tracing::info!(target: "oxssh_client::runner", "post-connect info");
            tracing::debug!(target: "oxssh_diag::d1", "post-connect debug1");
            assert_eq!(
                emitted.load(Ordering::SeqCst),
                2,
                "zero tracing events may pass while SessionEstablishedGuard is held without -v"
            );
        }

        // After session ends and guard drops, pre-session filtering resumes.
        tracing::warn!(target: "oxssh_client::runner", "after-guard warn");
        assert_eq!(emitted.load(Ordering::SeqCst), 3);
    });
}

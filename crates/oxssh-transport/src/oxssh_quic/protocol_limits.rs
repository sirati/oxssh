use super::*;

/// QUIC application error code for graceful shutdown.
pub const OXSSH_APP_ERR_OK: u32 = 0;
/// QUIC application error code when a redundant sibling handshake is cleanly deduplicated.
pub const OXSSH_APP_ERR_DUPLICATE: u32 = 1;
/// QUIC application error code for replay or expired 0-RTT rejection.
pub const OXSSH_APP_ERR_REPLAY: u32 = 2;
/// QUIC application error code for authentication rejection.
pub const OXSSH_APP_ERR_AUTH_FAILED: u32 = 3;
/// QUIC application error code for protocol errors.
pub const OXSSH_APP_ERR_PROTOCOL: u32 = 4;

/// QUIC application close reason sent ONLY on explicit clean client exit / detach (`~.` or CLI
/// shutdown). When `oxsshd` observes `ApplicationClosed(0, OXSSH_CLOSE_REASON_CLIENT_EXIT)` and
/// no other live connection is attached to a persistent session, it immediately revokes that
/// session's RAM-only `SessionReconnect` 0-RTT challenges.
pub const OXSSH_CLOSE_REASON_CLIENT_EXIT: &[u8] = b"client close";

/// QUIC application close reason sent when tearing down a superseded, probing, or stalled client
/// connection during live reconnect (never revokes RAM-only `SessionReconnect` challenges).
pub const OXSSH_CLOSE_REASON_CLIENT_REPLACE: &[u8] = b"client replace";

/// QUIC application close reason sent when retiring an old transport during a seamless transport
/// upgrade (e.g. TCP `QMUX` to Direct UDP; never revokes RAM-only `SessionReconnect` challenges).
pub const OXSSH_CLOSE_REASON_TRANSPORT_UPGRADE: &[u8] = b"transport upgrade";

/// Returns `true` iff `reason` represents an explicit clean client exit
/// (`ApplicationClosed(0, OXSSH_CLOSE_REASON_CLIENT_EXIT)`).
pub fn is_clean_client_exit_close(reason: Option<&quinn::ConnectionError>) -> bool {
    matches!(
        reason,
        Some(quinn::ConnectionError::ApplicationClosed(close))
            if close.error_code.into_inner() == u64::from(OXSSH_APP_ERR_OK)
                && close.reason.as_ref() == OXSSH_CLOSE_REASON_CLIENT_EXIT
    )
}

/// Default timeout for control-plane RPCs during handshake and authentication.
pub const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

/// Default maximum single-use forward-secret 0-RTT challenges issued per `ZeroRttDeviceRegister`.
pub const DEFAULT_ZERO_RTT_CHALLENGE_POOL_SIZE: usize = 16;

/// Default minimum latency floor enforced before writing any rejected `AuthResult` or 0-RTT failure.
pub const DEFAULT_AUTH_FAILURE_FLOOR: Duration = Duration::from_millis(200);

/// Maximum unsigned `PublicKeyProbe` attempts allowed per connection.
pub const MAX_PUBKEY_PROBES_PER_CONN: usize = 64;

/// Uniform minimum pacing floor on rejected unsigned `PublicKeyProbe` requests.
pub const PUBKEY_PROBE_REJECT_FLOOR: Duration = Duration::from_millis(20);

/// Uniform pacing floor across non-accepted forward-secret 0-RTT challenge outcomes.
pub const ZERO_RTT_CHALLENGE_REJECT_FLOOR: Duration = Duration::from_millis(30);

/// Generic pre-auth wire error string for rejected 1-RTT authentication attempts.
pub const GENERIC_AUTH_FAILED_MSG: &str = "authentication failed";

/// Generic pre-auth wire error string for rejected 0-RTT authentication attempts.
pub const GENERIC_ZERO_RTT_REJECTED_MSG: &str = "0-RTT authentication rejected";

#[cfg(test)]
mod tests {
    use super::*;

    fn app_close(code: u32, reason: &'static [u8]) -> quinn::ConnectionError {
        quinn::ConnectionError::ApplicationClosed(quinn::ApplicationClose {
            error_code: quinn::VarInt::from_u32(code),
            reason: Bytes::from_static(reason),
        })
    }

    #[test]
    fn clean_client_exit_close_matches_only_zero_code_client_close_reason() {
        assert!(is_clean_client_exit_close(Some(&app_close(
            OXSSH_APP_ERR_OK,
            OXSSH_CLOSE_REASON_CLIENT_EXIT,
        ))));
        assert!(!is_clean_client_exit_close(Some(&app_close(
            OXSSH_APP_ERR_OK,
            OXSSH_CLOSE_REASON_CLIENT_REPLACE,
        ))));
        assert!(!is_clean_client_exit_close(Some(&app_close(
            OXSSH_APP_ERR_OK,
            OXSSH_CLOSE_REASON_TRANSPORT_UPGRADE,
        ))));
        assert!(!is_clean_client_exit_close(Some(&app_close(
            OXSSH_APP_ERR_OK,
            b"",
        ))));
        assert!(!is_clean_client_exit_close(Some(&app_close(
            OXSSH_APP_ERR_DUPLICATE,
            OXSSH_CLOSE_REASON_CLIENT_EXIT,
        ))));
        assert!(!is_clean_client_exit_close(Some(
            &quinn::ConnectionError::TimedOut,
        )));
        assert!(!is_clean_client_exit_close(Some(
            &quinn::ConnectionError::Reset,
        )));
        assert!(!is_clean_client_exit_close(Some(
            &quinn::ConnectionError::LocallyClosed,
        )));
        assert!(!is_clean_client_exit_close(None));
    }
}

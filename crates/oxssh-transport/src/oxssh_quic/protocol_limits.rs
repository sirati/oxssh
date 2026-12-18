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

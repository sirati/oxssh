use super::*;

/// Decrypt the forward-secret inner body of a [`ForwardSecretZeroRttEnvelope`] using the
/// precomputed `dh_static` plus the single-use challenge's `server_eph_x25519_priv` and
/// `challenge_secret`.
pub fn open_forward_secret_zero_rtt_inner(
    envelope: &ForwardSecretZeroRttEnvelope,
    dh_static: &[u8; 32],
    server_eph_x25519_priv: &[u8; 32],
    challenge_secret: &[u8; 32],
) -> Result<ForwardSecretZeroRttBody> {
    let dh_eph = x25519_dh_checked(server_eph_x25519_priv, &envelope.client_eph_x25519_pub)?;
    let mut inner_ikm = Zeroizing::new([0u8; 96]);
    inner_ikm[..32].copy_from_slice(dh_static);
    inner_ikm[32..64].copy_from_slice(&*dh_eph);
    inner_ikm[64..96].copy_from_slice(challenge_secret);

    let (k_inner, n_inner) = hkdf_derive_key_and_nonce(
        Some(&envelope.client_eph_x25519_pub),
        &*inner_ikm,
        INNER_KDF_INFO,
    )?;
    let inner_aad = build_inner_aad(
        envelope.version,
        &envelope.client_eph_x25519_pub,
        &envelope.outer_ct,
    );
    let inner_cipher = ChaCha20Poly1305::new_from_slice(&*k_inner)
        .map_err(|e| OxError::Crypto(format!("inner chacha init: {e}")))?;
    let raw_body = Zeroizing::new(
        inner_cipher
            .decrypt(
                Nonce::from_slice(&n_inner),
                Payload {
                    msg: &envelope.inner_ct,
                    aad: &inner_aad,
                },
            )
            .map_err(|_| OxError::Crypto("0-RTT inner body authentication failed".into()))?,
    );
    decode_payload(&raw_body)
}

// ============================================================================
// Server-Side Single-Use Challenge Pool Actor (ZERO LOCKS!)
// ============================================================================

pub(super) fn write_challenge_vault(path: &Path, bytes: &[u8]) -> Result<()> {
    write_file_atomic(path, bytes, true)?;
    // The temporary file was synced before rename. Commit the directory entry
    // too before acknowledging any burn, revocation or issuance.
    #[cfg(unix)]
    {
        let dir = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        fs::File::open(dir)?.sync_all()?;
    }
    Ok(())
}

/// Configuration for [`ServerChallengePool`].
#[derive(Debug, Clone)]
pub struct ServerChallengePoolConfig {
    /// Directory for host-key-bound encrypted persistence (`zero_rtt_challenges.bin`, mode `0600`).
    /// Requires Unix advisory locking and directory sync. `None` keeps the pool purely in memory.
    pub data_dir: Option<PathBuf>,
    /// Sibling-route grace window after the first valid arrival (`AcceptPrimary`), after which
    /// the challenge's ephemeral key and secret are permanently zeroized & burned.
    pub sibling_window: Duration,
    /// Maximum unused challenges retained per username (evicts oldest unused on overflow).
    pub max_challenges_per_user: usize,
    /// Global cap on stored challenges across all users (prevents memory/disk exhaustion).
    pub max_total_challenges: usize,
    /// Background burn/sweep tick cadence (defaults to 250 ms).
    pub sweep_interval: Duration,
}

impl Default for ServerChallengePoolConfig {
    fn default() -> Self {
        Self {
            data_dir: None,
            sibling_window: Duration::from_millis(2_000),
            max_challenges_per_user: 64,
            max_total_challenges: 16_384,
            sweep_interval: Duration::from_millis(250),
        }
    }
}

/// Outcome of verifying a [`ForwardSecretZeroRttEnvelope`] against [`ServerChallengePool`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChallengeVerifyOutcome {
    /// First valid arrival for this single-use challenge (`Unused` -> `Claimed`).
    /// Caller MUST still re-check `authorized_keys`/KRL against `ssh_pubkey_fingerprint`.
    AcceptPrimary {
        body: ForwardSecretZeroRttBody,
        client_ssh_pubkey_openssh: String,
        ssh_pubkey_fingerprint: String,
        username: String,
        challenge_id: [u8; 16],
    },
    /// Valid parallel sibling route (same `handshake_id`, unseen `attempt_idx`, within `sibling_window`).
    AcceptSibling {
        body: ForwardSecretZeroRttBody,
        client_ssh_pubkey_openssh: String,
        ssh_pubkey_fingerprint: String,
        username: String,
        challenge_id: [u8; 16],
    },
    /// First valid arrival for a single-use in-memory session-scoped 0-RTT reconnect challenge.
    /// Strictly authorizes resuming ONLY `(username, session_id)` — never fresh connect or another session.
    AcceptSessionReconnectPrimary {
        body: ForwardSecretZeroRttBody,
        username: String,
        session_id: SessionId,
        challenge_id: [u8; 16],
    },
    /// Valid parallel sibling route for a single-use in-memory session-scoped 0-RTT reconnect challenge.
    AcceptSessionReconnectSibling {
        body: ForwardSecretZeroRttBody,
        username: String,
        session_id: SessionId,
        challenge_id: [u8; 16],
    },
    /// Replay attempt: duplicate `attempt_idx`, mismatched `handshake_id`, or arrived after `sibling_window`.
    ReplayRejected,
    /// Challenge ID does not exist or has already been burned & zeroized.
    UnknownOrBurned,
    /// Mandatory live SSH private key signature or session reconnect proof inside the inner body failed verification.
    InvalidClientSignature,
    /// Malformed envelope, outer/inner AEAD failure, username/scope mismatch, or invalid device proof.
    InvalidEnvelope,
}

impl ChallengeVerifyOutcome {
    pub fn is_accepted(&self) -> bool {
        matches!(
            self,
            Self::AcceptPrimary { .. }
                | Self::AcceptSibling { .. }
                | Self::AcceptSessionReconnectPrimary { .. }
                | Self::AcceptSessionReconnectSibling { .. }
        )
    }
}

/// Snapshot of server challenge pool counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ChallengePoolStats {
    pub unused_count: usize,
    pub claimed_count: usize,
    pub total_issued: u64,
    pub total_burned: u64,
}

impl Drop for PersistedChallengeRecord {
    fn drop(&mut self) {
        self.challenge_secret.zeroize();
        self.server_eph_x25519_priv.zeroize();
        self.client_device_binding.zeroize();
    }
}

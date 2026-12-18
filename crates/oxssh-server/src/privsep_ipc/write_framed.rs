use super::*;

impl From<ZeroRttPlaintext> for EarlyLogin {
    fn from(pt: ZeroRttPlaintext) -> Self {
        let fresh_proof = match pt.intent {
            oxssh_proto::ZeroRttIntent::FreshConnect {
                public_key_openssh,
                signature_blob,
                ..
            } => Some((public_key_openssh, signature_blob)),
            oxssh_proto::ZeroRttIntent::ResumeSession { .. } => None,
        };
        Self {
            handshake_id: pt.handshake_id,
            attempt_idx: pt.attempt_idx,
            timestamp_ms: pt.timestamp_ms,
            client_nonce: pt.client_nonce,
            username: pt.username,
            fresh_proof,
        }
    }
}

/// Privileged parent IPC response vocabulary.
#[derive(Clone, Serialize, Deserialize)]
pub enum PrivsepResponse {
    HostPublicInfo(HostPublicInfo),
    SignedHostTranscript(SignedHostTranscript),
    UnsealedZeroRtt(EarlyLogin),
    AuthVerified(VerifyAuthOutcome),
    AuthorizedKeys {
        bundle: AuthorizedKeysBundle,
        effective: Box<EffectiveServerConfig>,
    },
    EffectivePolicy(Box<EffectivePolicyBundle>),
    SessionSpawned(SpawnedSessionInfo),
    ExecReserved(SessionId, ResumeSecret),
    ExecGrantReleased,
    ExecIo(broker::Output),
    Error {
        kind: PrivsepErrorKind,
        message: String,
    },
}

pub(super) fn ox_err_to_privsep(err: &OxError) -> (PrivsepErrorKind, String) {
    let kind = match err {
        OxError::AuthFailed(_) => PrivsepErrorKind::AuthFailed,
        OxError::PermissionDenied(_) => PrivsepErrorKind::PermissionDenied,
        OxError::Config(_) => PrivsepErrorKind::Config,
        OxError::Crypto(_) => PrivsepErrorKind::Crypto,
        OxError::Timeout(_) => PrivsepErrorKind::Timeout,
        OxError::Unsupported(_) => PrivsepErrorKind::Unsupported,
        OxError::Io(_) => PrivsepErrorKind::Io,
        _ => PrivsepErrorKind::Protocol,
    };
    (kind, err.to_string())
}

pub(super) fn privsep_err_to_ox(kind: PrivsepErrorKind, message: String) -> OxError {
    match kind {
        PrivsepErrorKind::AuthFailed => OxError::AuthFailed(message),
        PrivsepErrorKind::PermissionDenied => OxError::PermissionDenied(message),
        PrivsepErrorKind::Config => OxError::Config(message),
        PrivsepErrorKind::Crypto => OxError::Crypto(message),
        PrivsepErrorKind::Timeout => OxError::Timeout(message),
        PrivsepErrorKind::Unsupported => OxError::Unsupported(message),
        PrivsepErrorKind::Io => OxError::Io(std::io::Error::other(message)),
        PrivsepErrorKind::Protocol => OxError::Protocol(message),
    }
}

// ============================================================================
// Bounded Length-Prefixed JSON Framing (Zero Locks)
// ============================================================================

/// Write one bounded length-prefixed JSON frame to `writer`.
pub async fn write_framed<W, T>(writer: &mut W, value: &T) -> Result<()>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let payload = Zeroizing::new(
        serde_json::to_vec(value)
            .map_err(|e| OxError::Protocol(format!("privsep IPC encode failed: {e}")))?,
    );
    if payload.is_empty() || payload.len() > MAX_FRAME_BYTES {
        return Err(OxError::FrameTooLarge {
            actual: payload.len(),
            max: MAX_FRAME_BYTES,
        });
    }
    let mut frame = Zeroizing::new(Vec::with_capacity(4 + payload.len()));
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    frame.extend_from_slice(&payload);
    writer.write_all(&frame).await?;
    writer.flush().await?;
    Ok(())
}

/// Read one bounded length-prefixed JSON frame from `reader`, returning `Ok(None)` on clean EOF.
pub async fn read_framed<R, T>(reader: &mut R) -> Result<Option<T>>
where
    R: AsyncRead + Unpin,
    T: DeserializeOwned,
{
    let mut hdr = [0u8; 4];
    if reader.read(&mut hdr[..1]).await? == 0 {
        return Ok(None);
    }
    reader.read_exact(&mut hdr[1..]).await?;
    let len = u32::from_be_bytes(hdr) as usize;
    if len == 0 || len > MAX_FRAME_BYTES {
        return Err(OxError::FrameTooLarge {
            actual: len,
            max: MAX_FRAME_BYTES,
        });
    }
    let mut buf = Zeroizing::new(vec![0u8; len]);
    reader.read_exact(&mut buf).await?;
    let val = serde_json::from_slice(&buf)
        .map_err(|e| OxError::Protocol(format!("privsep IPC decode failed: {e}")))?;
    Ok(Some(val))
}

// ============================================================================
// Unified Lock-Free PrivsepAuthHandle (In-Process OR IPC-Client)
// ============================================================================

/// Configuration for the privileged in-process `PrivsepAuthHandle` backend.
#[derive(Clone)]
pub struct InProcessPrivsepConfig {
    pub host_key: Arc<HostKeyPair>,
    pub config_rx: watch::Receiver<Arc<ServerConfig>>,
    pub sessions_dir: PathBuf,
    pub single_user: bool,
    pub strict_modes: bool,
    pub use_subprocess_holders: bool,
    pub holder_executable: Option<PathBuf>,
    pub overrides: ServerAuthOverrides,
}

impl std::fmt::Debug for PrivsepAuthHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PrivsepAuthHandle").finish_non_exhaustive()
    }
}

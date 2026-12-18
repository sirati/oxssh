use super::*;

impl InMemorySessionReconnectPool {
    /// Create a new RAM-only session-reconnect pool for `(username, session_id, resume_secret)`
    /// with a fresh ephemeral random `client_device_binding`, targeting [`DEFAULT_PREGENERATED_BATCHES`]
    /// (3) batches of [`DEFAULT_SPEARHEAD_ROUTES`] (8) unlinkable parallel envelopes.
    pub fn new(
        username: impl Into<String>,
        session_id: SessionId,
        resume_secret: ResumeSecret,
    ) -> Result<Self> {
        let sealer = default_in_memory_sealer()?;
        Self::with_sealer(
            username,
            session_id,
            resume_secret,
            sealer,
            DEFAULT_PREGENERATED_BATCHES,
            DEFAULT_SPEARHEAD_ROUTES,
        )
    }

    /// Create a new RAM-only session-reconnect pool with an explicit [`InMemoryBatchSealer`]
    /// and custom `(target_batches, route_count)`.
    pub fn with_sealer(
        username: impl Into<String>,
        session_id: SessionId,
        resume_secret: ResumeSecret,
        sealer: Arc<dyn InMemoryBatchSealer>,
        target_batches: usize,
        route_count: u8,
    ) -> Result<Self> {
        if route_count == 0 {
            return Err(OxError::Protocol("route_count must be in 1..=255".into()));
        }
        let mut binding = Zeroizing::new([0u8; 32]);
        fill_random(&mut *binding)?;
        Ok(Self {
            username: username.into(),
            session_id,
            resume_secret,
            client_device_binding: binding,
            target_batches: target_batches.max(1),
            route_count,
            sealer,
            batches: VecDeque::new(),
        })
    }

    /// Username bound to this session reconnect pool.
    pub fn username(&self) -> &str {
        &self.username
    }

    /// Active persistent `SessionId` strictly scoped to this pool.
    pub fn session_id(&self) -> SessionId {
        self.session_id
    }

    /// Ephemeral per-process 32-byte device binding sent with `ZeroRttSessionChallengeRequest`
    /// (never persisted to disk).
    pub fn device_binding(&self) -> [u8; 32] {
        *self.client_device_binding
    }

    /// Target number of pre-solved batches kept warm in RAM (default 3).
    pub fn target_batches(&self) -> usize {
        self.target_batches
    }

    /// Number of unlinkable parallel spearhead envelopes pre-sealed per batch (default 8).
    pub fn route_count(&self) -> u8 {
        self.route_count
    }

    /// Number of pre-solved batches currently buffered and ready in RAM.
    pub fn available_batches(&self) -> usize {
        self.batches.len()
    }

    /// Number of additional single-use session challenges needed to reach `target_batches()`.
    pub fn needed_challenges(&self) -> u8 {
        self.target_batches
            .saturating_sub(self.batches.len())
            .min(u8::MAX as usize) as u8
    }

    /// Active in-memory sealer backend name (`"ram-zeroize"` or `"tpm2-ram"`).
    pub fn backend_name(&self) -> &'static str {
        self.sealer.backend_name()
    }

    /// Pre-solve and seal one full `route_count`-envelope [`SealedSpearheadBatch`] per issued
    /// challenge, seal each serialized batch into RAM via [`InMemoryBatchSealer`], and push onto
    /// the bounded queue (capped at `target_batches()`).
    pub fn ingest_challenges(
        &mut self,
        host_key_fingerprint: &str,
        server_x25519_pub: [u8; 32],
        challenges: Vec<IssuedChallengeWire>,
    ) -> Result<usize> {
        let mut added = 0usize;
        for wire in challenges {
            let issued = IssuedChallenge::from(wire);
            let batch = seal_session_reconnect_spearhead_batch(
                &issued,
                &server_x25519_pub,
                host_key_fingerprint,
                &self.client_device_binding,
                &self.username,
                self.session_id,
                &self.resume_secret,
                self.route_count,
            )?;
            let serialized = Zeroizing::new(encode_payload(&batch)?);
            let sealed = Zeroizing::new(self.sealer.seal(&serialized)?);
            self.batches.push_back(sealed);
            added += 1;
            while self.batches.len() > self.target_batches {
                if let Some(mut evicted) = self.batches.pop_front() {
                    evicted.zeroize();
                }
            }
        }
        Ok(added)
    }

    /// Pop one pre-solved [`SealedSpearheadBatch`] from RAM, unseal it, and return it ready for
    /// immediate parallel spearhead transmission (ZERO SSH pubkey / agent calls).
    pub fn pop_batch(&mut self) -> Result<Option<SealedSpearheadBatch>> {
        let Some(mut sealed) = self.batches.pop_front() else {
            return Ok(None);
        };
        let pt = self.sealer.unseal(&sealed)?;
        sealed.zeroize();
        let mut batch: SealedSpearheadBatch = decode_payload(&pt)?;
        batch.remaining_challenges = self.batches.len();
        Ok(Some(batch))
    }

    /// Clear and zeroize all buffered batches in RAM (e.g. if the server host key rotated).
    pub fn clear(&mut self) {
        for mut b in self.batches.drain(..) {
            b.zeroize();
        }
    }

    /// If fewer than `target_batches()` are buffered, request `needed_challenges()` fresh
    /// session-scoped challenges over a dedicated QUIC bi-stream on `client` and immediately
    /// pre-solve and seal them into RAM.
    pub async fn replenish_from_client(&mut self, client: &OxQuicClient) -> Result<usize> {
        let needed = self.needed_challenges();
        if needed == 0 {
            return Ok(0);
        }
        let (host_fp, server_x25519_pub, challenges) = client
            .request_session_zero_rtt_challenges(
                self.session_id,
                &self.resume_secret,
                self.device_binding(),
                needed,
            )
            .await?;
        self.ingest_challenges(&host_fp, server_x25519_pub, challenges)
    }
}

impl Drop for InMemorySessionReconnectPool {
    fn drop(&mut self) {
        self.resume_secret.zeroize();
        self.client_device_binding.zeroize();
        for mut b in self.batches.drain(..) {
            b.zeroize();
        }
    }
}

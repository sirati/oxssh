use super::*;

impl MultipathJoinPacket {
    pub(super) fn compute_mac(
        group_secret: &[u8; 32],
        handshake_id: HandshakeId,
        group_id: MultipathGroupId,
        path_id: PathId,
        attempt_idx: u8,
        timestamp_ms: u64,
    ) -> blake3::Hash {
        let mut msg = [0u8; JOIN_MAC_DOMAIN.len() + 16 + 16 + 4 + 1 + 8];
        let mut off = 0;
        msg[off..off + JOIN_MAC_DOMAIN.len()].copy_from_slice(JOIN_MAC_DOMAIN);
        off += JOIN_MAC_DOMAIN.len();
        msg[off..off + 16].copy_from_slice(&handshake_id.0);
        off += 16;
        msg[off..off + 16].copy_from_slice(&group_id.0);
        off += 16;
        msg[off..off + 4].copy_from_slice(&path_id.0.to_be_bytes());
        off += 4;
        msg[off] = attempt_idx;
        off += 1;
        msg[off..off + 8].copy_from_slice(&timestamp_ms.to_be_bytes());
        blake3::keyed_hash(group_secret, &msg)
    }

    /// Create and sign a [`MultipathJoinPacket`] using a BLAKE3 keyed MAC.
    pub fn sign(
        group_secret: &[u8; 32],
        handshake_id: HandshakeId,
        group_id: MultipathGroupId,
        path_id: PathId,
        attempt_idx: u8,
        timestamp_ms: u64,
    ) -> Self {
        let mac = Self::compute_mac(
            group_secret,
            handshake_id,
            group_id,
            path_id,
            attempt_idx,
            timestamp_ms,
        );
        Self {
            handshake_id,
            group_id,
            path_id,
            attempt_idx,
            timestamp_ms,
            join_mac: *mac.as_bytes(),
        }
    }

    /// Convenience constructor deriving `group_id` directly from `handshake_id`.
    pub fn sign_for_handshake(
        group_secret: &[u8; 32],
        handshake_id: HandshakeId,
        path_id: PathId,
        attempt_idx: u8,
        timestamp_ms: u64,
    ) -> Self {
        Self::sign(
            group_secret,
            handshake_id,
            MultipathGroupId::from_handshake(handshake_id),
            path_id,
            attempt_idx,
            timestamp_ms,
        )
    }

    /// Verify timestamp freshness (`±max_skew_ms`) and constant-time keyed MAC validity.
    pub fn verify(&self, group_secret: &[u8; 32], now_ms: u64, max_skew_ms: u64) -> Result<()> {
        if now_ms.abs_diff(self.timestamp_ms) > max_skew_ms {
            return Err(OxError::ReplayRejected(format!(
                "multipath join timestamp {} outside ±{}ms window (now={})",
                self.timestamp_ms, max_skew_ms, now_ms
            )));
        }

        let expected = Self::compute_mac(
            group_secret,
            self.handshake_id,
            self.group_id,
            self.path_id,
            self.attempt_idx,
            self.timestamp_ms,
        );

        // `blake3::Hash::eq` performs constant-time comparison across all 32 bytes.
        let provided = blake3::Hash::from_bytes(self.join_mac);
        if provided != expected {
            return Err(OxError::AuthFailed("invalid multipath join MAC".into()));
        }
        Ok(())
    }

    /// Encode this packet into a compact fixed-size 82-byte binary representation.
    pub fn to_bytes(&self) -> [u8; MULTIPATH_JOIN_WIRE_LEN] {
        let mut out = [0u8; MULTIPATH_JOIN_WIRE_LEN];
        out[0..4].copy_from_slice(MULTIPATH_JOIN_MAGIC);
        out[4] = MULTIPATH_JOIN_VERSION;
        out[5..21].copy_from_slice(&self.handshake_id.0);
        out[21..37].copy_from_slice(&self.group_id.0);
        out[37..41].copy_from_slice(&self.path_id.0.to_be_bytes());
        out[41] = self.attempt_idx;
        out[42..50].copy_from_slice(&self.timestamp_ms.to_be_bytes());
        out[50..82].copy_from_slice(&self.join_mac);
        out
    }

    /// Decode a [`MultipathJoinPacket`] from its 82-byte binary wire representation.
    pub fn from_bytes(buf: &[u8]) -> Result<Self> {
        if buf.len() != MULTIPATH_JOIN_WIRE_LEN {
            return Err(OxError::Protocol(format!(
                "invalid MultipathJoinPacket length: expected {MULTIPATH_JOIN_WIRE_LEN}, got {}",
                buf.len()
            )));
        }
        if &buf[0..4] != MULTIPATH_JOIN_MAGIC {
            return Err(OxError::Protocol(
                "invalid MultipathJoinPacket magic prefix".into(),
            ));
        }
        if buf[4] != MULTIPATH_JOIN_VERSION {
            return Err(OxError::Protocol(format!(
                "unsupported MultipathJoinPacket version {}",
                buf[4]
            )));
        }

        let mut handshake_bytes = [0u8; 16];
        handshake_bytes.copy_from_slice(&buf[5..21]);
        let mut group_bytes = [0u8; 16];
        group_bytes.copy_from_slice(&buf[21..37]);
        let path_id = u32::from_be_bytes([buf[37], buf[38], buf[39], buf[40]]);
        let attempt_idx = buf[41];
        let timestamp_ms = u64::from_be_bytes([
            buf[42], buf[43], buf[44], buf[45], buf[46], buf[47], buf[48], buf[49],
        ]);
        let mut join_mac = [0u8; 32];
        join_mac.copy_from_slice(&buf[50..82]);

        Ok(Self {
            handshake_id: HandshakeId(handshake_bytes),
            group_id: MultipathGroupId(group_bytes),
            path_id: PathId(path_id),
            attempt_idx,
            timestamp_ms,
            join_mac,
        })
    }
}

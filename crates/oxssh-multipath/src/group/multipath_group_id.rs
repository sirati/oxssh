use super::*;

impl MultipathGroupId {
    /// Derive a [`MultipathGroupId`] directly from a [`HandshakeId`].
    pub const fn from_handshake(handshake_id: HandshakeId) -> Self {
        Self(handshake_id.0)
    }

    /// Generate a cryptographically random [`MultipathGroupId`].
    pub fn random() -> Self {
        let mut bytes = [0u8; 16];
        rand::rng().fill_bytes(&mut bytes);
        Self(bytes)
    }
}

impl From<HandshakeId> for MultipathGroupId {
    fn from(handshake_id: HandshakeId) -> Self {
        Self::from_handshake(handshake_id)
    }
}

impl fmt::Display for MultipathGroupId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex::encode(self.0))
    }
}

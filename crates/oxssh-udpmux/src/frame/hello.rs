use super::*;

/// Extract the base frame kind with `FLAG_SRC_V6` cleared.
#[inline]
pub const fn kind_of(kind: u8) -> u8 {
    kind & !FLAG_SRC_V6
}

/// Return true if `FLAG_SRC_V6` is set in `kind`.
#[inline]
pub const fn is_v6(kind: u8) -> bool {
    (kind & FLAG_SRC_V6) != 0
}

/// Generate a cryptographically random 128-bit session token.
pub fn random_session_token() -> [u8; SESSION_TOKEN_LEN] {
    let mut token = [0u8; SESSION_TOKEN_LEN];
    rand::rng().fill_bytes(&mut token);
    token
}

impl std::fmt::Debug for Hello {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hello")
            .field("slot_idx", &self.slot_idx)
            .field("total_slots", &self.total_slots)
            .finish_non_exhaustive()
    }
}

impl Hello {
    /// Construct and validate a stream handshake.
    pub fn new(
        session_token: [u8; SESSION_TOKEN_LEN],
        slot_idx: u16,
        total_slots: u16,
    ) -> Result<Self> {
        validate_slots(slot_idx, total_slots)?;
        Ok(Self {
            session_token,
            slot_idx,
            total_slots,
        })
    }

    /// Encode this handshake into its fixed 24-byte wire representation.
    pub fn encode(&self) -> Result<[u8; HELLO_LEN]> {
        validate_slots(self.slot_idx, self.total_slots)?;
        let mut buf = [0u8; HELLO_LEN];
        buf[0..4].copy_from_slice(MAGIC);
        buf[4..4 + SESSION_TOKEN_LEN].copy_from_slice(&self.session_token);
        buf[20..22].copy_from_slice(&self.slot_idx.to_be_bytes());
        buf[22..24].copy_from_slice(&self.total_slots.to_be_bytes());
        Ok(buf)
    }

    /// Decode and validate a complete 24-byte handshake including the `"QMUX"` magic.
    pub fn decode(buf: &[u8; HELLO_LEN]) -> Result<Self> {
        if &buf[0..4] != MAGIC {
            return Err(OxError::Protocol(format!(
                "invalid QMUX magic: {:02x?}",
                &buf[0..4]
            )));
        }
        let mut body = [0u8; HELLO_BODY_LEN];
        body.copy_from_slice(&buf[4..]);
        Self::decode_after_magic(&body)
    }

    /// Decode and validate the 20-byte handshake body when the 4-byte `"QMUX"` magic
    /// has already been consumed by an upstream TCP protocol demultiplexer.
    pub fn decode_after_magic(buf: &[u8; HELLO_BODY_LEN]) -> Result<Self> {
        let mut session_token = [0u8; SESSION_TOKEN_LEN];
        session_token.copy_from_slice(&buf[0..SESSION_TOKEN_LEN]);
        let slot_idx = u16::from_be_bytes([buf[16], buf[17]]);
        let total_slots = u16::from_be_bytes([buf[18], buf[19]]);
        Self::new(session_token, slot_idx, total_slots)
    }
}

pub(crate) fn validate_slots(slot_idx: u16, total_slots: u16) -> Result<()> {
    if total_slots == 0 || total_slots > MAX_SLOTS {
        return Err(OxError::Protocol(format!(
            "invalid total_slots {total_slots} (must be in 1..={MAX_SLOTS})"
        )));
    }
    if slot_idx >= total_slots {
        return Err(OxError::Protocol(format!(
            "invalid slot_idx {slot_idx} for total_slots {total_slots}"
        )));
    }
    Ok(())
}

use super::*;

impl TrustedRelayTicket {
    /// Compute and construct a MAC-authenticated relay ticket keyed with `relay_secret`.
    pub fn issue(
        relay_secret: &[u8; 32],
        transfer_id: u32,
        target_host: &str,
        target_port: u16,
        expires_unix_ms: u64,
    ) -> Self {
        let mac = compute_relay_ticket_mac(
            relay_secret,
            transfer_id,
            target_host,
            target_port,
            expires_unix_ms,
        );
        Self {
            transfer_id,
            expires_unix_ms,
            mac,
        }
    }

    /// Constant-time verify ticket authenticity and expiration.
    pub fn verify(
        &self,
        relay_secret: &[u8; 32],
        target_host: &str,
        target_port: u16,
        now_unix_ms: u64,
    ) -> bool {
        if self.expires_unix_ms < now_unix_ms {
            return false;
        }
        let expected = compute_relay_ticket_mac(
            relay_secret,
            self.transfer_id,
            target_host,
            target_port,
            self.expires_unix_ms,
        );
        ct_eq_sha256(&expected, &self.mac)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + 8 + 32);
        out.extend_from_slice(&self.transfer_id.to_be_bytes());
        out.extend_from_slice(&self.expires_unix_ms.to_be_bytes());
        out.extend_from_slice(&self.mac);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != 44 {
            return Err(OxError::Protocol(format!(
                "invalid TrustedRelayTicket length {} (expected 44)",
                bytes.len()
            )));
        }
        let transfer_id = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let expires_unix_ms = u64::from_be_bytes([
            bytes[4], bytes[5], bytes[6], bytes[7], bytes[8], bytes[9], bytes[10], bytes[11],
        ]);
        let mut mac = [0u8; 32];
        mac.copy_from_slice(&bytes[12..44]);
        Ok(Self {
            transfer_id,
            expires_unix_ms,
            mac,
        })
    }
}

/// Compute the 32-byte MAC for a [`TrustedRelayTicket`].
pub fn compute_relay_ticket_mac(
    relay_secret: &[u8; 32],
    transfer_id: u32,
    target_host: &str,
    target_port: u16,
    expires_unix_ms: u64,
) -> [u8; 32] {
    let key = hmac::Key::new(hmac::HMAC_SHA256, relay_secret);
    let mut ctx = hmac::Context::with_key(&key);
    ctx.update(RELAY_TICKET_DOMAIN);
    ctx.update(&transfer_id.to_be_bytes());
    ctx.update(target_host.as_bytes());
    ctx.update(&target_port.to_be_bytes());
    ctx.update(&expires_unix_ms.to_be_bytes());
    let tag = ctx.sign();
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

/// Run an opaque, single-transfer custody bridge. Data has a tagged 4-byte global
/// chunk index prefix, so file ordering and manifests stay on the original path.
pub async fn run_trusted_relay_bridge(
    upstream_a: quinn::Connection,
    downstream_c: quinn::Connection,
    config: RelayCustodyConfig,
) -> Result<RelayStats> {
    bridge(
        upstream_a,
        downstream_c,
        config.max_relay_ram_bytes,
        None,
        Some(config),
    )
    .await
}

pub(super) fn relay_config(id: u32, limit: usize, rtt: u64, mux: bool) -> RelayCustodyConfig {
    RelayCustodyConfig {
        transfer_id: id,
        max_relay_ram_bytes: limit,
        downstream_max_rx_ram_bytes: limit,
        downstream_path: if mux {
            oxbulk_core::PathConfig::reliable_underlay_mux(0, rtt)
        } else {
            oxbulk_core::PathConfig::direct_udp(0, rtt)
        },
        ab_nack_maturity_us: 15_000,
        // TCP already recovers dropped segments. Give its delayed slots
        // time to drain before spending custody bandwidth on another copy.
        bc_repair_cooldown_us: if mux {
            rtt.saturating_mul(3).max(700_000)
        } else {
            rtt.max(20_000)
        },
    }
}

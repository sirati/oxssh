use super::*;

impl ServerChallengePool {
    pub(super) fn enforce_global_cap(&mut self) -> bool {
        let mut evicted_general = false;
        let max_total = self.config.max_total_challenges.max(1);
        if self.records.len() > max_total {
            let mut all_unused: Vec<(u64, [u8; 16])> = self
                .records
                .values()
                .filter(|r| matches!(r.state, ChallengeState::Unused))
                .map(|r| (r.issued_seq, r.challenge_id))
                .collect();
            all_unused.sort_unstable_by_key(|(seq, _)| *seq);
            let excess = self.records.len().saturating_sub(max_total);
            for &(_, id) in all_unused.iter().take(excess) {
                if let Some(is_general) = self.remove_record(&id) {
                    evicted_general |= is_general;
                    self.total_burned = self.total_burned.saturating_add(1);
                }
            }
        }
        evicted_general
    }

    pub(super) fn run_dummy_inner_and_sig_work(
        &self,
        envelope: &ForwardSecretZeroRttEnvelope,
        dh_static: &[u8; 32],
    ) {
        const DUMMY_EPH_PRIV: [u8; 32] = [0x37u8; 32];
        const DUMMY_CHALLENGE_SECRET: [u8; 32] = [0x53u8; 32];
        let _ = std::hint::black_box(open_forward_secret_zero_rtt_inner(
            envelope,
            dh_static,
            &DUMMY_EPH_PRIV,
            &DUMMY_CHALLENGE_SECRET,
        ));
        self.run_dummy_sig_work();
    }

    pub(super) fn run_dummy_sig_work(&self) {
        let dummy_pk = dummy_ed25519_public_key();
        let dummy_intent = ZeroRttIntent::FreshConnect {
            public_key_openssh: String::new(),
            signature_blob: Vec::new(),
            initial_command: None,
            pty: None,
        };
        let _ = std::hint::black_box(verify_zero_rtt_challenge_proof(
            &dummy_pk,
            &[0u8; 16],
            &HandshakeId([0u8; 16]),
            &self.host_key_fingerprint,
            "dummy",
            &dummy_intent,
            &[0xA5u8; 64],
        ));
    }
}

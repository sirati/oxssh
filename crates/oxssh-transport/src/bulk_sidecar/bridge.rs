use super::*;

// One actor per sidecar. A transfer may be either an upload or a download.
// A new transfer ID replaces the previous custody state. Delayed datagrams
// never authorize delivery: both AEAD and the manifest are checked at the peer.
pub(crate) async fn bridge(
    a: quinn::Connection,
    c: quinn::Connection,
    limit: usize,
    mux: Option<oxssh_udpmux::MuxPoolHandle>,
    fixed: Option<RelayCustodyConfig>,
) -> Result<RelayStats> {
    let mut engine: Option<(u32, bool, RelayCustodyEngine)> = None;
    let start = Instant::now();
    let mut tick = tokio::time::interval(Duration::from_millis(1));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut last_feedback = 0;
    let mut next_send = 0;
    let mut idle = Instant::now();
    loop {
        let packet = tokio::select! {
            result=a.read_datagram()=>match result {Ok(raw)=>Some((true,raw)),Err(_)=>break},
            result=c.read_datagram()=>match result {Ok(raw)=>Some((false,raw)),Err(_)=>break},
            _=tick.tick(),if engine.is_some()=>None,
        };
        let now = start.elapsed().as_micros() as u64;
        if let Some((from_a, raw)) = packet {
            idle = Instant::now();
            if raw.len() > 1500 {
                continue;
            }
            if raw.len() > 5
                && raw[0] == 0xc1
                && let Ok(WireDatagram::Data { header, payload }) =
                    WireDatagram::decode(raw.slice(5..))
                && header.is_e2e_encrypted()
                && payload.len() >= quinn_bulk::E2E_TAG_LEN
            {
                let id = header.transfer_id;
                let cid = u32::from_be_bytes(raw[1..5].try_into().unwrap());
                if fixed.is_some_and(|cfg| cfg.transfer_id != id) {
                    continue;
                }
                if engine
                    .as_ref()
                    .is_none_or(|(prev, dir, _)| *prev != id || *dir != from_a)
                {
                    let rtt = if from_a { c.rtt() } else { a.rtt() }.as_micros() as u64;
                    let cfg = fixed
                        .unwrap_or_else(|| relay_config(id, limit, rtt, mux.is_some() && from_a));
                    engine = Some((
                        id,
                        from_a,
                        RelayCustodyEngine::new(cfg)
                            .map_err(|e| OxError::Protocol(e.to_string()))?,
                    ));
                    next_send = now;
                }
                if let Some((_, _, e)) = &mut engine {
                    let _ = e.handle_upstream_datagram(now, cid, &header, None, payload);
                }
            } else if let Some((id, dir, e)) = &mut engine
                && *dir != from_a
                && let Ok(WireDatagram::Feedback(fb)) = WireDatagram::decode(raw)
                && *id == fb.transfer_id
            {
                e.handle_downstream_feedback(now, &fb);
            }
        }
        let Some((_, dir, e)) = &mut engine else {
            continue;
        };
        let (up, down) = if *dir { (&a, &c) } else { (&c, &a) };
        if idle.elapsed() > Duration::from_secs(3) {
            engine = None;
            continue;
        }
        if now >= last_feedback + 20_000 {
            if *dir && let Some(pool) = &mux {
                let t = pool.local_telemetry();
                if t.stalled_slots > 0 {
                    e.record_downstream_stall(u32::from(t.stalled_slots));
                }
            }
            let mut fb = e.build_upstream_feedback(now);
            // Bound advisory reports even during a burst. Prioritize actual
            // gaps; a lost cumulative report is superseded by the next one.
            fb.nacks_ab.truncate(128);
            fb.b_sack_ranges.truncate(40);
            if *dir && mux.is_some() {
                let ceiling = 1_000_000 * oxbulk_core::DEFAULT_CHUNK_PAYLOAD_BYTES as u64
                    / oxssh_udpmux::RELAY_MIN_GAP_US;
                fb.bc_rate_bps = fb.bc_rate_bps.min(ceiling);
            }
            let _ = up.send_datagram(WireDatagram::RelayFeedback(fb).encode());
            last_feedback = now;
        }
        // Catch up at most one bounded burst after timer granularity or a late wakeup.
        next_send = next_send.max(now.saturating_sub(2_000));
        for _ in 0..64 {
            if next_send > now {
                break;
            }
            let send_slot = next_send;
            let cmd = e.poll_downstream_transmit(next_send);
            next_send = e.bc_pacer().next_send_us();
            match cmd {
                Some(RelayTransmitCmd::SendChunk { header, payload }) => {
                    if *dir && mux.is_some() {
                        // Do not outrun the receiver's finite reordering buffer during HOL.
                        next_send =
                            next_send.max(send_slot.saturating_add(oxssh_udpmux::RELAY_MIN_GAP_US));
                    }
                    let _ = down.send_datagram(WireDatagram::Data { header, payload }.encode());
                }
                Some(RelayTransmitCmd::SendParity {
                    header,
                    sub,
                    payload,
                }) => {
                    let _ = down.send_datagram(
                        WireDatagram::Parity {
                            header,
                            sub,
                            payload,
                        }
                        .encode(),
                    );
                }
                Some(RelayTransmitCmd::SendGenDescriptor { descriptor }) => {
                    let _ = down.send_datagram(WireDatagram::GenDescriptor(descriptor).encode());
                }
                None => break,
            }
        }
    }
    Ok(engine.map(|(_, _, e)| e.stats()).unwrap_or_default())
}

/// Verify an E2E Encrypt-then-Code chunk ciphertext and surface a clean
/// [`OxError::Crypto`] if an intermediate relay tampered with even a single bit
/// (triggering client fallback to untrusted end-to-end ProxyJump).
pub fn verify_and_decrypt_relayed_chunk(
    cipher: &E2eChunkCipher,
    header: &BulkDatagramHeader,
    ciphertext: &[u8],
) -> Result<bytes::Bytes> {
    cipher
        .decrypt_chunk(
            header.object_id,
            header.chunk_id,
            ciphertext.len().saturating_sub(quinn_bulk::E2E_TAG_LEN) as u32,
            header.flags,
            ciphertext,
        )
        .map(bytes::Bytes::from)
        .map_err(|e| {
            OxError::Crypto(format!(
                "trusted relay E2E AEAD authentication failed on obj={} chunk={}: {e}",
                header.object_id, header.chunk_id
            ))
        })
}

/// Check whether a [`RelayIngressOutcome`] accepted an inbound opaque chunk into custody.
pub fn relay_outcome_accepted(outcome: &RelayIngressOutcome) -> bool {
    matches!(
        outcome,
        RelayIngressOutcome::Accepted | RelayIngressOutcome::Duplicate
    )
}

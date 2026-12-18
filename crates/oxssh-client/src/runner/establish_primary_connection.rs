use super::*;

pub(super) async fn establish_primary_connection(
    args: &CliArgs,
    resolved: &ResolvedHostConfig,
) -> Result<Option<InitialConnection>> {
    // Prepare optional 0-RTT ResumeSession hint if `--attach` matches a locally saved session.
    let saved_attach = args
        .attach
        .as_deref()
        .or(resolved.restore_session.as_deref())
        .and_then(|name| {
            load_saved_session(
                &resolved.hostname,
                resolved.effective_quic_port(),
                &resolved.user,
                name,
            )
        });

    let initial_fs_batch = if resolved.zero_rtt
        && resolved.transport_mode != TransportMode::Ssh2Tcp
        && resolved.pubkey_authentication != oxssh_config::PubkeyAuthentication::No
        && let Some(ref saved) = saved_attach
        && let Some(ref fp) = saved.host_key_fingerprint
    {
        let intent = ZeroRttIntent::ResumeSession {
            session_id: saved.session_id,
            resume_secret: saved.resume_secret.clone(),
            last_acked_offset: 0,
        };
        try_seal_forward_secret_zero_rtt(fp, &resolved.user, &intent, 4, resolved).await
    } else {
        None
    };

    let initial_zero_rtt = if resolved.zero_rtt
        && resolved.transport_mode != TransportMode::Ssh2Tcp
        && initial_fs_batch.is_none()
        && let Some(ref saved) = saved_attach
        && let Some(pub_key) = saved.server_x25519_pub
    {
        Some(ZeroRttClientSpec {
            server_x25519_pub: pub_key,
            intent: ZeroRttClientIntent::ResumeSession {
                session_id: saved.session_id,
                resume_secret: saved.resume_secret.clone(),
                last_acked_offset: 0,
            },
        })
    } else {
        None
    };

    // Establish authenticated connection via HandshakeRacer (direct, ProxyJump, or ProxyCommand).
    let (raced, base_params, jump_specs) = match connect_with_config(
        args,
        resolved,
        initial_zero_rtt,
        initial_fs_batch.as_ref(),
    )
    .await
    {
        Ok(conn) => conn,
        Err(OxError::Io(ref e))
            if e.kind() == io::ErrorKind::Interrupted && args.wait_for_network =>
        {
            if let Some(tid) = current_terminal_session_id() {
                remove_terminal_session_record(&tid);
            }
            return Ok(None);
        }
        Err(e) => return Err(e),
    };
    let transport = ClientTransport::from(raced);
    log_established_connection(&transport, resolved);

    if let Some(ox) = transport.as_ox_quic() {
        let bonded = ox.bonded_path_count();
        if bonded > 1 {
            diag_debug1!(
                "Multipath bonded QUIC paths active (active_paths={}, policy={}).",
                bonded,
                resolved.multipath
            );
        }
        if resolved.zero_rtt {
            spawn_zero_rtt_vault_replenish(ox.clone(), resolved.clone());
        }
    }

    if !resolved.batch_mode && diag::current_level() != diag::DiagLevel::Quiet {
        if let Some(ox) = transport.as_ox_quic()
            && let Some(banner) = ox.server_banner()
            && !banner.is_empty()
        {
            eprint!("{banner}");
        } else if let Some(s2) = transport.as_ssh2()
            && let Some(banner) = s2.auth_banner()
            && !banner.is_empty()
        {
            eprint!("{banner}");
        }
    }

    Ok(Some(InitialConnection {
        transport,
        base_params,
        jump_specs,
        saved_attach,
    }))
}

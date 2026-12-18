use super::*;

pub(super) async fn open_initial_ox_session(
    client: &OxQuicClient,
    resolved: &ResolvedHostConfig,
    opts: &PrimarySessionOptions,
) -> Result<InitialOxSession> {
    let mut session_name = opts.attach_name.clone();
    let mut rich_driver = None;
    let mut sftp_driver = None;
    if !opts.persist_session
        && opts.saved_attach.is_none()
        && !opts.allocate_pty
        && session_name.is_none()
        && opts.command.is_some()
    {
        let rich = !opts.is_subsystem && crate::rich::requested(resolved.rich_transport_fd);
        let sftp = (resolved.sftp_bulk || resolved.sftp_bulk_auto)
            && opts.is_subsystem
            && opts.command.as_deref() == Some("sftp");
        if (rich || sftp)
            && let Some((name, driver)) = crate::bulk_session::prepare(
                client,
                rich,
                resolved.sftp_bulk_auto,
                resolved.bulk_ram_mb,
                resolved.require_post_quantum,
                false,
            )
            .await
        {
            session_name = Some(name);
            if rich {
                rich_driver = Some(driver);
            } else {
                sftp_driver = Some(driver);
            }
        }
    }

    // Open a new session or attach/resume an existing persistent session.
    let (session_id, resume_secret, session_stream, is_resumed, initial_last_input_seq) =
        if let Some(ref saved) = opts.saved_attach {
            diag_debug2!(
                "Attempting to resume saved persistent session {} on {}:{}.",
                saved.session_id,
                opts.host,
                opts.quic_port
            );
            match client
                .resume_session(saved.session_id, saved.resume_secret.clone(), 0)
                .await
            {
                Ok((info, stream)) => {
                    diag_debug1!(
                        "Resumed persistent session {} (last_input_seq={}, truncated={}).",
                        saved.session_id,
                        info.last_input_seq,
                        if info.truncated { "yes" } else { "no" }
                    );
                    (
                        saved.session_id,
                        saved.resume_secret.clone(),
                        stream,
                        true,
                        info.last_input_seq,
                    )
                }
                Err(e) => {
                    diag_debug1!(
                        "Could not resume saved session {} ({}); opening a new persistent session.",
                        saved.session_id,
                        e
                    );
                    let (sid, secret, stream) = client
                        .open_session(session_name, opts.persist_session)
                        .await?;
                    diag_debug1!(
                        "Opened session {} (persist={}, 0-RTT={}).",
                        sid,
                        if opts.persist_session { "yes" } else { "no" },
                        if opts.zero_rtt { "yes" } else { "no" }
                    );
                    (sid, secret, stream, false, 0)
                }
            }
        } else {
            diag_debug2!(
                "Opening oxssh/1 session stream (persist={}, pty={}).",
                if opts.persist_session { "yes" } else { "no" },
                if opts.allocate_pty { "yes" } else { "no" }
            );
            let (sid, secret, stream) = client
                .open_session(session_name, opts.persist_session)
                .await?;
            diag_debug1!(
                "Opened session {} (persist={}, 0-RTT={}).",
                sid,
                if opts.persist_session { "yes" } else { "no" },
                if opts.zero_rtt { "yes" } else { "no" }
            );
            (sid, secret, stream, false, 0)
        };

    Ok(InitialOxSession {
        session_id,
        resume_secret,
        session_stream,
        is_resumed,
        initial_last_input_seq,
        rich_driver,
        sftp_driver,
    })
}

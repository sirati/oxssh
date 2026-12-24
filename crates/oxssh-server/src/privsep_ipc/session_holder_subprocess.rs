use super::*;

/// Entry point for `oxsshd --session-holder --sessions-dir <DIR>`.
/// Holds daemon-owned IPC while the command adopts the authenticated user.
pub async fn run_session_holder_subprocess(sessions_dir: &Path) -> Result<()> {
    let mut stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();

    let input: HolderInput = read_framed(&mut stdin)
        .await?
        .ok_or_else(|| OxError::Protocol("missing session-holder launch request".into()))?;
    let (spec, pam_peer) = input.split();

    // Extra descriptors were closed before Tokio started. Survive daemon restart.
    let _ = detach_daemon_session();

    // Keep the IPC holder under the daemon UID. Only the command adopts
    // the account selected by the parent, including supplementary groups.
    if spec.username != spec.account.username || spec.expected_peer_uid != Some(current_euid()) {
        return Err(OxError::PermissionDenied("holder identity mismatch".into()));
    }
    let user_drop = if spec.account.uid == current_euid() {
        None
    } else {
        if current_euid() != 0
            || UserIdentity::lookup(&spec.username)? != spec.account.to_user_identity()
        {
            return Err(OxError::PermissionDenied("holder account changed".into()));
        }
        Some(spec.account.to_user_identity())
    };

    let direct_resume_secret = spec.resume_secret.clone();
    let direct_username = spec.username.clone();
    let direct_cwd = spec.cwd.clone();
    let enable_direct_survival = spec.enable_direct_survival;
    let survival_bind_ip = spec.survival_bind_ip;
    let require_post_quantum = spec.require_post_quantum;

    let mut spec_env = spec.env;
    let target_uid = user_drop.as_ref().map_or_else(current_euid, |id| id.uid);
    apply_linux_user_runtime_env(&mut spec_env, target_uid);

    let cmd = build_session_command(
        &spec.command,
        spec.pty.as_ref(),
        spec_env,
        spec.cwd,
        user_drop,
    );
    let label = cmd.display_label();
    let session_cfg = SessionConfig {
        owner: spec.enable_direct_survival.then_some(spec.username),
        session_id: spec.session_id,
        resume_secret: spec.resume_secret,
        name: spec.name,
        command_label: label,
        ring_capacity: spec.ring_capacity.max(64 * 1024),
        idle_timeout: effective_session_idle_timeout(spec.idle_timeout_secs),
        ipc_dir: Some(sessions_dir.to_path_buf()),
        expected_peer_uid: spec.expected_peer_uid,
        nested_sock_path: spec.nested_sock_path,
        nested_sock_dir: spec.nested_sock_dir,
        nested_peer_uid: Some(spec.account.uid),
        nested_peer_gid: Some(spec.account.gid),
    };

    let pam = pam_peer.map(|ip| crate::pam_exec::Login::new(&spec.account, ip));
    let handle = match crate::pam_exec::holder(session_cfg, cmd, pam).await {
        Ok(h) => h,
        Err(err) => {
            let _ = write_framed(
                &mut stdout,
                &SessionHolderReady {
                    ok: false,
                    session_id: spec.session_id,
                    ipc_path: None,
                    direct_endpoint: None,
                    error: Some(err.to_string()),
                },
            )
            .await;
            return Err(err);
        }
    };

    let (survival_server, direct_endpoint) = if enable_direct_survival {
        match crate::holder_direct::DirectSurvivalServer::start(
            crate::holder_direct::DirectSurvivalConfig {
                session_id: spec.session_id,
                resume_secret: direct_resume_secret,
                username: direct_username,
                bind_ip: survival_bind_ip,
                require_post_quantum,
                default_cwd: direct_cwd,
                handle: handle.clone(),
            },
        )
        .await
        {
            Ok(srv) => {
                let ep = srv.endpoint_info();
                let _ = handle.set_direct_endpoint(Some(ep)).await;
                (Some(srv), Some(ep))
            }
            Err(err) => {
                tracing::warn!(
                    session_id = %spec.session_id,
                    error = %err,
                    "failed starting direct survival listener on --session-holder; continuing with IPC only"
                );
                (None, None)
            }
        }
    } else {
        (None, None)
    };

    let ipc_path = handle.ipc_path().map(Path::to_path_buf);
    write_framed(
        &mut stdout,
        &SessionHolderReady {
            ok: true,
            session_id: spec.session_id,
            ipc_path,
            direct_endpoint,
            error: None,
        },
    )
    .await?;

    // Wait until the SessionHolder actor shuts down (process exited + drained, terminated, or idle timeout).
    while handle.info().await.is_ok() {
        tokio::time::sleep(Duration::from_millis(250)).await;
    }

    if let Some(srv) = survival_server {
        // Brief grace window so any directly connected client receives final ExitStatus cleanly.
        tokio::time::sleep(Duration::from_millis(150)).await;
        srv.shutdown().await;
    }

    Ok(())
}

/// Close all inherited FDs above stdio (`0`, `1`, `2`) in child subprocesses
/// BEFORE starting the Tokio runtime so reactor/signal FDs stay open.
pub fn close_child_extra_fds() {
    close_extra_fds(&[0, 1, 2]);
}

/// Resolve the unprivileged privsep account in priority order:
/// `privsep_user`, `"sshd"`, `"_sshd"` (macOS/BSD), then `"nobody"`.
pub fn resolve_privsep_identity_with<F>(privsep_user: &str, mut lookup: F) -> Result<UserIdentity>
where
    F: FnMut(&str) -> Result<UserIdentity>,
{
    let identity = lookup(privsep_user)
        .or_else(|_| lookup("sshd"))
        .or_else(|_| lookup("_sshd"))
        .or_else(|_| lookup("nobody"))
        .map_err(|e| {
            OxError::PermissionDenied(format!(
                "unable to locate privsep user '{privsep_user}' (or fallback 'sshd'/'_sshd'/'nobody'): {e}"
            ))
        })?;
    if identity.uid == 0 {
        return Err(OxError::PermissionDenied(
            "privsep requires a non-root account".into(),
        ));
    }
    Ok(identity)
}

/// Drop the unprivileged network parser child to `privsep_user` (falling back to `"sshd"`,
/// `"_sshd"`, then `"nobody"`) before binding/parsing packets. No-op when non-root.
pub fn drop_to_privsep_user(privsep_user: &str) -> Result<()> {
    if current_euid() != 0 {
        return Ok(());
    }
    let identity = resolve_privsep_identity_with(privsep_user, UserIdentity::lookup)?;
    drop_privileges(&identity)
}

/// Generate an ephemeral Ed25519 TLS certificate in the unprivileged child whose SPKI hash
/// is signed by the privileged parent via `PrivsepRequest::SignHostTranscript`, keeping
/// the SSH host private key isolated in the privileged parent process.
pub async fn build_privsep_host_bound_tls_cert(
    privsep: &PrivsepAuthHandle,
    server_names: &[String],
) -> Result<(CertificateDer<'static>, PrivateKeyDer<'static>)> {
    let tls_key = KeyPair::generate_for(&PKCS_ED25519)
        .map_err(|e| OxError::Crypto(format!("failed generating ephemeral TLS keypair: {e}")))?;
    let spki_der = tls_key.subject_public_key_info();
    let spki_hash = Sha256::digest(&spki_der);

    let signed = privsep
        .sign_host_transcript(TLS_CERT_BINDING_DOMAIN, spki_hash.to_vec())
        .await?;

    let payload = encode_host_binding_payload(
        &signed.host_public_key_openssh,
        &signed.host_fingerprint_sha256,
        &signed.signature_blob,
    )?;
    let der_octet_string = encode_der_octet_string(&payload);

    let sans = if server_names.is_empty() {
        vec!["localhost".to_owned()]
    } else {
        server_names.to_vec()
    };

    let mut params = CertificateParams::new(sans)
        .map_err(|e| OxError::Crypto(format!("invalid TLS SANs: {e}")))?;
    let mut dn = DistinguishedName::new();
    dn.push(
        DnType::CommonName,
        format!("oxssh:{}", signed.host_fingerprint_sha256),
    );
    params.distinguished_name = dn;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    params.custom_extensions = vec![CustomExtension::from_oid_content(
        OXSSH_HOST_KEY_EXT_OID,
        der_octet_string,
    )];

    let cert = params
        .self_signed(&tls_key)
        .map_err(|e| OxError::Crypto(format!("failed self-signing ephemeral TLS cert: {e}")))?;
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(tls_key.serialize_der()));
    Ok((cert.der().clone(), key_der))
}

/// Build a post-quantum TLS 1.3 [`rustls::ServerConfig`] inside the unprivileged child
/// using [`build_privsep_host_bound_tls_cert`] (zero SSH host private key exposure).
pub async fn build_privsep_server_tls_config(
    privsep: &PrivsepAuthHandle,
    options: &ServerTlsOptions,
    require_post_quantum: bool,
) -> Result<rustls::ServerConfig> {
    let (cert_der, key_der) =
        build_privsep_host_bound_tls_cert(privsep, &options.server_names).await?;
    let provider = if require_post_quantum {
        pq_only_crypto_provider()
    } else {
        pq_crypto_provider()
    };

    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| OxError::Crypto(format!("TLS 1.3 server config failed: {e}")))?
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .map_err(|e| OxError::Crypto(format!("installing privsep TLS cert failed: {e}")))?;

    config.alpn_protocols = options.alpn_protocols.clone();
    config.max_early_data_size = if options.enable_zero_rtt { u32::MAX } else { 0 };
    Ok(config)
}

pub(super) fn encode_host_binding_payload(
    host_key_openssh: &str,
    host_key_fp: &str,
    binding_sig: &[u8],
) -> Result<Vec<u8>> {
    let cap = HOST_BINDING_MAGIC.len()
        + 12
        + host_key_openssh.len()
        + host_key_fp.len()
        + binding_sig.len();
    let mut buf = Vec::with_capacity(cap);
    buf.extend_from_slice(HOST_BINDING_MAGIC);
    for field in [
        host_key_openssh.as_bytes(),
        host_key_fp.as_bytes(),
        binding_sig,
    ] {
        let len = u32::try_from(field.len())
            .map_err(|_| OxError::Crypto("host binding field exceeds u32::MAX".into()))?;
        buf.extend_from_slice(&len.to_be_bytes());
        buf.extend_from_slice(field);
    }
    Ok(buf)
}

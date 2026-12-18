use super::*;

/// Entry point for `oxsshd --session-holder --sessions-dir <DIR>`.
///
/// Detaches into its own OS session (`setsid()`), drops privileges to the authenticated
/// user when started as root, binds `<sessions_dir>/<session_id>.sock`, signals readiness
/// on stdout, and stays alive until the session terminates or idles out.
pub async fn run_session_holder_subprocess(sessions_dir: &Path) -> Result<()> {
    let mut stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();

    let Some(spec): Option<SessionHolderLaunchSpec> = read_framed(&mut stdin).await? else {
        return Err(OxError::Protocol(
            "missing SessionHolderLaunchSpec on --session-holder stdin".into(),
        ));
    };

    // Detach into a new session so SIGTERM/SIGHUP to oxsshd never kills this session holder!
    // Note: inherited extra FDs are closed in `main.rs` via `close_child_extra_fds()` BEFORE
    // constructing the Tokio runtime so we never close Tokio's own epoll/kqueue reactor FDs.
    let _ = detach_daemon_session();

    // Keep the IPC holder under the daemon UID. Only the command adopts
    // the account selected by the parent, including supplementary groups.
    if spec.username != spec.account.username || spec.expected_peer_uid != Some(current_euid()) {
        return Err(OxError::PermissionDenied("holder identity mismatch".into()));
    }
    let user_drop = if spec.account.uid == current_euid() {
        None
    } else {
        if current_euid() != 0 || UserIdentity::lookup(&spec.username)? != spec.account.to_user_identity() {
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
    let target_uid = user_drop.as_ref().map(|id| id.uid).unwrap_or_else(current_euid);
    apply_linux_user_runtime_env(&mut spec_env, target_uid);

    let cmd = build_session_command(&spec.command, spec.pty.as_ref(), spec_env, spec.cwd, user_drop);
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
    };

    let handle = match SessionHolder::spawn(session_cfg, cmd) {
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
        match crate::holder_direct::DirectSurvivalServer::start(crate::holder_direct::DirectSurvivalConfig {
            session_id: spec.session_id,
            resume_secret: direct_resume_secret,
            username: direct_username,
            bind_ip: survival_bind_ip,
            require_post_quantum,
            default_cwd: direct_cwd,
            handle: handle.clone(),
        })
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

// ============================================================================
// Privilege Drop Helper for `--privsep-net-child`
// ============================================================================

/// Close all inherited file descriptors above stdio (`0`, `1`, `2`).
///
/// MUST ONLY be called in standalone child subprocesses (`--privsep-net-child`,
/// `--session-holder`) BEFORE creating the Tokio runtime so Tokio's internal
/// reactor/signal file descriptors are never closed.
pub fn close_child_extra_fds() {
    close_extra_fds(&[0, 1, 2]);
}

/// Drop the unprivileged network parser child to `privsep_user` (falling back to `"sshd"`
/// then `"nobody"`) BEFORE binding/parsing packets.
///
/// Safe to invoke both in standalone `--privsep-net-child` processes and in-process tests
/// (no-op when already running unprivileged).
pub fn drop_to_privsep_user(privsep_user: &str) -> Result<()> {
    if current_euid() != 0 {
        return Ok(());
    }
    let identity = UserIdentity::lookup(privsep_user)
        .or_else(|_| UserIdentity::lookup("sshd"))
        .or_else(|_| UserIdentity::lookup("nobody"))
        .map_err(|e| {
            OxError::PermissionDenied(format!(
                "unable to locate privsep user '{privsep_user}' (or fallback 'sshd'/'nobody'): {e}"
            ))
        })?;
    if identity.uid == 0 {
        return Err(OxError::PermissionDenied(
            "privsep requires a non-root account".into(),
        ));
    }
    drop_privileges(&identity)
}

// ============================================================================
// Host-Key-Bound TLS 1.3 Certificate Signed by Privileged Parent via IPC
// (Unprivileged Network Child NEVER holds the SSH host private key!)
// ============================================================================

/// Generate an ephemeral Ed25519 TLS certificate in the unprivileged child whose SPKI hash
/// is signed by the privileged parent via `PrivsepRequest::SignHostTranscript`.
///
/// The resulting certificate passes [`oxssh_crypto::extract_and_verify_host_key_binding`]
/// and `OxsshServerCertVerifier` (`known_hosts`) identically to an in-process cert while
/// keeping the SSH host private key strictly isolated in the privileged parent process.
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

    let mut params =
        CertificateParams::new(sans).map_err(|e| OxError::Crypto(format!("invalid TLS SANs: {e}")))?;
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

/// Build a post-quantum TLS 1.3 [`rustls::ServerConfig`] inside the unprivileged network child
/// using [`build_privsep_host_bound_tls_cert`] (zero SSH host private key exposure).
///
/// Enforces post-quantum-only hybrid key exchange (`pq_only_crypto_provider`) when
/// `require_post_quantum` is `true`.
pub async fn build_privsep_server_tls_config(
    privsep: &PrivsepAuthHandle,
    options: &ServerTlsOptions,
    require_post_quantum: bool,
) -> Result<rustls::ServerConfig> {
    let (cert_der, key_der) = build_privsep_host_bound_tls_cert(privsep, &options.server_names).await?;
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
    let mut buf = Vec::with_capacity(
        HOST_BINDING_MAGIC.len() + 12 + host_key_openssh.len() + host_key_fp.len() + binding_sig.len(),
    );
    buf.extend_from_slice(HOST_BINDING_MAGIC);
    for field in [host_key_openssh.as_bytes(), host_key_fp.as_bytes(), binding_sig] {
        let len = u32::try_from(field.len())
            .map_err(|_| OxError::Crypto("host binding field exceeds u32::MAX".into()))?;
        buf.extend_from_slice(&len.to_be_bytes());
        buf.extend_from_slice(field);
    }
    Ok(buf)
}

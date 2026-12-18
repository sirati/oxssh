use super::*;

/// Verify a server's presented SSH host key (or OpenSSH host certificate) against `store`
/// at an explicit Unix timestamp (`now_unix`).
pub fn verify_host_key_at(
    store: &KnownHostsStore,
    host: &str,
    port: u16,
    presented_key: &PublicKey,
    now_unix: u64,
) -> HostVerifyResult {
    store
        .check_host_key_at(host, port, presented_key, now_unix)
        .unwrap_or_else(|error| {
            tracing::error!(%error, "rejecting host key before trust evaluation");
            HostVerifyResult::Revoked
        })
}

pub(super) fn verify_entries(
    store: &KnownHostsStore,
    host: &str,
    port: u16,
    presented_key: &PublicKey,
    now_unix: u64,
) -> HostVerifyResult {
    let actual_fp = ssh_fingerprint_sha256(presented_key);

    let subject_key_data: &KeyData = match presented_key.key_data().certificate() {
        Some(cert) => cert.public_key(),
        None => presented_key.key_data(),
    };
    let cert_opt: Option<&Certificate> = presented_key.key_data().certificate();

    // 1. Check `@revoked` entries first (highest precedence, including wildcard `*`).
    for entry in store
        .entries
        .iter()
        .filter(|e| e.marker == KnownHostMarker::Revoked)
    {
        if !entry.host_spec.matches_any_port_if_unbracketed(host, port) {
            continue;
        }
        if entry.public_key.key_data() == subject_key_data {
            return HostVerifyResult::Revoked;
        }
        if let Some(cert) = cert_opt
            && entry.public_key.key_data() == cert.signature_key()
        {
            return HostVerifyResult::Revoked;
        }
    }

    // Reject weak presented keys (DSA / RSA < 2048) before trusting.
    if validate_public_key(presented_key).is_err() {
        return HostVerifyResult::Mismatch {
            expected: "valid non-DSA key (>=2048-bit RSA or modern curve/PQ)".into(),
            actual: actual_fp,
        };
    }

    // 2. If server presented an OpenSSH host certificate, validate against matching `@cert-authority`.
    if let Some(cert) = cert_opt {
        let matching_cas: Vec<&KeyData> = store
            .entries
            .iter()
            .filter(|e| {
                e.marker == KnownHostMarker::CertAuthority
                    && e.host_spec.matches_any_port_if_unbracketed(host, port)
            })
            .map(|e| e.public_key.key_data())
            .collect();

        if !matching_cas.is_empty() {
            if validate_host_certificate(cert, host, &matching_cas, now_unix).is_ok() {
                return HostVerifyResult::Trusted;
            }
            // A trusted CA was configured for this host, but the certificate failed validation.
            let expected_cas = matching_cas
                .iter()
                .map(|k| key_data_fingerprint_sha256(k))
                .collect::<Vec<_>>()
                .join(", ");
            return HostVerifyResult::Mismatch {
                expected: format!("valid host cert signed by CA [{expected_cas}]"),
                actual: actual_fp,
            };
        }
    }

    // 3. Check standard (non-marker) `known_hosts` entries matching `(host, port)`.
    let mut expected_fps: Vec<String> = Vec::new();
    for entry in store
        .entries
        .iter()
        .filter(|e| e.marker == KnownHostMarker::None)
    {
        if !entry.host_spec.matches(host, port) {
            continue;
        }
        if entry.public_key.key_data() == subject_key_data {
            return HostVerifyResult::Trusted;
        }
        let fp = ssh_fingerprint_sha256(&entry.public_key);
        if !expected_fps.contains(&fp) {
            expected_fps.push(fp);
        }
    }

    // An explicit plain pin is still valid, but CA-covered hosts are already known.
    if expected_fps.is_empty()
        && store.entries.iter().any(|entry| {
            entry.marker == KnownHostMarker::CertAuthority
                && entry.host_spec.matches_any_port_if_unbracketed(host, port)
        })
    {
        HostVerifyResult::Mismatch {
            expected: "host certificate signed by a configured CA".into(),
            actual: actual_fp,
        }
    } else if expected_fps.is_empty() {
        HostVerifyResult::Unknown
    } else {
        HostVerifyResult::Mismatch {
            expected: expected_fps.join(", "),
            actual: actual_fp,
        }
    }
}

/// Validate an OpenSSH host certificate against matching trusted CA keys.
pub(super) fn validate_host_certificate(
    cert: &Certificate,
    host: &str,
    trusted_ca_keys: &[&KeyData],
    now_unix: u64,
) -> Result<()> {
    if cert.cert_type() != CertType::Host {
        return Err(OxError::HostKeyMismatch(
            "expected host certificate, got user certificate".into(),
        ));
    }

    // Host certificates have no defined standard critical options — reject any unknown critical option.
    if !cert.critical_options().is_empty() {
        let unknown = cert
            .critical_options()
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join(", ");
        return Err(OxError::HostKeyMismatch(format!(
            "unrecognized critical option(s) in host certificate: {unknown}"
        )));
    }

    // Check host principal match (empty valid_principals = wildcard per OpenSSH spec).
    let target_host = strip_brackets(host).to_ascii_lowercase();
    if !cert.valid_principals().is_empty()
        && !cert
            .valid_principals()
            .iter()
            .any(|p| strip_brackets(p).eq_ignore_ascii_case(&target_host))
    {
        return Err(OxError::HostKeyMismatch(format!(
            "host certificate principals {:?} do not include {target_host}",
            cert.valid_principals()
        )));
    }

    let ca_fps: Vec<ssh_key::Fingerprint> = trusted_ca_keys
        .iter()
        .map(|k| k.fingerprint(HashAlg::Sha256))
        .collect();

    verify_certificate_signature_and_validity(cert, now_unix, &ca_fps)
        .map_err(|e| OxError::HostKeyMismatch(e.to_string()))
}

/// Append a trusted host key entry to `path`, creating parent directories and the file
/// (with `0600` permissions on Unix) if needed.
///
/// When `hash_hostname` is `true`, writes an OpenSSH `|1|salt|hmac-sha1` hashed hostname entry.
pub fn append_known_host(
    path: impl AsRef<Path>,
    host: &str,
    port: u16,
    pubkey: &PublicKey,
    hash_hostname: bool,
) -> Result<()> {
    validate_public_key(pubkey)?;

    let clean_host = strip_brackets(host);
    if clean_host.is_empty()
        || clean_host.starts_with(['!', '@', '#'])
        || clean_host.chars().any(|c| {
            c.is_whitespace() || c.is_control() || matches!(c, ',' | '|' | '*' | '?' | '[' | ']')
        })
    {
        return Err(OxError::Config(format!(
            "invalid hostname for known_hosts entry: {host:?}"
        )));
    }

    // Extract underlying raw public key if caller passed a certificate-wrapped key.
    let key_str = if let Some(cert) = pubkey.key_data().certificate() {
        let raw = PublicKey::from(cert.public_key().clone());
        format_openssh_pubkey(&raw)?
    } else {
        // Strip comment newlines if any by encoding algorithm + base64 only.
        let mut raw = PublicKey::from(pubkey.key_data().clone());
        raw.set_comment("");
        format_openssh_pubkey(&raw)?
    };
    let key_str = key_str.trim();
    if key_str.contains('\n') || key_str.contains('\r') {
        return Err(OxError::Crypto("public key contains newline".into()));
    }

    let host_token = if hash_hostname {
        hash_known_host_pattern(clean_host, port)
    } else {
        format_known_host_pattern(clean_host, port)
    };

    let path = path.as_ref();
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let mut opts = OpenOptions::new();
    opts.read(true).append(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let mut file = opts.open(path)?;
    let len = file.seek(SeekFrom::End(0))?;
    let mut needs_leading_newline = false;
    if len > 0 {
        file.seek(SeekFrom::End(-1))?;
        let mut last = [0u8; 1];
        file.read_exact(&mut last)?;
        if last[0] != b'\n' {
            needs_leading_newline = true;
        }
    }

    let prefix = if needs_leading_newline { "\n" } else { "" };
    file.write_all(format!("{prefix}{host_token} {key_str}\n").as_bytes())?;
    file.sync_all()?;
    Ok(())
}

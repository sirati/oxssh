use super::*;

/// Load and validate all configured host keys (and optional host certificates, CA keys, and KRL).
pub fn load_host_keys(
    cfg: &ServerConfig,
    auto_generate_dir: Option<&Path>,
) -> Result<Vec<HostKeyPair>> {
    let mut keys = Vec::new();
    let mut loaded_certs = Vec::new();

    for cert_path in &cfg.host_certificates {
        let text = std::fs::read_to_string(cert_path).map_err(|e| {
            OxError::Config(format!(
                "failed to read host certificate '{}': {e}",
                cert_path.display()
            ))
        })?;
        loaded_certs.push(parse_openssh_certificate(&text)?);
    }

    let mut first_error = None;
    for key_path in &cfg.host_keys {
        // Never create a private key at a path taken from an OpenSSH file. In
        // particular a missing RSA host key must not turn into an Ed25519 key.
        let mut kp = match HostKeyPair::load(key_path, None) {
            Ok(kp) => kp,
            Err(err) => {
                tracing::warn!(path = ?key_path, error = %err, "skipping unusable SSH host key");
                first_error.get_or_insert(err);
                continue;
            }
        };
        if let Some(cert) = loaded_certs
            .iter()
            .find(|c| c.public_key() == kp.public_key().key_data())
        {
            kp = kp.with_host_certificate(cert.clone())?;
        }
        keys.push(kp);
    }

    if loaded_certs.iter().any(|cert| {
        !keys
            .iter()
            .any(|key| key.public_key().key_data() == cert.public_key())
    }) {
        return Err(OxError::Config(
            "HostCertificate has no usable matching HostKey".into(),
        ));
    }

    if keys.is_empty() {
        // Keep first-run provisioning for the native implicit identity, but
        // never replace an unreadable or encrypted existing identity.
        let native = paths::system_server_dir().join("ssh_host_ed25519_key");
        if let Some(dir) = auto_generate_dir
            && !dir.starts_with("/etc/ssh")
            && (cfg.host_keys.is_empty()
                || (cfg.host_keys.as_slice() == std::slice::from_ref(&native)
                    && !native.try_exists()?)
                || (cfg.host_keys.as_slice() == [dir.join("ssh_host_ed25519_key")]
                    && !cfg.host_keys[0].try_exists()?))
        {
            keys.push(HostKeyPair::load_or_generate(
                dir.join("ssh_host_ed25519_key"),
            )?);
        } else {
            return Err(
                first_error.unwrap_or_else(|| OxError::Config("no host keys configured".into()))
            );
        }
    }

    // Keep a stable Ed25519 identity first for the QUIC host binding even
    // when an OpenSSH configuration lists RSA or ECDSA first.
    keys.sort_by_key(|key| key.public_key().algorithm() != ssh_key::Algorithm::Ed25519);
    Ok(keys)
}

pub(super) fn validate_crypto_files(cfg: &ServerConfig) -> Result<()> {
    // The strict algorithm preflight already loaded host keys and certificates.
    if let Some(ref ca_path) = cfg.trusted_user_ca_keys {
        let text = std::fs::read_to_string(ca_path).map_err(|e| {
            OxError::Config(format!(
                "failed to read TrustedUserCAKeys '{}': {e}",
                ca_path.display()
            ))
        })?;
        for (idx, line) in text.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let pk = parse_openssh_pubkey(trimmed).map_err(|e| {
                OxError::Config(format!(
                    "invalid CA key in '{}' line {}: {e}",
                    ca_path.display(),
                    idx + 1
                ))
            })?;
            if pk.key_data().is_certificate() {
                return Err(OxError::Config(format!(
                    "TrustedUserCAKeys '{}' line {} contains a certificate instead of a raw CA public key",
                    ca_path.display(),
                    idx + 1
                )));
            }
        }
    }

    if let Some(ref revoked_path) = cfg.revoked_keys {
        RevokedKeys::from_file(revoked_path).map_err(|e| {
            OxError::Config(format!(
                "invalid RevokedKeys '{}': {e}",
                revoked_path.display()
            ))
        })?;
    }

    Ok(())
}

pub(super) fn split_option_pair(s: &str) -> Option<(&str, &str)> {
    let bytes = s.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'=' || b.is_ascii_whitespace() {
            let key = &s[..i];
            let mut rest = &s[i + 1..];
            if b != b'=' {
                rest = rest.trim_start();
                if let Some(after_eq) = rest.strip_prefix('=') {
                    rest = after_eq;
                }
            }
            if !key.is_empty() {
                return Some((key, rest));
            }
        }
    }
    None
}

pub(super) fn unquote(s: &str) -> String {
    if s.len() >= 2
        && ((s.starts_with('"') && s.ends_with('"')) || (s.starts_with('\'') && s.ends_with('\'')))
    {
        s[1..s.len() - 1].to_owned()
    } else {
        s.to_owned()
    }
}

pub(super) fn split_tokens(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut quote_char = '"';
    for ch in s.chars() {
        if in_quotes {
            if ch == quote_char {
                in_quotes = false;
            } else {
                cur.push(ch);
            }
        } else if ch == '"' || ch == '\'' {
            in_quotes = true;
            quote_char = ch;
        } else if ch.is_whitespace() {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(ch);
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

pub(super) fn parse_bool(s: &str) -> Result<bool> {
    match s.trim().to_ascii_lowercase().as_str() {
        "yes" | "true" | "1" | "on" => Ok(true),
        "no" | "false" | "0" | "off" => Ok(false),
        other => Err(OxError::Config(format!(
            "invalid boolean value '{other}': expected yes|no"
        ))),
    }
}

pub(super) fn parse_listen_addr(s: &str, default_port: u16) -> Result<SocketAddr> {
    if let Ok(sa) = s.parse::<SocketAddr>() {
        return Ok(sa);
    }
    let clean = s.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = clean.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, default_port));
    }
    if s == "*" {
        return Ok(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            default_port,
        ));
    }
    Err(OxError::Config(format!("invalid ListenAddress '{s}'")))
}

//! Apply per-account constraints to all server-side verification sources.
use super::*;
use base64::{Engine, engine::general_purpose::STANDARD};
use oxssh_config::server::ServerKeyPolicy;
use oxssh_crypto::{
    AuthorizedKeyOptions, UserKeyPolicy, key_data_fingerprint_sha256, match_certificate_principal,
    rsa_modulus_bits,
};
use ssh_encoding::Encode;
use ssh_key::{Algorithm, Certificate, public::KeyData};

#[derive(Debug)]
struct Policy {
    options: ServerKeyPolicy,
    account: UserAccountSummary,
    strict_modes: bool,
}

pub(super) fn attach(
    verifier: AuthorizedKeysVerifier,
    eff: &EffectiveServerConfig,
    account: UserAccountSummary,
    strict_modes: bool,
) -> Result<AuthorizedKeysVerifier> {
    if eff.key_policy == ServerKeyPolicy::default() {
        return Ok(verifier);
    }
    verifier.with_user_key_policy(Policy {
        options: eff.key_policy.clone(),
        account,
        strict_modes,
    })
}

fn enabled(option: &Option<String>) -> Option<&str> {
    option
        .as_deref()
        .filter(|v| !v.eq_ignore_ascii_case("none"))
}

impl UserKeyPolicy for Policy {
    fn check(&self, subject: &KeyData, certificate: Option<&Certificate>) -> Result<()> {
        let p = &self.options;
        let size = p.required_rsa_size.unwrap_or(2048).max(2048);
        for key in std::iter::once(subject).chain(certificate.map(Certificate::signature_key)) {
            if key.rsa().is_some_and(|rsa| rsa_modulus_bits(rsa) < size) {
                return Err(OxError::AuthFailed("RSA key below RequiredRSASize".into()));
            }
        }
        let algorithm = subject.algorithm();
        // RSA's key blob does not specify the signature hash. The SSH2 handler
        // checks the actual verified signature algorithm as a second step.
        let allowed = if matches!(algorithm, Algorithm::Rsa { .. }) {
            if certificate.is_some() {
                p.permits_user_signature("rsa-sha2-256-cert-v01@openssh.com")
                    || p.permits_user_signature("rsa-sha2-512-cert-v01@openssh.com")
            } else {
                p.permits_user_signature("rsa-sha2-256") || p.permits_user_signature("rsa-sha2-512")
            }
        } else if certificate.is_some() {
            p.permits_user_signature(&algorithm.to_certificate_type())
        } else {
            p.permits_user_signature(algorithm.as_str())
        };
        if !allowed
            || certificate
                .is_some_and(|c| !p.permits_ca_signature(c.signature().algorithm().as_str()))
        {
            return Err(OxError::AuthFailed(
                "signature algorithm prohibited by policy".into(),
            ));
        }
        Ok(())
    }

    fn security_key_requirements(&self) -> (bool, bool) {
        (self.options.touch_required(), self.options.verify_required())
    }

    fn principal(
        &self,
        cert: &Certificate,
        username: &str,
        peer_ip: IpAddr,
        now: u64,
    ) -> Result<Option<(String, AuthorizedKeyOptions)>> {
        if username != self.account.username {
            return Err(OxError::AuthFailed(
                "certificate lookup account changed".into(),
            ));
        }
        let p = &self.options;
        let file = enabled(&p.authorized_principals_file);
        let command = enabled(&p.authorized_principals_command);
        if file.is_none() && command.is_none() {
            return Ok(None);
        }
        let select =
            |s: &str| match_certificate_principal(s, cert.valid_principals(), peer_ip, now);
        if let Some(pattern) = file
            && let Some(data) = self.read_principals(pattern)?
            && let Some(matched) = select(&data)
        {
            return Ok(Some(matched));
        }
        if let Some(command) = command {
            let runner = enabled(&p.authorized_principals_command_user)
                .ok_or_else(|| OxError::Config("missing AuthorizedPrincipalsCommandUser".into()))?;
            if let Some(matched) = select(&self.lookup(command, runner, cert)?) {
                return Ok(Some(matched));
            }
        }
        Err(OxError::AuthFailed(
            "no matching certificate principal".into(),
        ))
    }
}

impl Policy {
    fn read_principals(&self, pattern: &str) -> Result<Option<String>> {
        use std::io::Read;
        let path = self
            .account
            .home_dir
            .join(expand_server_path_tokens(pattern, &self.account));
        #[cfg(unix)]
        let f = {
            use rustix::fs::{Mode, OFlags, open};
            let flags = OFlags::RDONLY
                | OFlags::CLOEXEC
                | OFlags::NOFOLLOW
                | OFlags::NONBLOCK
                | OFlags::NOCTTY;
            match open(&path, flags, Mode::empty()) {
                Ok(fd) => std::fs::File::from(fd),
                Err(rustix::io::Errno::NOENT) => return Ok(None),
                Err(rustix::io::Errno::LOOP) => {
                    return Err(OxError::PermissionDenied(
                        "principal file must not be a symlink".into(),
                    ));
                }
                Err(e) => return Err(std::io::Error::from(e).into()),
            }
        };
        #[cfg(not(unix))]
        let f = match std::fs::File::open(&path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let meta = f.metadata()?;
        if !meta.is_file() {
            return Err(OxError::PermissionDenied(
                "principal file must be regular".into(),
            ));
        }
        #[cfg(unix)]
        if self.strict_modes {
            use std::os::unix::fs::MetadataExt;
            let owner = meta.uid();
            let mode = meta.mode();
            if owner != self.account.uid && owner != 0 {
                return Err(OxError::PermissionDenied(format!(
                    "StrictModes: bad ownership on {} (owned by uid {owner}, expected {} or root)",
                    path.display(),
                    self.account.uid
                )));
            }
            if (mode & 0o022) != 0 {
                return Err(OxError::PermissionDenied(format!(
                    "StrictModes: bad modes {:04o} on {} (group or world writable)",
                    mode & 0o7777,
                    path.display()
                )));
            }
            if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
                check_strict_modes(parent, self.account.uid)?;
            }
        }
        let mut data = String::new();
        f.take((MAX_AUTH_KEYS_CMD_STDOUT + 1) as u64)
            .read_to_string(&mut data)?;
        if data.len() > MAX_AUTH_KEYS_CMD_STDOUT {
            return Err(OxError::FrameTooLarge {
                actual: data.len(),
                max: MAX_AUTH_KEYS_CMD_STDOUT,
            });
        }
        Ok(Some(data))
    }

    fn lookup(&self, cmd: &str, runner: &str, cert: &Certificate) -> Result<String> {
        let parts = oxssh_config::pattern::split_config_tokens(cmd)?;
        let (program, raw_args) = parts
            .split_first()
            .ok_or_else(|| OxError::Config("empty AuthorizedPrincipalsCommand".into()))?;
        let mut args = raw_args
            .iter()
            .map(|arg| expand_argument(arg, &self.account, Some(cert)))
            .collect::<Result<Vec<_>>>()?;
        if args.is_empty() {
            args.push(self.account.username.clone());
        }
        let runner = expand_argument(runner, &self.account, None)?;
        // The verifier API is synchronous. Run the bounded, cancellable
        // subprocess on an independent reactor, including in current_thread mode.
        std::thread::scope(|scope| {
            let worker = std::thread::Builder::new()
                .name("principal-lookup".into())
                .spawn_scoped(scope, || {
                    tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()?
                        .block_on(run_account_command(
                            program,
                            args,
                            &runner,
                            self.strict_modes,
                        ))
                })?;
            worker
                .join()
                .map_err(|_| OxError::AuthFailed("principal lookup failed".into()))?
        })
    }
}

/// Expand tokens exactly once into individual argv entries, never a shell command.
pub(super) fn expand_argument(
    raw: &str,
    account: &UserAccountSummary,
    cert: Option<&Certificate>,
) -> Result<String> {
    let mut chars = raw.chars();
    let mut out = String::new();
    while let Some(c) = chars.next() {
        if c != '%' {
            out.push(c);
            continue;
        }
        let invalid =
            || OxError::Config("invalid or unsupported account lookup command token".into());
        let token = chars.next().ok_or_else(invalid)?;
        match token {
            '%' => out.push('%'),
            'h' => out.push_str(&account.home_dir.to_string_lossy()),
            'u' => out.push_str(&account.username),
            'U' => out.push_str(&account.uid.to_string()),
            _ => {
                let cert = cert.ok_or_else(invalid)?;
                let ca = cert.signature_key();
                let encoding = |e: ssh_encoding::Error| OxError::Crypto(e.to_string());
                match token {
                    'i' => out.push_str(cert.key_id()),
                    's' => out.push_str(&cert.serial().to_string()),
                    't' => out.push_str(&cert.algorithm().to_certificate_type()),
                    'T' => out.push_str(ca.algorithm().as_str()),
                    'f' => out.push_str(&key_data_fingerprint_sha256(cert.public_key())),
                    'F' => out.push_str(&key_data_fingerprint_sha256(ca)),
                    'K' => out.push_str(&STANDARD.encode(ca.encode_vec().map_err(encoding)?)),
                    'k' => out.push_str(
                        &STANDARD.encode(
                            cert.to_bytes()
                                .map_err(|e| OxError::Crypto(e.to_string()))?,
                        ),
                    ),
                    _ => return Err(invalid()),
                }
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests;

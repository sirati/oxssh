//! SSH2 transport policy. The daemon can recover from an empty category,
//! whereas explicit configuration tests must make the failure actionable.
use oxssh_config::ServerConfig;
use oxssh_core::{OxError, Result};
use oxssh_crypto::HostKeyPair;
use oxssh_ssh2::{
    Ssh2ServerConfig,
    kex::{compat_algorithm_names, resolve_compat_overrides},
    preferred_algorithms,
    russh::Preferred,
};
use ssh_key::Algorithm;
use std::collections::BTreeMap;

type Options = BTreeMap<String, String>;

fn matches_key(a: &Algorithm, b: &Algorithm) -> bool {
    a == b || matches!((a, b), (Algorithm::Rsa { .. }, Algorithm::Rsa { .. }))
}

fn resolve(
    cfg: &ServerConfig,
    options: &Options,
    keys: &[HostKeyPair],
) -> Result<(Preferred, bool)> {
    let mut defaults = preferred_algorithms(cfg.require_post_quantum, true);
    if !keys.is_empty() {
        defaults.key.to_mut().retain(|a| {
            keys.iter()
                .any(|k| matches_key(a, &k.private_key().algorithm()))
        });
        defaults.host_key_certificates.to_mut().retain(|a| {
            keys.iter().any(|k| {
                k.host_certificate()
                    .is_some_and(|cert| matches_key(a, &cert.algorithm()))
            })
        });
    } else if cfg.host_certificates.is_empty() {
        // Keyless dumps can describe configured certificate algorithms
        // without reading or guessing the certificate's actual key type.
        defaults.host_key_certificates.to_mut().clear();
    }
    if defaults.key.is_empty() {
        return Err(OxError::Config("no usable SSH2 host key".into()));
    }
    let (pref, warnings, errors) = resolve_compat_overrides(defaults, options);
    for warning in warnings {
        tracing::warn!("{warning}");
    }
    for error in &errors {
        tracing::error!("{error}. Correct sshd_config and restart oxsshd");
    }
    Ok((pref, !errors.is_empty()))
}

/// OpenSSH -G is configuration-only. In particular it must never try to
/// read a private key, even when the path exists.
pub(crate) fn describe_without_keys(cfg: &ServerConfig, options: &Options) -> Result<String> {
    let (pref, _) = resolve(cfg, options, &[])?;
    Ok(compat_algorithm_names(&pref)
        .into_iter()
        .map(|(key, value)| format!("{key} {value}\n"))
        .collect())
}

pub(crate) fn preflight(cfg: &ServerConfig, options: &Options, strict: bool) -> Result<String> {
    let keys = if strict {
        crate::cli::load_host_keys(cfg, None)?
    } else {
        crate::cli::load_host_keys(cfg, None).unwrap_or_default()
    };
    let (pref, degraded) = resolve(cfg, options, &keys)?;
    if strict && degraded {
        return Err(OxError::Config(
            "SSH2 transport would require safe defaults. See diagnostics above".into(),
        ));
    }
    Ok(compat_algorithm_names(&pref)
        .into_iter()
        .map(|(key, value)| format!("{key} {value}\n"))
        .collect())
}

pub(crate) fn configure(
    ssh: &mut Ssh2ServerConfig,
    cfg: &ServerConfig,
    options: &Options,
    keys: &[HostKeyPair],
) -> Result<bool> {
    let (pref, degraded) = resolve(cfg, options, keys)?;
    ssh.host_certificates.retain(|c| {
        pref.host_key_certificates
            .iter()
            .any(|a| matches_key(a, &c.algorithm()))
    });
    ssh.preferred = Some(pref);
    Ok(degraded)
}

/// Update systemctl status without marking a healthy listener failed and
/// triggering a restart loop. Support systemd's abstract and pathname sockets.
#[cfg(target_os = "linux")]
pub(crate) fn notify_degraded() {
    use std::os::{
        linux::net::SocketAddrExt,
        unix::{
            ffi::OsStrExt,
            net::{SocketAddr, UnixDatagram},
        },
    };
    let Some(path) = std::env::var_os("NOTIFY_SOCKET") else {
        return;
    };
    let addr = match path.as_bytes().strip_prefix(b"@") {
        Some(name) => SocketAddr::from_abstract_name(name),
        None if path.as_bytes().starts_with(b"/") => SocketAddr::from_pathname(path),
        _ => return,
    };
    let result = addr.and_then(|addr| {
        let socket = UnixDatagram::unbound()?;
        socket.set_nonblocking(true)?;
        socket.send_to_addr(
            b"STATUS=Degraded: SSH2 algorithm fallback active. Check logs and run oxsshd -t.",
            &addr,
        )
    });
    if let Err(error) = result {
        tracing::warn!(%error, "could not report SSH2 status to systemd");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unavailable_host_key_restores_only_loaded_keys() {
        let keys = [HostKeyPair::generate_ed25519("test").unwrap()];
        let options = Options::from([
            ("hostkeyalgorithms".into(), "rsa-sha2-512".into()),
            ("ciphers".into(), "aes256-ctr".into()),
        ]);
        let (p, degraded) = resolve(&ServerConfig::default(), &options, &keys).unwrap();
        assert!(degraded);
        let names = compat_algorithm_names(&p);
        assert_eq!(names["hostkeyalgorithms"], "ssh-ed25519");
        assert_eq!(names["ciphers"], "aes256-ctr");
    }
}

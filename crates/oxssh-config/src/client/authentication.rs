//! Authentication preferences constrain every connection path. SSH2 handles
//! per-signature selection and interactive submethods not present in OxSSH/1.
use super::*;

const METHODS: [&str; 3] = ["publickey", "keyboard-interactive", "password"];

pub(super) fn apply(cfg: &mut ResolvedHostConfig) -> Result<()> {
    for name in [
        "preferredauthentications",
        "kbdinteractivedevices",
        "pubkeyacceptedalgorithms",
    ] {
        if let Some(value) = cfg.compat_options.get(name) {
            let entries = if name == "pubkeyacceptedalgorithms" {
                value.strip_prefix(['+', '-', '^']).unwrap_or(value)
            } else {
                value
            };
            if entries.split(',').any(|item| {
                item.is_empty()
                    || item.starts_with(['+', '-', '^', '!'])
                    || item.chars().any(|c| c.is_whitespace() || c.is_control())
            }) {
                return Err(OxError::Config(format!("invalid {name} list")));
            }
        }
    }
    let mut needs_ssh2 = false;
    if let Some(names) = cfg.compat_options.get("preferredauthentications") {
        let mut order = Vec::new();
        for entry in names.split(',') {
            if let Some(method) = METHODS.iter().position(|m| *m == entry) {
                if !order.contains(&method) {
                    order.push(method);
                }
            } else {
                tracing::warn!(method=?entry, "unsupported client authentication method skipped");
            }
        }
        if order.is_empty() {
            return Err(OxError::Config(
                "PreferredAuthentications has no supported methods".into(),
            ));
        }
        if !order.contains(&0) {
            cfg.pubkey_authentication = PubkeyAuthentication::No;
        }
        cfg.kbd_interactive_authentication &= order.contains(&1);
        cfg.password_authentication &= order.contains(&2);
        order.retain(|method| match method {
            0 => cfg.pubkey_authentication != PubkeyAuthentication::No,
            1 => cfg.kbd_interactive_authentication && !cfg.batch_mode,
            _ => cfg.password_authentication && !cfg.batch_mode,
        });
        // The native transports currently have a fixed attempt order.
        needs_ssh2 = !order.is_sorted();
    }
    if cfg.pubkey_authentication != PubkeyAuthentication::No {
        needs_ssh2 |= cfg.compat_options.contains_key("pubkeyacceptedalgorithms")
            || cfg
                .compat_options
                .get("requiredrsasize")
                .is_some_and(|s| s.parse::<u32>().is_ok_and(|n| n > 2048));
    }
    needs_ssh2 |= cfg.kbd_interactive_authentication
        && !cfg.batch_mode
        && cfg.compat_options.contains_key("kbdinteractivedevices");
    if needs_ssh2 {
        match cfg.transport_mode {
            TransportMode::Ssh2Tcp => (),
            TransportMode::Auto => {
                tracing::warn!(
                    "selecting SSH2 to enforce explicit client authentication constraints"
                );
                cfg.transport_mode = TransportMode::Ssh2Tcp;
            }
            _ => {
                return Err(OxError::Config(
                    "selected transport cannot enforce client authentication constraints; use --transport ssh2".into(),
                ));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn permitted_methods_intersect_auth_flags_without_enabling_others() {
        let cfg = resolve_from_str(
            "PreferredAuthentications gssapi-with-mic,password\nPasswordAuthentication no",
            "host",
        )
        .unwrap();
        assert_eq!(cfg.pubkey_authentication, PubkeyAuthentication::No);
        assert!(!cfg.kbd_interactive_authentication && !cfg.password_authentication);
        assert!(resolve_from_str("PreferredAuthentications hostbased", "host").is_err());
    }

    #[test]
    fn native_paths_cannot_ignore_device_signature_or_order_policy() {
        for option in [
            "PreferredAuthentications password,publickey",
            "KbdInteractiveDevices pam",
            "PubkeyAcceptedAlgorithms -ssh-ed25519",
            "RequiredRSASize 4096",
        ] {
            let cfg = resolve_from_str(option, "host").unwrap();
            assert_eq!(cfg.transport_mode, TransportMode::Ssh2Tcp);
            let unsupported = format!("TransportMode quic\n{option}");
            assert!(resolve_from_str(&unsupported, "host").is_err());
        }
        let cfg=resolve_from_str("TransportMode quic\nPreferredAuthentications password\nPubkeyAcceptedKeyTypes -ssh-ed25519","host").unwrap();
        assert_eq!(cfg.transport_mode, TransportMode::Quic);
        assert!(cfg.password_authentication && !cfg.kbd_interactive_authentication);
        assert_eq!(cfg.pubkey_authentication, PubkeyAuthentication::No);
    }

    #[test]
    fn signature_aliases_share_first_set_semantics() {
        let cfg = resolve_from_str(
            "PubkeyAcceptedKeyTypes ssh-ed25519\nPubkeyAcceptedAlgorithms rsa-sha2-512",
            "host",
        )
        .unwrap();
        assert_eq!(
            cfg.compat_options["pubkeyacceptedalgorithms"],
            "ssh-ed25519"
        );
    }
}

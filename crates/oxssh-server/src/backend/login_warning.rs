//! Warnings belong to the newly opened login channel, never the entire
//! connection. Other channels on a multiplexed connection may carry binary I/O.
use std::path::Path;

use bytes::Bytes;
use oxssh_proto::{OxMessage, SystemNoticeKind};

const DEGRADED_WARNING: &str = "WARNING: The SSH server is misconfigured and is using safe default algorithms. Please ask an administrator to check the server logs.";

pub(super) fn is_legacy_key_algorithm(alg: &str) -> bool {
    matches!(
        alg,
        "ssh-rsa"
            | "rsa-sha2-256"
            | "rsa-sha2-512"
            | "ssh-rsa-cert-v01@openssh.com"
            | "rsa-sha2-256-cert-v01@openssh.com"
            | "rsa-sha2-512-cert-v01@openssh.com"
            | "ecdsa-sha2-nistp256"
            | "ecdsa-sha2-nistp384"
            | "ecdsa-sha2-nistp521"
            | "ecdsa-sha2-nistp256-cert-v01@openssh.com"
            | "ecdsa-sha2-nistp384-cert-v01@openssh.com"
            | "ecdsa-sha2-nistp521-cert-v01@openssh.com"
            | "sk-ecdsa-sha2-nistp256@openssh.com"
            | "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com"
    )
}

fn legacy_key_warning(alg: &str) -> String {
    format!(
        "WARNING: Your public key ({alg}) is not considered future-proof. Please replace it with ssh-ed25519, sk-ssh-ed25519@openssh.com, or post-quantum hybrid mldsa44-ed25519."
    )
}

pub(super) fn is_interactive_login_shell(shell_request: bool, pty: bool, shell: &Path) -> bool {
    if !shell_request || !pty {
        return false;
    }
    let Some(name) = shell.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    match name {
        "false" | "true" | "nologin" | "git-shell" | "rssh" | "scponly" | "sftp-server" => false,
        "sh" | "ash" | "bash" | "csh" | "dash" | "fish" | "ksh" | "mksh" | "nu" | "tcsh"
        | "zsh" | "pwsh" | "pwsh.exe" | "powershell.exe" | "cmd.exe" => true,
        // A custom login program should only receive terminal output if the
        // administrator explicitly listed it as an interactive shell.
        _ => std::fs::read_to_string("/etc/shells").is_ok_and(|list| {
            list.lines()
                .map(str::trim)
                .any(|line| !line.starts_with('#') && Path::new(line) == shell)
        }),
    }
}

pub(super) fn warnings_for(
    degraded: bool,
    auth_key_algorithm: Option<&str>,
    shell_request: bool,
    pty: bool,
    shell: &Path,
) -> Vec<String> {
    if !is_interactive_login_shell(shell_request, pty, shell) {
        return Vec::new();
    }
    let mut warnings = Vec::new();
    if degraded {
        warnings.push(DEGRADED_WARNING.to_owned());
    }
    if let Some(alg) = auth_key_algorithm
        && is_legacy_key_algorithm(alg)
    {
        warnings.push(legacy_key_warning(alg));
    }
    warnings
}

pub(super) fn stderr(message: &str) -> Bytes {
    Bytes::from(format!("\x1b[31m{message}\x1b[0m\r\n"))
}

pub(super) fn quic_message(
    message: &str,
    offset: u64,
    persistent: bool,
    screen_diff: bool,
) -> (OxMessage, u64) {
    if persistent || screen_diff {
        // The detached holder owns replay offsets and the screen mirror. A
        // session notice is out of band and does not change either one.
        return (
            OxMessage::SystemNotice {
                kind: SystemNoticeKind::General,
                message: message.to_owned(),
                scheduled_unix_secs: None,
            },
            0,
        );
    }
    let payload = stderr(message).to_vec();
    let len = payload.len() as u64;
    (
        OxMessage::SessionData {
            offset,
            is_stderr: true,
            compressed_zstd: false,
            payload,
        },
        len,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_degraded_interactive_login_shells_get_the_warning() {
        let shell = Path::new("/bin/sh");
        assert_eq!(
            warnings_for(true, None, true, true, shell),
            vec![DEGRADED_WARNING]
        );
        assert!(warnings_for(false, None, true, true, shell).is_empty());
        assert!(warnings_for(true, None, false, true, shell).is_empty());
        assert!(warnings_for(true, None, true, false, shell).is_empty());
        for name in ["/bin/false", "/sbin/nologin", "/usr/bin/git-shell", ""] {
            assert!(warnings_for(true, None, true, true, Path::new(name)).is_empty());
        }
    }

    #[test]
    fn legacy_keys_warn_only_on_interactive_login_shells() {
        let shell = Path::new("/bin/sh");
        for alg in [
            "ssh-rsa",
            "rsa-sha2-256",
            "rsa-sha2-512",
            "ssh-rsa-cert-v01@openssh.com",
            "rsa-sha2-256-cert-v01@openssh.com",
            "rsa-sha2-512-cert-v01@openssh.com",
            "ecdsa-sha2-nistp256",
            "ecdsa-sha2-nistp384",
            "ecdsa-sha2-nistp521",
            "ecdsa-sha2-nistp256-cert-v01@openssh.com",
            "ecdsa-sha2-nistp384-cert-v01@openssh.com",
            "ecdsa-sha2-nistp521-cert-v01@openssh.com",
            "sk-ecdsa-sha2-nistp256@openssh.com",
            "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com",
        ] {
            let w = warnings_for(false, Some(alg), true, true, shell);
            assert_eq!(w.len(), 1, "expected warning for {alg}");
            assert!(w[0].contains(alg));
            assert!(w[0].contains("ssh-ed25519"));
            assert!(w[0].contains("sk-ssh-ed25519@openssh.com"));
            assert!(w[0].contains("mldsa44-ed25519"));
            assert!(warnings_for(false, Some(alg), false, true, shell).is_empty());
            assert!(warnings_for(false, Some(alg), true, false, shell).is_empty());
            assert!(warnings_for(false, Some(alg), true, true, Path::new("/sbin/nologin")).is_empty());
        }

        for modern in [
            "ssh-ed25519",
            "ssh-ed25519-cert-v01@openssh.com",
            "sk-ssh-ed25519@openssh.com",
            "sk-ssh-ed25519-cert-v01@openssh.com",
            "ssh-mldsa44-ed25519",
            "mldsa44-ed25519",
            "ssh-mldsa44-ed25519-cert-v01@openssh.com",
        ] {
            assert!(
                warnings_for(false, Some(modern), true, true, shell).is_empty(),
                "modern key {modern} must not warn"
            );
        }
    }

    #[test]
    fn warning_does_not_advance_persistent_output_or_screen_offsets() {
        for (persistent, diff) in [(true, true), (true, false), (false, true)] {
            let (msg, shift) = quic_message(DEGRADED_WARNING, 0, persistent, diff);
            assert_eq!(shift, 0);
            assert!(matches!(msg, OxMessage::SystemNotice {
                kind: SystemNoticeKind::General, message, ..
            } if message == DEGRADED_WARNING));
        }
        let (msg, shift) = quic_message(DEGRADED_WARNING, 0, false, false);
        assert!(matches!(msg, OxMessage::SessionData {
            offset: 0, is_stderr: true, payload, ..
        } if payload == stderr(DEGRADED_WARNING) && shift == payload.len() as u64));
        let second_text = legacy_key_warning("ssh-rsa");
        let (msg2, shift2) = quic_message(&second_text, shift, false, false);
        assert!(matches!(msg2, OxMessage::SessionData {
            offset, is_stderr: true, payload, ..
        } if offset == shift && payload == stderr(&second_text) && shift2 == payload.len() as u64));
        assert!(stderr(DEGRADED_WARNING).starts_with(b"\x1b[31m"));
        assert!(stderr(DEGRADED_WARNING).ends_with(b"\x1b[0m\r\n"));
    }
}

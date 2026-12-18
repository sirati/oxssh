//! Warnings belong to the newly opened login channel, never the entire
//! connection. Other channels on a multiplexed connection may carry binary I/O.
use std::path::Path;

use bytes::Bytes;
use oxssh_proto::{OxMessage, SystemNoticeKind};

const WARNING: &str = "WARNING: The SSH server is misconfigured and is using safe default algorithms. Please ask an administrator to check the server logs.";

pub(super) fn should_warn(degraded: bool, shell_request: bool, pty: bool, shell: &Path) -> bool {
    if !degraded || !shell_request || !pty {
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

pub(super) fn stderr() -> Bytes {
    Bytes::from(format!("\x1b[31m{WARNING}\x1b[0m\r\n"))
}

pub(super) fn quic_message(persistent: bool, screen_diff: bool) -> (OxMessage, u64) {
    if persistent || screen_diff {
        // The detached holder owns replay offsets and the screen mirror. A
        // session notice is out of band and does not change either one.
        return (
            OxMessage::SystemNotice {
                kind: SystemNoticeKind::General,
                message: WARNING.to_owned(),
                scheduled_unix_secs: None,
            },
            0,
        );
    }
    let payload = stderr().to_vec();
    let len = payload.len() as u64;
    (
        OxMessage::SessionData {
            offset: 0,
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
        assert!(should_warn(true, true, true, shell));
        assert!(!should_warn(false, true, true, shell));
        assert!(!should_warn(true, false, true, shell));
        assert!(!should_warn(true, true, false, shell));
        for name in ["/bin/false", "/sbin/nologin", "/usr/bin/git-shell", ""] {
            assert!(!should_warn(true, true, true, Path::new(name)));
        }
    }

    #[test]
    fn warning_does_not_advance_persistent_output_or_screen_offsets() {
        for (persistent, diff) in [(true, true), (true, false), (false, true)] {
            let (msg, shift) = quic_message(persistent, diff);
            assert_eq!(shift, 0);
            assert!(matches!(msg, OxMessage::SystemNotice {
                kind: SystemNoticeKind::General, message, ..
            } if message == WARNING));
        }
        let (msg, shift) = quic_message(false, false);
        assert!(matches!(msg, OxMessage::SessionData {
            offset: 0, is_stderr: true, payload, ..
        } if payload == stderr() && shift == payload.len() as u64));
        assert!(stderr().starts_with(b"\x1b[31m"));
        assert!(stderr().ends_with(b"\x1b[0m\r\n"));
    }
}

//! Lexical and compatibility rules specific to OpenSSH server files.

use oxssh_core::Result;

/// Preserve quoted and escaped hashes, including literal hashes in paths.
pub(super) fn without_comment(line: &str) -> &str {
    let mut quoted = false;
    let mut escaped = false;
    let mut boundary = true;
    for (offset, ch) in line.char_indices() {
        if escaped {
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if ch == '"' {
            quoted = !quoted;
        } else if ch == '#' && !quoted && boundary {
            return &line[..offset];
        }
        boundary = ch.is_whitespace();
    }
    line
}

pub(super) fn is_algorithm(key: &str) -> bool {
    matches!(
        key,
        "ciphers" | "macs" | "kexalgorithms" | "hostkeyalgorithms"
    )
}

pub(super) fn unsupported(key: &str, rest: &str) -> Result<()> {
    // StrictModes is always enabled by the daemon.
    if key != "strictmodes" || !rest.eq_ignore_ascii_case("yes") {
        // Do not log arguments, which may contain secrets or entire commands.
        tracing::warn!(directive = ?key, "unsupported sshd_config directive ignored");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::ServerConfig;

    #[test]
    fn openssh_login_restrictions_cannot_be_silently_removed() {
        for line in [
            "AuthenticationMethods publickey,unknown",
            "AuthorizedPrincipalsFile file1 file2",
            "PubkeyAuthOptions invalid",
            "Match User guest LocalPort 2222\n PermitRootLogin yes",
            "Match User root\n RefuseConnection maybe",
            "Match Group ops\n Ciphers aes128-ctr",
            "Match All User guest",
            "Match User \"\"",
            "Include",
            "AllowUsers # missing user list",
            "ForceCommand",
            "KexAlgorithms curve25519-sha256 other",
        ] {
            assert!(ServerConfig::from_sshd_config_str(line).is_err(), "{line}");
        }
    }

    #[test]
    fn algorithms_follow_file_order_and_comments_do_not_become_users() {
        let text = r#"
          AuthorizedPrincipalsFile none
          AuthenticationMethods any
          Ciphers = "aes128-ctr,aes256-ctr" # first occurrence wins
          Ciphers aes256-ctr
          KexAlgorithms +curve25519-sha256
          MACs -hmac-sha1*
          HostKeyAlgorithms ^ssh-ed25519
          AllowUsers alice # bob
          SetEnv "TITLE=hash # still quoted"
          Match User alice # rule
            PermitTTY no
        "#;
        let (cfg, algs) = ServerConfig::from_sshd_config_str_with_algorithms(text).unwrap();
        assert_eq!(algs["ciphers"], "aes128-ctr,aes256-ctr");
        assert_eq!(algs["kexalgorithms"], "+curve25519-sha256");
        assert_eq!(algs["macs"], "-hmac-sha1*");
        assert_eq!(algs["hostkeyalgorithms"], "^ssh-ed25519");
        assert_eq!(cfg.allow_users, ["alice"]);
        assert_eq!(cfg.set_env["TITLE"], "hash # still quoted");
        assert_eq!(cfg.match_blocks[0].permit_tty, Some(false));
    }
}

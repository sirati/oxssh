use super::*;

#[cfg(unix)]
#[test]
fn live_bash_completion_syntax_and_behavior() {
    use std::process::Command;

    let bash_script = generate_client_completions(CompletionShell::Bash);

    let dir = std::env::temp_dir().join(format!("oxssh-bash-comp-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join(".ssh/conf.d")).unwrap();
    let script_path = dir.join("oxssh.bash");
    std::fs::write(&script_path, &bash_script).unwrap();

    // 1. Verify zero bash syntax errors (`bash -n`).
    let syntax = Command::new("bash")
        .args(["--norc", "--noprofile", "-n"])
        .arg(&script_path)
        .output()
        .expect("invoke bash -n");
    assert!(
        syntax.status.success(),
        "bash -n failed: {}",
        String::from_utf8_lossy(&syntax.stderr)
    );

    // Create temporary SSH config (with Include, wildcards, negations) and known_hosts.
    std::fs::write(
        dir.join(".ssh/config"),
        "\
Include conf.d/*.conf

Host alpha-box *.wildcard !excluded-box
    User alice

Host beta-box
    HostName 10.0.0.2
",
    )
    .unwrap();
    std::fs::write(
        dir.join(".ssh/conf.d/extra.conf"),
        "\
Host included-box blocked.ad.example
    Port 2323
",
    )
    .unwrap();
    std::fs::write(
        dir.join(".ssh/known_hosts"),
        "\
# comment
|1|hashed== ssh-ed25519 AAAA
[known-port.local]:2222,192.0.2.55 ssh-ed25519 AAAA
@revoked revoked.example ssh-ed25519 AAAA
",
    )
    .unwrap();

    let run_case = |snippet: &str| -> Vec<String> {
        let full = format!(
            "source {:?}\n{snippet}\nprintf '%s\\n' \"${{COMPREPLY[@]}}\"",
            script_path
        );
        let out = Command::new("bash")
            .args(["--norc", "--noprofile", "-c", &full])
            .env("HOME", &dir)
            .env("XDG_CONFIG_HOME", dir.join(".config"))
            .output()
            .expect("run bash completion case");
        assert!(
            out.status.success(),
            "bash snippet failed: {}\nstderr: {}",
            snippet,
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            out.stderr.is_empty(),
            "bash snippet emitted unexpected stderr for `{}`: {}",
            snippet,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter(|l| !l.is_empty())
            .map(ToOwned::to_owned)
            .collect()
    };

    // 2. Long flag prefix completion
    assert_eq!(
        run_case("COMP_WORDS=(ssh --trans); COMP_CWORD=1; _oxssh_complete"),
        vec!["--transport"]
    );

    // 3. Space-separated enum value completion
    assert_eq!(
        run_case("COMP_WORDS=(ssh --transport ''); COMP_CWORD=2; _oxssh_complete"),
        vec!["auto", "quic", "ssh3", "ssh2", "udpmux"]
    );

    // 4. `--opt=val` both split on '=' (default COMP_WORDBREAKS) and unsplit
    assert_eq!(
        run_case("COMP_WORDS=(ssh --transport = q); COMP_CWORD=3; _oxssh_complete"),
        vec!["quic"]
    );
    assert_eq!(
        run_case("COMP_WORDS=(ssh --transport=q); COMP_CWORD=1; _oxssh_complete"),
        vec!["quic"]
    );
    assert_eq!(
        run_case(
            "COMP_WORDBREAKS=' '; COMP_WORDS=(ssh --transport=q); COMP_CWORD=1; _oxssh_complete"
        ),
        vec!["--transport=quic"]
    );

    // 5. `-o Key=` completion (both PascalCase and case-insensitive)
    assert_eq!(
        run_case("COMP_WORDS=(ssh -o Trans); COMP_CWORD=2; _oxssh_complete"),
        vec!["TransportMode="]
    );
    assert_eq!(
        run_case("COMP_WORDS=(ssh -o trans); COMP_CWORD=2; _oxssh_complete"),
        vec!["TransportMode="]
    );

    // 6. `-o Key=val` completion (unsplit, split on '=', and attached `-oKey=val`)
    assert_eq!(
        run_case("COMP_WORDS=(ssh -o TransportMode=q); COMP_CWORD=2; _oxssh_complete"),
        vec!["quic"]
    );
    assert_eq!(
        run_case("COMP_WORDS=(ssh -o TransportMode = q); COMP_CWORD=4; _oxssh_complete"),
        vec!["quic"]
    );
    assert_eq!(
        run_case("COMP_WORDS=(ssh -oTransportMode = q); COMP_CWORD=3; _oxssh_complete"),
        vec!["quic"]
    );
    assert_eq!(
        run_case(
            "COMP_WORDBREAKS=' '; COMP_WORDS=(ssh -o TransportMode=q); COMP_CWORD=2; _oxssh_complete"
        ),
        vec!["TransportMode=quic"]
    );

    // 7. `-O` and `-Q` values
    assert_eq!(
        run_case("COMP_WORDS=(ssh -O ''); COMP_CWORD=2; _oxssh_complete"),
        vec!["check", "forward", "cancel", "exit", "stop"]
    );
    assert_eq!(
        run_case("COMP_WORDS=(ssh -Q ''); COMP_CWORD=2; _oxssh_complete"),
        vec![
            "kex",
            "cipher",
            "mac",
            "key",
            "sig",
            "key-sig",
            "oxssh-rich"
        ]
    );

    // 8. Host completion from config + Include + known_hosts (excluding wildcards/negations/hashed/revoked)
    let hosts = run_case("COMP_WORDS=(ssh ''); COMP_CWORD=1; _oxssh_complete");
    assert!(hosts.contains(&"alpha-box".to_owned()), "hosts={hosts:?}");
    assert!(hosts.contains(&"beta-box".to_owned()), "hosts={hosts:?}");
    assert!(
        hosts.contains(&"included-box".to_owned()),
        "hosts={hosts:?}"
    );
    assert!(
        hosts.contains(&"known-port.local".to_owned()),
        "hosts={hosts:?}"
    );
    assert!(hosts.contains(&"192.0.2.55".to_owned()), "hosts={hosts:?}");
    assert!(
        !hosts.iter().any(|h| h.contains('*')
            || h.contains('!')
            || h.contains('|')
            || h == "revoked.example")
    );

    // 9. `user@host` prefix preservation (unsplit and split on '@')
    assert_eq!(
        run_case("COMP_WORDS=(ssh alice@inc); COMP_CWORD=1; _oxssh_complete"),
        vec!["alice@included-box"]
    );
    assert_eq!(
        run_case("COMP_WORDS=(ssh alice @ inc); COMP_CWORD=3; _oxssh_complete"),
        vec!["included-box"]
    );

    // 10. `-J` comma-separated hosts and `--alt-host`
    assert_eq!(
        run_case("COMP_WORDS=(ssh -J alpha-box,bob@bet); COMP_CWORD=2; _oxssh_complete"),
        vec!["alpha-box,bob@beta-box"]
    );
    assert_eq!(
        run_case("COMP_WORDS=(ssh --alt-host inc); COMP_CWORD=2; _oxssh_complete"),
        vec!["included-box"]
    );

    // 11. `_oxssh_host_filter` hook filters hosts without breaking option completion
    let filtered_hosts = run_case(
        "_oxssh_host_filter() { grep -v 'blocked\\.ad\\.example'; }\nCOMP_WORDS=(ssh ''); COMP_CWORD=1; _oxssh_complete",
    );
    assert!(filtered_hosts.contains(&"included-box".to_owned()));
    assert!(!filtered_hosts.contains(&"blocked.ad.example".to_owned()));
    let opts_with_filter = run_case(
        "_oxssh_host_filter() { grep -v 'blocked\\.ad\\.example'; }\nCOMP_WORDS=(ssh --trans); COMP_CWORD=1; _oxssh_complete",
    );
    assert_eq!(opts_with_filter, vec!["--transport"]);

    // 12. Trailing options after `user@host` and `-L host:port:host` colon-split still complete,
    // while remote command stops oxssh option completion!
    assert_eq!(
        run_case("COMP_WORDS=(ssh alice @ alpha-box --trans); COMP_CWORD=4; _oxssh_complete"),
        vec!["--transport"]
    );
    assert_eq!(
        run_case(
            "COMP_WORDS=(ssh -L 8080 : localhost : 80 --trans); COMP_CWORD=7; _oxssh_complete"
        ),
        vec!["--transport"]
    );
    assert!(
        run_case("COMP_WORDS=(ssh alpha-box ls --trans); COMP_CWORD=3; _oxssh_complete").is_empty()
    );

    // 13. `oxssh shell-init <bash|zsh>`
    assert_eq!(
        run_case("COMP_WORDS=(oxssh shell-init ''); COMP_CWORD=2; _oxssh_complete"),
        vec!["bash", "zsh"]
    );

    let _ = std::fs::remove_dir_all(&dir);
}

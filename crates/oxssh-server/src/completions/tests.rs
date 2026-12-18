use super::*;
use crate::cli::{OxsshdCli, apply_cli_option};
use clap::CommandFactory;
use oxssh_config::ServerConfig;
use std::collections::BTreeSet;

fn extract_server_o_arms() -> BTreeSet<String> {
    let src = include_str!("../cli/apply_cli_option.rs");
    let start = src
        .find("pub fn apply_cli_option(")
        .expect("apply_cli_option in cli.rs");
    let end = src[start..]
        .find("pub fn run_test_mode(")
        .expect("run_test_mode after apply_cli_option");
    let body = &src[start..start + end];
    let match_start = body
        .find("match key.as_str() {")
        .expect("match key.as_str()");
    let mut keys = BTreeSet::new();
    for line in body[match_start..].lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with('"') || !trimmed.contains("=>") {
            continue;
        }
        let lhs = trimmed.split("=>").next().unwrap_or("");
        for part in lhs.split('|') {
            let p = part.trim();
            if let Some(inner) = p.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
                keys.insert(inner.to_owned());
            }
        }
    }
    // These options are parsed in ServerConfig::apply_auth_directive.
    keys.extend(["authenticationmethods", "authorizedprincipalsfile", "authorizedprincipalscommand", "authorizedprincipalscommanduser", "casignaturealgorithms", "pubkeyacceptedalgorithms", "pubkeyacceptedkeytypes", "pubkeyauthoptions", "requiredrsasize", "refuseconnection"].map(String::from));
    keys
}

#[test]
fn oxsshd_completions_match_clap_cli_and_omit_hidden_flags() {
    let bash = generate_server_completions(CompletionShell::Bash);
    let zsh = generate_server_completions(CompletionShell::Zsh);
    let fish = generate_server_completions(CompletionShell::Fish);

    let cmd = OxsshdCli::command();
    for arg in cmd.get_arguments() {
        if arg.is_hide_set() {
            if let Some(long) = arg.get_long() {
                assert!(
                    !bash.contains(long),
                    "bash leaked hidden oxsshd flag --{long}"
                );
                assert!(
                    !zsh.contains(long),
                    "zsh leaked hidden oxsshd flag --{long}"
                );
                assert!(
                    !fish.contains(long),
                    "fish leaked hidden oxsshd flag --{long}"
                );
            }
            continue;
        }
        if let Some(long) = arg.get_long() {
            let flag = format!("--{long}");
            assert!(bash.contains(&flag), "oxsshd bash missing {flag}");
            assert!(zsh.contains(&flag), "oxsshd zsh missing {flag}");
            assert!(
                fish.contains(&format!("-l {long}")),
                "oxsshd fish missing -l {long}"
            );
        }
        if let Some(short) = arg.get_short() {
            let flag = format!("-{short}");
            assert!(bash.contains(&flag), "oxsshd bash missing {flag}");
            assert!(zsh.contains(&flag), "oxsshd zsh missing {flag}");
            assert!(
                fish.contains(&format!("-s {short}")),
                "oxsshd fish missing -s {short}"
            );
        }
    }
}

#[test]
fn oxsshd_o_options_stay_in_lockstep_with_apply_cli_option() {
    let parser_keys = extract_server_o_arms();
    let mut declared_keys = BTreeSet::new();
    let bash = generate_server_completions(CompletionShell::Bash);
    let zsh = generate_server_completions(CompletionShell::Zsh);
    let fish = generate_server_completions(CompletionShell::Fish);

    for spec in OXSSHD_CONFIG_OPTIONS {
        let lc = spec.name.to_ascii_lowercase();
        assert!(
            declared_keys.insert(lc.clone()),
            "duplicate oxsshd -o option: {}",
            spec.name
        );
        assert!(
            bash.contains(spec.name),
            "oxsshd bash missing -o {}",
            spec.name
        );
        assert!(
            zsh.contains(spec.name),
            "oxsshd zsh missing -o {}",
            spec.name
        );
        assert!(
            fish.contains(spec.name),
            "oxsshd fish missing -o {}",
            spec.name
        );

        // Verify every advertised enum/bool value parses in `apply_cli_option`.
        match spec.value_kind {
            ConfigValueKind::Bool => {
                for v in ["yes", "no"] {
                    let mut cfg = ServerConfig::default();
                    apply_cli_option(&mut cfg, &format!("{}={v}", spec.name))
                        .unwrap_or_else(|e| panic!("oxsshd -o {}={v} failed: {e}", spec.name));
                }
            }
            ConfigValueKind::Enum(vals) => {
                for v in vals {
                    let mut cfg = ServerConfig::default();
                    apply_cli_option(&mut cfg, &format!("{}={v}", spec.name))
                        .unwrap_or_else(|e| panic!("oxsshd -o {}={v} failed: {e}", spec.name));
                }
            }
            _ => {
                let sample = match lc.as_str() {
                    "authenticationmethods" => "publickey,password",
                    "pubkeyauthoptions" => "verify-required",
                    "requiredrsasize" => "3072",
                    "authorizedprincipalscommand" => "/bin/true",
                    "port"
                    | "x11displayoffset"
                    | "persourcemaxstartups"
                    | "maxconnections"
                    | "maxsessions"
                    | "maxauthtries" => "22",
                    "listenaddress" => "127.0.0.1:2222",
                    "logingracetime" | "sessiontimeout" => "60s",
                    "maxstartups" => "10:30:60",
                    "persourcepenalties" => "no",
                    "setenv" => "FOO=bar",
                    "subsystem" => "sftp internal-sftp",
                    _ => "example",
                };
                let mut cfg = ServerConfig::default();
                apply_cli_option(&mut cfg, &format!("{}={sample}", spec.name))
                    .unwrap_or_else(|e| panic!("oxsshd -o {}={sample} failed: {e}", spec.name));
            }
        }
    }

    assert_eq!(
        parser_keys, declared_keys,
        "OXSSHD_CONFIG_OPTIONS drifted from apply_cli_option in crates/oxssh-server/src/cli.rs"
    );
}

#[cfg(unix)]
#[test]
fn live_bash_oxsshd_completion_syntax_and_behavior() {
    use std::process::Command;

    let script = generate_server_completions(CompletionShell::Bash);
    let dir = std::env::temp_dir().join(format!("oxsshd-bash-comp-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let script_path = dir.join("oxsshd.bash");
    std::fs::write(&script_path, &script).unwrap();

    let syntax = Command::new("bash")
        .args(["--norc", "--noprofile", "-n"])
        .arg(&script_path)
        .output()
        .expect("invoke bash -n");
    assert!(
        syntax.status.success(),
        "oxsshd bash -n failed: {}",
        String::from_utf8_lossy(&syntax.stderr)
    );

    let run_case = |snippet: &str| -> Vec<String> {
        let full = format!(
            "source {:?}\n{snippet}\nprintf '%s\\n' \"${{COMPREPLY[@]}}\"",
            script_path
        );
        let out = Command::new("bash")
            .args(["--norc", "--noprofile", "-c", &full])
            .output()
            .expect("run oxsshd bash completion case");
        assert!(
            out.status.success(),
            "bash snippet failed: {}\nstderr: {}",
            snippet,
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            out.stderr.is_empty(),
            "oxsshd bash snippet emitted unexpected stderr for `{}`: {}",
            snippet,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter(|l| !l.is_empty())
            .map(ToOwned::to_owned)
            .collect()
    };

    assert_eq!(
        run_case("COMP_WORDS=(oxsshd --sing); COMP_CWORD=1; _oxsshd_complete"),
        vec!["--single-user"]
    );
    assert_eq!(
        run_case("COMP_WORDS=(oxsshd --completions ''); COMP_CWORD=2; _oxsshd_complete"),
        vec!["bash", "zsh", "fish"]
    );
    assert_eq!(
        run_case("COMP_WORDS=(oxsshd --completions = z); COMP_CWORD=3; _oxsshd_complete"),
        vec!["zsh"]
    );
    assert_eq!(
        run_case("COMP_WORDS=(oxsshd -o PermitRoot); COMP_CWORD=2; _oxsshd_complete"),
        vec!["PermitRootLogin="]
    );
    assert_eq!(
        run_case("COMP_WORDS=(oxsshd -o PermitRootLogin = p); COMP_CWORD=4; _oxsshd_complete"),
        vec!["prohibit-password"]
    );
    assert_eq!(
        run_case("COMP_WORDS=(oxsshd -o PermitRootLogin=p); COMP_CWORD=2; _oxsshd_complete"),
        vec!["prohibit-password"]
    );

    let _ = std::fs::remove_dir_all(&dir);
}

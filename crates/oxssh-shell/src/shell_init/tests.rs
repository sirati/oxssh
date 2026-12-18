use super::*;

#[test]
fn init_scripts_contain_expected_hooks_and_apc_markers() {
    let bash = generate_bash_init();
    assert!(bash.contains("PROMPT_COMMAND"));
    assert!(bash.contains("OXSSH1;"));
    assert!(bash.contains("history 5"));
    assert!(bash.contains("Ptmux;"));
    assert!(bash.contains("shell_hook_hello"));

    let zsh = generate_zsh_init();
    assert!(zsh.contains("add-zsh-hook precmd"));
    assert!(zsh.contains("OXSSH1;"));
    assert!(zsh.contains("fc -ln -5"));
    assert!(zsh.contains("Ptmux;"));
    assert!(zsh.contains("shell_hook_hello"));
}

#[test]
fn trusted_command_builder_rejects_untrusted_binaries_and_control_bytes() {
    assert!(
        build_trusted_completion_command(ShellKind::Bash, Path::new("/tmp/bash"), None, "git", 10)
            .is_err()
    );
    assert!(
        build_trusted_completion_command(ShellKind::Bash, Path::new("bash"), None, "git", 10)
            .is_err()
    );
    assert!(
        build_trusted_history_command(ShellKind::Bash, Path::new("/bin/rm"), None, 100).is_err()
    );
}

#[cfg(unix)]
#[test]
fn trusted_command_builder_accepts_system_bash_and_rejects_mismatched_shell() {
    let candidates = [
        "/bin/bash",
        "/usr/bin/bash",
        "/run/current-system/sw/bin/bash",
    ];
    let Some(bash) = candidates.iter().map(Path::new).find(|p| p.exists()) else {
        return;
    };

    let cmd =
        build_trusted_completion_command(ShellKind::Bash, bash, Some(Path::new("/")), "git", 10)
            .expect("verified bash completion command");
    assert!(cmd.program.is_absolute());
    assert!(cmd.args.contains(&"git".to_owned()));

    // Control bytes in prefix must be rejected even for verified binary.
    assert!(build_trusted_completion_command(ShellKind::Bash, bash, None, "git\nid", 10).is_err());
    // ShellKind mismatch (claiming Zsh with bash binary) must be rejected.
    assert!(build_trusted_completion_command(ShellKind::Zsh, bash, None, "git", 10).is_err());

    // Execute real trusted command inventory (`compgen -c`) and multi-word completion!
    let inv = build_trusted_command_inventory_command(ShellKind::Bash, bash, 500)
        .expect("verified inventory command");
    let inv_out = std::process::Command::new(&inv.program)
        .args(&inv.args)
        .output()
        .expect("spawn verified bash inventory");
    assert!(inv_out.status.success());
    let inv_cands = parse_hook_completion_output(&String::from_utf8_lossy(&inv_out.stdout), 500);
    assert!(
        inv_cands.len() >= 10,
        "expected >= 10 commands in inventory, got {}",
        inv_cands.len()
    );

    // Multi-word completion fallback (`ls `) returns directory/file entries in `/`.
    let ls_cmd =
        build_trusted_completion_command(ShellKind::Bash, bash, Some(Path::new("/")), "ls ", 50)
            .expect("verified multi-word command");
    let ls_out = std::process::Command::new(&ls_cmd.program)
        .args(&ls_cmd.args)
        .env("HISTFILE", "/dev/null")
        .env("HISTFILESIZE", "0")
        .env("SAVEHIST", "0")
        .output()
        .expect("spawn verified bash ls completion");
    assert!(ls_out.status.success());
    let ls_cands = parse_hook_completion_output(&String::from_utf8_lossy(&ls_out.stdout), 50);
    assert!(
        !ls_cands.is_empty(),
        "expected non-empty completion entries for `ls ` in /"
    );
}

#[test]
fn history_preserves_privacy_marker_after_index() {
    let output = "  101  git status\n  102   private\n  103*  private\n private\nok\n";
    assert_eq!(parse_hook_history_output(output, 10), ["git status", "ok"]);
}

#[test]
fn parse_history_and_completion_outputs() {
    let hist = parse_hook_history_output(
        "  101  git status\n  102  git status\n  103  cargo test\n",
        10,
    );
    assert_eq!(hist, vec!["git status", "cargo test"]);

    let comps = parse_hook_completion_output(
        "src/\nCargo.toml\ncommit -- Record changes to the repository\n",
        10,
    );
    assert_eq!(comps.len(), 3);
    assert!(comps[0].is_dir);
    assert!(comps[0].is_filepath);
    assert_eq!(
        comps[2].description.as_deref(),
        Some("Record changes to the repository")
    );
}

use super::*;

/// Verified command specification ready to pass directly to `tokio::process::Command`
/// (never via an intermediate `/bin/sh -c` interpolation).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedShellCommand {
    /// Canonicalized, root-owned, non-writable executable verified by [`verify_trusted_shell_binary`].
    pub program: PathBuf,
    /// Explicit argv elements (user inputs passed strictly as positional arguments).
    pub args: Vec<String>,
}

/// Return the `.bashrc` initialization snippet for `eval "$(oxssh shell-init bash)"`.
#[must_use]
pub const fn generate_bash_init() -> &'static str {
    BASH_INIT_SCRIPT
}

/// Return the `.zshrc` initialization snippet for `eval "$(oxssh shell-init zsh)"`.
#[must_use]
pub const fn generate_zsh_init() -> &'static str {
    ZSH_INIT_SCRIPT
}

/// Validate a completion prefix passed to a trusted shell helper to ensure no
/// control characters or oversized strings are forwarded.
pub(crate) fn validate_prefix(prefix: &str) -> Result<()> {
    if prefix.len() > MAX_TRUSTED_PREFIX_LEN {
        return Err(OxError::Protocol(format!(
            "completion prefix too long ({} > {MAX_TRUSTED_PREFIX_LEN})",
            prefix.len()
        )));
    }
    if prefix.chars().any(char::is_control) {
        return Err(OxError::Protocol(
            "completion prefix contains disallowed control bytes".into(),
        ));
    }
    Ok(())
}

/// Build a server-side completion lookup command after strictly verifying
/// `binary_path` with [`verify_trusted_shell_binary`].
///
/// All untrusted parameters (`prefix`, `cwd`, `max_results`) are passed strictly
/// as positional argv arguments (`"$1"`, `"$2"`, `"$3"`) and never interpolated
/// into shell source text.
pub fn build_trusted_completion_command(
    shell: ShellKind,
    binary_path: &Path,
    cwd: Option<&Path>,
    prefix: &str,
    max_results: usize,
) -> Result<TrustedShellCommand> {
    let verified = verify_trusted_shell_binary(binary_path)?;
    validate_prefix(prefix)?;

    let expected_name = match shell {
        ShellKind::Bash => "bash",
        ShellKind::Zsh => "zsh",
        ShellKind::Unknown => {
            return Err(OxError::Unsupported(
                "cannot build trusted completion command for unknown shell kind".into(),
            ));
        }
    };

    let actual_name = verified
        .file_name()
        .and_then(|s| s.to_str())
        .map(|s| s.strip_suffix(".exe").unwrap_or(s))
        .unwrap_or("");
    if !actual_name.eq_ignore_ascii_case(expected_name) {
        return Err(OxError::PermissionDenied(format!(
            "verified binary '{}' does not match requested shell kind '{expected_name}'",
            verified.display()
        )));
    }

    let limit = max_results.clamp(1, 4000).to_string();
    let cwd_arg = cwd.and_then(|p| p.to_str()).unwrap_or("").to_owned();

    match shell {
        ShellKind::Bash => {
            // Static script: $1 = prefix, $2 = max_results, $3 = optional cwd.
            // Supports:
            //  1) Multi-word lines (`prog ...`): safely loads user `.bashrc` / `.bash_completion`
            //     and system `bash-completion` (with history completely disabled and stdout
            //     silenced so custom completions like `ssh-completion.sh` work instantly!),
            //     executes `-F` / `-W` / `-C` / `-G` / `-d` specs, and falls back to `compgen -f`
            //     only when no restrictive spec overrides filename completion.
            //  2) Filepath prefixes (`./`, `../`, `/`, `~/`, `.foo`): `compgen -f` with `/` on dirs.
            //  3) Empty or single-word command prefix: `compgen -c` sorted and deduplicated.
            const SCRIPT: &str = concat!(
                "set +o history 2>/dev/null; unset HISTFILE; HISTFILESIZE=0; ",
                "if [ -n \"$3\" ]; then builtin cd -- \"$3\" 2>/dev/null || exit 0; fi; ",
                "p=\"$1\"; limit=\"$2\"; ",
                "if [[ \"$p\" == *' '* ]]; then ",
                "  shopt -s progcomp 2>/dev/null; PROMPT_COMMAND=''; PS1='$ '; ",
                "  [ -r \"$HOME/.bashrc\" ] && source \"$HOME/.bashrc\" >/dev/null 2>&1; ",
                "  set +o history 2>/dev/null; unset HISTFILE; HISTFILESIZE=0; ",
                "  [ -r \"$HOME/.bash_completion\" ] && source \"$HOME/.bash_completion\" >/dev/null 2>&1; ",
                "  COMP_LINE=\"$p\"; COMP_POINT=${#COMP_LINE}; ",
                "  read -ra COMP_WORDS <<< \"$p\"; ",
                "  if [[ \"$p\" == *' ' ]]; then COMP_WORDS+=(\"\"); fi; ",
                "  COMP_CWORD=$(( ${#COMP_WORDS[@]} - 1 )); ",
                "  prog=\"${COMP_WORDS[0]}\"; cur=\"${COMP_WORDS[$COMP_CWORD]}\"; ",
                "  prev=\"\"; if [ \"$COMP_CWORD\" -gt 0 ]; then prev=\"${COMP_WORDS[$((COMP_CWORD-1))]}\"; fi; ",
                "  [[ \"$prog\" =~ ^[[:alnum:]_][[:alnum:]_.+-]*$ ]] || exit 0; ",
                "  COMPREPLY=(); ",
                "  spec=$(complete -p -- \"$prog\" 2>/dev/null); ",
                "  if [ -z \"$spec\" ]; then ",
                "    if ! declare -F _comp_load >/dev/null 2>&1 && ! declare -F _completion_loader >/dev/null 2>&1; then ",
                "      unset BASH_COMPLETION_VERSINFO; ",
                "      for bc in /run/current-system/sw/share/bash-completion/bash_completion /usr/share/bash-completion/bash_completion /opt/homebrew/share/bash-completion/bash_completion /etc/profile.d/bash_completion.sh; do ",
                "        if [ -r \"$bc\" ]; then source \"$bc\" >/dev/null 2>&1; break; fi; ",
                "      done; ",
                "      if ! declare -F _comp_load >/dev/null 2>&1 && ! declare -F _completion_loader >/dev/null 2>&1 && [ -r /etc/bashrc ]; then ",
                "        bc_line=$(grep -m1 -o '/[^[:space:]\"]*bash_completion\\.sh' /etc/bashrc 2>/dev/null); ",
                "        [ -n \"$bc_line\" ] && [ -r \"$bc_line\" ] && source \"$bc_line\" >/dev/null 2>&1; ",
                "      fi; ",
                "    fi; ",
                "    if declare -F _comp_load >/dev/null 2>&1; then _comp_load \"$prog\" >/dev/null 2>&1; ",
                "    elif declare -F _completion_loader >/dev/null 2>&1; then _completion_loader \"$prog\" >/dev/null 2>&1; fi; ",
                "    spec=$(complete -p -- \"$prog\" 2>/dev/null); ",
                "  fi; ",
                "  fn=$(printf '%s' \"$spec\" | sed -n 's/.* -F \\([^ ]*\\).*/\\1/p'); ",
                "  if [ -n \"$fn\" ] && declare -F \"$fn\" >/dev/null 2>&1; then ",
                "    \"$fn\" \"$prog\" \"$cur\" \"$prev\" >/dev/null 2>&1; ",
                "  elif [[ \"$spec\" == *' -W '* ]]; then ",
                "    wlist=$(printf '%s' \"$spec\" | sed -n \"s/.* -W '\\([^']*\\)'.*/\\1/p; t; s/.* -W \\\"\\([^\\\"]*\\)\\\".*/\\1/p; t; s/.* -W \\([^ ]*\\).*/\\1/p\"); ",
                "    [ -n \"$wlist\" ] && mapfile -t COMPREPLY < <(compgen -W \"$wlist\" -- \"$cur\" 2>/dev/null); ",
                "  elif [[ \"$spec\" == *' -C '* ]]; then ",
                "    ccmd=$(printf '%s' \"$spec\" | sed -n \"s/.* -C '\\([^']*\\)'.*/\\1/p; t; s/.* -C \\([^ ]*\\).*/\\1/p\"); ",
                "    [ -n \"$ccmd\" ] && mapfile -t COMPREPLY < <(\"$ccmd\" \"$prog\" \"$cur\" \"$prev\" 2>/dev/null); ",
                "  elif [[ \"$spec\" == *' -d'* ]] && [[ \"$spec\" != *' -f'* ]]; then ",
                "    mapfile -t COMPREPLY < <(compgen -d -- \"$cur\" 2>/dev/null); ",
                "  fi; ",
                "  if [ \"${#COMPREPLY[@]}\" -gt 0 ]; then ",
                "    printf '%s\\n' \"${COMPREPLY[@]}\" | sed 's/[[:space:]]*$//' | LC_ALL=C sort -u | head -n \"$limit\"; ",
                "  elif [ -z \"$spec\" ] || [[ \"$spec\" == *'-o default'* ]] || [[ \"$spec\" == *'-o bashdefault'* ]] || [[ \"$spec\" == *'-o plusdirs'* ]] || [[ \"$spec\" == *' -f'* ]]; then ",
                "    n=0; while IFS= read -r f; do ",
                "      [ -d \"$f\" ] && printf '%s/\\n' \"$f\" || printf '%s\\n' \"$f\"; ",
                "      n=$((n+1)); [ \"$n\" -ge \"$limit\" ] && break; ",
                "    done < <(compgen -f -- \"$cur\" 2>/dev/null); ",
                "  fi; ",
                "elif [[ \"$p\" == */* || \"$p\" == .* || \"$p\" == ~* ]]; then ",
                "  n=0; while IFS= read -r f; do ",
                "    [ -d \"$f\" ] && printf '%s/\\n' \"$f\" || printf '%s\\n' \"$f\"; ",
                "    n=$((n+1)); [ \"$n\" -ge \"$limit\" ] && break; ",
                "  done < <(compgen -f -- \"$p\" 2>/dev/null); ",
                "else ",
                "  compgen -c -- \"$p\" 2>/dev/null | LC_ALL=C sort -u | head -n \"$limit\"; ",
                "fi"
            );
            // Multi-word completions use `-i` (strictly with `HISTFILE=/dev/null`, `set +o history`,
            // `unset HISTFILE`) so user `.bashrc` guards (`[[ $- == *i* ]] || return`) do not skip
            // custom `complete -F` definitions such as `ssh-completion.sh`.
            let mut args = vec!["--noprofile".into(), "--norc".into()];
            if prefix.contains(' ') {
                args.push("-i".into());
            }
            args.extend([
                "-c".into(),
                SCRIPT.into(),
                "oxssh-complete".into(),
                prefix.to_owned(),
                limit,
                cwd_arg,
            ]);
            Ok(TrustedShellCommand {
                program: verified,
                args,
            })
        }
        ShellKind::Zsh => {
            // Static script: $1 = prefix, $2 = max_results, $3 = optional cwd.
            const SCRIPT: &str = concat!(
                "if [ -n \"$3\" ]; then builtin cd -- \"$3\" 2>/dev/null || exit 0; fi; ",
                "p=\"$1\"; limit=\"$2\"; ",
                "if [[ \"$p\" == *' '* ]]; then ",
                "  cur=\"${p##* }\"; ",
                "  for f in \"$cur\"*(N[1,$limit]); do ",
                "    [ -d \"$f\" ] && print -r -- \"${f}/\" || print -r -- \"$f\"; ",
                "  done; ",
                "elif [[ \"$p\" == */* || \"$p\" == .* || \"$p\" == ~* ]]; then ",
                "  for f in \"$p\"*(N[1,$limit]); do ",
                "    [ -d \"$f\" ] && print -r -- \"${f}/\" || print -r -- \"$f\"; ",
                "  done; ",
                "else ",
                "  print -rl -- ${(ok)commands[(I)${p}*]} ${(ok)builtins[(I)${p}*]} 2>/dev/null | LC_ALL=C sort -u | head -n \"$limit\"; ",
                "fi"
            );
            Ok(TrustedShellCommand {
                program: verified,
                args: vec![
                    "-f".into(),
                    "-c".into(),
                    SCRIPT.into(),
                    "oxssh-complete".into(),
                    prefix.to_owned(),
                    limit,
                    cwd_arg,
                ],
            })
        }
        ShellKind::Unknown => unreachable!(),
    }
}

/// Build a server-side command inventory command (`compgen -c` / Zsh `commands`+`builtins`)
/// after strictly verifying `binary_path` with [`verify_trusted_shell_binary`].
pub fn build_trusted_command_inventory_command(
    shell: ShellKind,
    binary_path: &Path,
    max_results: usize,
) -> Result<TrustedShellCommand> {
    build_trusted_completion_command(shell, binary_path, None, "", max_results.clamp(1, 4000))
}

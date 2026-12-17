//! Trusted Bash/Zsh shell-hook initialization scripts (`eval "$(oxssh shell-init ...)"`)
//! and server-side root-verified helper command builders.
//!
//! Pure Rust, zero locks, `#![forbid(unsafe_code)]`.

use std::path::{Path, PathBuf};

use oxssh_core::{OxError, Result};

use crate::probe::{CompletionCandidate, ShellKind, looks_like_filepath_token};
use crate::trust::verify_trusted_shell_binary;

/// Maximum length of a completion prefix passed to a trusted shell helper command.
pub const MAX_TRUSTED_PREFIX_LEN: usize = 512;

/// Verified command specification ready to pass directly to `tokio::process::Command`
/// (never via an intermediate `/bin/sh -c` interpolation).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedShellCommand {
    /// Canonicalized, root-owned, non-writable executable verified by [`verify_trusted_shell_binary`].
    pub program: PathBuf,
    /// Explicit argv elements (user inputs passed strictly as positional arguments).
    pub args: Vec<String>,
}

/// Safe `.bashrc` snippet enabled via `eval "$(oxssh shell-init bash)"`.
///
/// Emits a lightweight `ShellHookHello` APC frame (`\x1b_OXSSH1;<b64url>;<crc32>\x1b\\`,
/// automatically wrapped in tmux DCS passthrough when `$TMUX` is set) on each prompt
/// with the resolved `$BASH` path, `$PWD`, monotonic `prompt_epoch`, and only the
/// last 5 history entries so slow links do not stall.
const BASH_INIT_SCRIPT: &str = r#"# OxSSH opt-in Bash shell integration (eval "$(oxssh shell-init bash)")
if [ -n "${BASH_VERSION:-}" ] && [[ $- == *i* ]]; then
  __OXSSH_PROMPT_EPOCH=0

  _oxssh_json_escape() {
    local s="$1"
    s="${s//\\/\\\\}"
    s="${s//\"/\\\"}"
    s="${s//$'\n'/\\n}"
    s="${s//$'\r'/\\r}"
    s="${s//$'\t'/\\t}"
    printf '%s' "$s"
  }

  _oxssh_crc32_ascii() {
    local input="$1"
    local crc=4294967295
    local i len ch byte bit
    len=${#input}
    for ((i = 0; i < len; i++)); do
      ch="${input:i:1}"
      LC_ALL=C printf -v byte '%d' "'$ch"
      (( crc ^= byte ))
      for ((bit = 0; bit < 8; bit++)); do
        if (( crc & 1 )); then
          (( crc = (crc >> 1) ^ 0xEDB88320 ))
        else
          (( crc >>= 1 ))
        fi
      done
    done
    (( crc = (~crc) & 0xFFFFFFFF ))
    printf '%08x' "$crc"
  }

  _oxssh_emit_json() {
    local json="$1"
    local b64 crc
    if command -v base64 >/dev/null 2>&1; then
      b64="$(printf '%s' "$json" | base64 | tr '+/' '-_' | tr -d '=\r\n')"
    else
      return 0
    fi
    crc="$(_oxssh_crc32_ascii "$b64")"
    if [ -n "${TMUX:-}" ]; then
      printf '\033Ptmux;\033\033_OXSSH1;%s;%s\033\033\\\033\\' "$b64" "$crc"
    else
      printf '\033_OXSSH1;%s;%s\033\\' "$b64" "$crc"
    fi
  }

  _oxssh_prompt_hook() {
    (( __OXSSH_PROMPT_EPOCH += 1 ))
    local bash_bin="${BASH:-}"
    local cwd_esc bin_esc hist_json="" line first=1
    cwd_esc="$(_oxssh_json_escape "${PWD:-}")"
    bin_esc="$(_oxssh_json_escape "$bash_bin")"
    while IFS= read -r line; do
      # Consume exactly Bash's index and two separator columns. Extra space is private.
      [[ "$line" =~ ^[[:blank:]]*[0-9]+[\ *]\ (.*)$ ]] || continue
      line="${BASH_REMATCH[1]}"
      [[ "$line" == [[:space:]]* || "$line" == *[[:cntrl:]]* ]] && continue
      [ -z "$line" ] && continue
      if [ "$first" -eq 0 ]; then
        hist_json+=","
      fi
      first=0
      hist_json+="\"$(_oxssh_json_escape "$line")\""
    done < <(HISTTIMEFORMAT='' builtin history 5 2>/dev/null)

    local bin_field="null"
    if [ -n "$bash_bin" ]; then
      bin_field="\"${bin_esc}\""
    fi
    local json
    json="{\"type\":\"shell_hook_hello\",\"shell\":\"bash\",\"shell_binary_path\":${bin_field},\"cwd\":\"${cwd_esc}\",\"prompt_epoch\":${__OXSSH_PROMPT_EPOCH},\"recent_history\":[${hist_json}]}"
    _oxssh_emit_json "$json"
  }

  _oxssh_dump_history() {
    local limit="${1:-1000}"
    local line hist_json="" count=0 first=1
    while IFS= read -r line; do
      # Consume exactly Bash's index and two separator columns. Extra space is private.
      [[ "$line" =~ ^[[:blank:]]*[0-9]+[\ *]\ (.*)$ ]] || continue
      line="${BASH_REMATCH[1]}"
      [[ "$line" == [[:space:]]* || "$line" == *[[:cntrl:]]* ]] && continue
      [ -z "$line" ] && continue
      if [ "$first" -eq 0 ]; then
        hist_json+=","
      fi
      first=0
      hist_json+="\"$(_oxssh_json_escape "$line")\""
      (( count += 1 ))
    done < <(HISTTIMEFORMAT='' builtin history "$limit" 2>/dev/null)
    local json
    json="{\"type\":\"history_sync\",\"epoch\":${__OXSSH_PROMPT_EPOCH},\"total_available\":${count},\"entries\":[${hist_json}],\"incremental\":false}"
    _oxssh_emit_json "$json"
  }

  _oxssh_complete_prefix() {
    local prefix="$1"
    local max_n="${2:-10}"
    local items=()
    if [[ "$prefix" == */* || "$prefix" == .* || "$prefix" == ~* ]]; then
      while IFS= read -r item; do
        [ -d "$item" ] && item="${item}/"
        items+=("$item")
        (( ${#items[@]} >= max_n )) && break
      done < <(compgen -f -- "$prefix" 2>/dev/null | head -n "$max_n")
    else
      while IFS= read -r item; do
        items+=("$item")
        (( ${#items[@]} >= max_n )) && break
      done < <(compgen -c -- "$prefix" 2>/dev/null | sort -u | head -n "$max_n")
    fi
    printf '%s\n' "${items[@]}"
  }

  if [[ ";${PROMPT_COMMAND:-};" != *";_oxssh_prompt_hook;"* ]]; then
    if [ -n "${PROMPT_COMMAND:-}" ]; then
      PROMPT_COMMAND="_oxssh_prompt_hook;${PROMPT_COMMAND}"
    else
      PROMPT_COMMAND="_oxssh_prompt_hook"
    fi
  fi

  # Optional macOS Terminal.app / iTerm2 automatic reboot reconnect hook (local client tabs only).
  if [ -n "${TERM_SESSION_ID:-}${ITERM_SESSION_ID:-}" ] && [ -z "${SSH_CONNECTION:-}" ]; then
    for _ox_hook in "$HOME/Library/Application Support/oxssh/macos-terminal-reconnect.sh" "$HOME/.config/oxssh/macos-terminal-reconnect.sh"; do
      if [ -r "$_ox_hook" ]; then . "$_ox_hook"; break; fi
    done
    unset _ox_hook
  fi
fi
"#;

/// Safe `.zshrc` snippet enabled via `eval "$(oxssh shell-init zsh)"`.
///
/// Registers a `precmd` hook emitting a lightweight `ShellHookHello` APC frame
/// with the resolved `zsh` path, `$PWD`, monotonic `prompt_epoch`, and the last
/// 5 history entries (wrapped in tmux DCS passthrough when `$TMUX` is set).
const ZSH_INIT_SCRIPT: &str = r#"# OxSSH opt-in Zsh shell integration (eval "$(oxssh shell-init zsh)")
if [ -n "${ZSH_VERSION:-}" ] && [[ -o interactive ]]; then
  typeset -gi __OXSSH_PROMPT_EPOCH=0

  _oxssh_json_escape() {
    local s="$1"
    s="${s//\\/\\\\}"
    s="${s//\"/\\\"}"
    s="${s//$'\n'/\\n}"
    s="${s//$'\r'/\\r}"
    s="${s//$'\t'/\\t}"
    print -rn -- "$s"
  }

  _oxssh_crc32_ascii() {
    local input="$1"
    local -i crc=4294967295
    local -i i len byte bit
    local ch
    len=${#input}
    for (( i = 1; i <= len; i++ )); do
      ch="${input[i]}"
      byte=$(( #ch ))
      (( crc = crc ^ byte ))
      for (( bit = 0; bit < 8; bit++ )); do
        if (( crc & 1 )); then
          (( crc = ((crc >> 1) & 0x7FFFFFFF) ^ 0xEDB88320 ))
        else
          (( crc = (crc >> 1) & 0x7FFFFFFF ))
        fi
      done
    done
    (( crc = (~crc) & 0xFFFFFFFF ))
    printf '%08x' "$crc"
  }

  _oxssh_emit_json() {
    local json="$1"
    local b64 crc
    if (( $+commands[base64] )); then
      b64="$(print -rn -- "$json" | base64 | tr '+/' '-_' | tr -d '=\r\n')"
    else
      return 0
    fi
    crc="$(_oxssh_crc32_ascii "$b64")"
    if [ -n "${TMUX:-}" ]; then
      printf '\033Ptmux;\033\033_OXSSH1;%s;%s\033\033\\\033\\' "$b64" "$crc"
    else
      printf '\033_OXSSH1;%s;%s\033\\' "$b64" "$crc"
    fi
  }

  _oxssh_prompt_hook() {
    (( __OXSSH_PROMPT_EPOCH += 1 ))
    local zsh_bin="${commands[zsh]:-$(command -v zsh 2>/dev/null)}"
    local cwd_esc bin_esc hist_json="" line first=1
    cwd_esc="$(_oxssh_json_escape "${PWD:-}")"
    bin_esc="$(_oxssh_json_escape "$zsh_bin")"
    while IFS= read -r line; do
      [[ -z "$line" || "$line" == [[:space:]]* || "$line" == *[[:cntrl:]]* ]] && continue
      if (( ! first )); then
        hist_json+=","
      fi
      first=0
      hist_json+="\"$(_oxssh_json_escape "$line")\""
    done < <(fc -ln -5 2>/dev/null)

    local bin_field="null"
    if [ -n "$zsh_bin" ]; then
      bin_field="\"${bin_esc}\""
    fi
    local json
    json="{\"type\":\"shell_hook_hello\",\"shell\":\"zsh\",\"shell_binary_path\":${bin_field},\"cwd\":\"${cwd_esc}\",\"prompt_epoch\":${__OXSSH_PROMPT_EPOCH},\"recent_history\":[${hist_json}]}"
    _oxssh_emit_json "$json"
  }

  _oxssh_dump_history() {
    local limit="${1:-1000}"
    local line hist_json="" count=0 first=1
    while IFS= read -r line; do
      [[ -z "$line" || "$line" == [[:space:]]* || "$line" == *[[:cntrl:]]* ]] && continue
      if (( ! first )); then
        hist_json+=","
      fi
      first=0
      hist_json+="\"$(_oxssh_json_escape "$line")\""
      (( count += 1 ))
    done < <(fc -ln "-${limit}" 2>/dev/null)
    local json
    json="{\"type\":\"history_sync\",\"epoch\":${__OXSSH_PROMPT_EPOCH},\"total_available\":${count},\"entries\":[${hist_json}],\"incremental\":false}"
    _oxssh_emit_json "$json"
  }

  _oxssh_complete_prefix() {
    local prefix="$1"
    local max_n="${2:-10}"
    if [[ "$prefix" == */* || "$prefix" == .* || "$prefix" == ~* ]]; then
      print -rl -- "$prefix"*(N[1,$max_n]) 2>/dev/null
    else
      print -rl -- ${(ok)commands[(I)${prefix}*]} ${(ok)builtins[(I)${prefix}*]} ${(ok)functions[(I)${prefix}*]} 2>/dev/null | sort -u | head -n "$max_n"
    fi
  }

  autoload -Uz add-zsh-hook 2>/dev/null && add-zsh-hook precmd _oxssh_prompt_hook

  # Optional macOS Terminal.app / iTerm2 automatic reboot reconnect hook (local client tabs only).
  if [ -n "${TERM_SESSION_ID:-}${ITERM_SESSION_ID:-}" ] && [ -z "${SSH_CONNECTION:-}" ]; then
    for _ox_hook in "$HOME/Library/Application Support/oxssh/macos-terminal-reconnect.sh" "$HOME/.config/oxssh/macos-terminal-reconnect.sh"; do
      if [ -r "$_ox_hook" ]; then . "$_ox_hook"; break; fi
    done
    unset _ox_hook
  fi
fi
"#;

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
    let cwd_arg = cwd
        .and_then(|p| p.to_str())
        .unwrap_or("")
        .to_owned();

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

/// Build a server-side history reader command after strictly verifying
/// `binary_path` with [`verify_trusted_shell_binary`].
pub fn build_trusted_history_command(
    shell: ShellKind,
    binary_path: &Path,
    history_file: Option<&Path>,
    max_entries: usize,
) -> Result<TrustedShellCommand> {
    let verified = verify_trusted_shell_binary(binary_path)?;
    let expected_name = match shell {
        ShellKind::Bash => "bash",
        ShellKind::Zsh => "zsh",
        ShellKind::Unknown => {
            return Err(OxError::Unsupported(
                "cannot build trusted history command for unknown shell kind".into(),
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

    let limit = max_entries.clamp(1, 50_000).to_string();
    let hist_arg = history_file
        .and_then(|p| p.to_str())
        .unwrap_or("")
        .to_owned();

    match shell {
        ShellKind::Bash => {
            const SCRIPT: &str = concat!(
                "f=\"${2:-$HOME/.bash_history}\"; ",
                "unset HISTFILE; ",
                "HISTSIZE=\"$1\"; ",
                "HISTFILESIZE=''; ",
                "HISTTIMEFORMAT=''; ",
                "builtin history -r \"$f\" 2>/dev/null; ",
                "builtin history \"$1\" 2>/dev/null"
            );
            Ok(TrustedShellCommand {
                program: verified,
                args: vec![
                    "--noprofile".into(),
                    "--norc".into(),
                    "-c".into(),
                    SCRIPT.into(),
                    "oxssh-history".into(),
                    limit,
                    hist_arg,
                ],
            })
        }
        ShellKind::Zsh => {
            const SCRIPT: &str = concat!(
                "f=\"${2:-$HOME/.zsh_history}\"; ",
                "unset HISTFILE; ",
                "HISTSIZE=\"$1\"; ",
                "SAVEHIST=0; ",
                "fc -R \"$f\" 2>/dev/null; ",
                "fc -ln \"-$1\" 2>/dev/null"
            );
            Ok(TrustedShellCommand {
                program: verified,
                args: vec![
                    "-f".into(),
                    "-c".into(),
                    SCRIPT.into(),
                    "oxssh-history".into(),
                    limit,
                    hist_arg,
                ],
            })
        }
        ShellKind::Unknown => unreachable!(),
    }
}

/// Preserve the shell's leading-space privacy marker and keep recalled text single-line.
pub(crate) fn history_command(raw: &str) -> Option<&str> {
    if raw.is_empty() || raw.starts_with(char::is_whitespace) || raw.chars().any(char::is_control) {
        return None;
    }
    Some(raw.trim_end())
}

/// Parse newline-separated history output from `history` (bash numbered format)
/// or `fc -ln` (zsh raw format), deduplicating consecutive identical commands.
#[must_use]
pub fn parse_hook_history_output(output: &str, max_entries: usize) -> Vec<String> {
    let mut entries: Vec<String> = Vec::new();
    for raw_line in output.lines() {
        let command = strip_bash_history_index(raw_line.trim_start()).unwrap_or(raw_line);
        let Some(cleaned) = history_command(command) else {
            continue;
        };
        if entries.last().is_some_and(|prev| prev == cleaned) {
            continue;
        }
        entries.push(cleaned.to_owned());
    }
    if entries.len() > max_entries {
        let drain_count = entries.len() - max_entries;
        entries.drain(0..drain_count);
    }
    entries
}

fn strip_bash_history_index(line: &str) -> Option<&str> {
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    if i == 0 || i >= bytes.len() {
        return None;
    }
    // Bash prints a space or '*' marker followed by one delimiter.
    let suffix = &line[i..];
    suffix
        .strip_prefix("  ")
        .or_else(|| suffix.strip_prefix("* "))
}

/// Parse newline-separated completion lines (supporting optional `item -- desc`
/// zsh description formatting) into deduplicated [`CompletionCandidate`]s.
#[must_use]
pub fn parse_hook_completion_output(output: &str, max_results: usize) -> Vec<CompletionCandidate> {
    let mut out = Vec::new();
    for raw_line in output.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let (text, description) = if let Some((lhs, rhs)) = trimmed.split_once(" -- ") {
            (lhs.trim(), Some(rhs.trim().to_owned()))
        } else {
            (trimmed, None)
        };
        if text.is_empty() || out.iter().any(|c: &CompletionCandidate| c.text == text) {
            continue;
        }
        let is_dir = text.ends_with('/');
        let is_filepath = is_dir || looks_like_filepath_token(text);
        out.push(CompletionCandidate {
            text: text.to_owned(),
            description,
            is_dir,
            is_filepath,
        });
        if out.len() >= max_results {
            break;
        }
    }
    out
}

#[cfg(test)]
mod tests {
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
            build_trusted_completion_command(
                ShellKind::Bash,
                Path::new("/tmp/bash"),
                None,
                "git",
                10
            )
            .is_err()
        );
        assert!(
            build_trusted_completion_command(
                ShellKind::Bash,
                Path::new("bash"),
                None,
                "git",
                10
            )
            .is_err()
        );
        assert!(
            build_trusted_history_command(ShellKind::Bash, Path::new("/bin/rm"), None, 100)
                .is_err()
        );
    }

    #[cfg(unix)]
    #[test]
    fn trusted_command_builder_accepts_system_bash_and_rejects_mismatched_shell() {
        let candidates = ["/bin/bash", "/usr/bin/bash", "/run/current-system/sw/bin/bash"];
        let Some(bash) = candidates.iter().map(Path::new).find(|p| p.exists()) else {
            return;
        };

        let cmd = build_trusted_completion_command(
            ShellKind::Bash,
            bash,
            Some(Path::new("/")),
            "git",
            10,
        )
        .expect("verified bash completion command");
        assert!(cmd.program.is_absolute());
        assert!(cmd.args.contains(&"git".to_owned()));

        // Control bytes in prefix must be rejected even for verified binary.
        assert!(
            build_trusted_completion_command(ShellKind::Bash, bash, None, "git\nid", 10).is_err()
        );
        // ShellKind mismatch (claiming Zsh with bash binary) must be rejected.
        assert!(
            build_trusted_completion_command(ShellKind::Zsh, bash, None, "git", 10).is_err()
        );

        // Execute real trusted command inventory (`compgen -c`) and multi-word completion!
        let inv = build_trusted_command_inventory_command(ShellKind::Bash, bash, 500)
            .expect("verified inventory command");
        let inv_out = std::process::Command::new(&inv.program)
            .args(&inv.args)
            .output()
            .expect("spawn verified bash inventory");
        assert!(inv_out.status.success());
        let inv_cands =
            parse_hook_completion_output(&String::from_utf8_lossy(&inv_out.stdout), 500);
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
}

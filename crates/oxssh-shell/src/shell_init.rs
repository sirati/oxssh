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

#[cfg(test)]
mod tests;

mod trusted_completion_command;
pub use trusted_completion_command::*;
mod history;
pub use history::*;

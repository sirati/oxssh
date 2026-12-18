use super::*;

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

pub(super) fn strip_bash_history_index(line: &str) -> Option<&str> {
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

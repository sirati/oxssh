use super::*;

impl Default for ProbeConfig {
    fn default() -> Self {
        Self {
            max_history: 1000,
            max_step_latency_ms: 40,
            max_history_budget_ms: 1500,
            max_top_candidates: 10,
            max_subcommand_depth: 2,
            allow_history_command_fallback: false,
            probe_command_inventory: true,
            settle_timeout_ms: 25,
        }
    }
}

/// Returns `true` if `token` appears to be a filesystem path token.
#[must_use]
pub fn looks_like_filepath_token(token: &str) -> bool {
    if token.is_empty() {
        return false;
    }
    token == "."
        || token == ".."
        || token.starts_with("./")
        || token.starts_with("../")
        || token.starts_with("~/")
        || token.starts_with('/')
        || token.contains('/')
        || token.contains('\\')
}

/// Heuristic check for an individual completion candidate looking like a filename or directory.
pub(super) fn is_filepath_like_candidate(cand: &CompletionCandidate) -> bool {
    if cand.is_filepath || cand.is_dir {
        return true;
    }
    let t = cand.text.as_str();
    if t.is_empty() {
        return false;
    }
    if looks_like_filepath_token(t) || t.ends_with('/') {
        return true;
    }
    // Dotfiles like `.gitignore`, `.env` (not flags like `--all`).
    if t.starts_with('.') && t.len() > 1 && !t.starts_with("..") {
        return true;
    }
    // Common extensionless project files.
    if matches!(
        t,
        "Makefile" | "Dockerfile" | "LICENSE" | "README" | "Vagrantfile" | "Justfile"
    ) {
        return true;
    }
    // Filename with short alphanumeric extension (excluding CLI options starting with `-`).
    if !t.starts_with('-')
        && let Some((stem, ext)) = t.rsplit_once('.')
        && !stem.is_empty()
        && !ext.is_empty()
        && ext.len() <= 6
        && ext.bytes().all(|b| b.is_ascii_alphanumeric())
    {
        return true;
    }
    false
}

/// Returns `true` when a completion candidate list looks like filesystem paths
/// so speculative completion probing MUST NOT recurse deeper.
#[must_use]
pub fn looks_like_filepath_list(candidates: &[CompletionCandidate]) -> bool {
    if candidates.is_empty() {
        return false;
    }
    let mut file_like = 0usize;
    for c in candidates {
        if c.is_dir || c.is_filepath || c.text.contains('/') || c.text.ends_with('/') {
            return true;
        }
        if is_filepath_like_candidate(c) {
            file_like += 1;
        }
    }
    file_like * 2 >= candidates.len()
}

/// Extract exact character slice `[0..end_col)` on `row` (preserving trailing spaces).
pub(super) fn raw_row_prefix(snap: &ScreenSnapshot, row: u16, end_col: u16) -> String {
    let Some(cells) = snap.row_cells(row) else {
        return String::new();
    };
    let limit = usize::from(end_col).min(cells.len());
    let mut out = String::with_capacity(limit);
    for cell in &cells[..limit] {
        if !cell.wide_spacer {
            out.push(cell.ch);
        }
    }
    out
}

/// Extract trimmed text on `row` starting at `start_col`.
pub(super) fn row_text_after_col(snap: &ScreenSnapshot, row: u16, start_col: u16) -> String {
    let Some(cells) = snap.row_cells(row) else {
        return String::new();
    };
    let start = usize::from(start_col).min(cells.len());
    let mut out = String::with_capacity(cells.len().saturating_sub(start));
    for cell in &cells[start..] {
        if !cell.wide_spacer {
            out.push(cell.ch);
        }
    }
    out.trim_end().to_owned()
}

/// Check if a prompt line text resembles a password, passphrase, PIN, or secret prompt.
#[must_use]
pub fn is_password_prompt_text(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    const PATTERNS: &[&str] = &[
        "password",
        "passphrase",
        "[sudo]",
        "enter pin",
        "pin:",
        "secret:",
        "token:",
        "verification code",
        "two-factor",
        "otp:",
        "keyphrase",
    ];
    PATTERNS.iter().any(|p| lower.contains(p))
}

/// Check if a prompt line resembles a non-shell interactive REPL (Python, gdb, sqlite, etc.).
#[must_use]
pub fn is_non_shell_repl_text(line: &str) -> bool {
    let trimmed = line.trim_start();
    const REPL_PREFIXES: &[&str] = &[
        ">>>",
        "...",
        "(gdb)",
        "sqlite>",
        "mysql>",
        "mariadb>",
        "irb(",
        "In [",
        "redis>",
        "postgres=#",
        "postgres=>",
    ];
    REPL_PREFIXES.iter().any(|p| trimmed.starts_with(p))
}

/// Inspect the current [`ScreenSnapshot`] to decide whether it is safe to run
/// non-destructive PTY shell probes.
#[must_use]
pub fn inspect_prompt(snap: &ScreenSnapshot) -> PromptInspection {
    let prompt_row = snap.cursor.row;
    let prompt_end_col = snap.cursor.col;
    let prompt_prefix = raw_row_prefix(snap, prompt_row, prompt_end_col);
    let full_row = snap.row_text(prompt_row);

    let is_alt_screen = snap.alt_screen;
    let cursor_visible = snap.cursor.visible;
    let is_password_like = is_password_prompt_text(&full_row) || !cursor_visible;
    let is_non_shell_repl = is_non_shell_repl_text(&full_row);

    let trimmed = prompt_prefix.trim_end();
    let detected_shell_hint =
        if trimmed.ends_with('%') || trimmed.ends_with('❯') || trimmed.ends_with('➜') {
            ShellKind::Zsh
        } else if trimmed.ends_with('$') || trimmed.ends_with('#') {
            ShellKind::Bash
        } else {
            ShellKind::Unknown
        };

    let has_prompt_marker = !trimmed.is_empty()
        && (trimmed.ends_with('$')
            || trimmed.ends_with('#')
            || trimmed.ends_with('%')
            || trimmed.ends_with('❯')
            || trimmed.ends_with('➜')
            || trimmed.ends_with('>'));

    let trailing_text = row_text_after_col(snap, prompt_row, prompt_end_col);
    let safe_to_probe = !is_alt_screen
        && !is_password_like
        && !is_non_shell_repl
        && cursor_visible
        && has_prompt_marker
        && trailing_text.is_empty();

    PromptInspection {
        is_alt_screen,
        is_password_like,
        is_non_shell_repl,
        cursor_visible,
        detected_shell_hint,
        prompt_row,
        prompt_end_col,
        prompt_prefix,
        safe_to_probe,
    }
}

/// Check if Bash/Zsh displayed a confirmation pager such as
/// `Display all 184 possibilities? (y or n)`.
pub(super) fn has_completion_pager_prompt(snap: &ScreenSnapshot) -> bool {
    let start_row = snap.cursor.row.saturating_sub(2);
    for r in start_row..=snap.cursor.row {
        let lower = snap.row_text(r).to_ascii_lowercase();
        if lower.contains("display all ") && lower.contains("possibilities")
            || lower.contains("do you wish to see all ")
            || lower == "--more--"
        {
            return true;
        }
    }
    false
}

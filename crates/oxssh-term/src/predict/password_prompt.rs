use crate::snapshot::ScreenSnapshot;

/// Maximum number of soft-wrapped preceding rows inspected when checking for a
/// long password/passphrase prompt (e.g. an SSH key path wrapping past column 80).
const MAX_WRAPPED_PROMPT_ROWS: usize = 3;

/// Extract exact character slice `[0..end_col)` on `row` (preserving trailing spaces).
fn raw_row_prefix(snap: &ScreenSnapshot, row: u16, end_col: u16) -> String {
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

/// Returns `true` when `row` is filled all the way to the right margin, indicating
/// that the line likely soft-wrapped onto `row + 1`.
fn row_filled_to_right_margin(snap: &ScreenSnapshot, row: u16) -> bool {
    let Some(cells) = snap.row_cells(row) else {
        return false;
    };
    let Some(last) = cells.last() else {
        return false;
    };
    if last.wide_spacer {
        return true;
    }
    last.ch != ' ' && last.ch != '\0'
}

fn is_normal_shell_prompt_line(line: &str) -> bool {
    let trimmed = line.trim_end();
    trimmed.ends_with('$')
        || trimmed.ends_with('#')
        || trimmed.ends_with('%')
        || trimmed.ends_with('❯')
        || trimmed.ends_with('➜')
        || trimmed.contains("$ ")
        || trimmed.contains("# ")
        || trimmed.contains("% ")
        || trimmed.contains("❯ ")
        || trimmed.contains("➜ ")
}

/// Check if a prompt line text resembles a password, passphrase, PIN, MFA, or secret prompt,
/// while excluding normal interactive shell prompts (`$ `, `# `, `% `, `❯ `, `➜ `).
#[must_use]
pub fn is_password_prompt_text(line: &str) -> bool {
    if is_normal_shell_prompt_line(line) {
        return false;
    }
    let lower = line.to_ascii_lowercase();
    const PATTERNS: &[&str] = &[
        "password",
        "passphrase",
        "passcode",
        "[sudo]",
        "enter pin",
        "pin:",
        "secret:",
        "secret key",
        "token:",
        "verification code",
        "two-factor",
        "mfa code",
        "totp",
        "otp:",
        "2fa",
        "auth code",
        "authenticator",
        "one-time",
        "keyphrase",
        "repeat:",
        "confirm:",
        "pinentry",
    ];
    PATTERNS.iter().any(|p| lower.contains(p))
}

/// Returns `true` when the active cursor line (including soft-wrapped preceding rows)
/// ends in an interactive secret prompt (e.g. `Password: `, `[sudo] password for alice: `,
/// `Password> `, wrapped `Enter passphrase for key '...': `, `Passcode:`, `MFA code: `),
/// avoiding false positives on normal shell prompts (`$ `, `# `, `% `, `❯ `, `➜ `).
#[must_use]
pub fn is_password_prompt_snapshot(snap: &ScreenSnapshot) -> bool {
    if snap.alt_screen {
        return false;
    }
    let mut row = snap.cursor.row;
    let mut parts = vec![raw_row_prefix(snap, row, snap.cursor.col)];
    let mut walked = 0usize;
    while row > 0 && walked < MAX_WRAPPED_PROMPT_ROWS {
        let prev = row - 1;
        if !row_filled_to_right_margin(snap, prev) {
            break;
        }
        parts.push(raw_row_prefix(snap, prev, snap.cols));
        row = prev;
        walked += 1;
    }
    parts.reverse();
    let combined = parts.concat();
    let trimmed = combined.trim_end();
    if !(trimmed.ends_with(':') || trimmed.ends_with('?') || trimmed.ends_with('>')) {
        return false;
    }
    is_password_prompt_text(trimmed)
}

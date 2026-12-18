use super::*;

/// Parse Tab-completion output by comparing `before` and `after` [`ScreenSnapshot`]s.
///
/// Handles:
/// 1. Multi-column candidate tables printed below the prompt (Bash),
/// 2. `candidate -- description` lines (Zsh),
/// 3. Single inline completion extending `sent_input` on the prompt row.
#[must_use]
pub fn parse_tab_completion_output(
    before: &ScreenSnapshot,
    after: &ScreenSnapshot,
    prompt_prefix: &str,
    sent_input: &str,
) -> Vec<CompletionCandidate> {
    if has_completion_pager_prompt(after) {
        return Vec::new();
    }

    let prompt_end_col = prompt_prefix.chars().count() as u16;
    let prompt_trim = prompt_prefix.trim_end();

    // Locate all rows matching the shell prompt prefix up through the cursor row.
    let mut prompt_rows = Vec::new();
    for r in 0..=after.cursor.row.min(after.rows.saturating_sub(1)) {
        let row_pref = raw_row_prefix(after, r, prompt_end_col);
        if row_pref == prompt_prefix
            || (!prompt_trim.is_empty() && after.row_text(r).starts_with(prompt_trim))
        {
            prompt_rows.push(r);
        }
    }

    let mut candidates = Vec::new();
    let mut seen = BTreeSet::new();

    // Case 1 & 2: Candidate listing printed between the sent prompt row and the redrawn prompt row.
    if prompt_rows.len() >= 2 {
        let prev_row = prompt_rows[prompt_rows.len() - 2];
        let cur_row = prompt_rows[prompt_rows.len() - 1];
        if cur_row > prev_row + 1 {
            parse_candidate_rows(after, prev_row + 1, cur_row, &mut seen, &mut candidates);
        }
    } else if let Some(&cur_row) = prompt_rows.last() {
        // Check if candidates were printed on rows strictly below the cursor (e.g. Zsh menu below prompt)
        // or scrolled above `cur_row` when `before` had the prompt earlier.
        if cur_row > before.cursor.row + 1 {
            parse_candidate_rows(
                after,
                before.cursor.row + 1,
                cur_row,
                &mut seen,
                &mut candidates,
            );
        }
        if candidates.is_empty() && cur_row + 1 < after.rows {
            let mut below_changed = false;
            for r in (cur_row + 1)..after.rows {
                if after.row_text(r) != before.row_text(r) && !after.row_text(r).is_empty() {
                    below_changed = true;
                    break;
                }
            }
            if below_changed {
                parse_candidate_rows(after, cur_row + 1, after.rows, &mut seen, &mut candidates);
            }
        }
    }

    if !candidates.is_empty() {
        return candidates;
    }

    // Case 3: Single inline completion extending `sent_input` on the active prompt row.
    let cur_row = prompt_rows.last().copied().unwrap_or(after.cursor.row);
    let edited = row_text_after_col(after, cur_row, prompt_end_col);
    let sent_trimmed = sent_input.trim_end();
    if edited.len() > sent_trimmed.len() && edited.starts_with(sent_trimmed) {
        let completed_token = if sent_input.ends_with(' ') {
            edited
                .strip_prefix(sent_input)
                .unwrap_or_default()
                .split_whitespace()
                .next()
                .unwrap_or("")
        } else {
            edited.split_whitespace().last().unwrap_or("")
        };
        if !completed_token.is_empty() {
            candidates.push(CompletionCandidate::new(completed_token));
        }
    }

    candidates
}

pub(super) fn parse_candidate_rows(
    snap: &ScreenSnapshot,
    start_row: u16,
    end_row_excl: u16,
    seen: &mut BTreeSet<String>,
    out: &mut Vec<CompletionCandidate>,
) {
    for r in start_row..end_row_excl {
        let line = snap.row_text(r);
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("display all ") || lower == "--more--" {
            continue;
        }
        // Zsh `candidate -- description` format.
        if let Some((lhs, rhs)) = trimmed.split_once(" -- ") {
            let token = lhs.trim();
            if !token.is_empty() && seen.insert(token.to_owned()) {
                let mut cand = CompletionCandidate::new(token);
                let desc = rhs.trim();
                if !desc.is_empty() {
                    cand.description = Some(desc.to_owned());
                }
                out.push(cand);
            }
        } else {
            for token in trimmed.split_whitespace() {
                if seen.insert(token.to_owned()) {
                    out.push(CompletionCandidate::new(token));
                }
            }
        }
    }
}

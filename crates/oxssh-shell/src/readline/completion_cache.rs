use super::*;

impl CompletionCache {
    /// Create an empty completion cache.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Clear all cached completion entries (e.g. on `cwd` change).
    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// Number of distinct cached prefix buckets.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if no completion prefixes are cached.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Insert or replace a completion bucket from a server update.
    pub fn insert(
        &mut self,
        prefix: String,
        level: u8,
        is_filepath: bool,
        candidates: Vec<CompletionCandidate>,
        exhausted: bool,
    ) {
        if validate_prefix(&prefix).is_err() {
            return;
        }
        let mut candidates = candidates;
        candidates.retain(|candidate| {
            !candidate.text.is_empty()
                && !candidate.text.chars().any(char::is_control)
                && !candidate
                    .description
                    .as_deref()
                    .is_some_and(|s| s.chars().any(char::is_control))
        });
        // Limit retained remote buckets across repeated updates.
        if self.entries.len() >= 256 && !self.entries.contains_key(&prefix) {
            self.entries.pop_first();
        }
        self.entries.insert(
            prefix,
            CachedCompletionEntry {
                level,
                is_filepath,
                candidates,
                exhausted,
            },
        );
    }

    /// Apply a [`AnsiExtMessage::CompletionCacheUpdate`] directly into the cache.
    pub fn apply_message(&mut self, msg: &AnsiExtMessage) -> bool {
        if let AnsiExtMessage::CompletionCacheUpdate {
            prefix,
            level,
            is_filepath,
            candidates,
            exhausted,
        } = msg
        {
            if validate_prefix(prefix).is_err() {
                return false;
            }
            self.insert(
                prefix.clone(),
                *level,
                *is_filepath,
                candidates.clone(),
                *exhausted,
            );
            true
        } else {
            false
        }
    }

    /// Returns `true` if the cache already contains a server-supplied entry covering the
    /// active token of `line_before_cursor` (even if its candidate list is empty or none match).
    #[must_use]
    pub fn has_covering_entry(&self, line_before_cursor: &str) -> bool {
        let mut best_key: Option<&str> = None;
        for key in self.entries.keys() {
            if line_before_cursor.starts_with(key.as_str())
                && best_key.is_none_or(|prev| key.len() > prev.len())
            {
                best_key = Some(key.as_str());
            }
        }
        if let Some(key) = best_key {
            let suffix = &line_before_cursor[key.len()..];
            if !suffix.contains(char::is_whitespace) {
                return true;
            }
        }
        let token = current_token(line_before_cursor);
        if !token.is_empty() {
            for key in self.entries.keys() {
                if !key.is_empty() && token.starts_with(key.as_str()) {
                    return true;
                }
            }
        }
        false
    }

    /// Look up matching completion candidates for `line_before_cursor`.
    ///
    /// Finds the longest cached prefix matching `line_before_cursor` and filters
    /// its candidates against the remaining token suffix.
    #[must_use]
    pub fn lookup(&self, line_before_cursor: &str) -> Vec<CompletionCandidate> {
        let mut best_key: Option<&str> = None;
        for key in self.entries.keys() {
            if line_before_cursor.starts_with(key.as_str())
                && best_key.is_none_or(|prev| key.len() > prev.len())
            {
                best_key = Some(key.as_str());
            }
        }

        if let Some(key) = best_key
            && let Some(entry) = self.entries.get(key)
        {
            let suffix = &line_before_cursor[key.len()..];
            // If suffix contains whitespace, we moved past the token this key covers.
            if !suffix.contains(char::is_whitespace) {
                let token = current_token(line_before_cursor);
                return entry
                    .candidates
                    .iter()
                    .filter(|c| {
                        c.text.starts_with(suffix)
                            || (!token.is_empty() && c.text.starts_with(token))
                    })
                    .cloned()
                    .collect();
            }
        }

        // Exact token lookup (e.g. filepath prefix `./src/` cached directly).
        // Never match the empty first-word command inventory `""` against non-first-word tokens.
        let token = current_token(line_before_cursor);
        if !token.is_empty() {
            let mut best_tok: Option<&str> = None;
            for key in self.entries.keys() {
                if key.is_empty() {
                    continue;
                }
                if token.starts_with(key.as_str())
                    && best_tok.is_none_or(|prev| key.len() > prev.len())
                {
                    best_tok = Some(key.as_str());
                }
            }
            if let Some(key) = best_tok
                && let Some(entry) = self.entries.get(key)
            {
                let rem = &token[key.len()..];
                return entry
                    .candidates
                    .iter()
                    .filter(|c| c.text.starts_with(token) || c.text.starts_with(rem))
                    .cloned()
                    .collect();
            }
        }

        Vec::new()
    }

    /// Compute the longest common UTF-8 prefix across all `candidates`.
    #[must_use]
    pub fn longest_common_prefix(candidates: &[CompletionCandidate]) -> String {
        let Some(first) = candidates.first() else {
            return String::new();
        };
        let mut prefix: Vec<char> = first.text.chars().collect();
        for cand in &candidates[1..] {
            let mut matched = 0usize;
            for (a, b) in prefix.iter().zip(cand.text.chars()) {
                if *a == b {
                    matched += 1;
                } else {
                    break;
                }
            }
            prefix.truncate(matched);
            if prefix.is_empty() {
                break;
            }
        }
        prefix.into_iter().collect()
    }

    /// Format completion candidates into aligned columns matching Bash/Zsh double-Tab output.
    #[must_use]
    pub fn format_candidate_columns(candidates: &[CompletionCandidate], term_cols: u16) -> String {
        if candidates.is_empty() {
            return String::new();
        }
        let width = usize::from(term_cols.max(20));
        let max_item = candidates
            .iter()
            .map(|c| c.text.chars().count())
            .max()
            .unwrap_or(1);
        let col_width = (max_item + 2).min(width);
        let num_cols = (width / col_width).max(1);

        let mut out = String::new();
        for (idx, cand) in candidates.iter().enumerate() {
            let col_idx = idx % num_cols;
            if col_idx == num_cols - 1 || idx + 1 == candidates.len() {
                out.push_str(&cand.text);
                out.push_str("\r\n");
            } else {
                out.push_str(&cand.text);
                let pad = col_width.saturating_sub(cand.text.chars().count());
                for _ in 0..pad {
                    out.push(' ');
                }
            }
        }
        out
    }
}

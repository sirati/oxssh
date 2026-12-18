use super::*;

impl LocalReadline {
    /// Borrow the local synced history ring (oldest first, newest last).
    #[must_use]
    pub fn history(&self) -> &[String] {
        &self.history
    }

    /// Borrow the local completion cache.
    #[must_use]
    pub const fn completion_cache(&self) -> &CompletionCache {
        &self.cache
    }

    /// Mutably borrow the local completion cache.
    pub fn completion_cache_mut(&mut self) -> &mut CompletionCache {
        &mut self.cache
    }

    /// Current edit buffer string.
    #[must_use]
    pub fn line(&self) -> &str {
        &self.line
    }

    /// Captured prompt end column from the latest synced snapshot, if any.
    #[must_use]
    pub const fn prompt_col(&self) -> Option<u16> {
        self.prompt_col
    }

    /// Current plain-text prompt display string.
    #[must_use]
    pub fn prompt_display(&self) -> &str {
        &self.prompt_display
    }

    /// Current cursor position as a char index (`0..=line.chars().count()`).
    #[must_use]
    pub const fn cursor(&self) -> usize {
        self.cursor
    }

    /// Current incremental search state, if active.
    #[must_use]
    pub const fn search_state(&self) -> Option<&SearchState> {
        self.search.as_ref()
    }

    /// Borrow the kill ring (most recent kill last).
    #[must_use]
    pub fn kill_ring(&self) -> &[String] {
        &self.kill_ring
    }

    pub(super) fn prepend_older_history(&mut self, older: &[String]) {
        let mut clean = Vec::with_capacity(older.len());
        for entry in older {
            if let Some(trimmed) = history_command(entry)
                && clean.last().is_none_or(|prev| prev != trimmed)
            {
                clean.push(trimmed.to_owned());
            }
        }
        if clean.is_empty() {
            return;
        }
        let added = clean.len();
        self.remote_history_loaded = self.remote_history_loaded.saturating_add(older.len());
        clean.append(&mut self.history);
        self.history = clean;
        if let Some(ref mut idx) = self.history_index {
            *idx = idx.saturating_add(added);
        }
        if let Some(ref mut s) = self.search {
            let q = s.query.clone();
            let matches = self.find_search_matches(&q);
            if let Some(ref mut s) = self.search {
                s.matches = matches;
            }
        }
    }
}

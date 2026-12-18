use super::*;

impl IntervalSet {
    pub(crate) fn insert(&mut self, start: u64, end: u64) -> u64 {
        if start >= end {
            return 0;
        }

        let merge_start = match self.ranges.range(..=start).next_back() {
            Some((&s, &e)) if e >= start => s,
            _ => start,
        };

        let mut merged_end = end;
        let mut removed_len = 0u64;
        let mut to_remove = Vec::new();

        for (&s, &e) in self.ranges.range(merge_start..=end) {
            to_remove.push(s);
            removed_len += e - s;
            if e > merged_end {
                merged_end = e;
            }
        }

        for k in to_remove {
            self.ranges.remove(&k);
        }

        self.ranges.insert(merge_start, merged_end);
        let new_span = merged_end - merge_start;
        let added = new_span - removed_len;
        self.total_bytes += added;
        added
    }

    pub(crate) fn contains_range(&self, start: u64, end: u64) -> bool {
        if start == end {
            return true;
        }
        if start > end {
            return false;
        }
        match self.ranges.range(..=start).next_back() {
            Some((&_s, &e)) => e >= end,
            None => false,
        }
    }

    pub(crate) fn covers_full(&self, len: u64) -> bool {
        len == 0 || self.contains_range(0, len)
    }

    pub(crate) fn contiguous_prefix(&self) -> u64 {
        self.ranges.get(&0).copied().unwrap_or(0)
    }

    pub(crate) fn contiguous_from(&self, offset: u64) -> u64 {
        match self.ranges.range(..=offset).next_back() {
            Some((&_s, &e)) if e > offset => e,
            _ => offset,
        }
    }

    pub(crate) fn max_end(&self) -> u64 {
        self.ranges
            .iter()
            .next_back()
            .map(|(&_s, &e)| e)
            .unwrap_or(0)
    }

    #[cfg(test)]
    pub(crate) fn total_bytes(&self) -> u64 {
        self.total_bytes
    }

    /// Compute how many bytes in `[start, end)` are not yet covered, without mutating.
    pub(crate) fn uncovered_bytes(&self, start: u64, end: u64) -> u64 {
        if start >= end {
            return 0;
        }
        let mut covered = 0u64;
        let first_start = match self.ranges.range(..=start).next_back() {
            Some((&s, &e)) if e > start => s,
            _ => start,
        };
        for (&s, &e) in self.ranges.range(first_start..end) {
            let ov_start = s.max(start);
            let ov_end = e.min(end);
            if ov_end > ov_start {
                covered += ov_end - ov_start;
            }
        }
        (end - start) - covered
    }
}

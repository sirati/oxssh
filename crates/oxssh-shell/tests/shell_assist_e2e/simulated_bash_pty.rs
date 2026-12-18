use super::*;

impl SimulatedBashPty {
    pub(super) fn new(history: Vec<String>, completions: BTreeMap<String, Vec<String>>) -> Self {
        let mut mirror = TerminalMirror::new(win_size(100, 30));
        let prompt = "alice@box:~$ ".to_owned();
        mirror.feed(prompt.as_bytes());
        Self {
            prompt,
            history,
            hist_cursor: None,
            completions,
            mirror,
        }
    }

    pub(super) fn feed_input(&mut self, bytes: &[u8]) {
        if bytes == b"\x1b[A" {
            if !self.history.is_empty() {
                let next = match self.hist_cursor {
                    None => self.history.len() - 1,
                    Some(0) => 0,
                    Some(i) => i - 1,
                };
                self.hist_cursor = Some(next);
                let line = &self.history[next];
                self.mirror
                    .feed(format!("\r\x1b[2K{}{}", self.prompt, line).as_bytes());
            }
            return;
        }
        if bytes == b"\x15"
            || bytes == b"\x1b>\x15"
            || bytes == b"\x07\x15"
            || bytes == b"n\x07\x15"
        {
            self.hist_cursor = None;
            self.mirror
                .feed(format!("\r\x1b[2K{}", self.prompt).as_bytes());
            return;
        }
        if let Some(prefix_bytes) = bytes.strip_suffix(b"\t\t") {
            let prefix = String::from_utf8_lossy(prefix_bytes).into_owned();
            // Echo typed prefix on current prompt row.
            self.mirror
                .feed(format!("\r\x1b[2K{}{}", self.prompt, prefix).as_bytes());
            if let Some(items) = self.completions.get(&prefix) {
                self.mirror.feed(b"\r\n");
                for chunk in items.chunks(4) {
                    let row = chunk.join("  ");
                    self.mirror.feed(format!("{row}\r\n").as_bytes());
                }
                self.mirror
                    .feed(format!("{}{}", self.prompt, prefix).as_bytes());
            }
        }
    }
}

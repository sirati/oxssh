use super::*;

impl TempSocketDir {
    pub(super) fn new(label: &str) -> Self {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("oxm-{pid}-{seq}-{label}"));
        Self { dir }
    }

    pub(super) fn socket_path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }
}

impl Drop for TempSocketDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

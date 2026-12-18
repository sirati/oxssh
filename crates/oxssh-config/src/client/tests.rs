use super::*;
use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering};

struct MockResolver {
    known: HashSet<String>,
}

pub(super) fn make_temp_dir(label: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "oxssh-config-client-test-{}-{}-{n}",
        std::process::id(),
        label
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

mod client_config_options_table_has_tests;
mod full_keywords_tokens_forwards_and_tests;
mod match_tests;
mod mock_resolver;

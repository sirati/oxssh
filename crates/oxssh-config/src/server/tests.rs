use super::*;
use std::sync::atomic::{AtomicU64, Ordering};

fn make_temp_dir(label: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "oxssh-config-server-test-{}-{}-{n}",
        std::process::id(),
        label
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

mod permit_bracketed_ipv6_tests;
mod refuse_connection;
mod toml_roundtrip_ipv6_cidr_and_tests;
mod toml_server_config_match_resolution_tests;

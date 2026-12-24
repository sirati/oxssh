//! Key hint persistence and local identity lookup helpers for the 0-RTT challenge vault.
use super::*;

const VAULT_KEY_HINTS_FILENAME: &str = "zero_rtt_vault_keys.json";

/// Deterministic per-account bucket key inside `ClientChallengeVault` and `zero_rtt_vault_keys.json`.
/// Prevents multi-user `ZeroRtt=yes` logins to the same host (`alice@host` vs `root@host`) from
/// popping each other's challenges or clobbering key hints while keeping the actual
/// `server_host_key_fp` untouched inside the signed cryptographic transcript.
pub(crate) fn vault_account_bucket_key(host_fp: &str, username: &str) -> String {
    format!("{host_fp}\0{username}")
}

pub(super) fn find_matching_unencrypted_identity_key(
    identity_files: &[PathBuf],
    preferred_fp: Option<&str>,
) -> Option<oxssh_ssh2::russh::keys::ssh_key::PrivateKey> {
    for path in identity_files {
        if path.is_file()
            && let Ok(key) = load_private_key(path, None)
        {
            match preferred_fp {
                Some(want) if ssh_fingerprint_sha256(key.public_key()) == want => {
                    return Some(key);
                }
                Some(_) => continue,
                None => return Some(key),
            }
        }
    }
    None
}

pub(super) fn load_vault_key_hint(config_dir: &Path, bucket_key: &str) -> Option<String> {
    let bytes = crate::private_state::read(&config_dir.join(VAULT_KEY_HINTS_FILENAME)).ok()?;
    let map: HashMap<String, String> = serde_json::from_slice(&bytes).ok()?;
    map.get(bucket_key).cloned()
}

pub(super) fn save_vault_key_hint(config_dir: &Path, bucket_key: &str, key_fp: &str) {
    let path = config_dir.join(VAULT_KEY_HINTS_FILENAME);
    let mut map: HashMap<String, String> = crate::private_state::read(&path)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default();
    if map.get(bucket_key).map(String::as_str) == Some(key_fp) {
        return;
    }
    map.insert(bucket_key.to_owned(), key_fp.to_owned());
    if oxssh_platform::privsep::create_private_dir(config_dir).is_ok()
        && let Ok(bytes) = serde_json::to_vec(&map)
    {
        let _ = crate::private_state::write(&path, &Zeroizing::new(bytes));
    }
}

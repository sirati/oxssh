//! Public identity selection shared by agent-backed connection paths.
use super::*;
use std::path::PathBuf;

/// Read an explicit public identity, companion public key, or the public
/// component of a private identity. Never ask for a password during selection.
pub fn identity_public_key(path: &Path) -> Option<PublicKey> {
    let mut name = path.as_os_str().to_os_string();
    name.push(".pub");
    load_public_key(name).or_else(|_| load_public_key(path))
        .or_else(|_| identity_public_component(path)).ok()
}

/// Ordered public identities. An empty set with IdentitiesOnly=yes means
/// no agent identity may be used, including for a 0-RTT signature.
pub fn configured_public_keys(paths: &[PathBuf]) -> Vec<PublicKey> {
    paths.iter().filter_map(|path|identity_public_key(path)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn encrypted_identity_needs_no_passphrase_to_select_agent_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("id");
        let key = HostKeyPair::generate_ed25519("only").unwrap();
        let encrypted = key.private_key().encrypt(&mut UnwrapErr(SysRng), "fixture").unwrap();
        encrypted.write_openssh_file(&path, LineEnding::LF).unwrap();
        assert_eq!(identity_public_key(&path).unwrap().key_data(), key.public_key().key_data());
        assert!(configured_public_keys(&[]).is_empty());
    }
}

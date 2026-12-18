use super::*;

#[cfg(unix)]
#[test]
fn private_keys_require_owner_only_access_and_generated_secrets_reject_links() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let dir = unique_temp_dir("private-modes");
    let path = dir.join("secret");
    assert!(create_secret_atomic(&path, b"private").unwrap());
    let alias = dir.join("alias");
    symlink(&path, &alias).unwrap();
    assert!(read_key_material(&alias, 32, true, true).is_err());
    assert!(read_key_material(&alias, 32, true, false).is_ok());
    assert!(read_key_material(&path, 4, true, true).is_err());
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(key_text(&path, true).is_err());
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn load_encrypted_private_key_with_passphrase() {
    let dir = unique_temp_dir("enc-key");
    let path = dir.join("id_ed25519");

    let mut rng = UnwrapErr(SysRng);
    let key = PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap();
    let enc = key.encrypt(&mut SysRng, "correct-horse-battery").unwrap();
    write_private_key_atomic(&path, &enc).unwrap();

    // Missing passphrase rejected.
    assert!(load_private_key(&path, None).is_err());
    // Wrong passphrase rejected.
    assert!(load_private_key(&path, Some("wrong")).is_err());
    // Correct passphrase succeeds.
    let loaded = load_private_key(&path, Some("correct-horse-battery")).unwrap();
    assert_eq!(loaded.public_key(), key.public_key());

    let _ = fs::remove_dir_all(&dir);
}

use super::*;
use std::process::Command;

fn generate(path: &Path, algorithm: &str, bits: &str, format: &str, password: &str) {
    let output = Command::new("ssh-keygen")
        .args([
            "-q", "-t", algorithm, "-b", bits, "-m", format, "-N", password, "-f",
        ])
        .arg(path)
        .output()
        .expect("ssh-keygen needed for OpenSSH fixture generation");
    assert!(
        output.status.success(),
        "ssh-keygen {algorithm}/{format}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[tokio::test]
async fn openssh_fixture_identity_survives_private_key_container_changes() {
    // All credentials and passwords are synthetic and local to this test.
    let dir = tempfile::tempdir().unwrap();
    for (algorithm, bits) in [
        ("rsa", "2048"),
        ("ecdsa", "256"),
        ("ecdsa", "384"),
        ("ecdsa", "521"),
    ] {
        let path = dir.path().join(format!("{algorithm}{bits}"));
        generate(&path, algorithm, bits, "RFC4716", "");
        let expected = load_public_key(path.with_extension("pub")).unwrap();
        let initial = HostKeyPair::load(&path, None).unwrap();
        for (format, pass) in [
            ("PEM", ""),
            ("PEM", "test-only"),
            ("PKCS8", ""),
            ("PKCS8", "test-only"),
        ] {
            // Convert an existing temporary identity in place; the host key
            // fingerprint and 0-RTT binding must stay stable after conversion.
            let old = if format == "PKCS8" && pass.is_empty() {
                "test-only"
            } else {
                ""
            };
            let output = Command::new("ssh-keygen")
                .args(["-q", "-p", "-m", format, "-P", old, "-N", pass, "-f"])
                .arg(&path)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "conversion failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            let pem = key_text(&path, true).unwrap();
            assert!(!pem.contains("BEGIN OPENSSH PRIVATE KEY"));
            assert_eq!(pem.contains("ENCRYPTED"), !pass.is_empty());
            if !pass.is_empty() {
                assert!(load_private_key(&path, None).is_err());
                assert!(load_private_key(&path, Some("incorrect")).is_err());
            } else {
                assert_eq!(
                    identity_public_component(&path).unwrap().key_data(),
                    expected.key_data()
                );
            }
            let key = load_private_key_with_prompt(&path, || async {
                assert!(!pass.is_empty(), "unnecessary passphrase prompt");
                Ok(Zeroizing::new(pass.to_owned()))
            })
            .await
            .unwrap();
            assert_eq!(key.public_key().key_data(), expected.key_data());
            let host = HostKeyPair::load(&path, Some(pass)).unwrap();
            assert_eq!(host.x25519_public_bytes(), initial.x25519_public_bytes());
            let signature = sign_tls_binding(&key, &[4; 32], "SHA256:test", "alice").unwrap();
            verify_tls_binding(&expected, &[4; 32], "SHA256:test", "alice", &signature).unwrap();
        }
    }
}

#[test]
fn ed25519_pkcs8_import() {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    let key = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
    // RFC 8410 PrivateKeyInfo with no public-key field, as written by OpenSSL.
    let mut bytes = hex::decode("302e020100300506032b657004220420").unwrap();
    bytes.extend_from_slice(&key.to_bytes());
    let pem = Zeroizing::new(format!(
        "-----BEGIN PRIVATE KEY-----\r\n{}\r\n-----END PRIVATE KEY-----\r\n",
        STANDARD.encode(&bytes)
    ));
    let imported = Identity::parse(pem).unwrap().unlock(None).unwrap();
    assert_eq!(
        imported.public_key().key_data().ed25519().unwrap().0,
        key.verifying_key().to_bytes()
    );
}

#[test]
fn reject_bad_armor_headers_duplicates_and_trailing_data() {
    for text in [
        "-----BEGIN RSA PRIVATE KEY-----\nAQID\n-----END EC PRIVATE KEY-----",
        "-----BEGIN EC PRIVATE KEY-----\nAQID\n-----END EC PRIVATE KEY-----\nsecret",
        "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,1234567\n\nAQID\n-----END RSA PRIVATE KEY-----",
        "-----BEGIN PRIVATE KEY-----\nAQID\n-----END PRIVATE KEY-----\n-----BEGIN PRIVATE KEY-----\nAQID\n-----END PRIVATE KEY-----",
    ] {
        assert!(Identity::parse(Zeroizing::new(text.to_owned())).is_err());
    }
}

#[cfg(unix)]
#[tokio::test]
async fn invalid_permissions_fail_before_passphrase_callback() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("id");
    generate(&path, "ecdsa", "256", "PEM", "test-only");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    let result =
        load_private_key_with_prompt(&path, || async { panic!("prompted for unsafe file") }).await;
    assert!(matches!(result, Err(OxError::PermissionDenied(_))));
}

#[test]
fn explicit_sec1_matches_only_exact_parameters() {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    // Public prime256v1 parameters from OpenSSL's default explicit encoding.
    let parameters = STANDARD
        .decode(concat!(
            "MIH3AgEBMCwGByqGSM49AQECIQD/////AAAAAQAAAAAAAAAAAAAAAP////////////",
            "///zBbBCD/////AAAAAQAAAAAAAAAAAAAAAP///////////////AQgWsY12Ko6k+ez",
            "671VdpiGvGUdBrDMU7D2O848PifSYEsDFQDEnTYIhucEk2pmeOETnSa3gZ9+kARBBG",
            "sX0fLhLEJH+Lzm5WOkQPJ3A32BLeszoPShOUXYmMKWT+NC4v4af5uO5+tKfA+eFivO",
            "M1drMV7Oy7ZAaDe/UfUCIQD/////AAAAAP//////////vOb6racXnoTzucrC/GMlUQ",
            "IBAQ==",
        ))
        .unwrap();
    // ECPrivateKey with no public point. The validated scalar determines it.
    let mut der = vec![0x30, 0x82, 0x01, 0x22, 0x02, 0x01, 0x01, 0x04, 0x20];
    der.extend_from_slice(&[7; 32]);
    der.extend_from_slice(&[0xa0, 0x81, 0xfa]);
    der.extend_from_slice(&parameters);
    let load = |der: &[u8]| {
        let pem = Zeroizing::new(format!(
            "-----BEGIN EC PRIVATE KEY-----\n{}\n-----END EC PRIVATE KEY-----",
            STANDARD.encode(der)
        ));
        Identity::parse(pem)?.unlock(None)
    };
    let imported = load(&der).unwrap();
    assert_eq!(imported.algorithm().as_str(), "ecdsa-sha2-nistp256");
    // Changing even just the cofactor must invalidate this representation.
    *der.last_mut().unwrap() ^= 1;
    assert!(load(&der).is_err());
}

#[test]
fn encrypted_openssh_file_ciphers_preserve_identity() {
    // These are key storage ciphers only. No transport is configured here.
    let dir = tempfile::tempdir().unwrap();
    for cipher in [
        "3des-cbc",
        "aes128-cbc",
        "aes192-cbc",
        "aes256-cbc",
        "aes128-ctr",
        "aes192-ctr",
        "aes256-ctr",
        "aes128-gcm@openssh.com",
        "aes256-gcm@openssh.com",
        "chacha20-poly1305@openssh.com",
    ] {
        let path = dir.path().join(cipher.replace('.', "_"));
        let generated = Command::new("ssh-keygen")
            .args([
                "-q",
                "-t",
                "ed25519",
                "-Z",
                cipher,
                "-a",
                "1",
                "-N",
                "test-only",
                "-f",
            ])
            .arg(&path)
            .output()
            .unwrap();
        if !generated.status.success()
            && String::from_utf8_lossy(&generated.stderr).contains("unknown cipher")
        {
            // Some system distributions have removed older storage formats.
            continue;
        }
        assert!(
            generated.status.success(),
            "ssh-keygen -Z {cipher}: {}",
            String::from_utf8_lossy(&generated.stderr)
        );
        let expected = load_public_key(path.with_extension("pub")).unwrap();
        let imported = load_private_key(&path, Some("test-only")).unwrap();
        assert_eq!(
            imported.public_key().key_data(),
            expected.key_data(),
            "{cipher}"
        );
        assert_eq!(
            identity_public_component(&path).unwrap().key_data(),
            expected.key_data(),
            "{cipher}"
        );
    }
}

#[test]
fn weak_rsa_is_rejected_after_import() {
    let dir = tempfile::tempdir().unwrap();
    for format in ["PEM", "PKCS8"] {
        let path = dir.path().join(format);
        generate(&path, "rsa", "1024", format, "");
        assert!(load_private_key(&path, None).is_err());
    }
}

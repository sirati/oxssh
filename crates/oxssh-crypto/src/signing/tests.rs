use super::*;
use crate::{HostKeyPair, load_private_key, load_public_key};
use ssh_key::certificate::CertType;
use std::io::{Cursor, Write};
use std::path::Path;
use std::process::{Command, Stdio};

fn issue(kind: CertType) -> CertificateRequest<'static> {
    CertificateRequest {
        kind,
        serial: 42,
        key_id: "interop",
        valid_after: 1_600_000_000,
        valid_before: 2_000_000_000,
        principals: &["alice", "other"],
        critical_options: &[],
        extensions: &[],
    }
}

#[test]
fn rejects_empty_or_reserved_namespaces_and_mismatched_signers() {
    let a = HostKeyPair::generate_ed25519("a").unwrap();
    let b = HostKeyPair::generate_ed25519("b").unwrap();
    for ns in [
        "",
        "x\ny",
        "a\0b",
        crate::AUTH_BINDING_DOMAIN,
        crate::ZERO_RTT_FRESH_DOMAIN,
        crate::TLS_CERT_BINDING_DOMAIN,
        crate::ZERO_RTT_PROOF_DOMAIN,
    ] {
        assert!(sign_sshsig(a.private_key(), ns, HashAlg::Sha512, &b"x"[..]).is_err());
    }
    assert!(
        sign_sshsig(
            a.private_key(),
            &"x".repeat(1025),
            HashAlg::Sha512,
            std::io::empty()
        )
        .is_err()
    );
    let sig = sign_sshsig(a.private_key(), "git", HashAlg::Sha512, std::io::empty()).unwrap();
    verify_sshsig(a.public_key(), "git", std::io::empty(), &sig).unwrap();
    assert!(verify_sshsig(b.public_key(), "git", std::io::empty(), &sig).is_err());
    assert!(verify_sshsig(a.public_key(), "git", std::io::empty(), "invalid").is_err());
    assert!(verify_sshsig(a.public_key(), "git", std::io::empty(), &(sig + "junk")).is_err());
}

#[test]
fn issuance_rejects_bad_scope_and_uses_fresh_nonces() {
    let ca = HostKeyPair::generate_ed25519("ca").unwrap();
    let user = HostKeyPair::generate_ed25519("user").unwrap();
    let mut req = issue(CertType::User);
    let sign = |request: &CertificateRequest<'_>| {
        sign_certificate(ca.private_key(), user.public_key(), request)
    };
    let first = sign(&req).unwrap();
    assert_ne!(first.nonce(), sign(&req).unwrap().nonce());
    assert!(first.extensions().is_empty());
    assert!(first.critical_options().is_empty());
    req.critical_options = &[("force-command", "one"), ("force-command", "two")];
    assert!(sign(&req).is_err());
    req.critical_options = &[];
    req.principals = &[];
    assert!(sign(&req).is_err());
    req.principals = &[""];
    assert!(sign(&req).is_err());
    req.principals = &["alice"];
    req.valid_before = req.valid_after;
    assert!(sign(&req).is_err());
    let cert = crate::parse_openssh_pubkey(&first.to_openssh().unwrap()).unwrap();
    assert!(sign_certificate(ca.private_key(), &cert, &issue(CertType::User)).is_err());
}

fn run(dir: &Path, args: &[&str], data: &[u8], success: bool) -> Vec<u8> {
    let mut child = Command::new("ssh-keygen")
        .current_dir(dir)
        .env_remove("SSH_AUTH_SOCK")
        .env_remove("SSH_ASKPASS")
        .env("SSH_ASKPASS_REQUIRE", "never")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    // ssh-keygen can exit before reading the message on a negative test.
    let result = stdin.write_all(data);
    drop(stdin);
    let out = child.wait_with_output().unwrap();
    assert_eq!(
        out.status.success(),
        success,
        "{args:?} {}",
        String::from_utf8_lossy(&out.stderr)
    );
    if success {
        result.unwrap();
    }
    out.stdout
}

fn check_sshsig(dir: &Path, key: &PrivateKey, public: &PublicKey) {
    let data = b"\0binary\xffdata\n".repeat(8192);
    std::fs::write(
        dir.join("allowed"),
        format!("alice {}\n", public.to_openssh().unwrap()),
    )
    .unwrap();
    std::fs::write(dir.join("message"), &data).unwrap();
    for hash in [HashAlg::Sha256, HashAlg::Sha512] {
        let sig = sign_sshsig(
            key,
            "file",
            hash,
            std::fs::File::open(dir.join("message")).unwrap(),
        )
        .unwrap();
        std::fs::write(dir.join("message.sig"), sig).unwrap();
        let verify = [
            "-Y",
            "verify",
            "-f",
            "allowed",
            "-I",
            "alice",
            "-n",
            "file",
            "-s",
            "message.sig",
        ];
        run(dir, &verify, &data, true);
        run(dir, &verify, b"altered", false);

        let opt = format!("hashalg={}", hash.as_str());
        let signed = run(
            dir,
            &["-Y", "sign", "-q", "-f", "key", "-n", "file", "-O", &opt],
            &data,
            true,
        );
        let sig = std::str::from_utf8(&signed).unwrap();
        verify_sshsig(public, "file", Cursor::new(&data), sig).unwrap();
        assert!(verify_sshsig(public, "git", Cursor::new(&data), sig).is_err());
        assert!(verify_sshsig(public, "file", std::io::empty(), sig).is_err());
    }
}

fn check_certs(dir: &Path, key: &PrivateKey, public: &PublicKey, ed: &PrivateKey) {
    for kind in [CertType::User, CertType::Host] {
        let mut req = issue(kind);
        if kind == CertType::User {
            req.critical_options = &[("force-command", "true")];
            req.extensions = &[("permit-pty", "")];
        }
        // Exercise both the signature algorithm and the subject's wire format.
        for (ca, subject) in [(key, ed.public_key()), (ed, public)] {
            let cert = sign_certificate(ca, subject, &req).unwrap();
            let text = cert.to_openssh().unwrap();
            std::fs::write(dir.join("cert.pub"), text.as_bytes()).unwrap();
            let display =
                String::from_utf8(run(dir, &["-L", "-f", "cert.pub"], &[], true)).unwrap();
            assert!(
                display.contains(if kind.is_host() {
                    "host certificate"
                } else {
                    "user certificate"
                }),
                "{display}"
            );
            assert!(
                display.contains("interop")
                    && display.contains("alice")
                    && display.contains("other")
            );
            if kind.is_user() {
                assert!(display.contains("force-command true") && display.contains("permit-pty"));
            }

            let mut damaged = cert.to_bytes().unwrap();
            *damaged.last_mut().unwrap() ^= 1;
            use base64::Engine;
            let blob = base64::engine::general_purpose::STANDARD.encode(damaged);
            std::fs::write(
                dir.join("cert.pub"),
                format!("{} {blob}\n", text.split_whitespace().next().unwrap()),
            )
            .unwrap();
            run(dir, &["-L", "-f", "cert.pub"], &[], false);
        }
        let mut args = vec![
            "-s", "key", "-q", "-I", "external", "-z", "45", "-n", "alice", "-V", "-1m:+1h",
        ];
        if kind.is_host() {
            args.push("-h");
        }
        args.push("subject.pub");
        run(dir, &args, &[], true);
        let text = std::fs::read_to_string(dir.join("subject-cert.pub")).unwrap();
        let cert = crate::parse_openssh_certificate(&text).unwrap();
        assert_eq!(cert.cert_type(), kind);
        assert_eq!(cert.public_key(), ed.public_key().key_data());
        let validate = |ca: &PublicKey| {
            crate::keys::verify_certificate_signature_and_validity(
                &cert,
                cert.valid_after(),
                &[ca.fingerprint(HashAlg::Sha256)],
            )
        };
        validate(public).unwrap();
        assert!(validate(ed.public_key()).is_err());
    }
}

#[test]
fn openssh_software_key_signature_and_certificate_interoperability() {
    let ed = HostKeyPair::generate_ed25519("subject").unwrap();
    for (name, bits) in [
        ("ed25519", ""),
        ("rsa", "2048"),
        ("ecdsa", "256"),
        ("ecdsa", "384"),
        ("ecdsa", "521"),
        ("mldsa44-ed25519", ""),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        eprintln!("checking ssh-keygen {name} {bits}");
        let mut args = vec!["-q", "-t", name, "-N", "", "-f", "key"];
        if !bits.is_empty() {
            args.extend(["-b", bits]);
        }
        if name.starts_with("mldsa")
            && !Command::new("ssh-keygen")
                .current_dir(dir)
                .args(&args)
                .output()
                .unwrap()
                .status
                .success()
        {
            eprintln!("installed ssh-keygen does not generate {name}");
            continue;
        } else if !name.starts_with("mldsa") {
            run(dir, &args, &[], true);
        }
        let key = load_private_key(dir.join("key"), None).unwrap();
        let public = load_public_key(dir.join("key.pub")).unwrap();
        std::fs::write(dir.join("subject.pub"), ed.openssh_public_key().unwrap()).unwrap();
        check_sshsig(dir, &key, &public);
        check_certs(dir, &key, &public, ed.private_key());
    }
}

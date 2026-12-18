//! OpenSSH PROTOCOL.u2f stores a flags byte and a big-endian counter
//! after the signature. RustCrypto verifies both as part of the proof.
use super::*;

impl AuthorizedPermissions {
    /// Check only after signature verification. Caller must bind these bytes
    /// to this specific request, never to the connection or an unsigned offer.
    pub fn accepts_security_key_flags(&self, flags: Option<u8>) -> bool {
        const UP: u8 = 0x01;
        const UV: u8 = 0x04;
        flags.is_some_and(|bits| {
            (self.no_touch_required || bits & UP != 0) && (!self.verify_required || bits & UV != 0)
        })
    }

    /// Enforce the authenticated flag requirements on a verified SSHSIG.
    pub fn accepts_verified_sshsig(&self, key: &PublicKey, encoded: &[u8]) -> bool {
        use ssh_key::{
            SshSig,
            encoding::{Decode, Decoder},
        };
        if !matches!(
            key.algorithm(),
            ssh_key::Algorithm::SkEd25519 | ssh_key::Algorithm::SkEcdsaSha2NistP256
        ) {
            return true;
        }
        let Ok(mut decoder) = Decoder::new(encoded) else {
            return false;
        };
        let Ok(sig) = SshSig::decode(&mut decoder) else {
            return false;
        };
        let Ok(sig) = decoder.finish(sig) else {
            return false;
        };
        sig.algorithm() == key.algorithm()
            && self.accepts_security_key_flags(Self::authenticator_flags(sig.signature_bytes()))
    }

    /// Extract flags from a verified SK signature (the counter occupies four bytes).
    pub fn authenticator_flags(signature: &[u8]) -> Option<u8> {
        signature.last_chunk::<5>().map(|trailer| trailer[0])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::elliptic_curve::sec1::ToSec1Point;
    use ssh_key::{HashAlg, Signature, SshSig, public};

    const UP: u8 = 0x01;
    const UV: u8 = 0x04;

    fn perms(no_touch_required: bool, verify_required: bool) -> AuthorizedPermissions {
        AuthorizedPermissions {
            force_command: None,
            allow_pty: true,
            allow_port_forwarding: true,
            allow_agent_forwarding: true,
            allow_x11_forwarding: true,
            allow_user_rc: true,
            permit_open: None,
            permit_listen: None,
            environment: Vec::new(),
            no_touch_required,
            verify_required,
            cert_key_id: None,
            cert_serial: None,
        }
    }

    fn sk_sshsig_bytes(key: &PublicKey, flags: u8) -> Vec<u8> {
        let mut raw = match key.algorithm() {
            Algorithm::SkEd25519 => vec![0x33; 64],
            Algorithm::SkEcdsaSha2NistP256 => {
                let mut mpints = Vec::with_capacity(72);
                for byte in [0x11u8, 0x22u8] {
                    mpints.extend_from_slice(&32u32.to_be_bytes());
                    mpints.extend_from_slice(&[byte; 32]);
                }
                mpints
            }
            _ => unreachable!(),
        };
        raw.push(flags);
        raw.extend_from_slice(&42u32.to_be_bytes());
        let sig = Signature::new(key.algorithm(), raw).unwrap();
        let sshsig = SshSig::new(key.key_data().clone(), "file", HashAlg::Sha512, sig).unwrap();
        sshsig.encode_vec().unwrap()
    }

    #[test]
    fn authenticator_flags_reads_trailer_byte_or_none() {
        assert_eq!(AuthorizedPermissions::authenticator_flags(&[]), None);
        assert_eq!(
            AuthorizedPermissions::authenticator_flags(&[1, 2, 3, 4]),
            None
        );
        assert_eq!(
            AuthorizedPermissions::authenticator_flags(&[0xAA, UP | UV, 0, 0, 0, 9]),
            Some(UP | UV)
        );
    }

    #[test]
    fn accepts_security_key_flags_enforces_touch_and_verify_matrix() {
        let default_p = perms(false, false);
        assert!(!default_p.accepts_security_key_flags(None));
        assert!(!default_p.accepts_security_key_flags(Some(0)));
        assert!(default_p.accepts_security_key_flags(Some(UP)));
        assert!(default_p.accepts_security_key_flags(Some(UP | UV)));

        let no_touch = perms(true, false);
        assert!(no_touch.accepts_security_key_flags(Some(0)));
        assert!(!no_touch.accepts_security_key_flags(None));

        let verify = perms(false, true);
        assert!(!verify.accepts_security_key_flags(Some(UP)));
        assert!(!verify.accepts_security_key_flags(Some(UV)));
        assert!(verify.accepts_security_key_flags(Some(UP | UV)));

        let no_touch_verify = perms(true, true);
        assert!(!no_touch_verify.accepts_security_key_flags(Some(0)));
        assert!(no_touch_verify.accepts_security_key_flags(Some(UV)));
    }

    #[test]
    fn accepts_verified_sshsig_checks_both_sk_algorithms_and_rejects_corruption() {
        let sk_ed = PublicKey::new(
            KeyData::SkEd25519(public::SkEd25519::new(
                public::Ed25519PublicKey([7; 32]),
                "ssh:test",
            )),
            "ed",
        );
        let p256_secret = p256::SecretKey::from_slice(&[8; 32]).unwrap();
        let sk_p256 = PublicKey::new(
            KeyData::SkEcdsaSha2NistP256(public::SkEcdsaSha2NistP256::new(
                p256_secret.public_key().to_sec1_point(false),
                "ssh:test",
            )),
            "p256",
        );

        let software = crate::HostKeyPair::generate_ed25519("sw").unwrap();
        assert!(perms(false, true).accepts_verified_sshsig(software.public_key(), b"ignored"));

        for key in [&sk_ed, &sk_p256] {
            let up_only = sk_sshsig_bytes(key, UP);
            let up_uv = sk_sshsig_bytes(key, UP | UV);
            let zero = sk_sshsig_bytes(key, 0);

            assert!(perms(false, false).accepts_verified_sshsig(key, &up_only));
            assert!(!perms(false, false).accepts_verified_sshsig(key, &zero));
            assert!(perms(true, false).accepts_verified_sshsig(key, &zero));
            assert!(!perms(false, true).accepts_verified_sshsig(key, &up_only));
            assert!(perms(false, true).accepts_verified_sshsig(key, &up_uv));

            let mut trailing = up_uv.clone();
            trailing.push(0);
            assert!(!perms(false, false).accepts_verified_sshsig(key, &trailing));
            assert!(!perms(false, false).accepts_verified_sshsig(key, b"not-an-sshsig"));
        }

        // Cross-algorithm mismatch between key and SSHSIG must be rejected.
        assert!(
            !perms(false, false).accepts_verified_sshsig(&sk_ed, &sk_sshsig_bytes(&sk_p256, UP))
        );
    }
}

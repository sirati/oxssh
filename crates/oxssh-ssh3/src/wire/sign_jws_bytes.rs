use super::*;

/// Compute `dividend mod (divisor - 1)` for positive unsigned big-endian byte slices.
///
/// Used to derive RSA CRT exponents `dP = d mod (p - 1)` and `dQ = d mod (q - 1)` from
/// OpenSSH RSA private keys (which store `n, e, d, p, q, iqmp`).
pub(super) fn bigint_mod_minus_one(dividend: &[u8], divisor: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let d = strip_leading_zeros(dividend);
    let p = strip_leading_zeros(divisor);
    if p.is_empty() || (p.len() == 1 && p[0] <= 1) {
        return Err(OxError::Crypto("invalid RSA prime factor".into()));
    }

    // Compute m = p - 1.
    let mut m = Zeroizing::new(p.to_vec());
    let mut borrow = 1u16;
    for byte in m.iter_mut().rev() {
        let val = u16::from(*byte);
        if val >= borrow {
            *byte = (val - borrow) as u8;
            break;
        } else {
            *byte = (val + 256 - borrow) as u8;
            borrow = 1;
        }
    }
    let m_trimmed = strip_leading_zeros(&m);
    let m_len = m_trimmed.len();

    let mut rem = Zeroizing::new(vec![0u8; m_len]);
    for &byte in d {
        for bit_idx in (0..8).rev() {
            let bit = (byte >> bit_idx) & 1;
            let mut carry = bit;
            for r in rem.iter_mut().rev() {
                let next_carry = (*r >> 7) & 1;
                *r = (*r << 1) | carry;
                carry = next_carry;
            }

            let ge = carry != 0 || rem.as_slice() >= m_trimmed;
            if ge {
                let mut sub_borrow = 0i16;
                for (r, &mb) in rem.iter_mut().rev().zip(m_trimmed.iter().rev()) {
                    let diff = i16::from(*r) - i16::from(mb) - sub_borrow;
                    if diff < 0 {
                        *r = (diff + 256) as u8;
                        sub_borrow = 1;
                    } else {
                        *r = diff as u8;
                        sub_borrow = 0;
                    }
                }
            }
        }
    }

    let trimmed = strip_leading_zeros(&rem).to_vec();
    Ok(Zeroizing::new(trimmed))
}

pub(super) fn sign_jws_bytes(
    private_key: &PrivateKey,
    alg: Ssh3JwtAlgorithm,
    signing_input: &[u8],
) -> Result<Vec<u8>> {
    match (private_key.key_data(), alg) {
        (KeypairData::Ed25519(kp), Ssh3JwtAlgorithm::EdDsa) => {
            let aws_kp = AwsEd25519KeyPair::from_seed_unchecked(kp.private.as_ref())
                .map_err(|e| OxError::Crypto(format!("invalid Ed25519 key for JWT: {e}")))?;
            Ok(aws_kp.sign(signing_input).as_ref().to_vec())
        }
        (KeypairData::Ecdsa(ecdsa_kp), _) => {
            let (aws_alg, priv_bytes, pub_bytes) = match (ecdsa_kp, alg) {
                (EcdsaKeypair::NistP256 { public, private }, Ssh3JwtAlgorithm::Es256) => (
                    &ECDSA_P256_SHA256_FIXED_SIGNING,
                    private.as_slice(),
                    public.as_bytes(),
                ),
                (EcdsaKeypair::NistP384 { public, private }, Ssh3JwtAlgorithm::Es384) => (
                    &ECDSA_P384_SHA384_FIXED_SIGNING,
                    private.as_slice(),
                    public.as_bytes(),
                ),
                (EcdsaKeypair::NistP521 { public, private }, Ssh3JwtAlgorithm::Es512) => (
                    &ECDSA_P521_SHA512_FIXED_SIGNING,
                    private.as_slice(),
                    public.as_bytes(),
                ),
                _ => {
                    return Err(OxError::Crypto(
                        "ECDSA curve does not match requested JWS algorithm".into(),
                    ));
                }
            };
            let aws_kp =
                AwsEcdsaKeyPair::from_private_key_and_public_key(aws_alg, priv_bytes, pub_bytes)
                    .map_err(|e| OxError::Crypto(format!("invalid ECDSA key for JWT: {e}")))?;
            let rng = SystemRandom::new();
            let sig = aws_kp
                .sign(&rng, signing_input)
                .map_err(|_| OxError::Crypto("ECDSA JWT signing failed".into()))?;
            Ok(sig.as_ref().to_vec())
        }
        (KeypairData::Rsa(rsa_kp), Ssh3JwtAlgorithm::Rs256) => {
            let n = strip_leading_zeros(rsa_kp.public().n().as_bytes());
            let e = strip_leading_zeros(rsa_kp.public().e().as_bytes());
            let d = strip_leading_zeros(rsa_kp.private().d().as_bytes());
            let p = strip_leading_zeros(rsa_kp.private().p().as_bytes());
            let q = strip_leading_zeros(rsa_kp.private().q().as_bytes());
            let q_inv = strip_leading_zeros(rsa_kp.private().iqmp().as_bytes());
            let dp = bigint_mod_minus_one(d, p)?;
            let dq = bigint_mod_minus_one(d, q)?;

            let components = AwsRsaKeyPairComponents {
                public_key: AwsRsaPublicKeyComponents { n, e },
                d,
                p,
                q,
                dP: dp.as_slice(),
                dQ: dq.as_slice(),
                qInv: q_inv,
            };
            let aws_kp = AwsRsaKeyPair::from_components(&components)
                .map_err(|err| OxError::Crypto(format!("invalid RSA key for RS256 JWT: {err}")))?;
            let mut sig = vec![0u8; aws_kp.public_modulus_len()];
            let rng = SystemRandom::new();
            aws_kp
                .sign(&RSA_PKCS1_SHA256, &rng, signing_input, &mut sig)
                .map_err(|_| OxError::Crypto("RS256 JWT signing failed".into()))?;
            Ok(sig)
        }
        _ => Err(OxError::Crypto(
            "private key type does not match JWS algorithm".into(),
        )),
    }
}

pub(super) fn verify_jws_bytes(
    public_key: &PublicKey,
    alg: Ssh3JwtAlgorithm,
    signing_input: &[u8],
    sig_bytes: &[u8],
) -> Result<()> {
    let key_data = match public_key.key_data().certificate() {
        Some(cert) => cert.public_key(),
        None => public_key.key_data(),
    };

    match (key_data, alg) {
        (KeyData::Ed25519(pk), Ssh3JwtAlgorithm::EdDsa) => {
            UnparsedPublicKey::new(&ED25519, pk.as_ref())
                .verify(signing_input, sig_bytes)
                .map_err(|_| OxError::AuthFailed("EdDSA JWT signature verification failed".into()))
        }
        (KeyData::Ecdsa(ecdsa_pub), alg) => {
            let (verify_alg, pub_bytes) = match (ecdsa_pub, alg) {
                (EcdsaPublicKey::NistP256(pt), Ssh3JwtAlgorithm::Es256) => {
                    (&ECDSA_P256_SHA256_FIXED, pt.as_bytes())
                }
                (EcdsaPublicKey::NistP384(pt), Ssh3JwtAlgorithm::Es384) => {
                    (&ECDSA_P384_SHA384_FIXED, pt.as_bytes())
                }
                (EcdsaPublicKey::NistP521(pt), Ssh3JwtAlgorithm::Es512) => {
                    (&ECDSA_P521_SHA512_FIXED, pt.as_bytes())
                }
                _ => {
                    return Err(OxError::AuthFailed(
                        "ECDSA public key curve does not match JWT alg".into(),
                    ));
                }
            };
            UnparsedPublicKey::new(verify_alg, pub_bytes)
                .verify(signing_input, sig_bytes)
                .map_err(|_| OxError::AuthFailed("ECDSA JWT signature verification failed".into()))
        }
        (KeyData::Rsa(rsa_pub), Ssh3JwtAlgorithm::Rs256) => {
            let components = AwsRsaPublicKeyComponents {
                n: strip_leading_zeros(rsa_pub.n().as_bytes()),
                e: strip_leading_zeros(rsa_pub.e().as_bytes()),
            };
            components
                .verify(&RSA_PKCS1_2048_8192_SHA256, signing_input, sig_bytes)
                .map_err(|_| OxError::AuthFailed("RS256 JWT signature verification failed".into()))
        }
        _ => Err(OxError::AuthFailed(format!(
            "public key algorithm {} does not match JWT alg {}",
            public_key.algorithm(),
            alg.as_str()
        ))),
    }
}

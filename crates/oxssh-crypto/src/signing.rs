//! Detached OpenSSH signatures and certificate issuance.
//!
//! Use a distinct signing namespace for each application. Select the expected
//! public key from a trusted source, independently of the signature. These
//! helpers never load identities, prompt users, or launch subprocesses.
use crate::keys::{validate_private_key, validate_public_key};
use oxssh_core::{OxError, Result};
use sha2::{Digest, Sha256, Sha512};
use ssh_key::{Algorithm, HashAlg, LineEnding, PrivateKey, PublicKey, SshSig};
use std::io::{ErrorKind, Read};

mod certificate;
pub use certificate::{CertificateRequest, sign_certificate};

#[cfg(test)]
mod tests;

fn check_namespace(namespace: &str) -> Result<()> {
    // Keep application signatures separate from proofs consumed by the
    // authentication, early-data and TLS host-binding protocols.
    if namespace.is_empty()
        || namespace.len() > 1024
        || namespace.chars().any(char::is_control)
        || namespace.starts_with("oxssh-")
    {
        return Err(OxError::Config(
            "invalid or reserved SSH signing namespace".into(),
        ));
    }
    Ok(())
}

fn digest(mut input: impl Read, hash: HashAlg) -> Result<Vec<u8>> {
    fn stream<D: Digest>(reader: &mut impl Read, mut state: D) -> Result<Vec<u8>> {
        let mut block = [0; 16 * 1024];
        loop {
            match reader.read(&mut block) {
                Ok(0) => return Ok(state.finalize().to_vec()),
                Ok(n) => state.update(&block[..n]),
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(e.into()),
            }
        }
    }

    match hash {
        HashAlg::Sha256 => stream(&mut input, Sha256::new()),
        HashAlg::Sha512 => stream(&mut input, Sha512::new()),
        _ => Err(OxError::Crypto("unsupported SSH signature hash".into())),
    }
}

/// Produce ASCII-armored `ssh-keygen -Y sign` output from a file or byte slice.
///
/// Supply a decrypted private key. Use [`HashAlg::Sha512`] for the OpenSSH
/// default message hash. The input is processed in bounded chunks. Namespaces
/// are limited to 1024 bytes and the `oxssh-` prefix is reserved.
pub fn sign_sshsig(
    key: &PrivateKey,
    namespace: &str,
    hash: HashAlg,
    input: impl Read,
) -> Result<String> {
    check_namespace(namespace)?;
    validate_private_key(key)?;
    let prehash = digest(input, hash)?;
    let signature = key
        .sign_prehash(namespace, hash, &prehash)
        .map_err(|_| OxError::Crypto("SSH signature generation failed".into()))?;
    // Check the generated signature against the public half before release.
    key.public_key()
        .verify_prehash(namespace, &prehash, &signature)
        .map_err(|_| OxError::Crypto("SSH signing key failed self-verification".into()))?;
    signature
        .to_pem(LineEnding::LF)
        .map_err(|_| OxError::Crypto("SSH signature encoding failed".into()))
}

/// Verify a detached OpenSSH signature against a trusted raw public key.
///
/// Authentication of the expected signer, including principal, certificate
/// and revocation policy, belongs to the caller. An embedded key alone never
/// grants trust. Signing and verification both reject OxSSH protocol namespaces.
pub fn verify_sshsig(
    expected: &PublicKey,
    namespace: &str,
    input: impl Read,
    armored: &str,
) -> Result<()> {
    check_namespace(namespace)?;
    validate_public_key(expected)?;
    let invalid = || OxError::AuthFailed("invalid SSH signature".into());
    if expected.key_data().is_certificate() || armored.len() > 1024 * 1024 {
        return Err(invalid());
    }
    let signature = SshSig::from_pem(armored).map_err(|_| invalid())?;
    if signature.version() != SshSig::VERSION
        || signature.namespace() != namespace
        || signature.public_key() != expected.key_data()
        || matches!(
            signature.algorithm(),
            Algorithm::Dsa | Algorithm::Rsa { hash: None }
        )
    {
        return Err(invalid());
    }
    expected
        .verify_prehash(namespace, &digest(input, signature.hash_alg())?, &signature)
        .map_err(|_| invalid())
}

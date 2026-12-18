//! OpenSSH user and host certificates. Always require an explicit scope.
use crate::keys::{
    validate_private_key, validate_public_key, verify_certificate_signature_and_validity,
};
use oxssh_core::{OxError, Result};
use rand::TryRngCore;
use ssh_key::{
    Certificate, HashAlg, PrivateKey, PublicKey,
    certificate::{Builder, CertType},
};

/// Parameters for one issuance. Times are Unix seconds, with an exclusive
/// upper bound. Principals are individual names, not a comma-separated string.
///
/// All certificate permissions are explicit. For example, to allow a user
/// certificate to allocate a PTY, include `("permit-pty", "")` in extensions.
/// Unknown critical options will cause OpenSSH to refuse the certificate.
#[derive(Clone, Debug)]
pub struct CertificateRequest<'a> {
    pub kind: CertType,
    pub key_id: &'a str,
    pub serial: u64,
    pub valid_after: u64,
    pub valid_before: u64,
    pub principals: &'a [&'a str],
    pub critical_options: &'a [(&'a str, &'a str)],
    pub extensions: &'a [(&'a str, &'a str)],
}

fn check_label(value: &str) -> Result<()> {
    if value.trim().is_empty() || value.chars().any(char::is_control) {
        return Err(OxError::Config("invalid SSH certificate label".into()));
    }
    Ok(())
}

/// Issue a scoped OpenSSH certificate with a fresh cryptographic nonce,
/// retaining the subject's comment. Use [`Certificate::to_openssh`] for the
/// text of the `-cert.pub` file.
pub fn sign_certificate(
    ca: &PrivateKey,
    subject: &PublicKey,
    request: &CertificateRequest<'_>,
) -> Result<Certificate> {
    validate_private_key(ca)?;
    validate_public_key(subject)?;
    if subject.key_data().is_certificate()
        || request.principals.is_empty()
        || request.valid_before <= request.valid_after
        || subject
            .comment()
            .as_bytes()
            .iter()
            .any(u8::is_ascii_control)
    {
        return Err(OxError::Config(
            "invalid SSH certificate subject, scope or validity".into(),
        ));
    }
    check_label(request.key_id)?;
    let invalid = |e| OxError::Config(format!("invalid SSH certificate request: {e}"));
    let mut nonce = [0; 32];
    rand::rngs::OsRng
        .try_fill_bytes(&mut nonce)
        .map_err(|_| OxError::Crypto("could not generate SSH certificate nonce".into()))?;
    let mut builder = Builder::new(
        nonce,
        subject.key_data().clone(),
        request.valid_after,
        request.valid_before,
    )
    .map_err(invalid)?;
    builder
        .cert_type(request.kind)
        .map_err(invalid)?
        .key_id(request.key_id)
        .map_err(invalid)?
        .serial(request.serial)
        .map_err(invalid)?
        .comment(subject.comment().clone())
        .map_err(invalid)?;
    for &name in request.principals {
        check_label(name)?;
        builder.valid_principal(name).map_err(invalid)?;
    }
    for &(name, value) in request.critical_options {
        check_label(name)?;
        if value.contains('\0') {
            return Err(OxError::Config("NUL in critical option".into()));
        }
        builder.critical_option(name, value).map_err(invalid)?;
    }
    for &(name, value) in request.extensions {
        check_label(name)?;
        if value.contains('\0') {
            return Err(OxError::Config("NUL in certificate extension".into()));
        }
        builder.extension(name, value).map_err(invalid)?;
    }
    let cert = builder
        .sign(ca)
        .map_err(|_| OxError::Crypto("SSH certificate signing failed".into()))?;
    verify_certificate_signature_and_validity(
        &cert,
        request.valid_after,
        &[ca.public_key().fingerprint(HashAlg::Sha256)],
    )?;
    Ok(cert)
}

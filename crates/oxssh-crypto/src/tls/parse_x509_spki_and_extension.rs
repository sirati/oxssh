use super::*;

/// Parse an X.509v3 DER certificate and extract `(subjectPublicKeyInfo_der, extension_value_bytes)`
/// for `target_oid_der`.
pub(super) fn parse_x509_spki_and_extension(
    cert_der: &[u8],
    target_oid_der: &[u8],
) -> Result<(Vec<u8>, Vec<u8>)> {
    // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
    let (cert_tag, cert_val, _, trailing) = read_der_tlv(cert_der)?;
    if cert_tag != 0x30 || !trailing.is_empty() {
        return Err(OxError::HostKeyMismatch(
            "invalid outer X.509 Certificate SEQUENCE".into(),
        ));
    }

    // tbsCertificate ::= SEQUENCE { ... }
    let (tbs_tag, mut tbs, _, _) = read_der_tlv(cert_val)?;
    if tbs_tag != 0x30 {
        return Err(OxError::HostKeyMismatch(
            "invalid TBSCertificate SEQUENCE".into(),
        ));
    }

    // Optional version [0] EXPLICIT
    if tbs.first() == Some(&0xa0) {
        let (_, _, _, next) = read_der_tlv(tbs)?;
        tbs = next;
    }

    // serialNumber (INTEGER)
    let (t, _, _, next) = read_der_tlv(tbs)?;
    if t != 0x02 {
        return Err(OxError::HostKeyMismatch(
            "invalid X.509 serialNumber".into(),
        ));
    }
    tbs = next;

    // signature (AlgorithmIdentifier SEQUENCE)
    let (t, _, _, next) = read_der_tlv(tbs)?;
    if t != 0x30 {
        return Err(OxError::HostKeyMismatch(
            "invalid X.509 signature alg".into(),
        ));
    }
    tbs = next;

    // issuer (Name SEQUENCE)
    let (t, _, _, next) = read_der_tlv(tbs)?;
    if t != 0x30 {
        return Err(OxError::HostKeyMismatch("invalid X.509 issuer".into()));
    }
    tbs = next;

    // validity (Validity SEQUENCE)
    let (t, _, _, next) = read_der_tlv(tbs)?;
    if t != 0x30 {
        return Err(OxError::HostKeyMismatch("invalid X.509 validity".into()));
    }
    tbs = next;

    // subject (Name SEQUENCE)
    let (t, _, _, next) = read_der_tlv(tbs)?;
    if t != 0x30 {
        return Err(OxError::HostKeyMismatch("invalid X.509 subject".into()));
    }
    tbs = next;

    // subjectPublicKeyInfo (SEQUENCE) — retain full DER TLV!
    let (t, _, spki_tlv, next) = read_der_tlv(tbs)?;
    if t != 0x30 {
        return Err(OxError::HostKeyMismatch(
            "invalid X.509 subjectPublicKeyInfo".into(),
        ));
    }
    let spki_der = spki_tlv.to_vec();
    tbs = next;

    // Optional issuerUniqueID [1], subjectUniqueID [2], extensions [3] EXPLICIT
    let mut binding = None;
    while !tbs.is_empty() {
        let (tag, val, _, next) = read_der_tlv(tbs)?;
        tbs = next;
        if tag == 0xa3 {
            if !tbs.is_empty() {
                return Err(OxError::HostKeyMismatch(
                    "trailing fields after X.509 extensions".into(),
                ));
            }
            // Extensions ::= SEQUENCE OF Extension
            let (exts_tag, mut exts_body, _, exts_trail) = read_der_tlv(val)?;
            if exts_tag != 0x30 || !exts_trail.is_empty() {
                return Err(OxError::HostKeyMismatch(
                    "invalid X.509 Extensions SEQUENCE".into(),
                ));
            }
            while !exts_body.is_empty() {
                let (ext_tag, ext_body, _, next_ext) = read_der_tlv(exts_body)?;
                exts_body = next_ext;
                if ext_tag != 0x30 {
                    return Err(OxError::HostKeyMismatch("invalid X.509 Extension".into()));
                }
                let (oid_tag, oid_val, _, after_oid) = read_der_tlv(ext_body)?;
                if oid_tag != 0x06 {
                    return Err(OxError::HostKeyMismatch(
                        "invalid X.509 Extension OID".into(),
                    ));
                }
                let after_crit = if after_oid.first() == Some(&0x01) {
                    let (_, _, _, rest) = read_der_tlv(after_oid)?;
                    rest
                } else {
                    after_oid
                };
                let (val_tag, ext_val, _, ext_trail) = read_der_tlv(after_crit)?;
                if val_tag != 0x04 || !ext_trail.is_empty() {
                    return Err(OxError::HostKeyMismatch(
                        "invalid X.509 Extension extnValue".into(),
                    ));
                }
                if oid_val == target_oid_der && binding.replace(ext_val).is_some() {
                    return Err(OxError::HostKeyMismatch(
                        "duplicate OxSSH host key binding extension".into(),
                    ));
                }
            }
        }
    }

    let binding = binding.ok_or_else(|| {
        OxError::HostKeyMismatch(
            "TLS certificate is missing required OxSSH host key binding extension".into(),
        )
    })?;
    Ok((spki_der, binding.to_vec()))
}

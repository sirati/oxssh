use super::*;

impl ServerCertVerifier for OxsshServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        let invalid = |e: OxError| {
            rustls::Error::InvalidCertificate(CertificateError::Other(OtherError(Arc::new(
                HostKeyCertError(e.to_string()),
            ))))
        };
        let binding = extract_and_verify_host_key_binding(end_entity.as_ref()).map_err(invalid)?;
        let store = &self.known_hosts;
        let checked = &binding.presented_key;
        let verify_result = store
            .check_host_key_at(&self.target_host, self.target_port, checked, now.as_secs())
            .map_err(invalid)?;

        let should_persist = match self.policy.evaluate(&verify_result) {
            HostPolicyDecision::Allow => false,
            HostPolicyDecision::AllowAndPersist => true,
            HostPolicyDecision::PromptUser => {
                let Some(cb) = &self.prompt_callback else {
                    return Err(rustls::Error::InvalidCertificate(CertificateError::Other(
                        OtherError(Arc::new(HostKeyCertError(format!(
                            "unknown host key {} for {}:{} and no interactive prompt callback configured",
                            binding.fingerprint_sha256, self.target_host, self.target_port
                        )))),
                    )));
                };
                let info = HostKeyPromptInfo {
                    host: self.target_host.clone(),
                    port: self.target_port,
                    key_type: binding.presented_key.algorithm().to_string(),
                    fingerprint_sha256: binding.fingerprint_sha256.clone(),
                    presented_key: binding.presented_key.clone(),
                };
                if cb(&info) {
                    true
                } else {
                    return Err(rustls::Error::InvalidCertificate(CertificateError::Other(
                        OtherError(Arc::new(HostKeyCertError(
                            "user rejected unknown host key".into(),
                        ))),
                    )));
                }
            }
            HostPolicyDecision::Reject(reason) => {
                if matches!(verify_result, HostVerifyResult::Revoked) {
                    return Err(rustls::Error::InvalidCertificate(CertificateError::Revoked));
                }
                return Err(rustls::Error::InvalidCertificate(CertificateError::Other(
                    OtherError(Arc::new(HostKeyCertError(reason))),
                )));
            }
        };

        let _ = self.verified_tx.send(VerifiedServerHost {
            host: self.target_host.clone(),
            port: self.target_port,
            presented_key: binding.presented_key,
            fingerprint_sha256: binding.fingerprint_sha256,
            verify_result,
            should_persist,
        });

        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, dss, &self.supported_algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.supported_algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.supported_algs.supported_schemes()
    }
}

/// Load a persistent 64-byte QUIC stateless reset key from `dir/quic_stateless_reset.key`,
/// or atomically generate and persist a fresh one with `0600` permissions on Unix.
pub fn load_or_create_stateless_reset_key(dir: impl AsRef<Path>) -> Result<[u8; 64]> {
    let dir = dir.as_ref();
    let path = dir.join(STATELESS_RESET_KEY_FILENAME);

    if !path.try_exists()? {
        let mut key = Zeroizing::new([0u8; 64]);
        SystemRandom::new().fill(&mut *key).map_err(|_| {
            OxError::Crypto("OS CSPRNG failed generating stateless reset key".into())
        })?;
        if create_secret_atomic(&path, &*key)? {
            return Ok(*key);
        }
    }

    let bytes = crate::keys::read_key_material(&path, 64, true, true)?;
    bytes.as_slice().try_into().map_err(|_| {
        OxError::Crypto(format!(
            "invalid stateless reset key length at {} (expected 64 bytes, got {})",
            path.display(),
            bytes.len()
        ))
    })
}

// ============================================================================
// Host binding payload encoding & minimal strict ASN.1 DER X.509 parser
// ============================================================================

pub(super) fn encode_host_binding_payload(
    host_key_openssh: &str,
    host_key_fp: &str,
    binding_sig: &[u8],
) -> Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(
        HOST_BINDING_MAGIC.len()
            + 12
            + host_key_openssh.len()
            + host_key_fp.len()
            + binding_sig.len(),
    );
    buf.extend_from_slice(HOST_BINDING_MAGIC);
    push_field(&mut buf, host_key_openssh.as_bytes())?;
    push_field(&mut buf, host_key_fp.as_bytes())?;
    push_field(&mut buf, binding_sig)?;
    if buf.len() > MAX_HOST_BINDING_BYTES {
        return Err(OxError::FrameTooLarge {
            actual: buf.len(),
            max: MAX_HOST_BINDING_BYTES,
        });
    }
    Ok(buf)
}

pub(super) fn push_field(out: &mut Vec<u8>, bytes: &[u8]) -> Result<()> {
    let len = u32::try_from(bytes.len())
        .map_err(|_| OxError::Crypto("host binding field exceeds u32::MAX".into()))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

pub(super) fn decode_host_binding_payload(data: &[u8]) -> Result<(String, String, Vec<u8>)> {
    if data.len() > MAX_HOST_BINDING_BYTES {
        return Err(OxError::FrameTooLarge {
            actual: data.len(),
            max: MAX_HOST_BINDING_BYTES,
        });
    }
    let Some(mut rest) = data.strip_prefix(HOST_BINDING_MAGIC) else {
        return Err(OxError::HostKeyMismatch(
            "invalid OxSSH host binding extension magic".into(),
        ));
    };
    let (key_bytes, r) = take_field(rest)?;
    rest = r;
    let (fp_bytes, r) = take_field(rest)?;
    rest = r;
    let (sig_bytes, r) = take_field(rest)?;
    if !r.is_empty() {
        return Err(OxError::HostKeyMismatch(
            "trailing bytes in OxSSH host binding extension".into(),
        ));
    }
    let host_key_openssh = std::str::from_utf8(key_bytes)
        .map_err(|_| OxError::HostKeyMismatch("non-UTF8 host key in TLS extension".into()))?
        .to_owned();
    let fp = std::str::from_utf8(fp_bytes)
        .map_err(|_| OxError::HostKeyMismatch("non-UTF8 fingerprint in TLS extension".into()))?
        .to_owned();
    Ok((host_key_openssh, fp, sig_bytes.to_vec()))
}

pub(super) fn take_field(input: &[u8]) -> Result<(&[u8], &[u8])> {
    if input.len() < 4 {
        return Err(OxError::HostKeyMismatch(
            "truncated field length in OxSSH host binding extension".into(),
        ));
    }
    let len = u32::from_be_bytes([input[0], input[1], input[2], input[3]]) as usize;
    let rest = &input[4..];
    if rest.len() < len {
        return Err(OxError::HostKeyMismatch(
            "truncated field payload in OxSSH host binding extension".into(),
        ));
    }
    Ok((&rest[..len], &rest[len..]))
}

pub(super) fn encode_der_len(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let be = (len as u64).to_be_bytes();
        let first_nz = be.iter().position(|&b| b != 0).unwrap_or(be.len() - 1);
        let slice = &be[first_nz..];
        out.push(0x80 | (slice.len() as u8));
        out.extend_from_slice(slice);
    }
}

pub(super) fn encode_der_octet_string(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 6);
    out.push(0x04);
    encode_der_len(&mut out, payload.len());
    out.extend_from_slice(payload);
    out
}

pub(super) fn encode_oid_der(arcs: &[u64]) -> Result<Vec<u8>> {
    if arcs.len() < 2 || arcs[0] > 2 || (arcs[0] < 2 && arcs[1] >= 40) {
        return Err(OxError::Crypto("invalid ASN.1 OID".into()));
    }
    let mut out = Vec::new();
    let first = arcs[0]
        .checked_mul(40)
        .and_then(|v| v.checked_add(arcs[1]))
        .ok_or_else(|| OxError::Crypto("OID first arc overflow".into()))?;
    encode_base128(&mut out, first);
    for &arc in &arcs[2..] {
        encode_base128(&mut out, arc);
    }
    Ok(out)
}

pub(super) fn encode_base128(out: &mut Vec<u8>, mut val: u64) {
    let mut buf = [0u8; 10];
    let mut idx = buf.len();
    idx -= 1;
    buf[idx] = (val & 0x7f) as u8;
    val >>= 7;
    while val > 0 {
        idx -= 1;
        buf[idx] = ((val & 0x7f) as u8) | 0x80;
        val >>= 7;
    }
    out.extend_from_slice(&buf[idx..]);
}

/// Strictly parse one DER TLV: returns `(tag, value, full_tlv, remaining)`.
pub(super) fn read_der_tlv(input: &[u8]) -> Result<DerTlv<'_>> {
    if input.len() < 2 {
        return Err(OxError::HostKeyMismatch("truncated DER TLV".into()));
    }
    let tag = input[0];
    let len_byte = input[1];
    let (len, header_len) = if len_byte < 0x80 {
        (len_byte as usize, 2usize)
    } else {
        let num_octets = (len_byte & 0x7f) as usize;
        if num_octets == 0 || num_octets > 4 || input.len() < 2 + num_octets {
            return Err(OxError::HostKeyMismatch(
                "invalid DER length encoding".into(),
            ));
        }
        // Canonical DER forbids leading zero length octets.
        if input[2] == 0 {
            return Err(OxError::HostKeyMismatch("non-canonical DER length".into()));
        }
        let mut len = 0usize;
        for &b in &input[2..2 + num_octets] {
            len = (len << 8) | (b as usize);
        }
        if len < 0x80 {
            return Err(OxError::HostKeyMismatch("non-minimal DER length".into()));
        }
        (len, 2 + num_octets)
    };

    let end = header_len
        .checked_add(len)
        .ok_or_else(|| OxError::HostKeyMismatch("DER length overflow".into()))?;
    if end > input.len() {
        return Err(OxError::HostKeyMismatch(
            "DER element exceeds buffer".into(),
        ));
    }
    Ok((tag, &input[header_len..end], &input[..end], &input[end..]))
}

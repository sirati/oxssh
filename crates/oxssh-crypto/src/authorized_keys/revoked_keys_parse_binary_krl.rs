use super::*;

impl RevokedKeys {
    /// Parse binary OpenSSH KRL (`PROTOCOL.krl`) format.
    pub fn parse_binary_krl(data: &[u8]) -> Result<Self> {
        if data.len() < KRL_MAGIC.len() || &data[..8] != KRL_MAGIC {
            return Err(OxError::Config("invalid KRL magic header".into()));
        }
        let mut decoder = Decoder::new(&data[8..])
            .map_err(|e| OxError::Config(format!("KRL decoder init failed: {e}")))?;

        let format_version = u32::decode(&mut decoder)
            .map_err(|e| OxError::Config(format!("KRL version decode failed: {e}")))?;
        if format_version != KRL_FORMAT_VERSION {
            return Err(OxError::Config(format!(
                "unsupported KRL format version {format_version}"
            )));
        }
        let _krl_version = u64::decode(&mut decoder)
            .map_err(|e| OxError::Config(format!("KRL krl_version decode failed: {e}")))?;
        let _generated_date = u64::decode(&mut decoder)
            .map_err(|e| OxError::Config(format!("KRL generated_date decode failed: {e}")))?;
        let _flags = u64::decode(&mut decoder)
            .map_err(|e| OxError::Config(format!("KRL flags decode failed: {e}")))?;
        let _reserved = Vec::<u8>::decode(&mut decoder)
            .map_err(|e| OxError::Config(format!("KRL reserved decode failed: {e}")))?;
        let _comment = String::decode(&mut decoder)
            .map_err(|e| OxError::Config(format!("KRL comment decode failed: {e}")))?;

        let mut list = Self::new();

        while !decoder.is_finished() {
            let section_type = u8::decode(&mut decoder)
                .map_err(|e| OxError::Config(format!("KRL section type decode failed: {e}")))?;
            let section_data = Vec::<u8>::decode(&mut decoder)
                .map_err(|e| OxError::Config(format!("KRL section data decode failed: {e}")))?;

            let mut sec = Decoder::new(section_data.as_slice())
                .map_err(|e| OxError::Config(format!("KRL section init failed: {e}")))?;

            match section_type {
                KRL_SECTION_EXPLICIT_KEY => {
                    while !sec.is_finished() {
                        let key_blob = Vec::<u8>::decode(&mut sec).map_err(|e| {
                            OxError::Config(format!("KRL explicit key decode failed: {e}"))
                        })?;
                        let pk = PublicKey::from_bytes(&key_blob).map_err(|e| {
                            OxError::Config(format!("KRL explicit public key invalid: {e}"))
                        })?;
                        list.revoke_public_key(&pk);
                    }
                }
                KRL_SECTION_FINGERPRINT_SHA256 => {
                    while !sec.is_finished() {
                        let digest = Vec::<u8>::decode(&mut sec).map_err(|e| {
                            OxError::Config(format!("KRL SHA-256 fingerprint decode failed: {e}"))
                        })?;
                        if digest.len() != 32 {
                            return Err(OxError::Config(
                                "invalid SHA-256 digest length in KRL".into(),
                            ));
                        }
                        list.revoke_fingerprint(format!(
                            "SHA256:{}",
                            BASE64_NO_PAD.encode(&digest)
                        ));
                    }
                }
                KRL_SECTION_FINGERPRINT_SHA1 => {
                    return Err(OxError::Config(
                        "unsupported SHA-1 revocation section in KRL".into(),
                    ));
                }
                KRL_SECTION_CERTIFICATES => {
                    let ca_blob = Vec::<u8>::decode(&mut sec)
                        .map_err(|e| OxError::Config(format!("KRL CA blob decode failed: {e}")))?;
                    let ca_fp = if ca_blob.is_empty() {
                        String::new()
                    } else {
                        let ca_pk = PublicKey::from_bytes(&ca_blob).map_err(|e| {
                            OxError::Config(format!("KRL CA public key invalid: {e}"))
                        })?;
                        ssh_fingerprint_sha256(&ca_pk)
                    };
                    let _sec_reserved = Vec::<u8>::decode(&mut sec).map_err(|e| {
                        OxError::Config(format!("KRL cert section reserved decode failed: {e}"))
                    })?;

                    while !sec.is_finished() {
                        let sub_type = u8::decode(&mut sec).map_err(|e| {
                            OxError::Config(format!("KRL cert subsection type failed: {e}"))
                        })?;
                        let sub_data = Vec::<u8>::decode(&mut sec).map_err(|e| {
                            OxError::Config(format!("KRL cert subsection data failed: {e}"))
                        })?;
                        let mut sub = Decoder::new(sub_data.as_slice()).map_err(|e| {
                            OxError::Config(format!("KRL cert subsection init failed: {e}"))
                        })?;

                        match sub_type {
                            KRL_SECTION_CERT_SERIAL_LIST => {
                                while !sub.is_finished() {
                                    let serial = u64::decode(&mut sub).map_err(|e| {
                                        OxError::Config(format!("KRL serial list decode: {e}"))
                                    })?;
                                    list.revoke_cert_serial(ca_fp.clone(), serial);
                                }
                            }
                            KRL_SECTION_CERT_SERIAL_RANGE => {
                                let min = u64::decode(&mut sub).map_err(|e| {
                                    OxError::Config(format!("KRL serial range min decode: {e}"))
                                })?;
                                let max = u64::decode(&mut sub).map_err(|e| {
                                    OxError::Config(format!("KRL serial range max decode: {e}"))
                                })?;
                                list.revoke_cert_serial_range(ca_fp.clone(), min, max);
                            }
                            KRL_SECTION_CERT_SERIAL_BITMAP => {
                                let offset = u64::decode(&mut sub).map_err(|e| {
                                    OxError::Config(format!("KRL bitmap offset decode: {e}"))
                                })?;
                                let bitmap =
                                    ssh_encoding::Mpint::decode(&mut sub).map_err(|e| {
                                        OxError::Config(format!("KRL bitmap mpint decode: {e}"))
                                    })?;
                                // Bits are numbered from LSB (bit 0 = offset).
                                let bytes = bitmap.as_bytes();
                                for (rev_idx, &byte) in bytes.iter().rev().enumerate() {
                                    if byte == 0 {
                                        continue;
                                    }
                                    for bit in 0..8usize {
                                        if (byte & (1 << bit)) != 0
                                            && let Some(serial) =
                                                offset.checked_add((rev_idx * 8 + bit) as u64)
                                        {
                                            list.revoke_cert_serial(ca_fp.clone(), serial);
                                        }
                                    }
                                }
                            }
                            KRL_SECTION_CERT_KEY_ID => {
                                while !sub.is_finished() {
                                    let key_id = String::decode(&mut sub).map_err(|e| {
                                        OxError::Config(format!("KRL key_id decode: {e}"))
                                    })?;
                                    list.revoke_cert_key_id(ca_fp.clone(), key_id);
                                }
                            }
                            other => {
                                return Err(OxError::Config(format!(
                                    "unsupported KRL certificate subsection type 0x{other:02x}"
                                )));
                            }
                        }
                    }
                }
                other => {
                    return Err(OxError::Config(format!(
                        "unsupported KRL section type {other}"
                    )));
                }
            }
        }

        Ok(list)
    }

    /// Returns `true` if the given SHA-256 fingerprint is revoked.
    pub fn is_fingerprint_revoked(&self, fp: &str) -> bool {
        self.fingerprints_sha256.contains(fp)
    }

    /// Returns `true` if `key_data` (or its subject/CA key if certificate) is revoked.
    pub fn is_key_data_revoked(&self, key_data: &KeyData) -> bool {
        if let Some(cert) = key_data.certificate() {
            return self.is_certificate_revoked(cert);
        }
        let fp = key_data_fingerprint_sha256(key_data);
        self.is_fingerprint_revoked(&fp)
    }

    /// Returns `true` if `pubkey` (plain key or certificate) is revoked.
    pub fn is_key_revoked(&self, pubkey: &PublicKey) -> bool {
        self.is_key_data_revoked(pubkey.key_data())
    }

    /// Returns `true` if `cert` is revoked by subject key, CA key, serial number, or key ID.
    pub fn is_certificate_revoked(&self, cert: &Certificate) -> bool {
        // OpenSSH displays the subject fingerprint, but a KRL may include
        // the digest of the entire certificate encoding as well.
        let Ok(wire) = cert.to_bytes() else {
            return true;
        };
        let full = format!(
            "SHA256:{}",
            BASE64_NO_PAD.encode(sha256_digest(&SHA256, &wire))
        );
        if self.is_fingerprint_revoked(&full) {
            return true;
        }
        let subject_fp = key_data_fingerprint_sha256(cert.public_key());
        if self.is_fingerprint_revoked(&subject_fp) {
            return true;
        }
        let ca_fp = key_data_fingerprint_sha256(cert.signature_key());
        if self.is_fingerprint_revoked(&ca_fp) {
            return true;
        }
        // Check CA-specific and wildcard ("") serial revocations.
        for scope in [ca_fp.as_str(), ""] {
            if let Some(ranges) = self.cert_serial_ranges.get(scope)
                && ranges
                    .iter()
                    .any(|&(lo, hi)| cert.serial() >= lo && cert.serial() <= hi)
            {
                return true;
            }
            if !cert.key_id().is_empty()
                && let Some(ids) = self.cert_key_ids.get(scope)
                && ids.contains(cert.key_id())
            {
                return true;
            }
        }
        false
    }
}

//! Import RSA PKCS#1, SEC1 and PKCS#8 keys. An explicit
//! envelope label chooses exactly one parser, including after decryption.
use super::*;
use pkcs8::{AssociatedOid, DecodePrivateKey, EncryptedPrivateKeyInfoRef, der::Decode};
use rsa::pkcs1::DecodeRsaPrivateKey;
use ssh_key::private::{Ed25519Keypair, RsaKeypair};

mod ec;
mod legacy;

enum Format {
    Rsa,
    Ec,
    Pkcs8,
    EncryptedPkcs8,
}

pub(in super::super) struct KeyFile {
    format: Format,
    cipher: Option<legacy::Cipher>,
    der: Zeroizing<Vec<u8>>,
}

fn invalid() -> OxError {
    OxError::Crypto("invalid or unsupported private key PEM".into())
}

impl KeyFile {
    pub(super) fn parse(text: &str) -> Result<Self> {
        // RFC 7468 excludes legacy encryption headers. Strip only that
        // precise header pair, then let RustCrypto validate both boundaries,
        // the Base64 alphabet and final padding, including CRLF inputs.
        let mut lines = text.lines();
        let begin = lines.next().ok_or_else(invalid)?;
        if !begin.starts_with("-----BEGIN ") {
            return Err(invalid());
        }
        let mut normalized = Zeroizing::new(String::new());
        let (cipher, armor) = if lines.next() == Some("Proc-Type: 4,ENCRYPTED") {
            let cipher = legacy::Cipher::parse(lines.next().ok_or_else(invalid)?)?;
            if lines.next() != Some("") {
                return Err(invalid());
            }
            normalized.reserve(text.len());
            normalized.push_str(begin);
            normalized.push('\n');
            for line in lines {
                normalized.push_str(line);
                normalized.push('\n');
            }
            (Some(cipher), normalized.as_str())
        } else {
            (None, text)
        };
        let mut decoder =
            pem_rfc7468::Decoder::new_detect_wrap(armor.as_bytes()).map_err(|_| invalid())?;
        let format = match decoder.type_label() {
            "RSA PRIVATE KEY" => Format::Rsa,
            "EC PRIVATE KEY" => Format::Ec,
            "PRIVATE KEY" if cipher.is_none() => Format::Pkcs8,
            "ENCRYPTED PRIVATE KEY" if cipher.is_none() => Format::EncryptedPkcs8,
            _ => return Err(invalid()),
        };
        let mut der = Zeroizing::new(Vec::new());
        decoder.decode_to_end(&mut der).map_err(|_| invalid())?;
        if der.is_empty() {
            return Err(invalid());
        }
        Ok(Self {
            format,
            cipher,
            der,
        })
    }

    pub(super) fn encrypted(&self) -> bool {
        self.cipher.is_some() || matches!(self.format, Format::EncryptedPkcs8)
    }

    pub(super) fn decode(mut self, pass: Option<&str>) -> Result<PrivateKey> {
        if let Some(cipher) = self.cipher {
            cipher.decrypt(pass.ok_or_else(decryption_failed)?, &mut self.der)?;
        }
        match self.format {
            Format::Rsa => {
                rsa_key(rsa::PrivateKey::from_pkcs1_der(&self.der).map_err(|_| invalid())?)
            }
            Format::Ec => ec::decode(&self.der, None),
            Format::Pkcs8 => pkcs8_key(&self.der),
            Format::EncryptedPkcs8 => {
                let info =
                    EncryptedPrivateKeyInfoRef::from_der(&self.der).map_err(|_| invalid())?;
                check_cost(&info)?;
                let clear = info
                    .decrypt(pass.ok_or_else(decryption_failed)?)
                    .map_err(|_| decryption_failed())?;
                pkcs8_key(clear.as_bytes())
            }
        }
    }
}

// Bound the CPU and memory a local identity file can request before any
// expensive work. The OpenSSH decoder applies its own bcrypt round cap.
fn check_cost(info: &EncryptedPrivateKeyInfoRef<'_>) -> Result<()> {
    use pkcs8::pkcs5::pbes2::Kdf;
    let params = info.encryption_algorithm.pbes2().ok_or_else(invalid)?;
    let allowed = match &params.kdf {
        Kdf::Pbkdf2(k) => (1..=10_000_000).contains(&k.iteration_count),
        Kdf::Scrypt(k) => {
            let blocks = k.cost_parameter.saturating_mul(k.block_size.into());
            let lanes = u64::from(k.parallelization);
            let scratch = u64::from(k.block_size) * (lanes + 2);
            k.cost_parameter.is_power_of_two()
                && blocks.saturating_add(scratch) <= 2_097_152
                && blocks.saturating_mul(lanes) <= 8_388_608
        }
        _ => false,
    };
    if allowed {
        Ok(())
    } else {
        Err(OxError::Crypto(
            "unsupported or excessive PKCS#8 KDF cost".into(),
        ))
    }
}

fn rsa_key(key: rsa::PrivateKey) -> Result<PrivateKey> {
    let pair = RsaKeypair::try_from(key).map_err(|_| invalid())?;
    Ok(pair.into())
}

fn pkcs8_key(bytes: &[u8]) -> Result<PrivateKey> {
    let info = pkcs8::PrivateKeyInfoRef::from_der(bytes).map_err(|_| invalid())?;
    let oid = info.algorithm.oid;
    if oid == rsa::pkcs1::ALGORITHM_OID {
        rsa_key(rsa::PrivateKey::from_pkcs8_der(bytes).map_err(|_| invalid())?)
    } else if oid == ed25519_dalek::pkcs8::ALGORITHM_OID {
        let sk = ed25519_dalek::SigningKey::from_pkcs8_der(bytes).map_err(|_| invalid())?;
        Ok(Ed25519Keypair::from(sk).into())
    } else if oid == sec1::ALGORITHM_OID {
        let params = info.algorithm.parameters.ok_or_else(invalid)?;
        ec::decode(info.private_key.as_bytes(), Some(params))
    } else {
        Err(invalid())
    }
}

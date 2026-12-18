//! Read-only support for traditional OpenSSL PEM. The historic password
//! derivation and CBC ciphers here must not be used for new keys or SSH traffic.
use super::{decryption_failed, invalid};
use aes::cipher::{BlockModeDecrypt, KeyIvInit, block_padding::Pkcs7};
use oxssh_core::Result;
use zeroize::Zeroizing;

pub(super) enum Cipher {
    Aes128([u8; 16]),
    Aes192([u8; 16]),
    Aes256([u8; 16]),
    TripleDes([u8; 8]),
}

impl Cipher {
    pub(super) fn parse(line: &str) -> Result<Self> {
        let (name, iv) = line
            .strip_prefix("DEK-Info: ")
            .and_then(|line| line.split_once(','))
            .ok_or_else(invalid)?;
        match name {
            "AES-128-CBC" => Ok(Self::Aes128(decode_iv(iv)?)),
            "AES-192-CBC" => Ok(Self::Aes192(decode_iv(iv)?)),
            "AES-256-CBC" => Ok(Self::Aes256(decode_iv(iv)?)),
            "DES-EDE3-CBC" => Ok(Self::TripleDes(decode_iv(iv)?)),
            _ => Err(invalid()),
        }
    }

    pub(super) fn decrypt(self, password: &str, data: &mut Vec<u8>) -> Result<()> {
        macro_rules! decrypt {
            ($cipher:ty, $iv:expr, $size:literal) => {{
                let key = pem_key(password, &$iv[..8]);
                cbc::Decryptor::<$cipher>::new_from_slices(&key[..$size], &$iv)
                    .map_err(|_| invalid())?
                    .decrypt_padded::<Pkcs7>(data)
                    .map_err(|_| decryption_failed())?
                    .len()
            }};
        }
        let length = match self {
            Self::Aes128(iv) => decrypt!(aes::Aes128, iv, 16),
            Self::Aes192(iv) => decrypt!(aes::Aes192, iv, 24),
            Self::Aes256(iv) => decrypt!(aes::Aes256, iv, 32),
            Self::TripleDes(iv) => decrypt!(des::TdesEde3, iv, 24),
        };
        data.truncate(length);
        Ok(())
    }
}

fn decode_iv<const N: usize>(text: &str) -> Result<[u8; N]> {
    let mut iv = [0; N];
    hex::decode_to_slice(text, &mut iv).map_err(|_| invalid())?;
    Ok(iv)
}

// Traditional PEM uses OpenSSL's EVP_BytesToKey with one MD5 iteration,
// the first eight IV bytes as salt, and the previous digest as a prefix.
fn pem_key(password: &str, salt: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut key = Zeroizing::new([0u8; 32]);
    use md5::{Digest, Md5};
    let (first, second) = key.split_at_mut(16);
    Md5::new()
        .chain_update(password)
        .chain_update(salt)
        .finalize_into(first.try_into().expect("fixed size MD5 output"));
    Md5::new()
        .chain_update(first)
        .chain_update(password)
        .chain_update(salt)
        .finalize_into(second.try_into().expect("fixed size MD5 output"));
    key
}

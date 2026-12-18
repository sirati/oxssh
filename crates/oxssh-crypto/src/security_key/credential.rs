//! Bind CTAP assertions to a single OpenSSH credential and convert signatures.
use super::*;
use authenticator::{
    Assertion,
    authenticatorservice::SignArgs,
    ctap2::server::{PublicKeyCredentialDescriptor, Transport, UserVerificationRequirement},
};
use p256::ecdsa::signature::Verifier;
use sha2::{Digest, Sha256};
use ssh_key::{Algorithm, private::KeypairData};

const UP: u8 = 0x01;
const UV: u8 = 0x04;
const RESIDENT: u8 = 0x20;

fn invalid() -> OxError {
    OxError::AuthFailed("invalid or mismatched SSH security key assertion".into())
}

pub(super) struct Credential<'a> {
    key: &'a PrivateKey,
    app: &'a str,
    id: &'a [u8],
    required: u8,
}

impl<'a> Credential<'a> {
    pub(super) fn from_key(key: &'a PrivateKey) -> Result<Self> {
        crate::keys::validate_private_key(key)?;
        let (app, id, flags) = match key.key_data() {
            KeypairData::SkEd25519(sk) => (sk.public().application(), sk.key_handle(), sk.flags()),
            KeypairData::SkEcdsaSha2NistP256(sk) => {
                (sk.public().application(), sk.key_handle(), sk.flags())
            }
            _ => {
                return Err(OxError::Config(
                    "expected an OpenSSH security key handle".into(),
                ));
            }
        };
        // OpenSSH's application prefix prevents a credential handle from
        // asking a browser or another relying party's key to sign SSH data.
        if !app.starts_with("ssh:")
            || app.chars().any(char::is_control)
            || app.len() > 1024
            || id.is_empty()
            || id.len() > 4096
            || flags & !(UP | UV | RESIDENT) != 0
        {
            return Err(OxError::Config(
                "invalid OpenSSH security key application, flags or handle".into(),
            ));
        }
        Ok(Self {
            key,
            app,
            id,
            required: flags & (UP | UV),
        })
    }

    pub(super) fn request(&self, message: &[u8]) -> SignArgs {
        SignArgs {
            client_data_hash: Sha256::digest(message).into(),
            origin: self.app.into(),
            relying_party_id: self.app.into(),
            allow_list: vec![PublicKeyCredentialDescriptor {
                id: self.id.to_vec(),
                transports: vec![Transport::USB],
            }],
            user_verification_req: if self.required & UV != 0 {
                UserVerificationRequirement::Required
            } else {
                UserVerificationRequirement::Discouraged
            },
            user_presence_req: self.required & UP != 0,
            extensions: Default::default(),
            pin: None,
            // Setting this to true forces a downgrade even on CTAP2-capable
            // devices. The service detects legacy CTAP1 devices itself.
            use_ctap1_fallback: false,
        }
    }

    pub(super) fn finish(&self, message: &[u8], reply: Assertion) -> Result<Signature> {
        let auth = reply.auth_data;
        let flags = auth.flags.bits();
        // CTAP 2.0 may omit the credential descriptor for a single-entry
        // allow list. The public-key verification below remains mandatory.
        if reply.credentials.as_ref().is_some_and(|c| c.id != self.id)
            || auth.rp_id_hash.0 != <[u8; 32]>::from(Sha256::digest(self.app.as_bytes()))
            || flags & self.required != self.required
            || flags & 0xc0 != 0
            || auth.credential_data.is_some()
            || auth.extensions != Default::default()
        {
            return Err(invalid());
        }
        let alg = self.key.algorithm();
        let mut bytes = match alg {
            Algorithm::SkEd25519 if reply.signature.len() == 64 => reply.signature,
            Algorithm::SkEcdsaSha2NistP256 => {
                let sig =
                    p256::ecdsa::Signature::from_der(&reply.signature).map_err(|_| invalid())?;
                // Reuse ssh-key's canonical mpint encoding for the ECDSA pair.
                Signature::try_from(sig)
                    .map_err(|_| invalid())?
                    .as_bytes()
                    .to_vec()
            }
            _ => return Err(invalid()),
        };
        bytes.push(flags);
        bytes.extend_from_slice(&auth.counter.to_be_bytes());
        let sig = Signature::new(alg, bytes).map_err(|_| invalid())?;
        Verifier::verify(self.key.public_key(), message, &sig).map_err(|_| invalid())?;
        Ok(sig)
    }
}

#[cfg(test)]
mod tests;

//! Match both named curves and the explicit parameter encodings OpenSSL
//! emits for the three NIST curves. Never guess a curve from its field size.
use super::*;
use pkcs8::der::{
    self, Encode, Reader, SliceReader, Tag, TagMode, TagNumber, Tagged,
    asn1::{AnyRef, BitStringRef, ContextSpecific, ObjectIdentifier, OctetStringRef},
};
use sha2::{Digest, Sha256};

// SHA-256 of the entire public ECParameters DER, computed via
// openssl ecparam -name NAME -param_enc explicit -conv_form FORM -outform DER [-no_seed]
// For each curve: uncompressed generator with/without seed, then compressed
// with/without seed. A changed field, generator, order or cofactor rejects.
fn curve(params: AnyRef<'_>) -> Result<ObjectIdentifier> {
    if params.tag() == Tag::ObjectIdentifier {
        return params.decode_as().map_err(|_| invalid());
    }
    if params.tag() != Tag::Sequence {
        return Err(invalid());
    }
    let bytes = params.to_der().map_err(|_| invalid())?;
    match hex::encode(Sha256::digest(bytes)).as_str() {
        "40c3c405abfc62e096cb6491f85f967d6d75ede716604629654910c475d4b846"
        | "5f619bbe9633b196eaaf367bac88d37c27a26b393f2c5a0eea0f6e5671d0d1da"
        | "f501f56487b2d11121d8f98496635b3071fc68980f26c29e1fcd2ff293a670a6"
        | "717a055444fe8bbe3273bdbde6a8f8fbd8efce0d3b60e27a2fbc80988e76527f" => {
            Ok(p256::NistP256::OID)
        }
        "19a03321b63c6490867791325fc61a4df548ffaf40b94e499793a6267e5a72dd"
        | "3c2855e154f036070f1294cdd743e1e9315a3579ef8b5c81a25f9a3380ce1a5b"
        | "03d90c6504caea687b479fe22468679347d909fb38d399e590e198df7d99e314"
        | "11864d52f817353010974bcd91f8a854a5ff3ec560b2dbdb00bf05f66fd8f398" => {
            Ok(p384::NistP384::OID)
        }
        "686637285b0a49a8325eceb3d37203c016dcaa29ecf697455e4b8abfda69c186"
        | "c9b842abd3465a2ca4b0ea9510ec9133e86f188b339998165c186cbbc28d1d71"
        | "9209dfc4cf08b412e0629355f5d16f45ec8b0bdcce7ad99b89660f40814af993"
        | "7e0b73a5835f71e1f5f5846dae52f63dace7bab45669ab56387155fa20f3e5d0" => {
            Ok(p521::NistP521::OID)
        }
        _ => Err(invalid()),
    }
}

pub(super) fn decode(bytes: &[u8], outer: Option<AnyRef<'_>>) -> Result<PrivateKey> {
    let outer = outer.map(curve).transpose()?;
    let info = sec1::EcPrivateKey::from_der(bytes).or_else(|_| decode_explicit(bytes))?;
    let inner = info.parameters.and_then(|p| p.named_curve());
    let selected = outer.or(inner).ok_or_else(invalid)?;
    if inner.is_some_and(|id| id != selected) {
        return Err(invalid());
    }
    import(info, selected)
}

// sec1 only accepts named curve parameters. Decode the explicit alternative
// using RustCrypto DER, and normalize only after checking the entire domain.
fn decode_explicit(bytes: &[u8]) -> Result<sec1::EcPrivateKey<'_>> {
    let mut reader = SliceReader::new(bytes).map_err(|_| invalid())?;
    let (version, secret, params, public) = reader
        .sequence(|seq| {
            let version = u8::decode(seq)?;
            let secret = <&OctetStringRef>::decode(seq)?.as_bytes();
            let params =
                ContextSpecific::<AnyRef>::decode_explicit(seq, TagNumber(0))?.map(|v| v.value);
            let public =
                seq.context_specific::<BitStringRef<'_>>(TagNumber(1), TagMode::Explicit)?;
            Ok::<_, der::Error>((version, secret, params, public))
        })
        .map_err(|_| invalid())?;
    reader.finish().map_err(|_| invalid())?;
    let params = params.ok_or_else(invalid)?;
    if version != 1 || params.tag() != Tag::Sequence {
        return Err(invalid());
    }
    let selected = curve(params)?;
    Ok(sec1::EcPrivateKey {
        private_key: secret,
        parameters: Some(selected.into()),
        public_key: public
            .map(|bits| bits.as_bytes().ok_or_else(invalid))
            .transpose()?,
    })
}

fn import(info: sec1::EcPrivateKey<'_>, selected: ObjectIdentifier) -> Result<PrivateKey> {
    // Each typed decoder validates the scalar and optional public point.
    macro_rules! import {
        ($lib:ident, $variant:ident) => {{
            let key = $lib::SecretKey::try_from(info).map_err(|_| invalid())?;
            EcdsaKeypair::$variant {
                public: key.public_key().into(),
                private: key.into(),
            }
        }};
    }
    let pair = match selected {
        p256::NistP256::OID => import!(p256, NistP256),
        p384::NistP384::OID => import!(p384, NistP384),
        p521::NistP521::OID => import!(p521, NistP521),
        _ => return Err(invalid()),
    };
    Ok(pair.into())
}

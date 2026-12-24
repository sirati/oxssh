//! Bounded length-prefixed framing for `oxssh/1` control and channel messages.
//! Every allocation is capped by `MAX_FRAME_BYTES` before reading payload bytes
//! so an unauthenticated or malicious peer cannot induce OOM.

use oxssh_core::{MAX_FRAME_BYTES, OxError, Result};
use serde::{Serialize, de::DeserializeOwned};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

use crate::message::OxMessage;

/// Wire protocol version.
pub const OXSSH_PROTO_VERSION: u16 = 1;

/// 4-byte length prefix header size.
pub const FRAME_HEADER_LEN: usize = 4;

// ---------------------------------------------------------------------------
// Minimal, deterministic, bounded big-endian binary serde codec
// ---------------------------------------------------------------------------

use serde::{de, ser};
use std::fmt;

#[derive(Debug)]
struct CodecErr(String);
impl std::error::Error for CodecErr {}

struct BinarySerializer<'a> {
    out: &'a mut Vec<u8>,
}

struct BinaryDeserializer<'de> {
    input: &'de [u8],
    pos: usize,
}

struct SeqAccess<'a, 'de> {
    de: &'a mut BinaryDeserializer<'de>,
    remaining: usize,
}

struct MapAccess<'a, 'de> {
    de: &'a mut BinaryDeserializer<'de>,
    remaining: usize,
}

struct EnumAccess<'a, 'de> {
    de: &'a mut BinaryDeserializer<'de>,
}

mod auth_frame;
pub use auth_frame::*;
mod decode_payload;
pub use decode_payload::*;
mod forward_grant;
pub use forward_grant::*;

impl<'a> BinarySerializer<'a> {
    fn write_varint(&mut self, mut v: u64) {
        while v >= 0x80 {
            self.out.push(((v as u8) & 0x7f) | 0x80);
            v >>= 7;
        }
        self.out.push(v as u8);
    }
}

mod binary_deserializer;
mod deserialize;
mod serialize;

impl<'de, 'a> de::SeqAccess<'de> for SeqAccess<'a, 'de> {
    type Error = CodecErr;
    fn next_element_seed<T: de::DeserializeSeed<'de>>(
        &mut self,
        seed: T,
    ) -> std::result::Result<Option<T::Value>, CodecErr> {
        if self.remaining == 0 {
            return Ok(None);
        }
        self.remaining -= 1;
        seed.deserialize(&mut *self.de).map(Some)
    }
}

impl<'de, 'a> de::MapAccess<'de> for MapAccess<'a, 'de> {
    type Error = CodecErr;
    fn next_key_seed<K: de::DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> std::result::Result<Option<K::Value>, CodecErr> {
        if self.remaining == 0 {
            return Ok(None);
        }
        self.remaining -= 1;
        seed.deserialize(&mut *self.de).map(Some)
    }
    fn next_value_seed<V: de::DeserializeSeed<'de>>(
        &mut self,
        seed: V,
    ) -> std::result::Result<V::Value, CodecErr> {
        seed.deserialize(&mut *self.de)
    }
}

impl<'de, 'a> de::EnumAccess<'de> for EnumAccess<'a, 'de> {
    type Error = CodecErr;
    type Variant = &'a mut BinaryDeserializer<'de>;
    fn variant_seed<V: de::DeserializeSeed<'de>>(
        self,
        seed: V,
    ) -> std::result::Result<(V::Value, Self::Variant), CodecErr> {
        let val = seed.deserialize(&mut *self.de)?;
        Ok((val, self.de))
    }
}

impl<'de> de::VariantAccess<'de> for &mut BinaryDeserializer<'de> {
    type Error = CodecErr;
    fn unit_variant(self) -> std::result::Result<(), CodecErr> {
        Ok(())
    }
    fn newtype_variant_seed<T: de::DeserializeSeed<'de>>(
        self,
        seed: T,
    ) -> std::result::Result<T::Value, CodecErr> {
        seed.deserialize(self)
    }
    fn tuple_variant<V: de::Visitor<'de>>(
        self,
        len: usize,
        v: V,
    ) -> std::result::Result<V::Value, CodecErr> {
        de::Deserializer::deserialize_tuple(self, len, v)
    }
    fn struct_variant<V: de::Visitor<'de>>(
        self,
        fields: &'static [&'static str],
        v: V,
    ) -> std::result::Result<V::Value, CodecErr> {
        de::Deserializer::deserialize_struct(self, "", fields, v)
    }
}

//! Bounded length-prefixed framing for `oxssh/1` control and channel messages.
//! Every allocation is capped by `MAX_FRAME_BYTES` before reading payload bytes
//! so an unauthenticated or malicious peer cannot induce OOM.

use zeroize::Zeroizing;
use oxssh_core::{MAX_FRAME_BYTES, OxError, Result};
use serde::{Serialize, de::DeserializeOwned};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::message::OxMessage;

/// Wire protocol version.
pub const OXSSH_PROTO_VERSION: u16 = 1;

/// 4-byte length prefix header size.
pub const FRAME_HEADER_LEN: usize = 4;

/// Encode any serializable protocol message into a bounded length-prefixed buffer.
/// Uses compact length-prefixed JSON/bincode-free canonical serialization or custom binary.
pub fn encode_message(msg: &OxMessage) -> Result<Vec<u8>> {
    let payload = Zeroizing::new(encode_payload(msg)?);
    if payload.len() > MAX_FRAME_BYTES {
        return Err(OxError::FrameTooLarge {
            actual: payload.len(),
            max: MAX_FRAME_BYTES,
        });
    }
    let mut out = Vec::with_capacity(FRAME_HEADER_LEN + payload.len());
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(&payload);
    Ok(out)
}

/// Decode a single `OxMessage` from an async reader with strict length cap.
pub async fn read_message<R: AsyncRead + Unpin>(reader: &mut R) -> Result<OxMessage> {
    let mut hdr = [0u8; FRAME_HEADER_LEN];
    reader.read_exact(&mut hdr).await?;
    let len = u32::from_be_bytes(hdr) as usize;
    if len == 0 || len > MAX_FRAME_BYTES {
        return Err(OxError::FrameTooLarge {
            actual: len,
            max: MAX_FRAME_BYTES,
        });
    }
    let mut buf = Zeroizing::new(vec![0u8; len]);
    reader.read_exact(&mut buf).await?;
    decode_payload(&buf)
}

/// Write a single `OxMessage` to an async writer and flush.
pub async fn write_message<W: AsyncWrite + Unpin>(writer: &mut W, msg: &OxMessage) -> Result<()> {
    let frame = Zeroizing::new(encode_message(msg)?);
    writer.write_all(&frame).await?;
    writer.flush().await?;
    Ok(())
}

/// Bounded binary serialization helper using serde_json? No — `oxssh-proto` uses a fast
/// self-contained tagged binary encoder (no reflection bloat, zero external schema drift).
pub fn encode_payload<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(128);
    let mut ser = BinarySerializer { out: &mut out };
    value
        .serialize(&mut ser)
        .map_err(|e| OxError::Protocol(format!("encode failed: {e}")))?;
    Ok(out)
}

pub fn decode_payload<T: DeserializeOwned>(input: &[u8]) -> Result<T> {
    if input.len() > MAX_FRAME_BYTES {
        return Err(OxError::FrameTooLarge {
            actual: input.len(),
            max: MAX_FRAME_BYTES,
        });
    }
    let mut de = BinaryDeserializer { input, pos: 0 };
    let val = T::deserialize(&mut de)
        .map_err(|e| OxError::Protocol(format!("decode failed at byte {}: {e}", de.pos)))?;
    if de.pos != input.len() {
        return Err(OxError::Protocol(format!(
            "trailing bytes after frame decode: {} remaining",
            input.len() - de.pos
        )));
    }
    Ok(val)
}

// ---------------------------------------------------------------------------
// Minimal, deterministic, bounded big-endian binary serde codec
// ---------------------------------------------------------------------------

use serde::{de, ser};
use std::fmt;

#[derive(Debug)]
struct CodecErr(String);

impl fmt::Display for CodecErr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for CodecErr {}
impl ser::Error for CodecErr {
    fn custom<T: fmt::Display>(msg: T) -> Self {
        Self(msg.to_string())
    }
}
impl de::Error for CodecErr {
    fn custom<T: fmt::Display>(msg: T) -> Self {
        Self(msg.to_string())
    }
}

struct BinarySerializer<'a> {
    out: &'a mut Vec<u8>,
}

impl<'a> BinarySerializer<'a> {
    fn write_varint(&mut self, mut v: u64) {
        while v >= 0x80 {
            self.out.push(((v as u8) & 0x7f) | 0x80);
            v >>= 7;
        }
        self.out.push(v as u8);
    }
}

impl<'a, 'b> ser::Serializer for &'a mut BinarySerializer<'b> {
    type Ok = ();
    type Error = CodecErr;
    type SerializeSeq = Self;
    type SerializeTuple = Self;
    type SerializeTupleStruct = Self;
    type SerializeTupleVariant = Self;
    type SerializeMap = Self;
    type SerializeStruct = Self;
    type SerializeStructVariant = Self;

    fn serialize_bool(self, v: bool) -> std::result::Result<(), CodecErr> {
        self.out.push(if v { 1 } else { 0 });
        Ok(())
    }
    fn serialize_i8(self, v: i8) -> std::result::Result<(), CodecErr> {
        self.out.push(v as u8);
        Ok(())
    }
    fn serialize_i16(self, v: i16) -> std::result::Result<(), CodecErr> {
        self.out.extend_from_slice(&v.to_be_bytes());
        Ok(())
    }
    fn serialize_i32(self, v: i32) -> std::result::Result<(), CodecErr> {
        self.out.extend_from_slice(&v.to_be_bytes());
        Ok(())
    }
    fn serialize_i64(self, v: i64) -> std::result::Result<(), CodecErr> {
        self.out.extend_from_slice(&v.to_be_bytes());
        Ok(())
    }
    fn serialize_u8(self, v: u8) -> std::result::Result<(), CodecErr> {
        self.out.push(v);
        Ok(())
    }
    fn serialize_u16(self, v: u16) -> std::result::Result<(), CodecErr> {
        self.out.extend_from_slice(&v.to_be_bytes());
        Ok(())
    }
    fn serialize_u32(self, v: u32) -> std::result::Result<(), CodecErr> {
        self.out.extend_from_slice(&v.to_be_bytes());
        Ok(())
    }
    fn serialize_u64(self, v: u64) -> std::result::Result<(), CodecErr> {
        self.out.extend_from_slice(&v.to_be_bytes());
        Ok(())
    }
    fn serialize_f32(self, v: f32) -> std::result::Result<(), CodecErr> {
        self.out.extend_from_slice(&v.to_be_bytes());
        Ok(())
    }
    fn serialize_f64(self, v: f64) -> std::result::Result<(), CodecErr> {
        self.out.extend_from_slice(&v.to_be_bytes());
        Ok(())
    }
    fn serialize_char(self, v: char) -> std::result::Result<(), CodecErr> {
        self.serialize_u32(v as u32)
    }
    fn serialize_str(self, v: &str) -> std::result::Result<(), CodecErr> {
        self.write_varint(v.len() as u64);
        self.out.extend_from_slice(v.as_bytes());
        Ok(())
    }
    fn serialize_bytes(self, v: &[u8]) -> std::result::Result<(), CodecErr> {
        self.write_varint(v.len() as u64);
        self.out.extend_from_slice(v);
        Ok(())
    }
    fn serialize_none(self) -> std::result::Result<(), CodecErr> {
        self.out.push(0);
        Ok(())
    }
    fn serialize_some<T: ?Sized + Serialize>(self, v: &T) -> std::result::Result<(), CodecErr> {
        self.out.push(1);
        v.serialize(self)
    }
    fn serialize_unit(self) -> std::result::Result<(), CodecErr> {
        Ok(())
    }
    fn serialize_unit_struct(self, _name: &'static str) -> std::result::Result<(), CodecErr> {
        Ok(())
    }
    fn serialize_unit_variant(
        self,
        _name: &'static str,
        variant_index: u32,
        _variant: &'static str,
    ) -> std::result::Result<(), CodecErr> {
        self.write_varint(variant_index as u64);
        Ok(())
    }
    fn serialize_newtype_struct<T: ?Sized + Serialize>(
        self,
        _name: &'static str,
        v: &T,
    ) -> std::result::Result<(), CodecErr> {
        v.serialize(self)
    }
    fn serialize_newtype_variant<T: ?Sized + Serialize>(
        self,
        _name: &'static str,
        variant_index: u32,
        _variant: &'static str,
        v: &T,
    ) -> std::result::Result<(), CodecErr> {
        self.write_varint(variant_index as u64);
        v.serialize(self)
    }
    fn serialize_seq(self, len: Option<usize>) -> std::result::Result<Self::SerializeSeq, CodecErr> {
        let len = len.ok_or_else(|| CodecErr("sequence length required".into()))?;
        self.write_varint(len as u64);
        Ok(self)
    }
    fn serialize_tuple(self, _len: usize) -> std::result::Result<Self::SerializeTuple, CodecErr> {
        Ok(self)
    }
    fn serialize_tuple_struct(
        self,
        _name: &'static str,
        _len: usize,
    ) -> std::result::Result<Self::SerializeTupleStruct, CodecErr> {
        Ok(self)
    }
    fn serialize_tuple_variant(
        self,
        _name: &'static str,
        variant_index: u32,
        _variant: &'static str,
        _len: usize,
    ) -> std::result::Result<Self::SerializeTupleVariant, CodecErr> {
        self.write_varint(variant_index as u64);
        Ok(self)
    }
    fn serialize_map(self, len: Option<usize>) -> std::result::Result<Self::SerializeMap, CodecErr> {
        let len = len.ok_or_else(|| CodecErr("map length required".into()))?;
        self.write_varint(len as u64);
        Ok(self)
    }
    fn serialize_struct(
        self,
        _name: &'static str,
        _len: usize,
    ) -> std::result::Result<Self::SerializeStruct, CodecErr> {
        Ok(self)
    }
    fn serialize_struct_variant(
        self,
        _name: &'static str,
        variant_index: u32,
        _variant: &'static str,
        _len: usize,
    ) -> std::result::Result<Self::SerializeStructVariant, CodecErr> {
        self.write_varint(variant_index as u64);
        Ok(self)
    }
}

impl<'a, 'b> ser::SerializeSeq for &'a mut BinarySerializer<'b> {
    type Ok = ();
    type Error = CodecErr;
    fn serialize_element<T: ?Sized + Serialize>(&mut self, v: &T) -> std::result::Result<(), CodecErr> {
        v.serialize(&mut **self)
    }
    fn end(self) -> std::result::Result<(), CodecErr> {
        Ok(())
    }
}
impl<'a, 'b> ser::SerializeTuple for &'a mut BinarySerializer<'b> {
    type Ok = ();
    type Error = CodecErr;
    fn serialize_element<T: ?Sized + Serialize>(&mut self, v: &T) -> std::result::Result<(), CodecErr> {
        v.serialize(&mut **self)
    }
    fn end(self) -> std::result::Result<(), CodecErr> {
        Ok(())
    }
}
impl<'a, 'b> ser::SerializeTupleStruct for &'a mut BinarySerializer<'b> {
    type Ok = ();
    type Error = CodecErr;
    fn serialize_field<T: ?Sized + Serialize>(&mut self, v: &T) -> std::result::Result<(), CodecErr> {
        v.serialize(&mut **self)
    }
    fn end(self) -> std::result::Result<(), CodecErr> {
        Ok(())
    }
}
impl<'a, 'b> ser::SerializeTupleVariant for &'a mut BinarySerializer<'b> {
    type Ok = ();
    type Error = CodecErr;
    fn serialize_field<T: ?Sized + Serialize>(&mut self, v: &T) -> std::result::Result<(), CodecErr> {
        v.serialize(&mut **self)
    }
    fn end(self) -> std::result::Result<(), CodecErr> {
        Ok(())
    }
}
impl<'a, 'b> ser::SerializeMap for &'a mut BinarySerializer<'b> {
    type Ok = ();
    type Error = CodecErr;
    fn serialize_key<T: ?Sized + Serialize>(&mut self, k: &T) -> std::result::Result<(), CodecErr> {
        k.serialize(&mut **self)
    }
    fn serialize_value<T: ?Sized + Serialize>(&mut self, v: &T) -> std::result::Result<(), CodecErr> {
        v.serialize(&mut **self)
    }
    fn end(self) -> std::result::Result<(), CodecErr> {
        Ok(())
    }
}
impl<'a, 'b> ser::SerializeStruct for &'a mut BinarySerializer<'b> {
    type Ok = ();
    type Error = CodecErr;
    fn serialize_field<T: ?Sized + Serialize>(
        &mut self,
        _key: &'static str,
        v: &T,
    ) -> std::result::Result<(), CodecErr> {
        v.serialize(&mut **self)
    }
    fn end(self) -> std::result::Result<(), CodecErr> {
        Ok(())
    }
}
impl<'a, 'b> ser::SerializeStructVariant for &'a mut BinarySerializer<'b> {
    type Ok = ();
    type Error = CodecErr;
    fn serialize_field<T: ?Sized + Serialize>(
        &mut self,
        _key: &'static str,
        v: &T,
    ) -> std::result::Result<(), CodecErr> {
        v.serialize(&mut **self)
    }
    fn end(self) -> std::result::Result<(), CodecErr> {
        Ok(())
    }
}

struct BinaryDeserializer<'de> {
    input: &'de [u8],
    pos: usize,
}

impl<'de> BinaryDeserializer<'de> {
    fn take(&mut self, n: usize) -> std::result::Result<&'de [u8], CodecErr> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| CodecErr("length overflow".into()))?;
        if end > self.input.len() {
            return Err(CodecErr("unexpected EOF".into()));
        }
        let slice = &self.input[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_u8(&mut self) -> std::result::Result<u8, CodecErr> {
        Ok(self.take(1)?[0])
    }

    fn read_varint(&mut self) -> std::result::Result<u64, CodecErr> {
        let mut out = 0u64;
        let mut shift = 0u32;
        for _ in 0..10 {
            let b = self.read_u8()?;
            if shift == 63 && b > 1 {
                return Err(CodecErr("varint overflow".into()));
            }
            if shift != 0 && b == 0 {
                return Err(CodecErr("noncanonical varint".into()));
            }
            out |= ((b & 0x7f) as u64) << shift;
            if b & 0x80 == 0 {
                return Ok(out);
            }
            shift += 7;
        }
        Err(CodecErr("varint overflow".into()))
    }

    fn read_bounded_len(&mut self) -> std::result::Result<usize, CodecErr> {
        let len = usize::try_from(self.read_varint()?)
            .map_err(|_| CodecErr("length overflow".into()))?;
        if len > MAX_FRAME_BYTES || len > self.input.len().saturating_sub(self.pos) {
            return Err(CodecErr(format!("bounded length rejected: {len}")));
        }
        Ok(len)
    }
}

impl<'de> de::Deserializer<'de> for &mut BinaryDeserializer<'de> {
    type Error = CodecErr;

    fn deserialize_any<V: de::Visitor<'de>>(self, _v: V) -> std::result::Result<V::Value, CodecErr> {
        Err(CodecErr("binary format is not self-describing".into()))
    }
    fn deserialize_bool<V: de::Visitor<'de>>(self, v: V) -> std::result::Result<V::Value, CodecErr> {
        match self.read_u8()? {
            0 => v.visit_bool(false),
            1 => v.visit_bool(true),
            b => Err(CodecErr(format!("invalid bool byte {b}"))),
        }
    }
    fn deserialize_i8<V: de::Visitor<'de>>(self, v: V) -> std::result::Result<V::Value, CodecErr> {
        v.visit_i8(self.read_u8()? as i8)
    }
    fn deserialize_i16<V: de::Visitor<'de>>(self, v: V) -> std::result::Result<V::Value, CodecErr> {
        v.visit_i16(i16::from_be_bytes(self.take(2)?.try_into().unwrap()))
    }
    fn deserialize_i32<V: de::Visitor<'de>>(self, v: V) -> std::result::Result<V::Value, CodecErr> {
        v.visit_i32(i32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn deserialize_i64<V: de::Visitor<'de>>(self, v: V) -> std::result::Result<V::Value, CodecErr> {
        v.visit_i64(i64::from_be_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn deserialize_u8<V: de::Visitor<'de>>(self, v: V) -> std::result::Result<V::Value, CodecErr> {
        v.visit_u8(self.read_u8()?)
    }
    fn deserialize_u16<V: de::Visitor<'de>>(self, v: V) -> std::result::Result<V::Value, CodecErr> {
        v.visit_u16(u16::from_be_bytes(self.take(2)?.try_into().unwrap()))
    }
    fn deserialize_u32<V: de::Visitor<'de>>(self, v: V) -> std::result::Result<V::Value, CodecErr> {
        v.visit_u32(u32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn deserialize_u64<V: de::Visitor<'de>>(self, v: V) -> std::result::Result<V::Value, CodecErr> {
        v.visit_u64(u64::from_be_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn deserialize_f32<V: de::Visitor<'de>>(self, v: V) -> std::result::Result<V::Value, CodecErr> {
        v.visit_f32(f32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn deserialize_f64<V: de::Visitor<'de>>(self, v: V) -> std::result::Result<V::Value, CodecErr> {
        v.visit_f64(f64::from_be_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn deserialize_char<V: de::Visitor<'de>>(self, v: V) -> std::result::Result<V::Value, CodecErr> {
        let code = u32::from_be_bytes(self.take(4)?.try_into().unwrap());
        let c = char::from_u32(code).ok_or_else(|| CodecErr("invalid char".into()))?;
        v.visit_char(c)
    }
    fn deserialize_str<V: de::Visitor<'de>>(self, v: V) -> std::result::Result<V::Value, CodecErr> {
        let len = self.read_bounded_len()?;
        let bytes = self.take(len)?;
        let s = std::str::from_utf8(bytes).map_err(|e| CodecErr(e.to_string()))?;
        v.visit_borrowed_str(s)
    }
    fn deserialize_string<V: de::Visitor<'de>>(self, v: V) -> std::result::Result<V::Value, CodecErr> {
        self.deserialize_str(v)
    }
    fn deserialize_bytes<V: de::Visitor<'de>>(self, v: V) -> std::result::Result<V::Value, CodecErr> {
        let len = self.read_bounded_len()?;
        v.visit_borrowed_bytes(self.take(len)?)
    }
    fn deserialize_byte_buf<V: de::Visitor<'de>>(
        self,
        v: V,
    ) -> std::result::Result<V::Value, CodecErr> {
        let len = self.read_bounded_len()?;
        v.visit_byte_buf(self.take(len)?.to_vec())
    }
    fn deserialize_option<V: de::Visitor<'de>>(
        self,
        v: V,
    ) -> std::result::Result<V::Value, CodecErr> {
        match self.read_u8()? {
            0 => v.visit_none(),
            1 => v.visit_some(self),
            b => Err(CodecErr(format!("invalid option tag {b}"))),
        }
    }
    fn deserialize_unit<V: de::Visitor<'de>>(self, v: V) -> std::result::Result<V::Value, CodecErr> {
        v.visit_unit()
    }
    fn deserialize_unit_struct<V: de::Visitor<'de>>(
        self,
        _name: &'static str,
        v: V,
    ) -> std::result::Result<V::Value, CodecErr> {
        v.visit_unit()
    }
    fn deserialize_newtype_struct<V: de::Visitor<'de>>(
        self,
        _name: &'static str,
        v: V,
    ) -> std::result::Result<V::Value, CodecErr> {
        v.visit_newtype_struct(self)
    }
    fn deserialize_seq<V: de::Visitor<'de>>(self, v: V) -> std::result::Result<V::Value, CodecErr> {
        let len = usize::try_from(self.read_varint()?)
            .map_err(|_| CodecErr("length overflow".into()))?;
        // Every element consumes at least 1 byte (or is unit, capped strictly to prevent OOM).
        if len > MAX_FRAME_BYTES {
            return Err(CodecErr(format!("sequence length exceeds cap: {len}")));
        }
        v.visit_seq(SeqAccess { de: self, remaining: len })
    }
    fn deserialize_tuple<V: de::Visitor<'de>>(
        self,
        len: usize,
        v: V,
    ) -> std::result::Result<V::Value, CodecErr> {
        v.visit_seq(SeqAccess { de: self, remaining: len })
    }
    fn deserialize_tuple_struct<V: de::Visitor<'de>>(
        self,
        _name: &'static str,
        len: usize,
        v: V,
    ) -> std::result::Result<V::Value, CodecErr> {
        v.visit_seq(SeqAccess { de: self, remaining: len })
    }
    fn deserialize_map<V: de::Visitor<'de>>(self, v: V) -> std::result::Result<V::Value, CodecErr> {
        let len = usize::try_from(self.read_varint()?)
            .map_err(|_| CodecErr("length overflow".into()))?;
        if len > MAX_FRAME_BYTES {
            return Err(CodecErr(format!("map length exceeds cap: {len}")));
        }
        v.visit_map(MapAccess { de: self, remaining: len })
    }
    fn deserialize_struct<V: de::Visitor<'de>>(
        self,
        _name: &'static str,
        fields: &'static [&'static str],
        v: V,
    ) -> std::result::Result<V::Value, CodecErr> {
        v.visit_seq(SeqAccess { de: self, remaining: fields.len() })
    }
    fn deserialize_enum<V: de::Visitor<'de>>(
        self,
        _name: &'static str,
        _variants: &'static [&'static str],
        v: V,
    ) -> std::result::Result<V::Value, CodecErr> {
        v.visit_enum(EnumAccess { de: self })
    }
    fn deserialize_identifier<V: de::Visitor<'de>>(
        self,
        v: V,
    ) -> std::result::Result<V::Value, CodecErr> {
        let idx = u32::try_from(self.read_varint()?)
            .map_err(|_| CodecErr("enum tag overflow".into()))?;
        v.visit_u32(idx)
    }
    fn deserialize_ignored_any<V: de::Visitor<'de>>(
        self,
        _v: V,
    ) -> std::result::Result<V::Value, CodecErr> {
        Err(CodecErr("ignored_any unsupported in binary codec".into()))
    }
}

struct SeqAccess<'a, 'de> {
    de: &'a mut BinaryDeserializer<'de>,
    remaining: usize,
}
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

struct MapAccess<'a, 'de> {
    de: &'a mut BinaryDeserializer<'de>,
    remaining: usize,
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

struct EnumAccess<'a, 'de> {
    de: &'a mut BinaryDeserializer<'de>,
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

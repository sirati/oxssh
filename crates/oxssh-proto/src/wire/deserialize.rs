use super::*;

impl<'de> de::Deserializer<'de> for &mut BinaryDeserializer<'de> {
    type Error = CodecErr;

    fn deserialize_any<V: de::Visitor<'de>>(
        self,
        _v: V,
    ) -> std::result::Result<V::Value, CodecErr> {
        Err(CodecErr("binary format is not self-describing".into()))
    }
    fn deserialize_bool<V: de::Visitor<'de>>(
        self,
        v: V,
    ) -> std::result::Result<V::Value, CodecErr> {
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
    fn deserialize_char<V: de::Visitor<'de>>(
        self,
        v: V,
    ) -> std::result::Result<V::Value, CodecErr> {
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
    fn deserialize_string<V: de::Visitor<'de>>(
        self,
        v: V,
    ) -> std::result::Result<V::Value, CodecErr> {
        self.deserialize_str(v)
    }
    fn deserialize_bytes<V: de::Visitor<'de>>(
        self,
        v: V,
    ) -> std::result::Result<V::Value, CodecErr> {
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
    fn deserialize_unit<V: de::Visitor<'de>>(
        self,
        v: V,
    ) -> std::result::Result<V::Value, CodecErr> {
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
        let len =
            usize::try_from(self.read_varint()?).map_err(|_| CodecErr("length overflow".into()))?;
        // Every element consumes at least 1 byte (or is unit, capped strictly to prevent OOM).
        if len > MAX_FRAME_BYTES {
            return Err(CodecErr(format!("sequence length exceeds cap: {len}")));
        }
        v.visit_seq(SeqAccess {
            de: self,
            remaining: len,
        })
    }
    fn deserialize_tuple<V: de::Visitor<'de>>(
        self,
        len: usize,
        v: V,
    ) -> std::result::Result<V::Value, CodecErr> {
        v.visit_seq(SeqAccess {
            de: self,
            remaining: len,
        })
    }
    fn deserialize_tuple_struct<V: de::Visitor<'de>>(
        self,
        _name: &'static str,
        len: usize,
        v: V,
    ) -> std::result::Result<V::Value, CodecErr> {
        v.visit_seq(SeqAccess {
            de: self,
            remaining: len,
        })
    }
    fn deserialize_map<V: de::Visitor<'de>>(self, v: V) -> std::result::Result<V::Value, CodecErr> {
        let len =
            usize::try_from(self.read_varint()?).map_err(|_| CodecErr("length overflow".into()))?;
        if len > MAX_FRAME_BYTES {
            return Err(CodecErr(format!("map length exceeds cap: {len}")));
        }
        v.visit_map(MapAccess {
            de: self,
            remaining: len,
        })
    }
    fn deserialize_struct<V: de::Visitor<'de>>(
        self,
        _name: &'static str,
        fields: &'static [&'static str],
        v: V,
    ) -> std::result::Result<V::Value, CodecErr> {
        v.visit_seq(SeqAccess {
            de: self,
            remaining: fields.len(),
        })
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
        let idx =
            u32::try_from(self.read_varint()?).map_err(|_| CodecErr("enum tag overflow".into()))?;
        v.visit_u32(idx)
    }
    fn deserialize_ignored_any<V: de::Visitor<'de>>(
        self,
        _v: V,
    ) -> std::result::Result<V::Value, CodecErr> {
        Err(CodecErr("ignored_any unsupported in binary codec".into()))
    }
}

use super::*;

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
    fn serialize_seq(
        self,
        len: Option<usize>,
    ) -> std::result::Result<Self::SerializeSeq, CodecErr> {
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
    fn serialize_map(
        self,
        len: Option<usize>,
    ) -> std::result::Result<Self::SerializeMap, CodecErr> {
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
    fn serialize_element<T: ?Sized + Serialize>(
        &mut self,
        v: &T,
    ) -> std::result::Result<(), CodecErr> {
        v.serialize(&mut **self)
    }
    fn end(self) -> std::result::Result<(), CodecErr> {
        Ok(())
    }
}

impl<'a, 'b> ser::SerializeTuple for &'a mut BinarySerializer<'b> {
    type Ok = ();
    type Error = CodecErr;
    fn serialize_element<T: ?Sized + Serialize>(
        &mut self,
        v: &T,
    ) -> std::result::Result<(), CodecErr> {
        v.serialize(&mut **self)
    }
    fn end(self) -> std::result::Result<(), CodecErr> {
        Ok(())
    }
}

impl<'a, 'b> ser::SerializeTupleStruct for &'a mut BinarySerializer<'b> {
    type Ok = ();
    type Error = CodecErr;
    fn serialize_field<T: ?Sized + Serialize>(
        &mut self,
        v: &T,
    ) -> std::result::Result<(), CodecErr> {
        v.serialize(&mut **self)
    }
    fn end(self) -> std::result::Result<(), CodecErr> {
        Ok(())
    }
}

impl<'a, 'b> ser::SerializeTupleVariant for &'a mut BinarySerializer<'b> {
    type Ok = ();
    type Error = CodecErr;
    fn serialize_field<T: ?Sized + Serialize>(
        &mut self,
        v: &T,
    ) -> std::result::Result<(), CodecErr> {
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
    fn serialize_value<T: ?Sized + Serialize>(
        &mut self,
        v: &T,
    ) -> std::result::Result<(), CodecErr> {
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

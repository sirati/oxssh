use super::*;

pub(super) fn decode_payload(record_type: u8, src: &mut &[u8]) -> Result<RichRecord> {
    match record_type {
        TAG_STREAM_DATA => {
            let bytes = read_bytes(src)?;
            Ok(RichRecord::StreamData { bytes })
        }
        TAG_OBJ_OPEN => {
            let obj_id = read_u64(src)?;
            let total_len = read_opt_u64(src)?;
            let mode = ObjectDeliveryMode::from_tag(read_u8(src)?)?;
            let codec = ObjectCodec::decode(src)?;
            let prio = read_u32(src)?;
            let deps = read_deps(src, obj_id)?;
            let regen = read_bool(src)?;
            Ok(RichRecord::ObjOpen {
                obj_id,
                total_len,
                mode,
                codec,
                prio,
                deps,
                regen,
            })
        }
        TAG_OBJ_DATA => {
            let obj_id = read_u64(src)?;
            let offset = read_u64(src)?;
            let bytes = read_bytes(src)?;
            Ok(RichRecord::ObjData {
                obj_id,
                offset,
                bytes,
            })
        }
        TAG_SPLICE => {
            let obj_id = read_u64(src)?;
            let offset = read_u64(src)?;
            let len = read_u64(src)?;
            Ok(RichRecord::Splice {
                obj_id,
                offset,
                len,
            })
        }
        TAG_BATCH_HINT => {
            let remaining_objects = read_u64(src)?;
            let remaining_bytes = read_u64(src)?;
            Ok(RichRecord::BatchHint {
                remaining_objects,
                remaining_bytes,
            })
        }
        TAG_OBJ_END => {
            let obj_id = read_u64(src)?;
            let has_hash = read_bool(src)?;
            let blake3 = if has_hash {
                Some(read_hash32(src)?)
            } else {
                None
            };
            Ok(RichRecord::ObjEnd { obj_id, blake3 })
        }
        TAG_OBJ_ABORT => {
            let obj_id = read_u64(src)?;
            let reason = read_string(src)?;
            Ok(RichRecord::ObjAbort { obj_id, reason })
        }
        TAG_ACCEPT => {
            let version = read_u8(src)?;
            let count = read_u32(src)? as usize;
            if count > MAX_ACCEPT_FEATURES {
                return Err(RichError::TooManyFeatures {
                    count,
                    max: MAX_ACCEPT_FEATURES,
                });
            }
            let mut features = Vec::with_capacity(count);
            for _ in 0..count {
                features.push(read_string(src)?);
            }
            let max_tx_ram = read_u64(src)?;
            let max_rx_ram = read_u64(src)?;
            let path_count = read_u16(src)?;
            Ok(RichRecord::Accept {
                version,
                features,
                max_tx_ram,
                max_rx_ram,
                path_count,
            })
        }
        TAG_DECLINE => {
            let reason = read_string(src)?;
            Ok(RichRecord::Decline { reason })
        }
        TAG_CREDIT => {
            let add_bytes = read_u64(src)?;
            Ok(RichRecord::Credit { add_bytes })
        }
        TAG_REFILL => {
            let obj_id = read_u64(src)?;
            let offset = read_u64(src)?;
            let len = read_u64(src)?;
            Ok(RichRecord::Refill {
                obj_id,
                offset,
                len,
            })
        }
        TAG_OBJ_COMMITTED => {
            let obj_id = read_u64(src)?;
            let ok = read_bool(src)?;
            let message = read_string(src)?;
            Ok(RichRecord::ObjCommitted {
                obj_id,
                ok,
                message,
            })
        }
        TAG_STATS => {
            let tx_bytes = read_u64(src)?;
            let rx_bytes = read_u64(src)?;
            let srtt_ms = read_u32(src)?;
            let loss_ppm = read_u32(src)?;
            let inflight_bytes = read_u64(src)?;
            Ok(RichRecord::Stats {
                tx_bytes,
                rx_bytes,
                srtt_ms,
                loss_ppm,
                inflight_bytes,
            })
        }
        TAG_OBJ_INCOMING => {
            let obj_id = read_u64(src)?;
            let total_len = read_opt_u64(src)?;
            let mode = ObjectDeliveryMode::from_tag(read_u8(src)?)?;
            let prio = read_u32(src)?;
            let deps = read_deps(src, obj_id)?;
            Ok(RichRecord::ObjIncoming {
                obj_id,
                total_len,
                mode,
                prio,
                deps,
            })
        }
        TAG_OBJ_COMPLETE => {
            let obj_id = read_u64(src)?;
            let blake3 = read_hash32(src)?;
            let total_len = read_u64(src)?;
            Ok(RichRecord::ObjComplete {
                obj_id,
                blake3,
                total_len,
            })
        }
        TAG_COMMIT => {
            let obj_id = read_u64(src)?;
            let ok = read_bool(src)?;
            let message = read_string(src)?;
            Ok(RichRecord::Commit {
                obj_id,
                ok,
                message,
            })
        }
        other => Err(RichError::UnknownRecordType(other)),
    }
}

pub(super) fn put_opt_u64(dst: &mut BytesMut, value: Option<u64>) {
    match value {
        None => dst.put_u8(0),
        Some(v) => {
            dst.put_u8(1);
            dst.put_u64(v);
        }
    }
}

pub(super) fn put_bytes(dst: &mut BytesMut, bytes: &[u8]) {
    dst.put_u32(bytes.len() as u32);
    dst.put_slice(bytes);
}

pub(super) fn put_string(dst: &mut BytesMut, s: &str) {
    dst.put_u32(s.len() as u32);
    dst.put_slice(s.as_bytes());
}

pub(super) fn ensure_remaining(src: &[u8], need: usize) -> Result<()> {
    if src.len() < need {
        return Err(RichError::TruncatedFrame {
            expected: need,
            actual: src.len(),
        });
    }
    Ok(())
}

pub(super) fn read_u8(src: &mut &[u8]) -> Result<u8> {
    ensure_remaining(src, 1)?;
    Ok(src.get_u8())
}

pub(super) fn read_u16(src: &mut &[u8]) -> Result<u16> {
    ensure_remaining(src, 2)?;
    Ok(src.get_u16())
}

pub(super) fn read_u32(src: &mut &[u8]) -> Result<u32> {
    ensure_remaining(src, 4)?;
    Ok(src.get_u32())
}

pub(super) fn read_u64(src: &mut &[u8]) -> Result<u64> {
    ensure_remaining(src, 8)?;
    Ok(src.get_u64())
}

pub(super) fn read_bool(src: &mut &[u8]) -> Result<bool> {
    match read_u8(src)? {
        0 => Ok(false),
        1 => Ok(true),
        tag => Err(RichError::InvalidEnumTag { kind: "bool", tag }),
    }
}

pub(super) fn read_opt_u64(src: &mut &[u8]) -> Result<Option<u64>> {
    if read_bool(src)? {
        Ok(Some(read_u64(src)?))
    } else {
        Ok(None)
    }
}

pub(super) fn read_hash32(src: &mut &[u8]) -> Result<[u8; 32]> {
    ensure_remaining(src, 32)?;
    let mut out = [0u8; 32];
    src.copy_to_slice(&mut out);
    Ok(out)
}

pub(super) fn read_bytes(src: &mut &[u8]) -> Result<Bytes> {
    let len = read_u32(src)? as usize;
    ensure_remaining(src, len)?;
    let out = Bytes::copy_from_slice(&src[..len]);
    src.advance(len);
    Ok(out)
}

pub(super) fn read_string(src: &mut &[u8]) -> Result<String> {
    let len = read_u32(src)? as usize;
    if len > MAX_STRING_BYTES {
        return Err(RichError::InvalidField(format!(
            "string length {len} exceeds maximum {MAX_STRING_BYTES}"
        )));
    }
    ensure_remaining(src, len)?;
    let slice = &src[..len];
    let s = std::str::from_utf8(slice)
        .map_err(|err| RichError::InvalidUtf8(err.to_string()))?
        .to_string();
    src.advance(len);
    Ok(s)
}

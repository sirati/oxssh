use super::*;

pub(super) fn encode_payload(record: &RichRecord, dst: &mut BytesMut) {
    match record {
        RichRecord::StreamData { bytes } => {
            put_bytes(dst, bytes);
        }
        RichRecord::ObjOpen {
            obj_id,
            total_len,
            mode,
            codec,
            prio,
            deps,
            regen,
        } => {
            dst.put_u64(*obj_id);
            put_opt_u64(dst, *total_len);
            dst.put_u8(*mode as u8);
            codec.encode(dst);
            dst.put_u32(*prio);
            dst.put_u32(deps.len() as u32);
            for &dep in deps {
                dst.put_u64(dep);
            }
            dst.put_u8(u8::from(*regen));
        }
        RichRecord::ObjData {
            obj_id,
            offset,
            bytes,
        } => {
            dst.put_u64(*obj_id);
            dst.put_u64(*offset);
            put_bytes(dst, bytes);
        }
        RichRecord::Splice {
            obj_id,
            offset,
            len,
        }
        | RichRecord::Refill {
            obj_id,
            offset,
            len,
        } => {
            dst.put_u64(*obj_id);
            dst.put_u64(*offset);
            dst.put_u64(*len);
        }
        RichRecord::BatchHint {
            remaining_objects,
            remaining_bytes,
        } => {
            dst.put_u64(*remaining_objects);
            dst.put_u64(*remaining_bytes);
        }
        RichRecord::ObjEnd { obj_id, blake3 } => {
            dst.put_u64(*obj_id);
            match blake3 {
                None => dst.put_u8(0),
                Some(digest) => {
                    dst.put_u8(1);
                    dst.put_slice(digest);
                }
            }
        }
        RichRecord::ObjAbort { obj_id, reason } => {
            dst.put_u64(*obj_id);
            put_string(dst, reason);
        }
        RichRecord::Accept {
            version,
            features,
            max_tx_ram,
            max_rx_ram,
            path_count,
        } => {
            dst.put_u8(*version);
            dst.put_u32(features.len() as u32);
            for f in features {
                put_string(dst, f);
            }
            dst.put_u64(*max_tx_ram);
            dst.put_u64(*max_rx_ram);
            dst.put_u16(*path_count);
        }
        RichRecord::Decline { reason } => {
            put_string(dst, reason);
        }
        RichRecord::Credit { add_bytes } => {
            dst.put_u64(*add_bytes);
        }
        RichRecord::ObjCommitted {
            obj_id,
            ok,
            message,
        }
        | RichRecord::Commit {
            obj_id,
            ok,
            message,
        } => {
            dst.put_u64(*obj_id);
            dst.put_u8(u8::from(*ok));
            put_string(dst, message);
        }
        RichRecord::Stats {
            tx_bytes,
            rx_bytes,
            srtt_ms,
            loss_ppm,
            inflight_bytes,
        } => {
            dst.put_u64(*tx_bytes);
            dst.put_u64(*rx_bytes);
            dst.put_u32(*srtt_ms);
            dst.put_u32(*loss_ppm);
            dst.put_u64(*inflight_bytes);
        }
        RichRecord::ObjIncoming {
            obj_id,
            total_len,
            mode,
            prio,
            deps,
        } => {
            dst.put_u64(*obj_id);
            put_opt_u64(dst, *total_len);
            dst.put_u8(*mode as u8);
            dst.put_u32(*prio);
            dst.put_u32(deps.len() as u32);
            for &dep in deps {
                dst.put_u64(dep);
            }
        }
        RichRecord::ObjComplete {
            obj_id,
            blake3,
            total_len,
        } => {
            dst.put_u64(*obj_id);
            dst.put_slice(blake3);
            dst.put_u64(*total_len);
        }
    }
}

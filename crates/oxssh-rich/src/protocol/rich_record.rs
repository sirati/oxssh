use super::*;

impl RichRecord {
    /// Wire discriminant tag for this record variant.
    pub fn record_type(&self) -> u8 {
        match self {
            Self::StreamData { .. } => TAG_STREAM_DATA,
            Self::ObjOpen { .. } => TAG_OBJ_OPEN,
            Self::ObjData { .. } => TAG_OBJ_DATA,
            Self::Splice { .. } => TAG_SPLICE,
            Self::BatchHint { .. } => TAG_BATCH_HINT,
            Self::ObjEnd { .. } => TAG_OBJ_END,
            Self::ObjAbort { .. } => TAG_OBJ_ABORT,
            Self::Accept { .. } => TAG_ACCEPT,
            Self::Decline { .. } => TAG_DECLINE,
            Self::Credit { .. } => TAG_CREDIT,
            Self::Refill { .. } => TAG_REFILL,
            Self::ObjCommitted { .. } => TAG_OBJ_COMMITTED,
            Self::Stats { .. } => TAG_STATS,
            Self::ObjIncoming { .. } => TAG_OBJ_INCOMING,
            Self::ObjComplete { .. } => TAG_OBJ_COMPLETE,
            Self::Commit { .. } => TAG_COMMIT,
        }
    }

    /// Short static name of this record variant for diagnostics.
    pub fn kind_name(&self) -> &'static str {
        match self {
            Self::StreamData { .. } => "StreamData",
            Self::ObjOpen { .. } => "ObjOpen",
            Self::ObjData { .. } => "ObjData",
            Self::Splice { .. } => "Splice",
            Self::BatchHint { .. } => "BatchHint",
            Self::ObjEnd { .. } => "ObjEnd",
            Self::ObjAbort { .. } => "ObjAbort",
            Self::Accept { .. } => "Accept",
            Self::Decline { .. } => "Decline",
            Self::Credit { .. } => "Credit",
            Self::Refill { .. } => "Refill",
            Self::ObjCommitted { .. } => "ObjCommitted",
            Self::Stats { .. } => "Stats",
            Self::ObjIncoming { .. } => "ObjIncoming",
            Self::ObjComplete { .. } => "ObjComplete",
            Self::Commit { .. } => "Commit",
        }
    }

    /// Validate structural invariants (acyclic DAG dependencies, field caps,
    /// range overflow, and codec parameters).
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::StreamData { .. } | Self::BatchHint { .. } | Self::ObjEnd { .. } => Ok(()),
            Self::ObjOpen {
                obj_id,
                codec,
                deps,
                ..
            } => {
                validate_dag_deps(*obj_id, deps)?;
                if let ObjectCodec::ZstdFrames { frame_size } = codec {
                    validate_zstd_frame_size(*frame_size)?;
                }
                Ok(())
            }
            Self::ObjData { offset, bytes, .. } => {
                offset.checked_add(bytes.len() as u64).ok_or_else(|| {
                    RichError::InvalidField("ObjData offset + len overflows u64".into())
                })?;
                Ok(())
            }
            Self::Splice { offset, len, .. } => {
                offset.checked_add(*len).ok_or_else(|| {
                    RichError::InvalidField("Splice offset + len overflows u64".into())
                })?;
                Ok(())
            }
            Self::Refill { offset, len, .. } => {
                offset.checked_add(*len).ok_or_else(|| {
                    RichError::InvalidField("Refill offset + len overflows u64".into())
                })?;
                Ok(())
            }
            Self::ObjAbort { reason, .. } | Self::Decline { reason } => {
                validate_string_len(reason, "reason")
            }
            Self::Accept {
                version, features, ..
            } => {
                if *version != APP_TRANSPORT_VERSION {
                    return Err(RichError::UnsupportedVersion {
                        got: *version,
                        expected: APP_TRANSPORT_VERSION,
                    });
                }
                if features.len() > MAX_ACCEPT_FEATURES {
                    return Err(RichError::TooManyFeatures {
                        count: features.len(),
                        max: MAX_ACCEPT_FEATURES,
                    });
                }
                for f in features {
                    validate_string_len(f, "feature")?;
                }
                Ok(())
            }
            Self::Credit { .. } | Self::Stats { .. } | Self::ObjComplete { .. } => Ok(()),
            Self::ObjCommitted { message, .. } | Self::Commit { message, .. } => {
                validate_string_len(message, "message")
            }
            Self::ObjIncoming { obj_id, deps, .. } => validate_dag_deps(*obj_id, deps),
        }
    }
}

/// Enforce the strict acyclic DAG invariant (`deps.len() <= MAX_OBJECT_DEPS` and
/// every `dep < obj_id`).
pub fn validate_dag_deps(obj_id: u64, deps: &[u64]) -> Result<()> {
    if deps.len() > MAX_OBJECT_DEPS {
        return Err(RichError::TooManyDependencies {
            count: deps.len(),
            max: MAX_OBJECT_DEPS,
        });
    }
    for &dep in deps {
        if dep >= obj_id {
            return Err(RichError::InvalidDagDependency { obj_id, dep });
        }
    }
    Ok(())
}

/// Parse a `ssh -Q oxssh-rich` capability banner line into `(version, features)`.
pub fn parse_capability_query_line(line: &str) -> Result<(u8, Vec<String>)> {
    let trimmed = line.trim();
    let mut parts = trimmed.split_whitespace();
    let prefix = parts
        .next()
        .ok_or_else(|| RichError::InvalidField("empty capability banner".into()))?;
    if prefix != "oxssh-rich" {
        return Err(RichError::InvalidField(format!(
            "unexpected capability banner prefix: {prefix}"
        )));
    }
    let version_str = parts
        .next()
        .ok_or_else(|| RichError::InvalidField("missing capability banner version".into()))?;
    let version: u8 = version_str
        .parse()
        .map_err(|_| RichError::InvalidField(format!("invalid version: {version_str}")))?;
    if version != APP_TRANSPORT_VERSION {
        return Err(RichError::UnsupportedVersion {
            got: version,
            expected: APP_TRANSPORT_VERSION,
        });
    }
    let features = match parts.next() {
        Some(csv) => {
            let list: Vec<String> = csv
                .split(',')
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect();
            if list.len() > MAX_ACCEPT_FEATURES {
                return Err(RichError::TooManyFeatures {
                    count: list.len(),
                    max: MAX_ACCEPT_FEATURES,
                });
            }
            list
        }
        None => Vec::new(),
    };
    if parts.next().is_some() {
        return Err(RichError::InvalidField(
            "unexpected trailing tokens in capability banner".into(),
        ));
    }
    Ok((version, features))
}

/// Validate a record and compute its exact encoded frame body length (excluding the
/// 4-byte length prefix), rejecting oversized frames without allocating.
pub fn validate_record_wire_size(record: &RichRecord) -> Result<usize> {
    record.validate()?;
    let payload_len = encoded_payload_len(record)?;
    let body_len =
        RICH_FRAME_HEADER_BYTES
            .checked_add(payload_len)
            .ok_or(RichError::RecordTooLarge {
                len: usize::MAX,
                max: MAX_RICH_RECORD_BYTES,
            })?;
    if body_len > MAX_RICH_RECORD_BYTES {
        return Err(RichError::RecordTooLarge {
            len: body_len,
            max: MAX_RICH_RECORD_BYTES,
        });
    }
    Ok(body_len)
}

/// Encode a `RichFrame` (including the leading 4-byte big-endian length prefix)
/// into `dst`.
pub fn encode_rich_frame_into(frame: &RichFrame, dst: &mut BytesMut) -> Result<()> {
    if frame.version != APP_TRANSPORT_VERSION {
        return Err(RichError::UnsupportedVersion {
            got: frame.version,
            expected: APP_TRANSPORT_VERSION,
        });
    }
    let body_len = validate_record_wire_size(&frame.record)?;

    dst.reserve(RICH_FRAME_PREFIX_BYTES + body_len);
    dst.put_u32(body_len as u32);
    dst.put_u8(frame.version);
    dst.put_u8(frame.record.record_type());
    dst.put_u16(frame.flags);
    dst.put_u64(frame.seq);
    encode_payload(&frame.record, dst);
    Ok(())
}

/// Encode a `RichFrame` (with its leading 4-byte length prefix) into an immutable `Bytes`.
pub fn encode_rich_frame(frame: &RichFrame) -> Result<Bytes> {
    let mut buf = BytesMut::new();
    encode_rich_frame_into(frame, &mut buf)?;
    Ok(buf.freeze())
}

/// Decode a length-prefixed wire slice (`[u32 len][header][payload]`).
pub fn decode_rich_frame_with_prefix(wire: &[u8]) -> Result<RichFrame> {
    if wire.len() < RICH_FRAME_PREFIX_BYTES {
        return Err(RichError::TruncatedFrame {
            expected: RICH_FRAME_PREFIX_BYTES,
            actual: wire.len(),
        });
    }
    let body_len = u32::from_be_bytes([wire[0], wire[1], wire[2], wire[3]]) as usize;
    if body_len > MAX_RICH_RECORD_BYTES {
        return Err(RichError::RecordTooLarge {
            len: body_len,
            max: MAX_RICH_RECORD_BYTES,
        });
    }
    if body_len < RICH_FRAME_HEADER_BYTES {
        return Err(RichError::TruncatedFrame {
            expected: RICH_FRAME_HEADER_BYTES,
            actual: body_len,
        });
    }
    let expected_total = RICH_FRAME_PREFIX_BYTES + body_len;
    if wire.len() < expected_total {
        return Err(RichError::TruncatedFrame {
            expected: expected_total,
            actual: wire.len(),
        });
    }
    if wire.len() > expected_total {
        return Err(RichError::TrailingBytes {
            count: wire.len() - expected_total,
        });
    }
    decode_rich_frame(&wire[RICH_FRAME_PREFIX_BYTES..])
}

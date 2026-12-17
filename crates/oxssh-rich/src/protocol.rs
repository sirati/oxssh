//! Binary wire framing and records for the generic `OxAppTransport v1` local IPC protocol.
//!
//! Frame wire layout (big-endian):
//! - `u32`: frame body length (`12 + payload.len()`, strictly `<= MAX_RICH_RECORD_BYTES`)
//! - `u8`: protocol version (`APP_TRANSPORT_VERSION = 1`)
//! - `u8`: record type discriminant
//! - `u16`: flags bitmask
//! - `u64`: monotonic sequence number
//! - `[u8; payload_len]`: type-specific binary payload

use bytes::{Buf, BufMut, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::error::{Result, RichError};

/// Wire version for `OxAppTransport v1`.
pub const APP_TRANSPORT_VERSION: u8 = 1;

/// Exact capability banner line printed by `oxssh -Q oxssh-rich`.
pub const RICH_CAPABILITY_QUERY_LINE: &str = "oxssh-rich 1 splice,objects,fdpass";

/// Hard upper bound on a single length-prefixed record body (256 KiB).
pub const MAX_RICH_RECORD_BYTES: usize = 256 * 1024;

/// Size in bytes of the leading length prefix (`u32`).
pub const RICH_FRAME_PREFIX_BYTES: usize = 4;

/// Size in bytes of the fixed header inside each length-prefixed body
/// (`version: u8 + record_type: u8 + flags: u16 + seq: u64`).
pub const RICH_FRAME_HEADER_BYTES: usize = 12;

/// Maximum bytes available for the record-specific payload.
pub const MAX_RICH_PAYLOAD_BYTES: usize = MAX_RICH_RECORD_BYTES - RICH_FRAME_HEADER_BYTES;

/// Maximum DAG dependencies permitted in a single `ObjOpen` or `ObjIncoming` record.
pub const MAX_OBJECT_DEPS: usize = 1024;

/// Maximum feature tokens permitted in an `Accept` handshake record.
pub const MAX_ACCEPT_FEATURES: usize = 64;

/// Maximum UTF-8 byte length for any string field (`reason`, `message`, feature name).
pub const MAX_STRING_BYTES: usize = 4096;

/// Maximum permitted `frame_size` for `ObjectCodec::ZstdFrames` (16 MiB).
pub const MAX_ZSTD_FRAME_SIZE: u32 = 16 * 1024 * 1024;

/// Environment variable carrying the private local IPC socket path.
pub const RICH_ENV_SOCK: &str = "OXSSH_APP_TRANSPORT_SOCK";

/// Environment variable carrying an inherited socket fd number.
pub const RICH_ENV_FD: &str = "OXSSH_RICH_FD";

/// Environment variable (`=0`) used to force-disable rich transport attachment.
pub const RICH_ENV_DISABLE: &str = "OXSSH_RICH";

// Record type discriminants.
const TAG_STREAM_DATA: u8 = 0x01;
const TAG_OBJ_OPEN: u8 = 0x02;
const TAG_OBJ_DATA: u8 = 0x03;
const TAG_SPLICE: u8 = 0x04;
const TAG_BATCH_HINT: u8 = 0x05;
const TAG_OBJ_END: u8 = 0x06;
const TAG_OBJ_ABORT: u8 = 0x07;

const TAG_ACCEPT: u8 = 0x10;
const TAG_DECLINE: u8 = 0x11;
const TAG_CREDIT: u8 = 0x12;
const TAG_REFILL: u8 = 0x13;
const TAG_OBJ_COMMITTED: u8 = 0x14;
const TAG_STATS: u8 = 0x15;

const TAG_OBJ_INCOMING: u8 = 0x20;
const TAG_OBJ_COMPLETE: u8 = 0x21;
const TAG_COMMIT: u8 = 0x22;

/// Delivery mode for a bulk object declared via `ObjOpen` or `ObjIncoming`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ObjectDeliveryMode {
    /// Mode 1: splice verified byte ranges into the remote command's ordered stdin stream.
    Splice = 0,
    /// Mode 2: deliver object bytes sequentially in offset order to a rich-aware peer.
    DeliverSeq = 1,
    /// Mode 2: deliver object chunks in arbitrary arrival order to a rich-aware peer.
    DeliverAny = 2,
    /// Mode 2: deliver object as a seekable random-access target.
    DeliverSeekable = 3,
}

impl ObjectDeliveryMode {
    fn from_tag(tag: u8) -> Result<Self> {
        match tag {
            0 => Ok(Self::Splice),
            1 => Ok(Self::DeliverSeq),
            2 => Ok(Self::DeliverAny),
            3 => Ok(Self::DeliverSeekable),
            _ => Err(RichError::InvalidEnumTag {
                kind: "ObjectDeliveryMode",
                tag,
            }),
        }
    }
}

/// Wire compression codec for a declared bulk object.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ObjectCodec {
    /// Uncompressed raw byte payload.
    Raw,
    /// Independent concatenated Zstd frames with target uncompressed `frame_size`.
    ZstdFrames { frame_size: u32 },
    /// Already compressed opaque payload (transport must not recompress or decompress).
    Precompressed,
}

impl ObjectCodec {
    fn encode(&self, dst: &mut BytesMut) {
        match *self {
            Self::Raw => dst.put_u8(0),
            Self::ZstdFrames { frame_size } => {
                dst.put_u8(1);
                dst.put_u32(frame_size);
            }
            Self::Precompressed => dst.put_u8(2),
        }
    }

    fn decode(src: &mut &[u8]) -> Result<Self> {
        let tag = read_u8(src)?;
        match tag {
            0 => Ok(Self::Raw),
            1 => {
                let frame_size = read_u32(src)?;
                validate_zstd_frame_size(frame_size)?;
                Ok(Self::ZstdFrames { frame_size })
            }
            2 => Ok(Self::Precompressed),
            _ => Err(RichError::InvalidEnumTag {
                kind: "ObjectCodec",
                tag,
            }),
        }
    }
}

/// A framed `OxAppTransport v1` record together with its wire envelope metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RichFrame {
    pub version: u8,
    pub flags: u16,
    pub seq: u64,
    pub record: RichRecord,
}

impl RichFrame {
    /// Construct a version-1 frame with `flags = 0`.
    pub fn new(seq: u64, record: RichRecord) -> Self {
        Self {
            version: APP_TRANSPORT_VERSION,
            flags: 0,
            seq,
            record,
        }
    }

    /// Construct a version-1 frame with explicit flags.
    pub fn with_flags(seq: u64, flags: u16, record: RichRecord) -> Self {
        Self {
            version: APP_TRANSPORT_VERSION,
            flags,
            seq,
            record,
        }
    }
}

/// All `OxAppTransport v1` message variants across App, `oxssh`, and `oxsshd`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RichRecord {
    // --- App -> oxssh ---
    /// Ordered low-latency RPC/control bytes mapped to the primary ordered stream.
    StreamData { bytes: Bytes },
    /// Declare an independent bulk object with optional DAG dependencies (`dep < obj_id`).
    ObjOpen {
        obj_id: u64,
        total_len: Option<u64>,
        mode: ObjectDeliveryMode,
        codec: ObjectCodec,
        prio: u32,
        deps: Vec<u64>,
        regen: bool,
    },
    /// Stream a chunk of bytes for an open object at byte `offset`.
    ObjData {
        obj_id: u64,
        offset: u64,
        bytes: Bytes,
    },
    /// Mode 1 ordered splice directive: emit `obj_id[offset..offset+len]` at the
    /// current position of the ordered output stream.
    Splice { obj_id: u64, offset: u64, len: u64 },
    /// Advisory hint about remaining work in the current batch.
    BatchHint {
        remaining_objects: u64,
        remaining_bytes: u64,
    },
    /// Finalize an object with an optional BLAKE3 digest over logical bytes.
    ObjEnd {
        obj_id: u64,
        blake3: Option<[u8; 32]>,
    },
    /// Abort an in-flight object with a diagnostic reason.
    ObjAbort { obj_id: u64, reason: String },

    // --- oxssh -> App ---
    /// Accept rich transport attachment and advertise negotiated capabilities and RAM budgets.
    Accept {
        version: u8,
        features: Vec<String>,
        max_tx_ram: u64,
        max_rx_ram: u64,
        path_count: u16,
    },
    /// Decline rich transport attachment (caller falls back cleanly to plain stream).
    Decline { reason: String },
    /// Grant additional TX byte credit for bulk `ObjData` transmission.
    Credit { add_bytes: u64 },
    /// Request re-emission of a byte range from a regenerable object (`regen == true`).
    Refill { obj_id: u64, offset: u64, len: u64 },
    /// End-to-end commit result for a completed or failed object.
    ObjCommitted {
        obj_id: u64,
        ok: bool,
        message: String,
    },
    /// Periodic transport telemetry snapshot.
    Stats {
        tx_bytes: u64,
        rx_bytes: u64,
        srtt_ms: u32,
        loss_ppm: u32,
        inflight_bytes: u64,
    },

    // --- Remote oxsshd <-> Remote App (Mode 2 Deliver) ---
    /// Announce an incoming unordered object to a rich-aware remote application.
    ObjIncoming {
        obj_id: u64,
        total_len: Option<u64>,
        mode: ObjectDeliveryMode,
        prio: u32,
        deps: Vec<u64>,
    },
    /// Signal that all bytes of a Mode 2 object have been delivered and verified.
    ObjComplete {
        obj_id: u64,
        blake3: [u8; 32],
        total_len: u64,
    },
    /// Remote application commit acknowledgment for a Mode 2 object.
    Commit {
        obj_id: u64,
        ok: bool,
        message: String,
    },
}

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
    let body_len = RICH_FRAME_HEADER_BYTES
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

/// Decode a frame body (the bytes immediately following the 4-byte length prefix).
pub fn decode_rich_frame(body: &[u8]) -> Result<RichFrame> {
    if body.len() > MAX_RICH_RECORD_BYTES {
        return Err(RichError::RecordTooLarge {
            len: body.len(),
            max: MAX_RICH_RECORD_BYTES,
        });
    }
    if body.len() < RICH_FRAME_HEADER_BYTES {
        return Err(RichError::TruncatedFrame {
            expected: RICH_FRAME_HEADER_BYTES,
            actual: body.len(),
        });
    }

    let mut cur = body;
    let version = read_u8(&mut cur)?;
    if version != APP_TRANSPORT_VERSION {
        return Err(RichError::UnsupportedVersion {
            got: version,
            expected: APP_TRANSPORT_VERSION,
        });
    }
    let record_type = read_u8(&mut cur)?;
    let flags = read_u16(&mut cur)?;
    let seq = read_u64(&mut cur)?;

    let record = decode_payload(record_type, &mut cur)?;
    if !cur.is_empty() {
        return Err(RichError::TrailingBytes { count: cur.len() });
    }
    record.validate()?;

    Ok(RichFrame {
        version,
        flags,
        seq,
        record,
    })
}

/// Write a single `RichFrame` asynchronously to any `AsyncWrite + Unpin` transport.
pub async fn write_rich_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &RichFrame,
) -> Result<()> {
    let encoded = encode_rich_frame(frame)?;
    writer.write_all(&encoded).await?;
    Ok(())
}

/// Write a `RichRecord` asynchronously with explicit `seq` and `flags`.
pub async fn write_rich_record<W: AsyncWrite + Unpin>(
    writer: &mut W,
    seq: u64,
    flags: u16,
    record: &RichRecord,
) -> Result<()> {
    let frame = RichFrame {
        version: APP_TRANSPORT_VERSION,
        flags,
        seq,
        record: record.clone(),
    };
    write_rich_frame(writer, &frame).await
}

/// Read the next `RichFrame` asynchronously from any `AsyncRead + Unpin` transport.
///
/// Returns `Ok(None)` on clean EOF at a frame boundary, and `Err(RichError::UnexpectedEof)`
/// on mid-frame truncation. Oversized frames are rejected immediately after reading the
/// 4-byte length prefix without allocating a buffer.
pub async fn read_rich_record<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Option<RichFrame>> {
    let mut len_buf = [0u8; RICH_FRAME_PREFIX_BYTES];
    let mut read_so_far = 0usize;
    while read_so_far < RICH_FRAME_PREFIX_BYTES {
        let n = reader.read(&mut len_buf[read_so_far..]).await?;
        if n == 0 {
            if read_so_far == 0 {
                return Ok(None);
            }
            return Err(RichError::UnexpectedEof);
        }
        read_so_far += n;
    }

    let body_len = u32::from_be_bytes(len_buf) as usize;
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

    let mut body = vec![0u8; body_len];
    match reader.read_exact(&mut body).await {
        Ok(_) => decode_rich_frame(&body).map(Some),
        Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => {
            Err(RichError::UnexpectedEof)
        }
        Err(err) => Err(RichError::Io(err)),
    }
}

fn validate_zstd_frame_size(frame_size: u32) -> Result<()> {
    if frame_size == 0 || frame_size > MAX_ZSTD_FRAME_SIZE {
        return Err(RichError::InvalidField(format!(
            "ZstdFrames frame_size {frame_size} must be in 1..={MAX_ZSTD_FRAME_SIZE}"
        )));
    }
    Ok(())
}

fn validate_string_len(s: &str, name: &'static str) -> Result<()> {
    if s.len() > MAX_STRING_BYTES {
        return Err(RichError::InvalidField(format!(
            "{name} length {} exceeds maximum {MAX_STRING_BYTES}",
            s.len()
        )));
    }
    Ok(())
}

fn encoded_payload_len(record: &RichRecord) -> Result<usize> {
    let len = match record {
        RichRecord::StreamData { bytes } => 4usize.checked_add(bytes.len()),
        RichRecord::ObjOpen {
            total_len,
            codec,
            deps,
            ..
        } => {
            let opt_len = if total_len.is_some() { 9 } else { 1 };
            let codec_len = match codec {
                ObjectCodec::Raw | ObjectCodec::Precompressed => 1,
                ObjectCodec::ZstdFrames { .. } => 5,
            };
            // obj_id(8) + opt_len + mode(1) + codec_len + prio(4) + deps_cnt(4) + deps + regen(1)
            deps.len()
                .checked_mul(8)
                .and_then(|d| d.checked_add(8 + opt_len + 1 + codec_len + 4 + 4 + 1))
        }
        RichRecord::ObjData { bytes, .. } => 20usize.checked_add(bytes.len()),
        RichRecord::Splice { .. } | RichRecord::Refill { .. } => Some(24),
        RichRecord::BatchHint { .. } => Some(16),
        RichRecord::ObjEnd { blake3, .. } => Some(8 + if blake3.is_some() { 33 } else { 1 }),
        RichRecord::ObjAbort { reason, .. } => 12usize.checked_add(reason.len()),
        RichRecord::Accept { features, .. } => {
            let mut acc = 1usize + 4 + 8 + 8 + 2;
            for f in features {
                acc = acc
                    .checked_add(4)
                    .and_then(|n| n.checked_add(f.len()))
                    .ok_or(RichError::RecordTooLarge {
                        len: usize::MAX,
                        max: MAX_RICH_RECORD_BYTES,
                    })?;
            }
            Some(acc)
        }
        RichRecord::Decline { reason } => 4usize.checked_add(reason.len()),
        RichRecord::Credit { .. } => Some(8),
        RichRecord::ObjCommitted { message, .. } | RichRecord::Commit { message, .. } => {
            13usize.checked_add(message.len())
        }
        RichRecord::Stats { .. } => Some(32),
        RichRecord::ObjIncoming {
            total_len, deps, ..
        } => {
            let opt_len = if total_len.is_some() { 9 } else { 1 };
            // obj_id(8) + opt_len + mode(1) + prio(4) + deps_cnt(4) + deps
            deps.len()
                .checked_mul(8)
                .and_then(|d| d.checked_add(8 + opt_len + 1 + 4 + 4))
        }
        RichRecord::ObjComplete { .. } => Some(8 + 32 + 8),
    };

    len.ok_or(RichError::RecordTooLarge {
        len: usize::MAX,
        max: MAX_RICH_RECORD_BYTES,
    })
}

fn encode_payload(record: &RichRecord, dst: &mut BytesMut) {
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

fn decode_payload(record_type: u8, src: &mut &[u8]) -> Result<RichRecord> {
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

fn put_opt_u64(dst: &mut BytesMut, value: Option<u64>) {
    match value {
        None => dst.put_u8(0),
        Some(v) => {
            dst.put_u8(1);
            dst.put_u64(v);
        }
    }
}

fn put_bytes(dst: &mut BytesMut, bytes: &[u8]) {
    dst.put_u32(bytes.len() as u32);
    dst.put_slice(bytes);
}

fn put_string(dst: &mut BytesMut, s: &str) {
    dst.put_u32(s.len() as u32);
    dst.put_slice(s.as_bytes());
}

fn ensure_remaining(src: &[u8], need: usize) -> Result<()> {
    if src.len() < need {
        return Err(RichError::TruncatedFrame {
            expected: need,
            actual: src.len(),
        });
    }
    Ok(())
}

fn read_u8(src: &mut &[u8]) -> Result<u8> {
    ensure_remaining(src, 1)?;
    Ok(src.get_u8())
}

fn read_u16(src: &mut &[u8]) -> Result<u16> {
    ensure_remaining(src, 2)?;
    Ok(src.get_u16())
}

fn read_u32(src: &mut &[u8]) -> Result<u32> {
    ensure_remaining(src, 4)?;
    Ok(src.get_u32())
}

fn read_u64(src: &mut &[u8]) -> Result<u64> {
    ensure_remaining(src, 8)?;
    Ok(src.get_u64())
}

fn read_bool(src: &mut &[u8]) -> Result<bool> {
    match read_u8(src)? {
        0 => Ok(false),
        1 => Ok(true),
        tag => Err(RichError::InvalidEnumTag { kind: "bool", tag }),
    }
}

fn read_opt_u64(src: &mut &[u8]) -> Result<Option<u64>> {
    if read_bool(src)? {
        Ok(Some(read_u64(src)?))
    } else {
        Ok(None)
    }
}

fn read_hash32(src: &mut &[u8]) -> Result<[u8; 32]> {
    ensure_remaining(src, 32)?;
    let mut out = [0u8; 32];
    src.copy_to_slice(&mut out);
    Ok(out)
}

fn read_bytes(src: &mut &[u8]) -> Result<Bytes> {
    let len = read_u32(src)? as usize;
    ensure_remaining(src, len)?;
    let out = Bytes::copy_from_slice(&src[..len]);
    src.advance(len);
    Ok(out)
}

fn read_string(src: &mut &[u8]) -> Result<String> {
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

fn read_deps(src: &mut &[u8], obj_id: u64) -> Result<Vec<u64>> {
    let count = read_u32(src)? as usize;
    if count > MAX_OBJECT_DEPS {
        return Err(RichError::TooManyDependencies {
            count,
            max: MAX_OBJECT_DEPS,
        });
    }
    let byte_need = count
        .checked_mul(8)
        .ok_or(RichError::TooManyDependencies {
            count,
            max: MAX_OBJECT_DEPS,
        })?;
    ensure_remaining(src, byte_need)?;
    let mut deps = Vec::with_capacity(count);
    for _ in 0..count {
        let dep = src.get_u64();
        if dep >= obj_id {
            return Err(RichError::InvalidDagDependency { obj_id, dep });
        }
        deps.push(dep);
    }
    Ok(deps)
}

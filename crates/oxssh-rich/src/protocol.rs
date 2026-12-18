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

/// A framed `OxAppTransport v1` record together with its wire envelope metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RichFrame {
    pub version: u8,
    pub flags: u16,
    pub seq: u64,
    pub record: RichRecord,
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

mod rich_frame;
mod rich_record;
pub use rich_record::*;
mod encoded_payload_len;
pub use encoded_payload_len::*;
mod encode_payload;
use encode_payload::*;
mod decode_payload;
use decode_payload::*;
mod read_deps;
use read_deps::*;

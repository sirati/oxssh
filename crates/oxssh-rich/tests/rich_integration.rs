#![forbid(unsafe_code)]

use std::time::Duration;

use bytes::{BufMut, Bytes, BytesMut};
use oxssh_rich::{
    APP_TRANSPORT_VERSION, AcceptInfo, BoundedObjectSpool, CreditGate, MAX_OBJECT_DEPS,
    MAX_RICH_PAYLOAD_BYTES, MAX_RICH_RECORD_BYTES, ObjectCodec, ObjectCommit, ObjectDeliveryMode,
    RICH_CAPABILITY_QUERY_LINE, RichError, RichFrame, RichIpcConfig, RichIpcSession, RichRecord,
    SessionStats, SpliceEngine, SpoolConfig, compress_zstd_frames, decode_rich_frame,
    decode_rich_frame_with_prefix, encode_rich_frame, parse_capability_query_line,
    read_rich_record, write_rich_frame, write_rich_record,
};
#[cfg(unix)]
use oxssh_rich::{bind_private_unix_socket, connect_unix_socket, unix_socketpair};
use tokio::io::AsyncWriteExt;

fn deterministic_bytes(len: usize, seed: u64) -> Bytes {
    let mut x = seed ^ 0x9e37_79b9_7f4a_7c15;
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        out.push((x >> 56) as u8);
    }
    Bytes::from(out)
}

fn compressible_pattern(len: usize, seed: u8) -> Bytes {
    let mut out = Vec::with_capacity(len);
    let block: Vec<u8> = (0..256u16)
        .map(|i| ((i as u8).wrapping_mul(31)).wrapping_add(seed))
        .collect();
    while out.len() < len {
        let take = (len - out.len()).min(block.len());
        out.extend_from_slice(&block[..take]);
    }
    Bytes::from(out)
}

#[cfg(unix)]
#[path = "rich_integration/ipc_session_unix_socketpair_accept_tests.rs"]
mod ipc_session_unix_socketpair_accept_tests;
#[cfg(unix)]
#[path = "rich_integration/private_unix_socket_0600_end_tests.rs"]
mod private_unix_socket_0600_end_tests;
#[path = "rich_integration/splice_engine_interleaved_framed_zstd_tests.rs"]
mod splice_engine_interleaved_framed_zstd_tests;
#[path = "rich_integration/splice_engine_rejects_blake3_mismatch_tests.rs"]
mod splice_engine_rejects_blake3_mismatch_tests;
#[path = "rich_integration/wire_rejects_oversized_frames_bad_tests.rs"]
mod wire_rejects_oversized_frames_bad_tests;
#[path = "rich_integration/wire_roundtrip_all_rich_record_tests.rs"]
mod wire_roundtrip_all_rich_record_tests;

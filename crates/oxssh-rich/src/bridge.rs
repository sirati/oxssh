//! Session-scoped rich transport. Control records stay ordered on the authenticated
//! session stream. A marker references one consecutively numbered, verified bulk
//! window on the dedicated sidecar. References never cross session boundaries.
use std::{
    io,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

use bytes::{Bytes, BytesMut};
use quinn_bulk::{BulkSidecarDriver, BulkSink, MemoryBulkSource};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::mpsc,
};

use crate::{
    Result, RichError, RichFrame, RichRecord, encode_rich_frame_into, read_rich_record,
    write_rich_frame,
};

pub const CREDIT: u64 = 8 * 1024 * 1024;
pub const STDERR: u16 = 1;
pub const EXIT: u16 = 2;
const INLINE: u8 = 1;
const WINDOW: u8 = 2;
const HANDOVER: u8 = 3;

/// One sidecar has one datagram reader. Give the peer exclusive use when
/// granting download credit, and return it after delivering the object.
/// Concurrent data in the other direction stays on the reliable stream.
pub struct Lane {
    client: bool,
    owned: AtomicBool,
}
const MAX_WINDOW: usize = 4 * 1024 * 1024;

/// Reject invalid offsets and extra objects before allocating memory for peer data.
struct WindowSink {
    id: u32,
    data: Vec<u8>,
    complete: bool,
}

/// Transform application-side object declarations into delivery notifications.
/// Sequential objects stream through without whole-object buffering. Random
/// writes are staged, verified and delivered as a contiguous snapshot.
pub struct Delivery {
    sequential: std::collections::BTreeMap<u64, (Option<u64>, u64, blake3::Hasher)>,
    random: crate::BoundedObjectSpool,
}

#[cfg(test)]
mod tests;

mod transmit;
pub use transmit::*;
mod delivery;

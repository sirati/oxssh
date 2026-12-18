//! Transparent bridge from pipelined SFTP v3 READ/WRITE requests to bounded,
//! authenticated sidecar objects. Only the leased, already-open file descriptor
//! is used. Control operations run at the ordinary SFTP request barrier.
use super::*;
use quinn_bulk::{BulkSidecarDriver, BulkSink, MemoryBulkSink, MemoryBulkSource};
use tokio::time::{Instant, timeout, timeout_at};

pub(super) const RANGES: &str = "oxssh-ranges@oxssh.dev";
mod client_pipeline;
pub(super) const CWD_V3: &[u8] = b"oxssh-initial-cwd@oxssh.dev";
pub(super) const RANGES_V3: &str = "oxssh-pipeline@oxssh.dev";

pub(super) const RANGES_VERSION: &[u8] = b"2";
const INLINE_REPLY: usize = 16 * 1024;
const MAX_RANGES: usize = 128;
const MAX_BATCH: usize = 4 * 1024 * 1024;
const MIN_BATCH: usize = 128 * 1024;
const MAX_HEADERS: usize = 1024 * MAX_RANGES + SFTP_BULK_TOKEN_LEN;
const DEADLINE: Duration = Duration::from_secs(120);

type Token = [u8; SFTP_BULK_TOKEN_LEN];
type Packet = (u8, Vec<u8>);

struct Window {
    limit: usize,
    id: u32,
    sink: MemoryBulkSink,
}

#[derive(Clone, Copy)]
struct Range {
    id: u32,
    offset: u64,
    len: usize,
}

mod server_pipeline;
pub(super) use server_pipeline::RangePipeline;

#[derive(Default)]
struct Negotiated {
    version: u8,
    open_lease: bool,
    cwd: Option<Vec<u8>>,
}

// Read ahead only after observing sequential requests on a leased file.
// Never infer EOF from the size snapshot. A miss goes back to the server.
#[derive(Default)]
struct ReadAhead {
    start: u64,
    bytes: Vec<u8>,
    consumed: usize,
}

struct Channel<S> {
    cache: ReadAhead,
    stream: S,
    reader: PacketReader,
    lease: Option<SftpBulkLeaseReply>,
    sequence: u32,
}

#[cfg(test)]
mod tests;

mod range_protocol;
pub use range_protocol::*;
mod channel;
mod pump;
mod read_ahead;
pub use pump::*;

//! Each v3 request owns a bounded share of the same negotiated sidecar.
//! The actor retains the lease. Workers only receive validated ranges and a
//! clone of its open file descriptor, never a path that needs resolving again.
use super::*;

pub(super) struct Batch {
    file: Arc<std::fs::File>,
    token: Token,
    ranges: Vec<Range>,
    total: usize,
    append: bool,
    expected_size: u64,
    max_read: usize,
    pub(super) upload: bool,
}

pub(super) struct BatchReply {
    pub(super) data: BytesMut,
    eof_only: bool,
}

/// Keep exact intervals, so noncontiguous writes can run alongside writes to
/// their gaps. Parsing above checked every offset plus length for overflow.
struct Active {
    file: Arc<std::fs::File>,
    writes: Vec<Range>,
}

enum Progress {
    Inline(BytesMut),
    DownloadReady(BytesMut),
    DownloadSent,
}

#[derive(Default)]
pub(in super::super) struct RangePipeline {
    driver: Option<BulkSidecarDriver>,
    active: HashMap<u32, Active>,
    workers: JoinSet<Result<(u32, Progress)>>,
}

#[cfg(test)]
mod tests;

mod batch;
#[cfg(test)]
use batch::*;
mod range_pipeline;

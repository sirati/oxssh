//! One reader for the SFTP control channel. Verified data and write statuses
//! may arrive in either order. Never acknowledge a write on local buffering.
use super::*;
use std::collections::{HashMap, VecDeque};

struct Pending {
    deadline: Instant,
    reply: Option<Vec<u8>>,
    object: Option<Vec<u8>>,
    writes: Vec<u32>,
    inline: Option<tokio::sync::oneshot::Sender<Vec<u8>>>,
}

#[derive(Default)]
struct Pipeline {
    pending: HashMap<u32, Pending>,
    workers: JoinSet<Result<(u32, Vec<u8>)>>,
}

/// A bounded sliding prefix of sequential reads. Each entry consumes a
/// pipeline slot until served, including completed but unconsumed bytes.
#[derive(Default)]
struct Reads {
    queue: VecDeque<(u32, u64, usize)>,
    ready: HashMap<u32, Vec<u8>>,
    next_offset: Option<u64>,
    current: bytes::Bytes,
}

fn invalid(message: &str) -> OxError {
    OxError::Protocol(format!("SFTP pipeline: {message}"))
}

mod pipeline;
use pipeline::*;
mod run;
pub(super) use run::*;
mod reads;

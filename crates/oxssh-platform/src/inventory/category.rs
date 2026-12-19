//! Prune selectors use only the fixed direction and kind columns. Never
//! classify a record by matching text in an endpoint or socket path.
use std::io;

// Use a new operation: old registries ignore the argument of opcode 2 and
// would otherwise treat a targeted prune as an unrestricted one.
pub(super) const PRUNE: u8 = 3;
const INCOMING: u64 = 1;
const OUTGOING: u64 = 2;
const LISTENER: u64 = 4;
const REVERSE_LISTENER: u64 = 8;
const STREAM: u64 = 16;
const REVERSE_STREAM: u64 = 32;
const MASTER: u64 = 64;
const KNOWN: u64 =
    INCOMING | OUTGOING | LISTENER | REVERSE_LISTENER | STREAM | REVERSE_STREAM | MASTER;
const ALL: u64 = 1 << 63;

const USAGE: &str = "usage: oxssh --forwards prune CATEGORY... | all\nCategories: incoming, outgoing, listener, reverse-listener, stream, reverse-stream, ControlMaster";

fn category(name: &str) -> Option<u64> {
    match name {
        "incoming" => Some(INCOMING),
        "outgoing" => Some(OUTGOING),
        "listener" => Some(LISTENER),
        "reverse-listener" => Some(REVERSE_LISTENER),
        "stream" => Some(STREAM),
        "reverse-stream" => Some(REVERSE_STREAM),
        "controlmaster" | "ControlMaster" => Some(MASTER),
        _ => None,
    }
}

pub(super) fn parse(args: &[String]) -> io::Result<u64> {
    if matches!(args, [name] if name.eq_ignore_ascii_case("all")) {
        return Ok(ALL);
    }
    let mut mask = 0;
    for name in args.iter().flat_map(|arg| arg.split(',')) {
        mask |= category(&name.to_ascii_lowercase()).ok_or_else(|| io::Error::other(USAGE))?;
    }
    if mask == 0 {
        return Err(io::Error::other(USAGE));
    }
    Ok(mask)
}

pub(super) fn valid(mask: u64) -> bool {
    mask == ALL || (mask != 0 && mask & !KNOWN == 0)
}

pub(super) fn matches(mask: u64, detail: &str) -> bool {
    mask == ALL
        || detail
            .split_ascii_whitespace()
            .take(2)
            .filter_map(category)
            .any(|bit| bit & mask != 0)
}

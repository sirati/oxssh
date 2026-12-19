//! Select by service metadata and the fixed direction and kind columns.
//! Endpoint names and socket paths never participate in matching.
use super::Service;
use std::io;

// Earlier operations 2 and 3 delete entries immediately. Never send
// either to an older registry, even for an unfiltered preview.
pub(super) const PREVIEW: u8 = 4;
pub(super) const PRUNE_ID: u8 = 5;
const INCOMING: u64 = 1;
const OUTGOING: u64 = 2;
const LISTENER: u64 = 4;
const REVERSE_LISTENER: u64 = 8;
const STREAM: u64 = 16;
const REVERSE_STREAM: u64 = 32;
const MASTER: u64 = 64;
const TCP: u64 = 128;
const UDP: u64 = 256;
const SOCKET: u64 = 512;
const SOCKS: u64 = 1024;
const AGENT: u64 = 2048;
const X11: u64 = 4096;
const TUNNEL: u64 = 8192;
const KNOWN: u64 = INCOMING
    | OUTGOING
    | LISTENER
    | REVERSE_LISTENER
    | STREAM
    | REVERSE_STREAM
    | MASTER
    | TCP
    | UDP
    | SOCKET
    | SOCKS
    | AGENT
    | X11
    | TUNNEL;
const ALL: u64 = 1 << 63;

const USAGE: &str = "usage: oxssh --forwards prune [--confirmed] CATEGORY... | all\nCategories: sockets, ssh-agents, tcp, udp, socks, x11, tunnel, incoming, outgoing, listener, reverse-listener, stream, reverse-stream, ControlMaster";

fn category(name: &str) -> Option<u64> {
    match name {
        "tcp" => Some(TCP),
        "udp" => Some(UDP),
        "socket" | "sockets" | "unix" | "streamlocal" => Some(SOCKET),
        "socks" => Some(SOCKS),
        "ssh-agent" | "ssh-agents" | "agent" | "agents" => Some(AGENT),
        "x11" => Some(X11),
        "tunnel" | "tunnels" => Some(TUNNEL),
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

pub(super) fn matches(mask: u64, detail: &str, service: Service) -> bool {
    mask == ALL
        || category(service.label()).is_some_and(|bit| bit & mask != 0)
        || detail
            .split_ascii_whitespace()
            .take(2)
            .filter_map(category)
            .any(|bit| bit & mask != 0)
}

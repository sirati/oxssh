use super::*;
use crate::frame::{KIND_KEEPALIVE, random_session_token, read_hello};
use std::collections::HashSet;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::ReadBuf;
use tokio::net::TcpListener;

/// Lock-free killable stream wrapper for deterministic mid-stream link-death testing.
struct KillableHalf<T> {
    inner: T,
    my_gen: u64,
    kill_rx: watch::Receiver<u64>,
}

struct KillableTcpConnector {
    inner: TcpLinkConnector,
    connect_counts: Arc<Vec<AtomicU64>>,
    kill_txs: Arc<Vec<watch::Sender<u64>>>,
}

mod kill_5_of_20_links_tests;
mod killable_half;
mod killable_tcp_connector;
mod kind_telemetry_roundtrips_into_watch_tests;
mod twenty_links_carry_1000_datagrams_tests;

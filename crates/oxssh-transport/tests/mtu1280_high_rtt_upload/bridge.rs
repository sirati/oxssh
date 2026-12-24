use std::collections::VecDeque;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use quinn_flaky::DEFAULT_RTT_SIZE_THRESHOLD;
use quinn_flaky::redundancy::RedundancyHeader;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;
use tokio::sync::watch;
use tokio::time::Instant;

const MAX_UDP_READ_BYTES: usize = 65_507;
const IP_UDP_HEADER_OVERHEAD: usize = 28;
const MAX_DRAIN_BATCH: usize = 64;

#[derive(Debug, Clone, Copy)]
pub(super) struct MtuBridgeConfig {
    pub max_udp_payload: usize,
    pub one_way_delay: Duration,
    pub rate_bps: f64,
    pub qlen: usize,
    pub loss_rate: f64,
    pub seed: u64,
}

#[derive(Debug, Clone, Copy, Default)]
pub(super) struct MtuBridgeStats {
    pub forwarded: u64,
    pub mtu_dropped: u64,
    pub random_dropped: u64,
    pub queue_dropped: u64,
    pub bulk_duplicated: u64,
}

struct AtomicBridgeStats {
    forwarded: AtomicU64,
    mtu_dropped: AtomicU64,
    random_dropped: AtomicU64,
    queue_dropped: AtomicU64,
    bulk_duplicated: AtomicU64,
}

impl AtomicBridgeStats {
    fn new() -> Self {
        Self {
            forwarded: AtomicU64::new(0),
            mtu_dropped: AtomicU64::new(0),
            random_dropped: AtomicU64::new(0),
            queue_dropped: AtomicU64::new(0),
            bulk_duplicated: AtomicU64::new(0),
        }
    }

    fn snapshot(&self) -> MtuBridgeStats {
        MtuBridgeStats {
            forwarded: self.forwarded.load(Ordering::Relaxed),
            mtu_dropped: self.mtu_dropped.load(Ordering::Relaxed),
            random_dropped: self.random_dropped.load(Ordering::Relaxed),
            queue_dropped: self.queue_dropped.load(Ordering::Relaxed),
            bulk_duplicated: self.bulk_duplicated.load(Ordering::Relaxed),
        }
    }
}

struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn should_drop(&mut self, loss_rate: f64) -> bool {
        if loss_rate <= 0.0 {
            return false;
        }
        let unit = ((self.next_u64() >> 11) as f64) * (1.0 / ((1u64 << 53) as f64));
        unit < loss_rate
    }
}

struct DirectionLink {
    cfg: MtuBridgeConfig,
    tx_free_at: Instant,
    tx_queue: VecDeque<Instant>,
    in_flight: VecDeque<(Instant, SocketAddr, Vec<u8>)>,
}

impl DirectionLink {
    fn new(cfg: MtuBridgeConfig) -> Self {
        Self {
            cfg,
            tx_free_at: Instant::now(),
            tx_queue: VecDeque::with_capacity(cfg.qlen + 1),
            in_flight: VecDeque::with_capacity(2048),
        }
    }

    fn enqueue(
        &mut self,
        now: Instant,
        data: &[u8],
        dst: SocketAddr,
        rng: &mut SplitMix64,
        stats: &AtomicBridgeStats,
    ) {
        if let Some((hdr, inner)) = RedundancyHeader::decode(data)
            && (hdr.total_copies > 1 || hdr.copy_idx > 0)
            && inner.len() > DEFAULT_RTT_SIZE_THRESHOLD
            && (inner[0] & 0x80) == 0
        {
            stats.bulk_duplicated.fetch_add(1, Ordering::Relaxed);
        }

        if data.len() > self.cfg.max_udp_payload {
            stats.mtu_dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        if rng.should_drop(self.cfg.loss_rate) {
            stats.random_dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }

        while self.tx_queue.front().is_some_and(|&done| done <= now) {
            self.tx_queue.pop_front();
        }
        if self.tx_queue.len() >= self.cfg.qlen {
            stats.queue_dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }

        let wire_bytes = (data.len() + IP_UDP_HEADER_OVERHEAD) as f64;
        let serial = Duration::from_secs_f64(wire_bytes / self.cfg.rate_bps);
        let done_tx = self.tx_free_at.max(now) + serial;
        self.tx_free_at = done_tx;
        self.tx_queue.push_back(done_tx);
        self.in_flight
            .push_back((done_tx + self.cfg.one_way_delay, dst, data.to_vec()));
        stats.forwarded.fetch_add(1, Ordering::Relaxed);
    }

    async fn flush_due(&mut self, now: Instant, sock: &UdpSocket) {
        while self.in_flight.front().is_some_and(|(due, _, _)| *due <= now) {
            let (_, dst, pkt) = self.in_flight.pop_front().expect("checked front");
            let _ = sock.send_to(&pkt, dst).await;
        }
    }

    fn next_due(&self) -> Option<Instant> {
        self.in_flight.front().map(|(due, _, _)| *due)
    }
}

pub(super) struct MtuBottleBridge {
    client_facing_addr: SocketAddr,
    stats: Arc<AtomicBridgeStats>,
    shutdown_tx: watch::Sender<bool>,
}

impl Drop for MtuBottleBridge {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
    }
}

fn bind_udp(addr: SocketAddr) -> io::Result<UdpSocket> {
    let sock = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
    sock.bind(&addr.into())?;
    let _ = sock.set_recv_buffer_size(4 * 1024 * 1024);
    let _ = sock.set_send_buffer_size(4 * 1024 * 1024);
    sock.set_nonblocking(true)?;
    UdpSocket::from_std(sock.into())
}

impl MtuBottleBridge {
    pub(super) async fn start(server_addr: SocketAddr, cfg: MtuBridgeConfig) -> io::Result<Self> {
        let bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let client_sock = bind_udp(bind)?;
        let server_sock = bind_udp(bind)?;
        let client_facing_addr = client_sock.local_addr()?;
        let stats = Arc::new(AtomicBridgeStats::new());
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        tokio::spawn(run_bridge(
            client_sock,
            server_sock,
            server_addr,
            cfg,
            Arc::clone(&stats),
            shutdown_rx,
        ));

        Ok(Self {
            client_facing_addr,
            stats,
            shutdown_tx,
        })
    }

    pub(super) fn client_facing_addr(&self) -> SocketAddr {
        self.client_facing_addr
    }

    pub(super) fn stats(&self) -> MtuBridgeStats {
        self.stats.snapshot()
    }
}

async fn run_bridge(
    client_sock: UdpSocket,
    server_sock: UdpSocket,
    server_addr: SocketAddr,
    cfg: MtuBridgeConfig,
    stats: Arc<AtomicBridgeStats>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut rng = SplitMix64(cfg.seed);
    let mut c2s = DirectionLink::new(cfg);
    let mut s2c = DirectionLink::new(cfg);
    let mut client_addr: Option<SocketAddr> = None;
    let mut c2s_buf = vec![0u8; MAX_UDP_READ_BYTES];
    let mut s2c_buf = vec![0u8; MAX_UDP_READ_BYTES];

    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        let now = Instant::now();
        c2s.flush_due(now, &server_sock).await;
        s2c.flush_due(now, &client_sock).await;

        let next_due = match (c2s.next_due(), s2c.next_due()) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) | (None, Some(a)) => Some(a),
            (None, None) => None,
        };

        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            res = client_sock.recv_from(&mut c2s_buf) => {
                let Ok((n, src)) = res else { break };
                client_addr = Some(src);
                let arrival = Instant::now();
                c2s.enqueue(arrival, &c2s_buf[..n], server_addr, &mut rng, &stats);
                for _ in 1..MAX_DRAIN_BATCH {
                    match client_sock.try_recv_from(&mut c2s_buf) {
                        Ok((m, s)) => {
                            client_addr = Some(s);
                            c2s.enqueue(Instant::now(), &c2s_buf[..m], server_addr, &mut rng, &stats);
                        }
                        Err(_) => break,
                    }
                }
            }
            res = server_sock.recv_from(&mut s2c_buf) => {
                let Ok((n, _)) = res else { break };
                if let Some(dst) = client_addr {
                    let arrival = Instant::now();
                    s2c.enqueue(arrival, &s2c_buf[..n], dst, &mut rng, &stats);
                    for _ in 1..MAX_DRAIN_BATCH {
                        match server_sock.try_recv_from(&mut s2c_buf) {
                            Ok((m, _)) => {
                                s2c.enqueue(Instant::now(), &s2c_buf[..m], dst, &mut rng, &stats);
                            }
                            Err(_) => break,
                        }
                    }
                }
            }
            _ = async {
                if let Some(due) = next_due {
                    tokio::time::sleep_until(due).await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
}

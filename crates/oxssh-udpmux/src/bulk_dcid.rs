//! Process-local queue hints for encrypted sidecars sharing a virtual socket.
//! A lookup collision or a full table only affects queue priority. Connection
//! routing, wire bytes, and authentication never depend on this hint.
use std::sync::atomic::{AtomicU64, Ordering};

const SIZE: usize = 1024;
static SLOTS: [AtomicU64; SIZE] = [const { AtomicU64::new(0) }; SIZE];

fn slots(cid: u64) -> impl Iterator<Item = &'static AtomicU64> {
    let index = cid.wrapping_mul(0x9e3779b97f4a7c15) >> (64 - SIZE.ilog2());
    (0..4).map(move |i| &SLOTS[(index as usize + i) % SIZE])
}

/// Register an authenticated sidecar destination CID for low-priority scheduling.
pub fn register_bulk_dcid(dcid: [u8; 8]) {
    let cid = u64::from_be_bytes(dcid);
    for slot in slots(cid) {
        if slot.load(Ordering::Relaxed) == cid
            || slot
                .compare_exchange(0, cid, Ordering::Release, Ordering::Relaxed)
                .is_ok()
        {
            break;
        }
    }
}

/// Release a retired or closed sidecar destination CID.
pub fn unregister_bulk_dcid(dcid: [u8; 8]) {
    let cid = u64::from_be_bytes(dcid);
    for slot in slots(cid) {
        let _ = slot.compare_exchange(cid, 0, Ordering::Release, Ordering::Relaxed);
    }
}

pub(crate) fn queue_port(packet: &[u8]) -> u8 {
    if packet.len() < 9 || packet[0] & 0x80 != 0 {
        return 0;
    }
    let cid = u64::from_be_bytes(packet[1..9].try_into().expect("8 byte DCID"));
    u8::from(cid != 0 && slots(cid).any(|s| s.load(Ordering::Acquire) == cid))
}

#[test]
fn prioritizes_only_registered_short_headers() {
    let mut packet = [0x42; 12];
    assert_eq!(queue_port(&packet), 0);
    register_bulk_dcid([0x42; 8]);
    assert_eq!(queue_port(&packet), 1);
    packet[0] |= 0x80;
    assert_eq!(queue_port(&packet), 0);
    unregister_bulk_dcid([0x42; 8]);
    packet[0] = 0x42;
    assert_eq!(queue_port(&packet), 0);
}

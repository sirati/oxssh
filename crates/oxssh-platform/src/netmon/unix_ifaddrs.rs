use std::ffi::CStr;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ptr;

struct IfAddrsGuard(*mut libc::ifaddrs);

impl Drop for IfAddrsGuard {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was allocated by `libc::getifaddrs` and is freed exactly once.
            unsafe {
                libc::freeifaddrs(self.0);
            }
        }
    }
}

/// Returns `true` for volatile virtual, P2P, or link-management interfaces
/// (such as macOS AirDrop `awdl0`, `llw0`, `ap1`, `anpi*`, `bridge*`) whose
/// background state changes must NOT trigger QUIC socket migration.
pub(super) fn is_volatile_interface_name(name: &str) -> bool {
    const IGNORED_PREFIXES: &[&str] = &[
        "awdl", "llw", "ap", "anpi", "bridge", "gif", "stf", "nan", "pktap", "XHC", "veth",
        "docker", "br-", "virbr",
    ];
    IGNORED_PREFIXES.iter().any(|p| name.starts_with(p))
}

/// Returns `true` for link-local IPv6 (`fe80::/10`) or IPv4 APIPA (`169.254.0.0/16`).
pub(super) fn is_volatile_link_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) == 0xfe80,
        IpAddr::V4(v4) => v4.is_link_local(),
    }
}

#[allow(unsafe_code)]
pub(super) fn hash_interface_addresses(hasher: &mut blake3::Hasher) {
    let mut head: *mut libc::ifaddrs = ptr::null_mut();
    // SAFETY: `getifaddrs` writes a newly allocated linked list pointer into `head`.
    if unsafe { libc::getifaddrs(&mut head) } != 0 || head.is_null() {
        return;
    }
    let _guard = IfAddrsGuard(head);

    let stable_flag_mask = (libc::IFF_UP | libc::IFF_RUNNING) as u32;
    let mut entries: Vec<(String, u32, IpAddr)> = Vec::new();
    let mut cursor = head;
    while !cursor.is_null() {
        // SAFETY: `cursor` walks a valid linked list returned by `getifaddrs`.
        let ifa = unsafe { &*cursor };
        cursor = ifa.ifa_next;

        let flags = ifa.ifa_flags;
        let is_up = (flags & (libc::IFF_UP as u32)) != 0;
        let is_loopback = (flags & (libc::IFF_LOOPBACK as u32)) != 0;
        if !is_up || is_loopback || ifa.ifa_addr.is_null() || ifa.ifa_name.is_null() {
            continue;
        }

        // SAFETY: `ifa_addr` was checked non-null; reading `sa_family` is valid for any sockaddr.
        let family = i32::from(unsafe { (*ifa.ifa_addr).sa_family });
        let ip = match family {
            libc::AF_INET => {
                // SAFETY: `sa_family == AF_INET` guarantees `ifa_addr` points to a `sockaddr_in`.
                let sin = unsafe { &*(ifa.ifa_addr.cast::<libc::sockaddr_in>()) };
                IpAddr::V4(Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr)))
            }
            libc::AF_INET6 => {
                // SAFETY: `sa_family == AF_INET6` guarantees `ifa_addr` points to a `sockaddr_in6`.
                let sin6 = unsafe { &*(ifa.ifa_addr.cast::<libc::sockaddr_in6>()) };
                IpAddr::V6(Ipv6Addr::from(sin6.sin6_addr.s6_addr))
            }
            _ => continue,
        };

        if is_volatile_link_local(ip) {
            continue;
        }

        // SAFETY: `ifa_name` was checked non-null and is NUL-terminated by `getifaddrs`.
        let name = unsafe { CStr::from_ptr(ifa.ifa_name) }
            .to_string_lossy()
            .into_owned();
        if is_volatile_interface_name(&name) {
            continue;
        }
        entries.push((name, flags & stable_flag_mask, ip));
    }

    entries.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.2.cmp(&b.2))
    });

    hasher.update(b"unix-ifaddrs:");
    for (name, flags, ip) in entries {
        hasher.update(name.as_bytes());
        hasher.update(&flags.to_be_bytes());
        super::hash_ip(hasher, ip);
    }
}

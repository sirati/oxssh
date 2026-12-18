pub(super) fn hash_proc_routes(hasher: &mut blake3::Hasher) {
    if let Ok(content) = std::fs::read_to_string("/proc/net/route") {
        hash_ipv4_route_table(hasher, &content);
    }
    if let Ok(content) = std::fs::read_to_string("/proc/net/ipv6_route") {
        hash_ipv6_route_table(hasher, &content);
    }
}

pub(super) fn hash_ipv4_route_table(hasher: &mut blake3::Hasher, content: &str) {
    hasher.update(b"linux-route4:");
    // Columns: 0:Iface 1:Dest 2:Gateway 3:Flags 4:RefCnt 5:Use 6:Metric 7:Mask ...
    // Skip volatile columns 4 (RefCnt) and 5 (Use).
    let mut lines: Vec<String> = content
        .lines()
        .skip(1)
        .filter_map(|line| {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() >= 8 {
                Some(format!(
                    "{}:{}:{}:{}:{}:{}",
                    cols[0], cols[1], cols[2], cols[3], cols[6], cols[7]
                ))
            } else {
                None
            }
        })
        .collect();
    lines.sort();
    for entry in lines {
        hasher.update(entry.as_bytes());
        hasher.update(b"\n");
    }
}

pub(super) fn hash_ipv6_route_table(hasher: &mut blake3::Hasher, content: &str) {
    hasher.update(b"linux-route6:");
    // Columns: 0:dest 1:dest_pfx 2:src 3:src_pfx 4:next_hop 5:metric 6:refcnt 7:use 8:flags 9:iface
    // Skip volatile columns 6 (refcnt) and 7 (use).
    let mut lines: Vec<String> = content
        .lines()
        .filter_map(|line| {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() >= 10 {
                Some(format!(
                    "{}:{}:{}:{}:{}:{}",
                    cols[9], cols[0], cols[1], cols[4], cols[5], cols[8]
                ))
            } else {
                None
            }
        })
        .collect();
    lines.sort();
    for entry in lines {
        hasher.update(entry.as_bytes());
        hasher.update(b"\n");
    }
}

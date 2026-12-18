use super::*;

impl MuxSessionReader {
    pub async fn recv(&mut self) -> Result<Option<MuxServerFrame>> {
        read_server_frame_opt(&mut self.read_half).await
    }
}

/// Resolve an OpenSSH `ControlPath` template supporting `%h`, `%n`, `%p`, `%r`,
/// `%u`, `%C`, `%l`, `%%`, and leading `~/`.
///
/// `%C` expands to a deterministic 40-character lowercase hex digest (first 20
/// bytes of SHA-256 over `(local_user, host, port, user)`), matching OpenSSH's
/// fixed-length connection hash so Unix domain socket paths stay below the
/// 104/108-byte `sun_path` limit.
pub fn resolve_control_path(
    template: &str,
    host: &str,
    port: u16,
    user: &str,
    local_user: &str,
) -> PathBuf {
    resolve_control_path_full(
        template,
        &ControlPathParams {
            host,
            original_host: host,
            port,
            user,
            local_user,
            local_host: None,
        },
    )
}

/// Extended variant of [`resolve_control_path`] allowing distinct `%h` (resolved
/// hostname), `%n` (original CLI host alias), and `%l` (local hostname).
pub fn resolve_control_path_full(template: &str, params: &ControlPathParams<'_>) -> PathBuf {
    let mut expanded = String::with_capacity(template.len() + 32);
    let mut chars = template.chars().peekable();

    while let Some(ch) = chars.next() {
        if ch != '%' {
            expanded.push(ch);
            continue;
        }
        match chars.next() {
            Some('%') => expanded.push('%'),
            Some('h') => expanded.push_str(params.host),
            Some('n') => expanded.push_str(params.original_host),
            Some('p') => expanded.push_str(&params.port.to_string()),
            Some('r') => expanded.push_str(params.user),
            Some('u') => expanded.push_str(params.local_user),
            Some('l') => {
                if let Some(lh) = params.local_host {
                    expanded.push_str(lh);
                } else if let Ok(env_host) = std::env::var("HOSTNAME") {
                    expanded.push_str(&env_host);
                } else {
                    expanded.push_str("localhost");
                }
            }
            Some('C') => {
                let hash =
                    connection_hash_hex(params.local_user, params.host, params.port, params.user);
                expanded.push_str(&hash);
            }
            Some(other) => {
                expanded.push('%');
                expanded.push(other);
            }
            None => expanded.push('%'),
        }
    }

    expand_tilde(&expanded)
}

pub(super) fn expand_tilde(path: &str) -> PathBuf {
    if path == "~" {
        if let Some(home) = home_dir() {
            return home;
        }
        return PathBuf::from(path);
    }
    if let Some(rest) = path.strip_prefix("~/").or_else(|| path.strip_prefix(r"~\"))
        && let Some(home) = home_dir()
    {
        return home.join(rest);
    }
    PathBuf::from(path)
}

pub(super) fn home_dir() -> Option<PathBuf> {
    #[cfg(unix)]
    if let Some(home) = std::env::var_os("HOME")
        && !home.is_empty()
    {
        return Some(PathBuf::from(home));
    }
    #[cfg(windows)]
    if let Some(home) = std::env::var_os("USERPROFILE")
        && !home.is_empty()
    {
        return Some(PathBuf::from(home));
    }
    oxssh_core::paths::ssh_dir().parent().map(Path::to_path_buf)
}

/// Deterministic 40-char lowercase hex hash (first 20 bytes of SHA-256) for `%C`.
pub(super) fn connection_hash_hex(
    local_user: &str,
    host: &str,
    port: u16,
    remote_user: &str,
) -> String {
    let mut input = Vec::with_capacity(local_user.len() + host.len() + remote_user.len() + 16);
    input.extend_from_slice(local_user.as_bytes());
    input.push(0);
    input.extend_from_slice(host.as_bytes());
    input.push(0);
    input.extend_from_slice(port.to_string().as_bytes());
    input.push(0);
    input.extend_from_slice(remote_user.as_bytes());

    let digest = sha256(&input);
    encode_hex_lower(&digest[..20])
}

pub(super) fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Pure safe FIPS 180-4 SHA-256 used for `%C` hashing without adding extra crate dependencies.
pub(super) fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity((data.len() + 9).div_ceil(64) * 64);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0x00);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (word, bytes) in w.iter_mut().zip(chunk.as_chunks::<4>().0) {
            *word = u32::from_be_bytes(*bytes);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

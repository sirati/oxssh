use super::*;

/// Verify `password` against a glibc/Unix `$5$` (SHA-256) or `$6$` (SHA-512) shadow hash string.
pub fn verify_shadow_crypt_hash(password: &[u8], expected_hash: &str) -> bool {
    let Some(rest) = expected_hash.strip_prefix('$') else {
        return false;
    };
    let Some((alg, after_alg)) = rest.split_once('$') else {
        return false;
    };
    let (rounds, after_rounds) = if let Some(r_rest) = after_alg.strip_prefix("rounds=") {
        let Some((r_str, rem)) = r_rest.split_once('$') else {
            return false;
        };
        let Ok(r) = r_str.parse::<usize>() else {
            return false;
        };
        (r.clamp(1000, 999_999_999), rem)
    } else {
        (5000usize, after_alg)
    };
    let Some((salt_str, _digest_str)) = after_rounds.split_once('$') else {
        return false;
    };
    let salt = &salt_str.as_bytes()[..salt_str.len().min(16)];
    let has_explicit_rounds = after_alg.starts_with("rounds=");

    let computed = match alg {
        "5" => sha256_crypt(password, salt, rounds, has_explicit_rounds),
        "6" => sha512_crypt(password, salt, rounds, has_explicit_rounds),
        _ => return false,
    };

    ct_eq_bytes(computed.as_bytes(), expected_hash.as_bytes())
}

pub(super) fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    let da = Sha256::digest(a);
    let db = Sha256::digest(b);
    aws_lc_rs::constant_time::verify_slices_are_equal(&da, &db).is_ok()
}

pub(super) fn b64_from_24bit(out: &mut String, b2: u8, b1: u8, b0: u8, n: usize) {
    let mut w = ((b2 as u32) << 16) | ((b1 as u32) << 8) | (b0 as u32);
    for _ in 0..n {
        out.push(CRYPT_B64[(w & 0x3f) as usize] as char);
        w >>= 6;
    }
}

pub(super) fn repeat_bytes(src: &[u8], target_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(target_len);
    let mut rem = target_len;
    while rem >= src.len() {
        out.extend_from_slice(src);
        rem -= src.len();
    }
    out.extend_from_slice(&src[..rem]);
    out
}

pub(super) fn sha256_crypt(key: &[u8], salt: &[u8], rounds: usize, include_rounds: bool) -> String {
    let mut b = Sha256::new();
    b.update(key);
    b.update(salt);
    b.update(key);
    let digest_b = b.finalize();

    let mut a = Sha256::new();
    a.update(key);
    a.update(salt);
    let mut cnt = key.len();
    while cnt > 32 {
        a.update(digest_b);
        cnt -= 32;
    }
    a.update(&digest_b[..cnt]);
    let mut klen = key.len();
    while klen > 0 {
        if (klen & 1) != 0 {
            a.update(digest_b);
        } else {
            a.update(key);
        }
        klen >>= 1;
    }
    let mut digest_a: [u8; 32] = a.finalize().into();

    let mut dp = Sha256::new();
    for _ in 0..key.len() {
        dp.update(key);
    }
    let p = repeat_bytes(&dp.finalize(), key.len());

    let mut ds = Sha256::new();
    for _ in 0..(16 + digest_a[0] as usize) {
        ds.update(salt);
    }
    let s = repeat_bytes(&ds.finalize(), salt.len());

    for i in 0..rounds {
        let mut c = Sha256::new();
        if (i & 1) != 0 {
            c.update(&p);
        } else {
            c.update(digest_a);
        }
        if i % 3 != 0 {
            c.update(&s);
        }
        if i % 7 != 0 {
            c.update(&p);
        }
        if (i & 1) != 0 {
            c.update(digest_a);
        } else {
            c.update(&p);
        }
        digest_a = c.finalize().into();
    }

    let mut out = String::with_capacity(80);
    out.push_str("$5$");
    if include_rounds {
        out.push_str(&format!("rounds={rounds}$"));
    }
    out.push_str(&String::from_utf8_lossy(salt));
    out.push('$');
    b64_from_24bit(&mut out, digest_a[0], digest_a[10], digest_a[20], 4);
    b64_from_24bit(&mut out, digest_a[21], digest_a[1], digest_a[11], 4);
    b64_from_24bit(&mut out, digest_a[12], digest_a[22], digest_a[2], 4);
    b64_from_24bit(&mut out, digest_a[3], digest_a[13], digest_a[23], 4);
    b64_from_24bit(&mut out, digest_a[24], digest_a[4], digest_a[14], 4);
    b64_from_24bit(&mut out, digest_a[15], digest_a[25], digest_a[5], 4);
    b64_from_24bit(&mut out, digest_a[6], digest_a[16], digest_a[26], 4);
    b64_from_24bit(&mut out, digest_a[27], digest_a[7], digest_a[17], 4);
    b64_from_24bit(&mut out, digest_a[18], digest_a[28], digest_a[8], 4);
    b64_from_24bit(&mut out, digest_a[9], digest_a[19], digest_a[29], 4);
    b64_from_24bit(&mut out, 0, digest_a[31], digest_a[30], 3);
    out
}

pub(super) fn sha512_crypt(key: &[u8], salt: &[u8], rounds: usize, include_rounds: bool) -> String {
    let mut b = Sha512::new();
    b.update(key);
    b.update(salt);
    b.update(key);
    let digest_b = b.finalize();

    let mut a = Sha512::new();
    a.update(key);
    a.update(salt);
    let mut cnt = key.len();
    while cnt > 64 {
        a.update(digest_b);
        cnt -= 64;
    }
    a.update(&digest_b[..cnt]);
    let mut klen = key.len();
    while klen > 0 {
        if (klen & 1) != 0 {
            a.update(digest_b);
        } else {
            a.update(key);
        }
        klen >>= 1;
    }
    let mut digest_a: [u8; 64] = a.finalize().into();

    let mut dp = Sha512::new();
    for _ in 0..key.len() {
        dp.update(key);
    }
    let p = repeat_bytes(&dp.finalize(), key.len());

    let mut ds = Sha512::new();
    for _ in 0..(16 + digest_a[0] as usize) {
        ds.update(salt);
    }
    let s = repeat_bytes(&ds.finalize(), salt.len());

    for i in 0..rounds {
        let mut c = Sha512::new();
        if (i & 1) != 0 {
            c.update(&p);
        } else {
            c.update(digest_a);
        }
        if i % 3 != 0 {
            c.update(&s);
        }
        if i % 7 != 0 {
            c.update(&p);
        }
        if (i & 1) != 0 {
            c.update(digest_a);
        } else {
            c.update(&p);
        }
        digest_a = c.finalize().into();
    }

    let mut out = String::with_capacity(128);
    out.push_str("$6$");
    if include_rounds {
        out.push_str(&format!("rounds={rounds}$"));
    }
    out.push_str(&String::from_utf8_lossy(salt));
    out.push('$');
    b64_from_24bit(&mut out, digest_a[0], digest_a[21], digest_a[42], 4);
    b64_from_24bit(&mut out, digest_a[22], digest_a[43], digest_a[1], 4);
    b64_from_24bit(&mut out, digest_a[44], digest_a[2], digest_a[23], 4);
    b64_from_24bit(&mut out, digest_a[3], digest_a[24], digest_a[45], 4);
    b64_from_24bit(&mut out, digest_a[25], digest_a[46], digest_a[4], 4);
    b64_from_24bit(&mut out, digest_a[47], digest_a[5], digest_a[26], 4);
    b64_from_24bit(&mut out, digest_a[6], digest_a[27], digest_a[48], 4);
    b64_from_24bit(&mut out, digest_a[28], digest_a[49], digest_a[7], 4);
    b64_from_24bit(&mut out, digest_a[50], digest_a[8], digest_a[29], 4);
    b64_from_24bit(&mut out, digest_a[9], digest_a[30], digest_a[51], 4);
    b64_from_24bit(&mut out, digest_a[31], digest_a[52], digest_a[10], 4);
    b64_from_24bit(&mut out, digest_a[53], digest_a[11], digest_a[32], 4);
    b64_from_24bit(&mut out, digest_a[12], digest_a[33], digest_a[54], 4);
    b64_from_24bit(&mut out, digest_a[34], digest_a[55], digest_a[13], 4);
    b64_from_24bit(&mut out, digest_a[56], digest_a[14], digest_a[35], 4);
    b64_from_24bit(&mut out, digest_a[15], digest_a[36], digest_a[57], 4);
    b64_from_24bit(&mut out, digest_a[37], digest_a[58], digest_a[16], 4);
    b64_from_24bit(&mut out, digest_a[59], digest_a[17], digest_a[38], 4);
    b64_from_24bit(&mut out, digest_a[18], digest_a[39], digest_a[60], 4);
    b64_from_24bit(&mut out, digest_a[40], digest_a[61], digest_a[19], 4);
    b64_from_24bit(&mut out, digest_a[62], digest_a[20], digest_a[41], 4);
    b64_from_24bit(&mut out, 0, 0, digest_a[63], 2);
    out
}

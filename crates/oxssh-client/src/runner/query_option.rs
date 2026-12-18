use super::*;

pub(super) fn parse_russh_sig(sig: &str) -> oxssh_ssh2::Sig {
    let norm = sig
        .trim()
        .strip_prefix("SIG")
        .unwrap_or(sig.trim())
        .to_ascii_uppercase();
    match norm.as_str() {
        "ABRT" => oxssh_ssh2::Sig::ABRT,
        "ALRM" => oxssh_ssh2::Sig::ALRM,
        "FPE" => oxssh_ssh2::Sig::FPE,
        "HUP" => oxssh_ssh2::Sig::HUP,
        "ILL" => oxssh_ssh2::Sig::ILL,
        "INT" => oxssh_ssh2::Sig::INT,
        "KILL" => oxssh_ssh2::Sig::KILL,
        "PIPE" => oxssh_ssh2::Sig::PIPE,
        "QUIT" => oxssh_ssh2::Sig::QUIT,
        "SEGV" => oxssh_ssh2::Sig::SEGV,
        "TERM" => oxssh_ssh2::Sig::TERM,
        "USR1" => oxssh_ssh2::Sig::USR1,
        other => oxssh_ssh2::Sig::Custom(other.to_owned()),
    }
}

pub(super) fn run_query_option(query: &str) -> Result<i32> {
    for name in query_names(query)? {
        println!("{name}");
    }
    Ok(0)
}

fn query_names(query: &str) -> Result<Vec<String>> {
    let q = query.trim().to_ascii_lowercase();
    let names = match q.as_str() {
        "help" => crate::completions::QUERY_OPTIONS.iter().map(|n| n.to_string()).collect(),
        "protocol-version" => vec!["2".into()],
        "compression" => vec!["none".into()],
        "kex" | "kexalgorithms" => OXSSH_KEX_ORDER.iter().map(|n| n.as_ref())
            .filter(|n| !n.starts_with("ext-info-") && !n.starts_with("kex-strict-"))
            .map(str::to_owned).collect(),
        "cipher" | "ciphers" | "cipher-auth" => OXSSH_CIPHER_ORDER.iter()
            .map(|n| n.as_ref())
            .filter(|n| q != "cipher-auth" || n.contains("-gcm@") || n.contains("-poly1305@"))
            .map(str::to_owned).collect(),
        "mac" | "macs" => OXSSH_MAC_ORDER.iter().map(|n| n.as_ref().to_owned()).collect(),
        "key" | "key-plain" | "key-cert" | "key-sig" | "sig" |
        "pubkeyacceptedalgorithms" | "pubkeyacceptedkeytypes" | "casignaturealgorithms"
        | "hostkeyalgorithms" => key_names(&q),
        "oxssh-rich" => vec!["oxssh-rich 1 splice,objects,fdpass".into()],
        _ => return Err(OxError::Config(format!("unsupported query option '-Q {q}' (see -Q help)"))),
    };
    Ok(names)
}

fn key_names(query: &str) -> Vec<String> {
    use oxssh_ssh2::russh::keys::Algorithm;
    let formats = matches!(query, "key" | "key-plain" | "key-cert");
    let certs = !matches!(query, "key-plain" | "sig" | "casignaturealgorithms");
    let keys = if query == "hostkeyalgorithms" {
        OXSSH_KEY_ORDER.to_vec()
    } else {
        oxssh_ssh2::kex::user_signature_algorithms()
    };
    let mut out = Vec::new();
    for algorithm in keys {
        // RSA's storage name is ssh-rsa irrespective of its signature hash.
        // List the legacy name only in key format queries.
        let key = if formats && matches!(algorithm, Algorithm::Rsa { .. }) {
            Algorithm::Rsa { hash: None }
        } else {
            algorithm
        };
        if query != "key-cert" && !out.contains(&key.to_string()) {
            out.push(key.to_string());
        }
        if certs && !out.contains(&key.to_certificate_type()) {
            out.push(key.to_certificate_type());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn query_distinguishes_key_formats_from_signature_algorithms() {
        for name in crate::completions::QUERY_OPTIONS {
            assert!(!query_names(name).unwrap().is_empty());
        }
        let plain=query_names("key-plain").unwrap();
        assert_eq!(plain.iter().filter(|n| *n=="ssh-rsa").count(),1);
        assert!(plain.contains(&"sk-ssh-ed25519@openssh.com".to_owned()));
        let cert=query_names("key-cert").unwrap();
        assert!(cert.contains(&"ssh-mldsa44-ed25519-cert".into()));
        let sig=query_names("sig").unwrap();
        assert!(sig.contains(&"rsa-sha2-256".into()) && sig.contains(&"rsa-sha2-512".into()));
        assert!(!sig.contains(&"ssh-rsa".into()));
        assert!(query_names("cipher-auth").unwrap().iter().all(|n| !n.ends_with("-ctr")));
        assert!(!query_names("KexAlgorithms").unwrap().iter().any(|n| n.starts_with("ext-info-")));
    }
}

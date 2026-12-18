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
    match query.trim().to_ascii_lowercase().as_str() {
        "kex" => {
            for k in OXSSH_KEX_ORDER {
                println!("{}", k.as_ref());
            }
            Ok(0)
        }
        "cipher" | "ciphers" => {
            for c in OXSSH_CIPHER_ORDER {
                println!("{}", c.as_ref());
            }
            Ok(0)
        }
        "mac" | "macs" => {
            for m in OXSSH_MAC_ORDER {
                println!("{}", m.as_ref());
            }
            Ok(0)
        }
        "key" | "sig" | "key-sig" => {
            for k in OXSSH_KEY_ORDER {
                println!("{k}");
            }
            Ok(0)
        }
        "oxssh-rich" => {
            println!("oxssh-rich 1 splice,objects,fdpass");
            Ok(0)
        }
        other => Err(OxError::Config(format!(
            "unsupported query option '-Q {other}' (supported: kex, cipher, mac, key, sig, oxssh-rich)"
        ))),
    }
}

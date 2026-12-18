//! SSH agent identity enumeration on the same connection used for signing.
//! russh 0.66 recognizes only the older "-cert-v01@openssh.com" suffix,
//! making one ML-DSA certificate hide the entire agent key ring.
use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const MAX_FRAME: usize = 256 * 1024;
const REQUEST_IDENTITIES: u8 = 11;
const IDENTITIES_ANSWER: u8 = 12;

/// Return the connected agent and its usable identities in agent order.
/// The agent connection, including any session binding, stays intact.
pub async fn list_agent_identities(
    agent: AgentClient<BoxAgentStream>,
) -> Result<(AgentClient<BoxAgentStream>, Vec<AgentIdentity>)> {
    let mut stream = agent.into_inner();
    stream.write_all(&[0, 0, 0, 1, REQUEST_IDENTITIES]).await?;
    stream.flush().await?;
    let size = stream.read_u32().await? as usize;
    if !(5..=MAX_FRAME).contains(&size) {
        return Err(malformed());
    }
    let mut frame = vec![0; size];
    stream.read_exact(&mut frame).await?;
    Ok((AgentClient::connect(stream), decode(&frame)?))
}

fn malformed() -> OxError {
    OxError::Protocol("invalid SSH agent identity list".into())
}

fn length(input: &mut &[u8]) -> Result<usize> {
    let (n, remaining) = input.split_first_chunk::<4>().ok_or_else(malformed)?;
    *input = remaining;
    Ok(u32::from_be_bytes(*n) as usize)
}

fn field<'a>(input: &mut &'a [u8]) -> Result<&'a [u8]> {
    let n = length(input)?;
    let (data, remaining) = input.split_at_checked(n).ok_or_else(malformed)?;
    *input = remaining;
    Ok(data)
}

fn decode(frame: &[u8]) -> Result<Vec<AgentIdentity>> {
    let mut input = frame
        .strip_prefix(&[IDENTITIES_ANSWER])
        .ok_or_else(malformed)?;
    let count = length(&mut input)?;
    // Two SSH strings per entry. Never reserve from an unchecked count.
    if count > input.len() / 8 {
        return Err(malformed());
    }
    let mut out = Vec::new();
    for _ in 0..count {
        let blob = field(&mut input)?;
        let comment = field(&mut input)?;
        // Bound recursive certificate decoding, including the newer "-cert"
        // names. A real user certificate's CA is a plain key.
        if blob.windows(5).filter(|w| *w == b"-cert").take(9).count() > 8 {
            continue;
        }
        let Ok(label) = field(&mut &blob[..]) else {
            continue;
        };
        let Ok(label) = std::str::from_utf8(label) else {
            continue;
        };
        let comment = String::from_utf8_lossy(comment)
            .chars()
            .filter(|ch| !ch.is_control())
            .collect();
        if ssh_key::Algorithm::new_certificate(label).is_ok() {
            if let Ok(certificate) = Certificate::from_bytes(blob)
                && certificate.cert_type().is_user()
                && validate_certificate_keys(&certificate).is_ok()
            {
                out.push(AgentIdentity::Certificate {
                    certificate,
                    comment,
                });
            }
        } else if let Ok(key) = PublicKey::from_bytes(blob)
            && !key.key_data().is_certificate()
            && oxssh_crypto::keys::validate_public_key(&key).is_ok()
        {
            out.push(AgentIdentity::PublicKey { key, comment });
        }
    }
    if !input.is_empty() {
        return Err(malformed());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn field(frame: &mut Vec<u8>, bytes: &[u8]) {
        frame.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        frame.extend_from_slice(bytes);
    }

    #[test]
    fn framing_errors_reject_the_list() {
        assert!(decode(&[]).is_err());
        assert!(decode(&[5, 0, 0, 0, 0]).is_err());
        assert!(decode(&[12, 255, 255, 255, 255]).is_err());
        assert!(decode(&[12, 0, 0, 0, 0, 1]).is_err());
        assert!(decode(&[12, 0, 0, 0, 1, 255, 255, 255, 255, 0, 0, 0, 0]).is_err());
    }

    #[test]
    fn unfamiliar_entry_does_not_hide_the_next_key() {
        let mut frame = vec![12, 0, 0, 0, 2];
        field(&mut frame, b"\0\0\0\x07unknown");
        field(&mut frame, b"unknown");
        let key = oxssh_crypto::HostKeyPair::generate_ed25519("test").unwrap();
        field(&mut frame, &key.public_key().to_bytes().unwrap());
        field(&mut frame, b"bad\r\n\xff");
        let identities = decode(&frame).unwrap();
        assert_eq!(identities.len(), 1);
        assert_eq!(
            identities[0].public_key().key_data(),
            key.public_key().key_data()
        );
        assert_eq!(identities[0].comment(), "bad\u{fffd}");
    }
}

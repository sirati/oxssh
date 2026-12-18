use super::*;

impl PathIdentity {
    pub const fn new(path_id: PathId, remote_addr: SocketAddr, transport: &'static str) -> Self {
        Self {
            path_id,
            remote_addr,
            family: AddrFamily::from_socket_addr(remote_addr),
            transport,
        }
    }
}

/// Derive a 256-bit group join secret from a handshake ID and shared session/exporter key material.
pub fn derive_group_secret(handshake_id: HandshakeId, shared_key_material: &[u8]) -> [u8; 32] {
    let mut input = Vec::with_capacity(16 + shared_key_material.len());
    input.extend_from_slice(&handshake_id.0);
    input.extend_from_slice(shared_key_material);
    blake3::derive_key(GROUP_SECRET_DOMAIN, &input)
}

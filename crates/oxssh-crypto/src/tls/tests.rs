use super::*;
use crate::keys::{sign_tls_binding, verify_tls_binding};
use rand::RngCore;
use rustls::{ClientConnection, ProtocolVersion, ServerConnection};
use ssh_key::certificate::{Builder as CertBuilder, CertType};
use ssh_key::getrandom::SysRng;
use ssh_key::rand_core::UnwrapErr;
use ssh_key::{Algorithm, PrivateKey};

fn drive_tls_handshake(
    client: &mut ClientConnection,
    server: &mut ServerConnection,
) -> std::result::Result<(), rustls::Error> {
    let mut c_to_s = Vec::new();
    let mut s_to_c = Vec::new();
    for _ in 0..64 {
        c_to_s.clear();
        while client.wants_write() {
            let _ = client.write_tls(&mut c_to_s);
        }
        if !c_to_s.is_empty() {
            let mut slice = c_to_s.as_slice();
            while !slice.is_empty() {
                let n = server.read_tls(&mut slice).unwrap();
                if n == 0 {
                    break;
                }
                server.process_new_packets()?;
            }
        }

        s_to_c.clear();
        while server.wants_write() {
            let _ = server.write_tls(&mut s_to_c);
        }
        if !s_to_c.is_empty() {
            let mut slice = s_to_c.as_slice();
            while !slice.is_empty() {
                let n = client.read_tls(&mut slice).unwrap();
                if n == 0 {
                    break;
                }
                client.process_new_packets()?;
            }
        }

        if !client.is_handshaking() && !server.is_handshaking() {
            return Ok(());
        }
    }
    panic!("TLS handshake did not converge");
}

mod require_post_quantum_enforces_pq_tests;
mod tls_handshake_rejects_mismatched_and_tests;

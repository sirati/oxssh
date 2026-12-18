use super::*;

pub(super) fn build_connect_params(
    resolved: &ResolvedHostConfig,
    zero_rtt: Option<ZeroRttClientSpec>,
) -> Result<ConnectParams> {
    let mut params = ConnectParams::from_resolved(resolved)?;
    load_oxssh_known_hosts_from(
        &mut params.known_hosts,
        resolved,
        &paths::oxssh_known_hosts(),
    )?;
    diag_debug3!(
        "Loaded {} known_hosts entry(ies) for host key verification.",
        params.known_hosts.entries().len()
    );
    let has_ca = params
        .known_hosts
        .entries()
        .iter()
        .any(|e| e.marker == oxssh_crypto::known_hosts::KnownHostMarker::CertAuthority);
    let base = oxssh_ssh2::preferred_algorithms(resolved.require_post_quantum, has_ca);
    let (_, warnings, errors) =
        oxssh_ssh2::kex::resolve_compat_overrides(base, &resolved.compat_options);
    for diagnostic in warnings.iter().chain(&errors) {
        eprintln!("oxssh: {diagnostic}");
    }
    params.zero_rtt = zero_rtt;

    if !resolved.batch_mode {
        params.quic_host_key_prompt = Some(make_quic_host_key_prompt());
        params.ssh2_host_key_prompt = Some(make_ssh2_host_key_prompt());
        params.auth.password_provider = Some(make_password_callback());
        params.auth.passphrase_provider = Some(make_passphrase_callback());
        params.auth.kbd_interactive_handler = Some(make_kbd_interactive_callback());
    }
    Ok(params)
}

pub(super) fn log_established_connection(
    transport: &ClientTransport,
    resolved: &ResolvedHostConfig,
) {
    if !diag::current_level().shows_debug1() {
        return;
    }
    let yn = |b: bool| if b { "yes" } else { "no" };
    let host_key_name = resolved
        .host_key_alias
        .as_deref()
        .unwrap_or(resolved.hostname.as_str());

    match transport {
        ClientTransport::OxQuic(ox) => {
            let peer = ox.connection().remote_address();
            let rtt_ms = ox.connection().rtt().as_secs_f64() * 1000.0;
            let alpn = negotiated_alpn(ox.connection())
                .map(|b| String::from_utf8_lossy(&b).into_owned())
                .unwrap_or_else(|| "oxssh/1".into());
            let pq = if resolved.require_post_quantum {
                "X25519MLKEM768(strict)"
            } else {
                "X25519MLKEM768"
            };
            if ox.is_tcp_qmux() {
                let links = ox.qmux_links().unwrap_or(1);
                diag_debug1!(
                    "Connection established via QuicOxSSH over TCP QMUX ({}, links={}, rtt={:.1}ms, 0-RTT={}, alpn={}, PQ={}).",
                    peer,
                    links,
                    rtt_ms,
                    yn(ox.used_zero_rtt()),
                    alpn,
                    pq
                );
            } else {
                diag_debug1!(
                    "Connection established via QuicOxSSH (UDP, {}, rtt={:.1}ms, 0-RTT={}, alpn={}, PQ={}).",
                    peer,
                    rtt_ms,
                    yn(ox.used_zero_rtt()),
                    alpn,
                    pq
                );
            }

            if let Ok(binding) = peer_host_key_binding(ox.connection()) {
                diag_debug1!(
                    "Server host key: {} {}",
                    binding.presented_key.algorithm(),
                    binding.fingerprint_sha256
                );
                let status = ox.host_key_status().unwrap_or("verified");
                diag_debug1!("Host '{}' is {}.", host_key_name, status);
            }

            let method = if ox.auth_method().is_empty() {
                "oxssh/1"
            } else {
                ox.auth_method()
            };
            let fp_suffix = ox
                .auth_key_fingerprint()
                .map(|fp| format!(" ({fp})"))
                .unwrap_or_default();
            diag_debug1!(
                "Authenticated to {} ([{}]:{}) using \"{}\"{}.",
                resolved.hostname,
                peer.ip(),
                peer.port(),
                method,
                fp_suffix
            );
        }
        ClientTransport::Ssh2(s2) => {
            let peer_display = s2
                .peer_addr()
                .map(|a| a.to_string())
                .unwrap_or_else(|| format!("{}:{}", resolved.hostname, resolved.port));
            diag_debug1!("Connection established via SSHv2 (TCP, {}).", peer_display);

            if let Some(info) = s2.connection_info() {
                if let Some(ref remote_ver) = info.remote_sshid {
                    diag_debug1!(
                        "Remote protocol version {}, local software version {}.",
                        remote_ver,
                        DEFAULT_CLIENT_ID
                    );
                }
                let neg = &info.negotiated;
                diag_debug1!(
                    "kex: algorithm: {}, host key algorithm: {}, cipher: {}/{}, mac: {}/{} (strict_kex={}, PQ={}).",
                    neg.kex,
                    neg.host_key_algorithm,
                    neg.client_to_server_cipher,
                    neg.server_to_client_cipher,
                    neg.client_to_server_mac,
                    neg.server_to_client_mac,
                    yn(neg.strict_kex),
                    yn(neg.is_post_quantum)
                );
                if let Some(ref hk) = info.server_host_key {
                    diag_debug1!(
                        "Server host key: {} {}",
                        hk.algorithm(),
                        ssh_fingerprint_sha256(hk)
                    );
                    let status = info.host_key_status.as_deref().unwrap_or("verified");
                    diag_debug1!("Host '{}' is {}.", host_key_name, status);
                }
            }

            let (peer_ip, peer_port) = s2
                .peer_addr()
                .map(|a| (a.ip().to_string(), a.port()))
                .unwrap_or_else(|| (resolved.hostname.clone(), resolved.port));
            if let Some(summary) = s2.auth_summary() {
                let fp_suffix = summary
                    .key_fingerprint
                    .as_deref()
                    .map(|fp| format!(" ({fp})"))
                    .unwrap_or_default();
                diag_debug1!(
                    "Authenticated to {} ([{}]:{}) using \"{}\"{}.",
                    resolved.hostname,
                    peer_ip,
                    peer_port,
                    summary.method,
                    fp_suffix
                );
            } else {
                diag_debug1!(
                    "Authenticated to {} ([{}]:{}) using \"ssh2\".",
                    resolved.hostname,
                    peer_ip,
                    peer_port
                );
            }
        }
        ClientTransport::Ssh3(s3) => {
            let peer = s3.connection().remote_address();
            diag_debug1!(
                "Connection established via SSH3 (HTTP/3, {}, url={}).",
                peer,
                resolved.url_path
            );
            if let Ok(binding) = peer_host_key_binding(s3.connection()) {
                diag_debug1!(
                    "Server host key: {} {}",
                    binding.presented_key.algorithm(),
                    binding.fingerprint_sha256
                );
            }
            diag_debug1!(
                "Authenticated to {} ([{}]:{}) using \"ssh3\".",
                resolved.hostname,
                peer.ip(),
                peer.port()
            );
        }
    }
}

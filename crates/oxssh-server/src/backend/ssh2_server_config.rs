use super::*;

// ============================================================================
// Server Config Builders & Policy Helpers
// ============================================================================

pub(super) fn connection_bandwidth_tier(conn: &OxServerConnectionHandle) -> BandwidthTier {
    let stats = conn.connection().stats().path;
    let rtt_ms = stats.rtt.as_millis().min(u128::from(u32::MAX)) as u32;
    let loss_ppm = stats
        .lost_packets
        .saturating_mul(1_000_000)
        .checked_div(stats.sent_packets)
        .unwrap_or(0)
        .min(1_000_000) as u32;
    BandwidthTier::from_metrics(rtt_ms, loss_ppm)
}

pub(super) fn build_nologin_check(
    nologin_paths: Vec<PathBuf>,
) -> oxssh_transport::oxssh_quic::OxNologinCheck {
    Arc::new(move |username: &str| {
        if username == "root" {
            return None;
        }
        #[cfg(unix)]
        if let Ok(id) = oxssh_platform::UserIdentity::lookup(username)
            && id.uid == 0
        {
            return None;
        }
        check_nologin_in_paths(&nologin_paths)
    })
}

pub(super) fn build_ox_quic_server_config(
    host_key: Arc<HostKeyPair>,
    privsep: PrivsepAuthHandle,
    cfg: &ServerConfig,
    banner: Option<String>,
    multipath_hub: OxMultipathHub,
    challenge_pool: ServerChallengePoolHandle,
    nologin_check: Option<oxssh_transport::OxNologinCheck>,
) -> OxQuicServerConfig {
    let p_keys = privsep.clone();
    let resolver: oxssh_transport::OxAuthorizedKeysResolver = Arc::new(move |user, peer_ip| {
        let p = p_keys.clone();
        Box::pin(async move {
            let (verifier, _eff) = p.resolve_authorized_keys(user, peer_ip).await?;
            Ok(verifier)
        })
    });

    let p_pass = privsep.clone();
    let pass_verifier: oxssh_transport::OxPasswordVerifier =
        Arc::new(move |user, password, peer_ip| {
            let p = p_pass.clone();
            Box::pin(async move {
                let out = p
                    .verify_auth(
                        user,
                        SocketAddr::new(peer_ip, 0),
                        PrivsepAuthMethod::Password {
                            password: (*password).clone(),
                        },
                    )
                    .await?;
                if out.accepted {
                    Ok(Some(
                        out.permissions
                            .map(Into::into)
                            .unwrap_or_else(default_authorized_permissions),
                    ))
                } else {
                    Ok(None)
                }
            })
        });

    let p_kbd = privsep;
    let kbd_verifier: oxssh_transport::OxKbdInteractiveVerifier =
        Arc::new(move |user, peer_ip, responses| {
            let p = p_kbd.clone();
            Box::pin(async move {
                let out = p
                    .verify_auth(
                        user,
                        SocketAddr::new(peer_ip, 0),
                        PrivsepAuthMethod::KeyboardInteractive { responses },
                    )
                    .await?;
                if out.accepted {
                    Ok(OxKbdStep::Accept(
                        out.permissions
                            .map(Into::into)
                            .unwrap_or_else(default_authorized_permissions),
                    ))
                } else if let Some(ch) = out.challenge {
                    Ok(OxKbdStep::Challenge {
                        name: ch.name,
                        instruction: ch.instruction,
                        prompts: ch.prompts,
                    })
                } else {
                    Ok(OxKbdStep::Reject)
                }
            })
        });

    let auth = OxServerAuth::dynamic_authorized_keys(resolver)
        .with_password_verifier(pass_verifier)
        .with_kbd_interactive_verifier(kbd_verifier);

    let mut ox_cfg = OxQuicServerConfig::new(host_key, auth)
        .with_multipath_hub(multipath_hub)
        .with_challenge_pool(challenge_pool)
        .with_zero_rtt_challenge_pool_size(cfg.zero_rtt_challenge_pool_size);
    ox_cfg.banner = banner;
    ox_cfg.max_auth_tries = cfg.max_auth_tries;
    ox_cfg.login_grace_time = Duration::from_secs(cfg.login_grace_time_secs.clamp(5, 600));
    ox_cfg.max_channels_per_conn = DEFAULT_MAX_CHANNELS_PER_CONN;
    ox_cfg.nologin_check = nologin_check;
    ox_cfg
}

pub(super) fn build_ssh2_server_config(
    host_keys: &[HostKeyPair],
    privsep: PrivsepAuthHandle,
    cfg: &ServerConfig,
    banner: Option<String>,
    nologin_check: Option<oxssh_ssh2::Ssh2NologinCheck>,
) -> Ssh2ServerConfig {
    let p_keys = privsep.clone();
    let resolver: oxssh_ssh2::AuthorizedKeysResolver = Arc::new(move |user, peer_ip| {
        let p = p_keys.clone();
        Box::pin(async move {
            let (verifier, _eff) = p.resolve_authorized_keys(user, peer_ip).await?;
            Ok(verifier)
        })
    });

    let mut auth = Ssh2ServerAuth {
        pubkey: PubkeyAuthSource::Dynamic {
            resolver,
            may_have_cas: true,
        },
        password: None,
        kbd_interactive: None,
        allow_none: false,
    };

    if cfg.password_authentication {
        let p_pass = privsep.clone();
        auth = auth.with_password_verifier(Arc::new(move |user, password, peer_ip| {
            let p = p_pass.clone();
            Box::pin(async move {
                let out = p
                    .verify_auth(
                        user,
                        SocketAddr::new(peer_ip, 0),
                        PrivsepAuthMethod::Password {
                            password: (*password).clone(),
                        },
                    )
                    .await?;
                if out.accepted {
                    Ok(Some(
                        out.permissions
                            .map(Into::into)
                            .unwrap_or_else(default_authorized_permissions),
                    ))
                } else {
                    Ok(None)
                }
            })
        }));
    }

    if cfg.kbd_interactive_authentication {
        let p_kbd = privsep;
        auth = auth.with_kbd_interactive_verifier(Arc::new(
            move |user, _submethods, peer_ip, responses| {
                let p = p_kbd.clone();
                Box::pin(async move {
                    let out = p
                        .verify_auth(
                            user,
                            SocketAddr::new(peer_ip, 0),
                            PrivsepAuthMethod::KeyboardInteractive {
                                responses: responses.unwrap_or_default(),
                            },
                        )
                        .await?;
                    if out.accepted {
                        Ok(KbdInteractiveStep::Accept(
                            out.permissions
                                .map(Into::into)
                                .unwrap_or_else(default_authorized_permissions),
                        ))
                    } else if let Some(ch) = out.challenge {
                        Ok(KbdInteractiveStep::Prompt {
                            name: ch.name,
                            instructions: ch.instruction,
                            prompts: ch.prompts,
                        })
                    } else {
                        Ok(KbdInteractiveStep::Reject)
                    }
                })
            },
        ));
    }

    let mut ssh2_cfg = Ssh2ServerConfig::from_host_key_pair(&host_keys[0], auth);
    for extra in &host_keys[1..] {
        ssh2_cfg = ssh2_cfg.with_host_key_pair(extra);
    }
    ssh2_cfg.banner = banner;
    ssh2_cfg.nologin_check = nologin_check;
    ssh2_cfg = ssh2_cfg.with_server_policy(Arc::new(cfg.clone()));
    ssh2_cfg.user_groups_resolver = Some(Arc::new(lookup_user_group_names));
    ssh2_cfg
}

pub(super) fn build_ssh3_server_config(
    config_rx: watch::Receiver<Arc<ServerConfig>>,
    overrides: ServerAuthOverrides,
    single_user: bool,
    strict_modes: bool,
) -> Ssh3ServerConfig {
    let cur = config_rx.borrow().clone();
    let mut ssh3_cfg = Ssh3ServerConfig::with_url_path(&cur.ssh3_url_path);

    let cfg_rx_k = config_rx.clone();
    let ov_k = overrides.clone();
    ssh3_cfg.authorized_keys_for_user = Some(Arc::new(move |user: &str, peer_ip: IpAddr| {
        let cfg = cfg_rx_k.borrow().clone();
        resolve_authorized_keys_sync(&cfg, &ov_k, user, peer_ip, single_user, strict_modes)
    }));

    if cur.password_authentication || overrides.sync_password_verifier.is_some() {
        let cfg_rx_p = config_rx;
        let ov_p = overrides;
        ssh3_cfg.password_verifier =
            Some(Arc::new(move |user: &str, pass: &str, peer_ip: IpAddr| {
                let cfg = cfg_rx_p.borrow().clone();
                verify_password_sync(&cfg, &ov_p, user, pass, peer_ip, single_user)
            }));
    }

    ssh3_cfg
}

pub(super) fn order_listen_addrs(addrs: &[SocketAddr]) -> Vec<SocketAddr> {
    let mut out = Vec::with_capacity(addrs.len());
    // Put IPv6 wildcard `[::]` before IPv4 wildcard `0.0.0.0` so dual-stack binds cleanly first.
    for &a in addrs {
        if a.ip() == IpAddr::V6(Ipv6Addr::UNSPECIFIED) && !out.contains(&a) {
            out.push(a);
        }
    }
    for &a in addrs {
        if !out.contains(&a) {
            out.push(a);
        }
    }
    out
}

pub(super) fn read_banner_file(path: Option<&Path>) -> Option<String> {
    let p = path?;
    if p.to_string_lossy().eq_ignore_ascii_case("none") {
        return None;
    }
    std::fs::read_to_string(p).ok()
}

pub(super) fn read_motd_bytes() -> Option<Vec<u8>> {
    #[cfg(unix)]
    {
        std::fs::read("/etc/motd").ok().filter(|b| !b.is_empty())
    }
    #[cfg(not(unix))]
    {
        None
    }
}

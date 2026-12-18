use super::*;

pub(super) fn build_ssh3_server_config(
    config_rx: watch::Receiver<Arc<ServerConfig>>,
    overrides: ServerAuthOverrides,
    single_user: bool,
    strict_modes: bool,
) -> Ssh3ServerConfig {
    let cur = config_rx.borrow().clone();
    let mut ssh3_cfg = Ssh3ServerConfig::with_url_path(&cur.ssh3_url_path)
        .with_login_grace_time(login_grace(cur.login_grace_time_secs));

    let cfg_rx_k = config_rx.clone();
    let ov_k = overrides.clone();
    ssh3_cfg.authorized_keys_for_user = Some(Arc::new(move |user: &str, peer_ip: IpAddr| {
        let cfg = cfg_rx_k.borrow().clone();
        resolve_authorized_keys_sync(&cfg, &ov_k, user, peer_ip, single_user, strict_modes)
    }));

    ssh3_cfg.login_verifier = Some(login_policy::ssh3_verifier(
        config_rx.clone(),
        single_user,
        overrides.allow_virtual_users,
    ));
    if cur.password_authentication
        || cur
            .match_blocks
            .iter()
            .any(|m| m.password_authentication == Some(true))
        || overrides.sync_password_verifier.is_some()
    {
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

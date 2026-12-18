use super::*;

#[test]
fn cli_and_config_parse_tcp_companion_modes_and_g_output() {
    use oxssh_config::{TcpCompanionMode, format_ssh_G};

    // Default is `auto`.
    let def_args = CliArgs::parse_from(["myhost"]).unwrap();
    let def_cfg = def_args
        .resolve_config_with_loader(ClientConfigLoader::empty())
        .unwrap();
    assert_eq!(def_cfg.tcp_companion, TcpCompanionMode::Auto);
    assert!(format_ssh_G(&def_cfg).contains("tcpcompanion auto\n"));

    // Explicit `--tcp-companion yes` / `no` / `--no-tcp-companion` / `-o TcpCompanion=no`.
    let yes_args = CliArgs::parse_from(["--tcp-companion", "yes", "myhost"]).unwrap();
    let yes_cfg = yes_args
        .resolve_config_with_loader(ClientConfigLoader::empty())
        .unwrap();
    assert_eq!(yes_cfg.tcp_companion, TcpCompanionMode::Yes);
    assert!(format_ssh_G(&yes_cfg).contains("tcpcompanion yes\n"));

    let no_flag = CliArgs::parse_from(["--no-tcp-companion", "myhost"]).unwrap();
    let no_flag_cfg = no_flag
        .resolve_config_with_loader(ClientConfigLoader::empty())
        .unwrap();
    assert_eq!(no_flag_cfg.tcp_companion, TcpCompanionMode::No);
    assert!(format_ssh_G(&no_flag_cfg).contains("tcpcompanion no\n"));

    let opt_args = CliArgs::parse_from(["-o", "TcpCompanion=no", "myhost"]).unwrap();
    let opt_cfg = opt_args
        .resolve_config_with_loader(ClientConfigLoader::empty())
        .unwrap();
    assert_eq!(opt_cfg.tcp_companion, TcpCompanionMode::No);

    // Config file directive `TcpCompanion yes` overridden by CLI `--tcp-companion=no`.
    let loader =
        ClientConfigLoader::empty().with_inline_config("/tmp", "Host myhost\n  TcpCompanion yes\n");
    let from_cfg = CliArgs::parse_from(["myhost"])
        .unwrap()
        .resolve_config_with_loader(loader.clone())
        .unwrap();
    assert_eq!(from_cfg.tcp_companion, TcpCompanionMode::Yes);

    let overridden = CliArgs::parse_from(["--tcp-companion=no", "myhost"])
        .unwrap()
        .resolve_config_with_loader(loader)
        .unwrap();
    assert_eq!(overridden.tcp_companion, TcpCompanionMode::No);
}

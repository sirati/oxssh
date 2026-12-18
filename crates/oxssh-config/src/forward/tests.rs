use super::*;

#[test]
fn parses_tcp_local_and_remote_forwards() {
    assert_eq!(
        parse_forward_spec("8080:127.0.0.1:80", false).unwrap(),
        ForwardSpec::Local {
            bind: ForwardEndpoint::Tcp {
                host: "localhost".into(),
                port: 8080,
            },
            target: ForwardEndpoint::Tcp {
                host: "127.0.0.1".into(),
                port: 80,
            },
        }
    );

    assert_eq!(
        parse_forward_spec("*:8080:[2001:db8::1]:443", false).unwrap(),
        ForwardSpec::Local {
            bind: ForwardEndpoint::Tcp {
                host: "*".into(),
                port: 8080,
            },
            target: ForwardEndpoint::Tcp {
                host: "2001:db8::1".into(),
                port: 443,
            },
        }
    );

    assert_eq!(
        parse_forward_spec(":9090:internal.svc:9000", true).unwrap(),
        ForwardSpec::Remote {
            bind: ForwardEndpoint::Tcp {
                host: "*".into(),
                port: 9090,
            },
            target: ForwardEndpoint::Tcp {
                host: "internal.svc".into(),
                port: 9000,
            },
        }
    );
}

#[test]
fn parses_udp_prefixes_all_variants() {
    for spec in [
        "udp:5353:1.1.1.1:53",
        "udp://5353:1.1.1.1:53",
        "udp/5353:1.1.1.1:53",
        "udp/5353:udp/1.1.1.1:53",
        "udp://5353:udp://1.1.1.1:53",
        "udp:5353:udp:1.1.1.1:53",
        "udp/5353 1.1.1.1:53",
    ] {
        assert_eq!(
            parse_forward_spec(spec, false).unwrap(),
            ForwardSpec::Local {
                bind: ForwardEndpoint::Udp {
                    host: "localhost".into(),
                    port: 5353,
                },
                target: ForwardEndpoint::Udp {
                    host: "1.1.1.1".into(),
                    port: 53,
                },
            },
            "failed for spec: {spec}"
        );
    }

    assert_eq!(
        parse_forward_spec("udp://[::1]:5353:[2001:4860:4860::8888]:53", true).unwrap(),
        ForwardSpec::Remote {
            bind: ForwardEndpoint::Udp {
                host: "::1".into(),
                port: 5353,
            },
            target: ForwardEndpoint::Udp {
                host: "2001:4860:4860::8888".into(),
                port: 53,
            },
        }
    );
}

#[test]
fn parses_unix_socket_forwards() {
    assert_eq!(
        parse_forward_spec("/tmp/local.sock:/var/run/docker.sock", false).unwrap(),
        ForwardSpec::Local {
            bind: ForwardEndpoint::Unix(PathBuf::from("/tmp/local.sock")),
            target: ForwardEndpoint::Unix(PathBuf::from("/var/run/docker.sock")),
        }
    );

    assert_eq!(
        parse_forward_spec("/tmp/local.sock:127.0.0.1:8080", false).unwrap(),
        ForwardSpec::Local {
            bind: ForwardEndpoint::Unix(PathBuf::from("/tmp/local.sock")),
            target: ForwardEndpoint::Tcp {
                host: "127.0.0.1".into(),
                port: 8080,
            },
        }
    );

    assert_eq!(
        parse_forward_spec("127.0.0.1:8080:/var/run/docker.sock", false).unwrap(),
        ForwardSpec::Local {
            bind: ForwardEndpoint::Tcp {
                host: "127.0.0.1".into(),
                port: 8080,
            },
            target: ForwardEndpoint::Unix(PathBuf::from("/var/run/docker.sock")),
        }
    );

    assert_eq!(
        parse_forward_spec("unix:///tmp/a.sock:unix:/tmp/b.sock", true).unwrap(),
        ForwardSpec::Remote {
            bind: ForwardEndpoint::Unix(PathBuf::from("/tmp/a.sock")),
            target: ForwardEndpoint::Unix(PathBuf::from("/tmp/b.sock")),
        }
    );
}

#[test]
fn parses_dynamic_reverse_dynamic_and_stdio() {
    assert_eq!(
        parse_forward_spec("1080", true).unwrap(),
        ForwardSpec::ReverseDynamicSocks {
            bind_host: "localhost".into(),
            bind_port: 1080,
        }
    );
    assert_eq!(
        parse_forward_spec("[::1]:1080", true).unwrap(),
        ForwardSpec::ReverseDynamicSocks {
            bind_host: "::1".into(),
            bind_port: 1080,
        }
    );
    assert!(parse_forward_spec("1080", false).is_err());

    assert_eq!(
        parse_dynamic_forward("127.0.0.1:1080").unwrap(),
        ForwardSpec::DynamicSocks {
            bind_host: "127.0.0.1".into(),
            bind_port: 1080,
        }
    );
    assert_eq!(
        parse_stdio_forward("[::1]:2222").unwrap(),
        ForwardSpec::Stdio {
            target_host: "::1".into(),
            target_port: 2222,
        }
    );
}

#[test]
fn rejects_invalid_specs() {
    assert!(parse_forward_spec("", false).is_err());
    assert!(parse_forward_spec("8080:example.com:0", false).is_err());
    assert!(parse_forward_spec("[::1:8080:example.com:80", false).is_err());
    assert!(parse_stdio_forward("22").is_err());
}

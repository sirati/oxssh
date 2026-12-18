use super::*;

#[cfg(unix)]
#[path = "diagnostics_server.rs"]
mod diagnostics_server;

#[cfg(unix)]
#[tokio::test]
async fn cli_verbose_diagnostics_levels_trailing_flags_log_file_and_rust_log_isolation() {
    let fixture = diagnostics_server::start().await;
    let assert_no_third_party_noise = |label: &str, text: &str| {
        for forbidden in [
            "mio::poll",
            "quinn_proto::",
            "quinn_udp::",
            "rustls::",
            "PADDING *",
            "registering event source",
        ] {
            assert!(
                !text.contains(forbidden),
                "{label}: unexpected third-party noise '{forbidden}' in:\n{text}"
            );
        }
    };

    // 1. `-v` with ambient `RUST_LOG=error`: MUST still print version banner + `debug1:` lines
    //    and MUST NOT emit `debug2:`, `debug3:`, or third-party noise!
    let out_v = fixture
        .run_case(&["-v"], &[], Some("error"))
        .output()
        .await
        .expect("run oxssh -v");
    assert!(
        out_v.status.success(),
        "oxssh -v failed: {:?}",
        out_v.status
    );
    assert_eq!(String::from_utf8_lossy(&out_v.stdout).trim(), "ok:true");
    let err_v = String::from_utf8_lossy(&out_v.stderr);
    assert!(
        err_v.lines().next() == Some(VERSION_STRING),
        "-v first line must be VERSION_STRING, got:\n{err_v}"
    );
    assert!(
        err_v.contains("debug1: Connecting to "),
        "-v missing Connecting:\n{err_v}"
    );
    assert!(
        err_v.contains("debug1: Connection established via QuicOxSSH"),
        "-v missing transport summary:\n{err_v}"
    );
    assert!(
        err_v.contains("debug1: Server host key: "),
        "-v missing host key:\n{err_v}"
    );
    assert!(
        err_v.contains("debug1: Offering public key: "),
        "-v missing pubkey offer:\n{err_v}"
    );
    assert!(
        err_v.contains("debug1: Server accepts key: "),
        "-v missing key accept:\n{err_v}"
    );
    assert!(
        err_v.contains("debug1: Authenticated to "),
        "-v missing auth summary:\n{err_v}"
    );
    assert!(
        err_v.contains("debug1: Sending command: true"),
        "-v missing command:\n{err_v}"
    );
    assert!(
        err_v.contains("debug1: Exit status 0"),
        "-v missing exit status:\n{err_v}"
    );
    assert!(
        err_v.contains("debug1: Transferred: "),
        "-v missing transferred:\n{err_v}"
    );
    assert!(
        !err_v.contains("debug2: "),
        "-v must not emit debug2:\n{err_v}"
    );
    assert!(
        !err_v.contains("debug3: "),
        "-v must not emit debug3:\n{err_v}"
    );
    assert_no_third_party_noise("-v", &err_v);

    // 2. `-vv`: produces `debug1:` + `debug2:` and NO `debug3:` or third-party noise.
    let out_vv = fixture
        .run_case(&["-vv"], &[], None)
        .output()
        .await
        .expect("run oxssh -vv");
    assert!(out_vv.status.success());
    let err_vv = String::from_utf8_lossy(&out_vv.stderr);
    assert!(err_vv.contains(VERSION_STRING));
    assert!(err_vv.contains("debug1: Connecting to "));
    assert!(
        err_vv.contains("debug2: Resolved config:"),
        "-vv missing resolved config:\n{err_vv}"
    );
    assert!(
        err_vv.contains("debug2: DNS resolved "),
        "-vv missing DNS:\n{err_vv}"
    );
    assert!(
        err_vv.contains("debug2: Race winner:"),
        "-vv missing race winner:\n{err_vv}"
    );
    assert!(
        !err_vv.contains("debug3: "),
        "-vv must not emit debug3:\n{err_vv}"
    );
    assert_no_third_party_noise("-vv", &err_vv);

    // 3. `-vvv`: produces `debug1:` + `debug2:` + `debug3:` and STILL NO third-party noise.
    let out_vvv = fixture
        .run_case(&["-vvv"], &[], None)
        .output()
        .await
        .expect("run oxssh -vvv");
    assert!(out_vvv.status.success());
    let err_vvv = String::from_utf8_lossy(&out_vvv.stderr);
    assert!(err_vvv.contains("debug1: Connecting to "));
    assert!(err_vvv.contains("debug2: Resolved config:"));
    assert!(
        err_vvv.contains("debug3: "),
        "-vvv missing debug3 lines:\n{err_vvv}"
    );
    assert_no_third_party_noise("-vvv", &err_vvv);

    // 4. Trailing `oxssh host -vvv true` produces identical `debug1:`/`debug2:`/`debug3:` output.
    let out_trailing = fixture
        .run_case(&[], &["-vvv"], Some("error"))
        .output()
        .await
        .expect("run trailing -vvv");
    assert!(out_trailing.status.success());
    let err_trailing = String::from_utf8_lossy(&out_trailing.stderr);
    assert!(err_trailing.lines().next() == Some(VERSION_STRING));
    assert!(err_trailing.contains("debug1: Connecting to "));
    assert!(err_trailing.contains("debug2: Resolved config:"));
    assert!(err_trailing.contains("debug3: "));
    assert_no_third_party_noise("trailing -vvv", &err_trailing);

    // 5. `-E <log_file>` writes verbose diagnostics to file and keeps stderr clean.
    let log_file = fixture.tmp_dir.join("diag.log");
    let log_str = log_file.to_string_lossy().into_owned();
    let out_e = fixture
        .run_case(&["-vv", "-E", &log_str], &[], Some("error"))
        .output()
        .await
        .expect("run oxssh -vv -E");
    assert!(out_e.status.success());
    assert!(
        out_e.stderr.is_empty(),
        "-E must keep stderr clean, got:\n{}",
        String::from_utf8_lossy(&out_e.stderr)
    );
    let logged = std::fs::read_to_string(&log_file).expect("read -E log file");
    assert!(
        logged.contains(VERSION_STRING),
        "-E file missing banner:\n{logged}"
    );
    assert!(
        logged.contains("debug1: Connecting to "),
        "-E file missing debug1:\n{logged}"
    );
    assert!(
        logged.contains("debug2: Resolved config:"),
        "-E file missing debug2:\n{logged}"
    );
    assert!(
        !logged.contains("debug3: "),
        "-vv -E file must not contain debug3:\n{logged}"
    );
    assert_no_third_party_noise("-vv -E", &logged);

    // 6. `-o LogLevel=DEBUG1` enables `debug1:` without `-v`, and `-q` suppresses verbose output.
    let out_ll = fixture
        .run_case(&["-o", "LogLevel=DEBUG1"], &[], Some("error"))
        .output()
        .await
        .expect("run -o LogLevel=DEBUG1");
    assert!(out_ll.status.success());
    let err_ll = String::from_utf8_lossy(&out_ll.stderr);
    assert!(
        err_ll.contains(VERSION_STRING),
        "-o LogLevel=DEBUG1 missing banner:\n{err_ll}"
    );
    assert!(
        err_ll.contains("debug1: Connection established via QuicOxSSH"),
        "-o LogLevel=DEBUG1 missing debug1:\n{err_ll}"
    );
    assert!(
        !err_ll.contains("debug2: "),
        "-o LogLevel=DEBUG1 must not emit debug2:\n{err_ll}"
    );

    let out_q = fixture
        .run_case(&["-q", "-o", "LogLevel=DEBUG3"], &[], None)
        .output()
        .await
        .expect("run -q");
    assert!(out_q.status.success());
    assert!(
        out_q.stderr.is_empty(),
        "-q must suppress verbose output, got:\n{}",
        String::from_utf8_lossy(&out_q.stderr)
    );

    // 7. SSHv2 transport (`--transport ssh2`) with custom config file (`-F <cfg>`) and `-v`:
    //    verifies `Reading configuration data`, `Connection established via SSHv2`,
    //    `Remote protocol version`, `kex:`, `Server host key`, `Authentications that can continue`,
    //    `Offering public key`, `Server accepts key`, and `Authenticated to`.
    let (cfg_path, out_ssh2) = fixture.run_ssh2().await;
    assert!(
        out_ssh2.status.success(),
        "oxssh ssh2diag failed: {:?}\n{}",
        out_ssh2.status,
        String::from_utf8_lossy(&out_ssh2.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&out_ssh2.stdout).trim(),
        "ssh2:hello"
    );
    let err_ssh2 = String::from_utf8_lossy(&out_ssh2.stderr);
    assert!(err_ssh2.lines().next() == Some(VERSION_STRING));
    assert!(
        err_ssh2.contains(&format!(
            "debug1: Reading configuration data {}",
            cfg_path.display()
        )),
        "ssh2 config missing Reading configuration data:\n{err_ssh2}"
    );
    assert!(
        err_ssh2.contains("debug1: Connection established via SSHv2 (TCP, "),
        "ssh2 missing Connection established:\n{err_ssh2}"
    );
    assert!(
        err_ssh2.contains("debug1: Remote protocol version SSH-2.0-"),
        "ssh2 missing Remote protocol version:\n{err_ssh2}"
    );
    assert!(
        err_ssh2.contains("debug1: kex: algorithm: "),
        "ssh2 missing kex:\n{err_ssh2}"
    );
    assert!(
        err_ssh2.contains("debug1: Server host key: "),
        "ssh2 missing Server host key:\n{err_ssh2}"
    );
    assert!(
        err_ssh2.contains("debug1: Authentications that can continue: "),
        "ssh2 missing Authentications that can continue:\n{err_ssh2}"
    );
    assert!(
        err_ssh2.contains("debug1: Offering public key: "),
        "ssh2 missing Offering public key:\n{err_ssh2}"
    );
    assert!(
        err_ssh2.contains("debug1: Server accepts key: "),
        "ssh2 missing Server accepts key:\n{err_ssh2}"
    );
    assert!(
        err_ssh2.contains("debug1: Authenticated to 127.0.0.1"),
        "ssh2 missing Authenticated to:\n{err_ssh2}"
    );
    assert!(
        err_ssh2.contains("debug1: Exit status 0"),
        "ssh2 missing Exit status:\n{err_ssh2}"
    );
    assert!(
        !err_ssh2.contains("debug2: "),
        "DEBUG1 must not emit debug2:\n{err_ssh2}"
    );
    assert_no_third_party_noise("ssh2 config DEBUG1", &err_ssh2);

    fixture.shutdown().await;
}

use super::*;

// ============================================================================
// Test 1: `oxsshd -t` and `oxsshd -T -C user=alice,addr=127.0.0.1` CLI Modes
// ============================================================================

#[test]
fn test1_cli_test_mode_and_dump_effective() {
    let tmp = TempDirGuard::new("oxsshd-cli-e2e");
    let host_key_path = tmp.path().join("ssh_host_ed25519_key");
    let _kp = HostKeyPair::load_or_generate(&host_key_path).expect("generate host key");

    let cfg_path = tmp.path().join("oxsshd.toml");
    std::fs::write(
        &cfg_path,
        format!(
            r#"
listen_addrs = ["127.0.0.1:2222"]
host_keys = ["{}"]
allow_tcp_forwarding = "yes"
x11_forwarding = false
permit_root_login = "no"

[[match]]
user = "alice"
address = "127.0.0.1"
allow_tcp_forwarding = "local"
x11_forwarding = true
force_command = "internal-sftp -R"
"#,
            host_key_path.display()
        ),
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_oxsshd");

    // 1a. `oxsshd -t` succeeds with valid config + host key.
    let out_t = StdCommand::new(bin)
        .args(["-f", cfg_path.to_str().unwrap(), "-t"])
        .output()
        .expect("run oxsshd -t");
    assert!(
        out_t.status.success(),
        "oxsshd -t failed: stderr={}",
        String::from_utf8_lossy(&out_t.stderr)
    );

    // 1b. `oxsshd -t` rejects invalid host key path.
    let missing_key = tmp.path().join("does_not_exist_key");
    let out_bad = StdCommand::new(bin)
        .args([
            "-f",
            cfg_path.to_str().unwrap(),
            "-h",
            missing_key.to_str().unwrap(),
            "-t",
        ])
        .output()
        .expect("run oxsshd -t bad key");
    assert!(
        !out_bad.status.success(),
        "oxsshd -t must fail when configured host key is missing"
    );

    // 1c. `oxsshd -T -C user=alice,addr=127.0.0.1` dumps matched effective config + `-o` override.
    let out_cap_t = StdCommand::new(bin)
        .args([
            "-f",
            cfg_path.to_str().unwrap(),
            "-o",
            "MaxAuthTries=3",
            "-T",
            "-C",
            "user=alice,addr=127.0.0.1",
        ])
        .output()
        .expect("run oxsshd -T -C");
    assert!(
        out_cap_t.status.success(),
        "oxsshd -T failed: stderr={}",
        String::from_utf8_lossy(&out_cap_t.stderr)
    );
    let dumped = String::from_utf8_lossy(&out_cap_t.stdout);
    assert!(
        dumped.contains("allowtcpforwarding local\n"),
        "dumped={dumped}"
    );
    assert!(dumped.contains("x11forwarding yes\n"), "dumped={dumped}");
    assert!(
        dumped.contains("forcecommand internal-sftp -R\n"),
        "dumped={dumped}"
    );
    assert!(dumped.contains("maxauthtries 3\n"), "dumped={dumped}");
    assert!(dumped.contains("permitrootlogin no\n"), "dumped={dumped}");
}

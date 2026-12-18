//! Exercise the real OpenSSH client against two signed public key factors.
use super::*;

#[tokio::test]
async fn openssh_retries_a_distinct_key_after_partial_success() {
    let Some(ssh) = find_binary("ssh-keygen")
        .and_then(|path| path.canonicalize().ok())
        .map(|path| path.with_file_name("ssh"))
        .filter(|ssh| ssh.is_file())
    else {
        return;
    };
    let dir = temp_test_dir("mfa");
    let keys = [gen_ed25519(), gen_ed25519()];
    for (name, key) in ["a", "b"].iter().zip(&keys) {
        key.write_openssh_file(dir.join(name), LineEnding::LF)
            .unwrap();
    }
    let fx = Fixture::new(&["publickey,publickey"], &[&keys[0], &keys[1]], true);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    spawn_test_backend(fx.backend, None);
    let (tx, rx) = watch::channel(false);
    let server = fx.server;
    tokio::spawn(async move {
        let _ = server.serve_listener(listener, rx).await;
    });
    for with_b in [false, true] {
        let mut cmd = tokio::process::Command::new(&ssh);
        cmd.env_remove("SSH_AUTH_SOCK")
            .args([
                "-F",
                "/dev/null",
                "-o",
                "StrictHostKeyChecking=no",
                "-o",
                "UserKnownHostsFile=/dev/null",
                "-o",
                "BatchMode=yes",
                "-o",
                "IdentitiesOnly=yes",
                "-p",
                &port.to_string(),
                "-i",
            ])
            .arg(dir.join("a"));
        if with_b {
            cmd.arg("-i").arg(dir.join("b"));
        }
        let output = tokio::time::timeout(
            Duration::from_secs(8),
            cmd.kill_on_drop(true)
                .args(["alice@127.0.0.1", "true"])
                .output(),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(
            output.status.success(),
            with_b,
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(fx.checked.load(Ordering::SeqCst), usize::from(with_b));
    }
    tx.send(true).unwrap();
    for file in ["a", "b"] {
        std::fs::remove_file(dir.join(file)).unwrap();
    }
    std::fs::remove_dir(dir).unwrap();
}

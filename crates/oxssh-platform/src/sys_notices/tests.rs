use super::*;
use rand::RngCore;
use tokio::time::timeout;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let mut rnd = [0u8; 8];
        rand::rng().fill_bytes(&mut rnd);
        let path = std::env::temp_dir().join(format!("oxssh-sysnotice-{tag}-{}", hex::encode(rnd)));
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn dbus_login1_signal_parser_handles_shutdown_sleep_resume_and_endianness() {
    for little_endian in [true, false] {
        let shutdown_frame =
            encode_dbus_login1_bool_signal(10, "PrepareForShutdown", true, little_endian);
        let ev = parse_dbus_login1_signal(&shutdown_frame).expect("PrepareForShutdown(true)");
        assert_eq!(ev.kind, SystemNoticeKind::Shutdown);
        assert!(ev.message.contains("shutdown/reboot NOW"));
        assert_eq!(ev.scheduled_unix_secs, None);

        // PrepareForShutdown(false) is ignored.
        let shutdown_false =
            encode_dbus_login1_bool_signal(11, "PrepareForShutdown", false, little_endian);
        assert_eq!(parse_dbus_login1_signal(&shutdown_false), None);

        // PrepareForSleep(true) -> Sleep.
        let sleep_frame =
            encode_dbus_login1_bool_signal(12, "PrepareForSleep", true, little_endian);
        let ev = parse_dbus_login1_signal(&sleep_frame).expect("PrepareForSleep(true)");
        assert_eq!(ev.kind, SystemNoticeKind::Sleep);
        assert!(ev.message.contains("sleep / hibernate NOW"));

        // PrepareForSleep(false) -> Resume.
        let resume_frame =
            encode_dbus_login1_bool_signal(13, "PrepareForSleep", false, little_endian);
        let ev = parse_dbus_login1_signal(&resume_frame).expect("PrepareForSleep(false)");
        assert_eq!(ev.kind, SystemNoticeKind::Resume);
        assert!(ev.message.contains("resumed from sleep / hibernate"));
    }

    // Method call (not a signal) is ignored.
    let hello = encode_dbus_hello_call(1);
    assert_eq!(parse_dbus_login1_signal(&hello), None);

    // Truncated/corrupt frame returns None without panicking.
    assert_eq!(parse_dbus_login1_signal(b"short"), None);
    assert_eq!(parse_dbus_login1_signal(&[b'X'; 32]), None);
}

#[test]
fn dbus_auth_external_encodes_uid_ascii_as_hex() {
    assert_eq!(format_dbus_auth_external(0), b"\0AUTH EXTERNAL 30\r\n");
    assert_eq!(
        format_dbus_auth_external(1000),
        b"\0AUTH EXTERNAL 31303030\r\n"
    );
}

#[test]
fn scheduled_shutdown_parser_modes_and_wall_message() {
    let sample = "\
USEC=1800000300500000
WARN_WALL=1
MODE=reboot
WALL_MESSAGE=Kernel upgrade\\nPlease save work
";
    let sched = parse_scheduled_shutdown(sample).expect("parse scheduled shutdown");
    assert_eq!(sched.unix_secs, 1_800_000_300);
    assert_eq!(sched.mode, "reboot");
    assert_eq!(
        sched.wall_message.as_deref(),
        Some("Kernel upgrade\nPlease save work")
    );
    assert_eq!(sched.notice_kind(), SystemNoticeKind::Reboot);

    let ev = sched.to_notice_event(1_800_000_000);
    assert_eq!(ev.kind, SystemNoticeKind::Reboot);
    assert_eq!(ev.scheduled_unix_secs, Some(1_800_000_300));
    assert!(ev.message.contains("in 5m"));
    assert!(ev.message.contains("Kernel upgrade"));

    let poweroff =
        parse_scheduled_shutdown("USEC=1800000060000000\nMODE=poweroff\n").expect("parse poweroff");
    assert_eq!(poweroff.notice_kind(), SystemNoticeKind::Shutdown);
    let ev2 = poweroff.to_notice_event(1_800_000_000);
    assert_eq!(ev2.kind, SystemNoticeKind::Shutdown);
    assert!(ev2.message.contains("in 1m"));

    // Missing USEC returns None.
    assert_eq!(parse_scheduled_shutdown("MODE=halt\n"), None);
}

#[test]
fn check_nologin_message_reads_custom_default_and_missing() {
    let dir = TempDirGuard::new("nologin-check");
    let nologin = dir.0.join("nologin");
    assert_eq!(check_nologin_message(Some(&nologin)), None);

    // Empty file -> default message.
    std::fs::write(&nologin, "   \n").unwrap();
    assert_eq!(
        check_nologin_message(Some(&nologin)).as_deref(),
        Some(DEFAULT_NOLOGIN_MESSAGE)
    );

    // Custom text -> trimmed content.
    std::fs::write(&nologin, "Maintenance window until 04:00 UTC\n").unwrap();
    assert_eq!(
        check_nologin_message(Some(&nologin)).as_deref(),
        Some("Maintenance window until 04:00 UTC")
    );
}

#[tokio::test]
async fn scheduled_shutdown_watcher_detects_schedule_change_and_cancel() {
    let dir = TempDirGuard::new("sched-watch");
    let sched_path = dir.0.join("scheduled");
    let nologin_path = dir.0.join("nologin");

    let mut cfg = SystemNoticeMonitorConfig::disabled();
    cfg.scheduled_shutdown_path = Some(sched_path.clone());
    cfg.nologin_paths = vec![nologin_path.clone()];
    cfg.poll_interval = Duration::from_millis(50);

    let mut rx = spawn_system_notice_monitor(cfg);

    // 1. Write scheduled reboot 10 minutes in the future.
    let future_secs = current_unix_secs() + 600;
    std::fs::write(
        &sched_path,
        format!(
            "USEC={}000000\nMODE=reboot\nWALL_MESSAGE=Planned reboot\n",
            future_secs
        ),
    )
    .unwrap();

    let ev1 = timeout(Duration::from_secs(3), rx.recv())
        .await
        .expect("scheduled timeout")
        .expect("scheduled event");
    assert_eq!(ev1.kind, SystemNoticeKind::Reboot);
    assert_eq!(ev1.scheduled_unix_secs, Some(future_secs));
    assert!(ev1.message.contains("Planned reboot"));

    // 2. Remove file BEFORE deadline -> cancellation notice!
    std::fs::remove_file(&sched_path).unwrap();
    let ev2 = timeout(Duration::from_secs(3), rx.recv())
        .await
        .expect("cancel timeout")
        .expect("cancel event");
    assert_eq!(ev2.kind, SystemNoticeKind::General);
    assert_eq!(ev2.message, CANCELLED_SHUTDOWN_MESSAGE);
    assert_eq!(ev2.scheduled_unix_secs, None);

    // 3. Create nologin file -> NoLogin broadcast!
    std::fs::write(&nologin_path, "System going down for maintenance").unwrap();
    let ev3 = timeout(Duration::from_secs(3), rx.recv())
        .await
        .expect("nologin timeout")
        .expect("nologin event");
    assert_eq!(ev3.kind, SystemNoticeKind::NoLogin);
    assert_eq!(ev3.message, "System going down for maintenance");

    // 4. Write scheduled shutdown whose deadline is ALREADY in the past, then remove it:
    //    must emit schedule event, then must NOT emit cancellation when removed after deadline.
    let past_secs = current_unix_secs().saturating_sub(10);
    std::fs::write(
        &sched_path,
        format!("USEC={}000000\nMODE=poweroff\n", past_secs),
    )
    .unwrap();
    let ev4 = timeout(Duration::from_secs(3), rx.recv())
        .await
        .expect("past sched timeout")
        .expect("past sched event");
    assert_eq!(ev4.kind, SystemNoticeKind::Shutdown);
    std::fs::remove_file(&sched_path).unwrap();
    assert!(
        timeout(Duration::from_millis(200), rx.recv())
            .await
            .is_err(),
        "disappearing after deadline must not emit spurious cancellation"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn dbus_logind_monitor_mock_socket_delivers_shutdown_sleep_resume() {
    use tokio::io::AsyncWriteExt;
    use tokio::net::UnixListener;

    let dir = TempDirGuard::new("mock-dbus");
    let sock_path = dir.0.join("system_bus_socket");
    let listener = UnixListener::bind(&sock_path).expect("bind mock dbus socket");

    // Mock systemd-logind D-Bus server task.
    let server_task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept dbus client");

        // Read `\0AUTH EXTERNAL <hex-uid>\r\n`.
        let auth_line = read_dbus_sasl_line(&mut stream).await.expect("read AUTH");
        assert!(
            auth_line.starts_with("\0AUTH EXTERNAL "),
            "unexpected AUTH line: {auth_line:?}"
        );
        stream
            .write_all(b"OK 0123456789abcdef0123456789abcdef\r\n")
            .await
            .unwrap();

        // Read `BEGIN\r\n`.
        let begin_line = read_dbus_sasl_line(&mut stream).await.expect("read BEGIN");
        assert_eq!(begin_line, "BEGIN");

        // Read `Hello` and `AddMatch` method calls.
        let hello = read_dbus_frame(&mut stream).await.expect("read Hello");
        assert_eq!(hello[1], 1); // METHOD_CALL
        let add_match = read_dbus_frame(&mut stream).await.expect("read AddMatch");
        assert_eq!(add_match[1], 1); // METHOD_CALL

        // Push PrepareForSleep(true), PrepareForSleep(false), PrepareForShutdown(true).
        let sig1 = encode_dbus_login1_bool_signal(100, "PrepareForSleep", true, true);
        let sig2 = encode_dbus_login1_bool_signal(101, "PrepareForSleep", false, true);
        let sig3 = encode_dbus_login1_bool_signal(102, "PrepareForShutdown", true, false);
        stream.write_all(&sig1).await.unwrap();
        stream.write_all(&sig2).await.unwrap();
        stream.write_all(&sig3).await.unwrap();
        stream.flush().await.unwrap();
    });

    let mut cfg = SystemNoticeMonitorConfig::disabled();
    cfg.dbus_socket_path = Some(sock_path);
    cfg.poll_interval = Duration::from_secs(60);

    let mut rx = spawn_system_notice_monitor(cfg);

    let e1 = timeout(Duration::from_secs(3), rx.recv())
        .await
        .expect("sleep timeout")
        .expect("sleep ev");
    assert_eq!(e1.kind, SystemNoticeKind::Sleep);

    let e2 = timeout(Duration::from_secs(3), rx.recv())
        .await
        .expect("resume timeout")
        .expect("resume ev");
    assert_eq!(e2.kind, SystemNoticeKind::Resume);

    let e3 = timeout(Duration::from_secs(3), rx.recv())
        .await
        .expect("shutdown timeout")
        .expect("shutdown ev");
    assert_eq!(e3.kind, SystemNoticeKind::Shutdown);

    server_task.await.expect("mock dbus server joined");
}

#[tokio::test]
async fn missing_dbus_socket_gracefully_noops() {
    let mut cfg = SystemNoticeMonitorConfig::disabled();
    cfg.dbus_socket_path = Some(PathBuf::from("/nonexistent/oxssh/dbus/socket"));
    cfg.poll_interval = Duration::from_millis(50);

    let mut rx = spawn_system_notice_monitor(cfg);
    assert!(
        timeout(Duration::from_millis(150), rx.recv())
            .await
            .is_err()
    );
    drop(rx);
}

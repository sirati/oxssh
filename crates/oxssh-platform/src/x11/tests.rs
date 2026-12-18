use super::*;
use tokio::io::AsyncReadExt;

#[test]
fn parse_display_variants() {
    let d0 = parse_display(":0").expect(":0");
    assert_eq!(d0.display_number, 0);
    assert_eq!(d0.screen_number, 0);
    #[cfg(unix)]
    assert_eq!(
        d0.endpoint,
        X11Endpoint::UnixSocket(PathBuf::from("/tmp/.X11-unix/X0"))
    );

    let d10 = parse_display("unix:10.2").expect("unix:10.2");
    assert_eq!(d10.display_number, 10);
    assert_eq!(d10.screen_number, 2);
    #[cfg(unix)]
    assert_eq!(
        d10.endpoint,
        X11Endpoint::UnixSocket(PathBuf::from("/tmp/.X11-unix/X10"))
    );

    let tcp = parse_display("localhost:11.0").expect("localhost:11.0");
    assert_eq!(tcp.display_number, 11);
    assert_eq!(tcp.screen_number, 0);
    assert_eq!(
        tcp.endpoint,
        X11Endpoint::Tcp {
            host: "localhost".to_owned(),
            port: 6011
        }
    );

    let v6 = parse_display("[::1]:5.1").expect("[::1]:5.1");
    assert_eq!(
        v6.endpoint,
        X11Endpoint::Tcp {
            host: "::1".to_owned(),
            port: 6005
        }
    );

    let mac =
        parse_display("/private/tmp/com.apple.launchd.abc/org.xquartz:0").expect("launchd display");
    assert_eq!(
        mac.endpoint,
        X11Endpoint::UnixSocket(PathBuf::from(
            "/private/tmp/com.apple.launchd.abc/org.xquartz:0"
        ))
    );

    assert!(parse_display("").is_err());
    assert!(parse_display("no-colon").is_err());
    assert!(parse_display(":65000").is_err());
}

#[test]
fn mit_magic_cookie_generation_and_validation() {
    let c1 = generate_mit_magic_cookie().expect("cookie 1");
    let c2 = generate_mit_magic_cookie().expect("cookie 2");
    assert_eq!(c1.len(), 32);
    assert_eq!(c2.len(), 32);
    assert_ne!(c1, c2);
    assert!(c1.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
    validate_mit_magic_cookie(&c1).expect("valid cookie");
    assert!(validate_mit_magic_cookie("short").is_err());
    assert!(validate_mit_magic_cookie(&"z".repeat(32)).is_err());
}

#[test]
fn xauth_script_formatting_and_injection_rejection() {
    let cookie = generate_mit_magic_cookie().expect("cookie");
    let add = format_xauth_add_script("unix:10.0", X11_AUTH_PROTOCOL, &cookie).expect("add");
    assert_eq!(
        add,
        format!("remove unix:10.0\nadd unix:10.0 MIT-MAGIC-COOKIE-1 {cookie}\n")
    );

    let rem = format_xauth_remove_script("unix:10.0").expect("rem");
    assert_eq!(rem, "remove unix:10.0\n");

    // Reject newline/whitespace injection attempts.
    assert!(
        format_xauth_add_script("unix:10\nadd :0 . deadbeef", X11_AUTH_PROTOCOL, &cookie).is_err()
    );
    assert!(format_xauth_remove_script("unix:10 extra").is_err());
}

#[tokio::test]
async fn connect_local_x11_tcp_roundtrip() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind tcp");
    let port = listener.local_addr().expect("addr").port();
    let display = X11Display {
        raw: format!("127.0.0.1:{}", port.saturating_sub(X11_TCP_BASE_PORT)),
        host: Some("127.0.0.1".to_owned()),
        display_number: 0,
        screen_number: 0,
        endpoint: X11Endpoint::Tcp {
            host: "127.0.0.1".to_owned(),
            port,
        },
    };

    let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.expect("accept");
        let mut buf = [0u8; 16];
        let n = sock.read(&mut buf).await.expect("read");
        sock.write_all(&buf[..n]).await.expect("write");
    });

    let mut client = connect_local_x11(&display)
        .await
        .expect("connect_local_x11");
    client.write_all(b"x11-hello").await.expect("write");
    let mut resp = [0u8; 16];
    let n = client.read(&mut resp).await.expect("read");
    assert_eq!(&resp[..n], b"x11-hello");
    server.await.expect("server join");
}

#[cfg(unix)]
#[tokio::test]
async fn connect_local_x11_unix_roundtrip_and_xauth_stdin() {
    use std::fs::Permissions;
    use std::os::unix::fs::PermissionsExt;

    let mut rnd = [0u8; 8];
    OsRng.try_fill_bytes(&mut rnd).expect("OsRng");
    let dir = std::env::temp_dir().join(format!("oxssh-x11-{}", hex::encode(rnd)));
    crate::privsep::create_private_dir(&dir).expect("private dir");
    let sock_path = dir.join("X99");

    let listener = tokio::net::UnixListener::bind(&sock_path).expect("bind unix");
    let display = X11Display {
        raw: ":99".to_owned(),
        host: None,
        display_number: 99,
        screen_number: 0,
        endpoint: X11Endpoint::UnixSocket(sock_path.clone()),
    };

    let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.expect("accept");
        let mut buf = [0u8; 16];
        let n = sock.read(&mut buf).await.expect("read");
        sock.write_all(&buf[..n]).await.expect("write");
    });

    let mut client = connect_local_x11(&display).await.expect("connect unix x11");
    client.write_all(b"x11-unix").await.expect("write");
    let mut resp = [0u8; 16];
    let n = client.read(&mut resp).await.expect("read");
    assert_eq!(&resp[..n], b"x11-unix");
    server.await.expect("server join");

    // Verify xauth_add / xauth_remove pass `-q -` in argv and deliver
    // secret cookie exclusively via stdin.
    let capture = dir.join("xauth_stdin.txt");
    let argv_capture = dir.join("xauth_argv.txt");
    let fake_xauth = dir.join("fake-xauth.sh");
    let script = format!(
        "#!/bin/sh\nprintf '%s' \"$*\" > \"{}\"\ncat > \"{}\"\n",
        argv_capture.display(),
        capture.display()
    );
    std::fs::write(&fake_xauth, script).expect("write fake xauth");
    std::fs::set_permissions(&fake_xauth, Permissions::from_mode(0o700)).expect("chmod");

    let cookie = generate_mit_magic_cookie().expect("cookie");
    xauth_add(Some(&fake_xauth), "unix:10.0", X11_AUTH_PROTOCOL, &cookie)
        .await
        .expect("xauth_add");
    let captured_argv = std::fs::read_to_string(&argv_capture).expect("read argv");
    let captured_stdin = std::fs::read_to_string(&capture).expect("read stdin");
    assert_eq!(captured_argv, "-q -");
    assert!(!captured_argv.contains(&cookie));
    assert!(captured_stdin.contains(&format!("add unix:10.0 MIT-MAGIC-COOKIE-1 {cookie}")));

    xauth_remove(Some(&fake_xauth), "unix:10.0")
        .await
        .expect("xauth_remove");
    let captured_rem = std::fs::read_to_string(&capture).expect("read stdin rem");
    assert_eq!(captured_rem, "remove unix:10.0\n");

    let _ = std::fs::remove_dir_all(&dir);
}

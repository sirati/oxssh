use super::*;
use oxssh_core::ForwardEndpoint;

#[tokio::test]
async fn control_requests_and_responses_roundtrip() {
    let requests = vec![
        MuxRequest::Check,
        MuxRequest::Exit,
        MuxRequest::Stop,
        MuxRequest::AddForward(ForwardSpec::Local {
            bind: ForwardEndpoint::Tcp {
                host: "127.0.0.1".into(),
                port: 8080,
            },
            target: ForwardEndpoint::Tcp {
                host: "10.0.0.1".into(),
                port: 80,
            },
        }),
        MuxRequest::CancelForward(ForwardSpec::DynamicSocks {
            bind_host: "127.0.0.1".into(),
            bind_port: 1080,
        }),
        MuxRequest::ListForwards,
        MuxRequest::OpenSession {
            command: Some("ls -la".into()),
            pty: Some(PtySpec::new(
                "xterm-256color",
                WindowSize {
                    cols: 120,
                    rows: 40,
                    pixel_width: 960,
                    pixel_height: 640,
                },
            )),
            env: vec![("LANG".into(), "C.UTF-8".into())],
            forward_agent: true,
            subsystem: Some("sftp".into()),
            app_transport_sock: Some("/tmp/oxssh-app.sock".into()),
            sftp_bulk: true,
            sftp_bulk_auto: false,
        },
    ];

    let (mut a, mut b) = tokio::io::duplex(64 * 1024);
    for req in &requests {
        write_request(&mut a, req).await.unwrap();
        let got = read_request(&mut b).await.unwrap();
        assert_eq!(&got, req);
    }

    let responses = vec![
        MuxResponse::Alive {
            master_pid: 4242,
            active_sessions: 3,
            forwards: 2,
            supports_subsystems: true,
        },
        MuxResponse::Ack,
        MuxResponse::ForwardAdded {
            id: 7,
            bound_addr: "127.0.0.1:8080".into(),
        },
        MuxResponse::ForwardCancelled,
        MuxResponse::ForwardsList(vec![ActiveForwardInfo {
            id: 7,
            spec: ForwardSpec::DynamicSocks {
                bind_host: "127.0.0.1".into(),
                bind_port: 1080,
            },
            bound_addr: "127.0.0.1:1080".into(),
        }]),
        MuxResponse::SessionOpened {
            session_id: 99,
            rich_accepted: true,
        },
        MuxResponse::Error {
            message: "nope".into(),
        },
    ];

    for resp in &responses {
        write_response(&mut a, resp).await.unwrap();
        let got = read_response(&mut b).await.unwrap();
        assert_eq!(&got, resp);
    }
}

#[tokio::test]
async fn session_binary_frames_roundtrip() {
    let client_frames = vec![
        MuxClientFrame::Stdin(vec![0x00, 0xff, 0xfe, b'a', b'\n']),
        MuxClientFrame::Stdin(vec![]),
        MuxClientFrame::StdinEof,
        MuxClientFrame::Resize(WindowSize {
            cols: 200,
            rows: 50,
            pixel_width: 1600,
            pixel_height: 900,
        }),
        MuxClientFrame::Signal("INT".into()),
        MuxClientFrame::Close,
    ];

    let (mut a, mut b) = tokio::io::duplex(64 * 1024);
    for frame in &client_frames {
        write_client_frame(&mut a, frame).await.unwrap();
        let got = read_client_frame_opt(&mut b).await.unwrap().unwrap();
        assert_eq!(&got, frame);
    }

    let server_frames = vec![
        MuxServerFrame::Stdout(vec![0xde, 0xad, 0xbe, 0xef]),
        MuxServerFrame::Stderr(b"warning: something\n".to_vec()),
        MuxServerFrame::ExitStatus { code: 137 },
        MuxServerFrame::ExitSignal {
            signal: "TERM".into(),
            core_dumped: false,
            message: "terminated".into(),
        },
        MuxServerFrame::Eof,
        MuxServerFrame::Error {
            message: "broken pipe".into(),
        },
    ];

    for frame in &server_frames {
        write_server_frame(&mut a, frame).await.unwrap();
        let got = read_server_frame_opt(&mut b).await.unwrap().unwrap();
        assert_eq!(&got, frame);
    }
}

#[tokio::test]
async fn rejects_zero_and_oversized_frames_before_allocation() {
    // Zero-length frame header.
    let mut zero_hdr: &[u8] = &[0, 0, 0, 0];
    let err = read_request(&mut zero_hdr).await.unwrap_err();
    assert!(matches!(err, OxError::FrameTooLarge { actual: 0, .. }));

    // Oversized header (> MAX_FRAME_BYTES) without backing bytes — proves no huge allocation!
    let oversized = ((MAX_FRAME_BYTES as u32) + 1).to_be_bytes();
    let mut over_hdr: &[u8] = &oversized;
    let err = read_request(&mut over_hdr).await.unwrap_err();
    assert!(matches!(
        err,
        OxError::FrameTooLarge { actual, max }
        if actual == MAX_FRAME_BYTES + 1 && max == MAX_FRAME_BYTES
    ));

    // Oversized binary encode.
    let err = encode_client_frame(&MuxClientFrame::Stdin(vec![0u8; MAX_FRAME_BYTES])).unwrap_err();
    assert!(matches!(err, OxError::FrameTooLarge { .. }));
}

#[tokio::test]
async fn clean_eof_and_truncated_header_handled_distinctly() {
    let mut empty: &[u8] = &[];
    assert!(read_request_opt(&mut empty).await.unwrap().is_none());
    assert!(read_client_frame_opt(&mut empty).await.unwrap().is_none());
    assert!(read_server_frame_opt(&mut empty).await.unwrap().is_none());

    let mut truncated: &[u8] = &[0x00, 0x01];
    let err = read_request_opt(&mut truncated).await.unwrap_err();
    assert!(matches!(err, OxError::Protocol(_)));
}

#[test]
fn backwards_compatible_json_deserialization_without_new_fields() {
    // Pre-upgrade MuxRequest::OpenSession JSON without `subsystem` or `app_transport_sock`.
    let old_req_json = br#"{"OpenSession":{"command":"uname -a","pty":null,"env":[["TERM","xterm"]],"forward_agent":false}}"#;
    let decoded_req: MuxRequest = decode_json_frame(old_req_json).unwrap();
    assert_eq!(
        decoded_req,
        MuxRequest::OpenSession {
            command: Some("uname -a".into()),
            pty: None,
            env: vec![("TERM".into(), "xterm".into())],
            forward_agent: false,
            subsystem: None,
            app_transport_sock: None,
            sftp_bulk: false,
            sftp_bulk_auto: false,
        }
    );

    // Even older minimal OpenSession without `env` / `forward_agent`.
    let minimal_req_json = br#"{"OpenSession":{"command":null,"pty":null}}"#;
    let decoded_min: MuxRequest = decode_json_frame(minimal_req_json).unwrap();
    assert_eq!(
        decoded_min,
        MuxRequest::OpenSession {
            command: None,
            pty: None,
            env: Vec::new(),
            forward_agent: false,
            subsystem: None,
            app_transport_sock: None,
            sftp_bulk: false,
            sftp_bulk_auto: false,
        }
    );

    let old_alive = br#"{"Alive":{"master_pid":42,"active_sessions":1,"forwards":0}}"#;
    assert!(matches!(
        decode_json_frame::<MuxResponse>(old_alive).unwrap(),
        MuxResponse::Alive {
            supports_subsystems: false,
            ..
        }
    ));

    // Pre-upgrade MuxResponse::SessionOpened JSON without `rich_accepted`.
    let old_resp_json = br#"{"SessionOpened":{"session_id":42}}"#;
    let decoded_resp: MuxResponse = decode_json_frame(old_resp_json).unwrap();
    assert_eq!(
        decoded_resp,
        MuxResponse::SessionOpened {
            session_id: 42,
            rich_accepted: false,
        }
    );
}

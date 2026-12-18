use super::*;
use crate::pam::Interactive;

fn pair() -> (Interactive, UnixStream) {
    let (stream, peer) = UnixStream::pair().unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let worker = Worker {
        stream,
        child: None,
    };
    (
        Interactive {
            worker,
            expected: 0,
        },
        peer,
    )
}

#[test]
fn interactive_multiple_rounds_preserve_count_and_echo() {
    let (mut h, mut s) = pair();
    let prompts = vec![("First".to_owned(), true), ("Second".into(), false)];
    send(&mut s, &Reply::Prompts(prompts.clone())).unwrap();
    let Step::Prompts(actual) = h.next_step().unwrap() else {
        panic!()
    };
    assert_eq!(actual, prompts);
    assert!(h.respond(&["wrong count".into()]).is_err());
    assert!(
        h.respond(&["partial".into(), "invalid\0value".into()])
            .is_err()
    );
    send(&mut s, &Reply::Prompts(vec![("Final".into(), false)])).unwrap();
    assert!(matches!(
        h.respond(&["first".into(), "second".into()]).unwrap(),
        Step::Prompts(_)
    ));
    assert_eq!(read_answer(&mut s).unwrap().as_str(), "first");
    assert_eq!(read_answer(&mut s).unwrap().as_str(), "second");
    send(&mut s, &Reply::Accepted).unwrap();
    assert!(matches!(
        h.respond(&["final".into()]).unwrap(),
        Step::Accepted
    ));
    assert_eq!(read_answer(&mut s).unwrap().as_str(), "final");
    assert!(h.respond(&[]).is_err());
    drop(h);
    assert_eq!(s.read(&mut [0]).unwrap(), 0);
}

#[test]
fn malformed_frames_and_too_many_prompts_are_rejected() {
    let (mut h, mut s) = pair();
    send(&mut s, &Reply::Prompts(vec![("Prompt".into(), false); 33])).unwrap();
    assert!(h.next_step().is_err());
    s.write_all(&u32::MAX.to_be_bytes()).unwrap();
    assert!(h.next_step().is_err());
}

#[test]
fn refused_credentials_do_not_launch_worker() {
    for secret in ["".to_string(), "bad\0secret".into(), "x".repeat(512)] {
        assert!(crate::pam::authenticate("user", "127.0.0.1".parse().unwrap(), &secret).is_err());
    }
}

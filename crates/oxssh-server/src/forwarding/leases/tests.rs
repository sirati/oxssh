use super::*;

#[test]
fn reattachment_requires_the_same_authority_and_a_new_generation() {
    let (tx, _links) = mpsc::channel(1);
    let auth = Authority {
        uid: 1000,
        gid: 1000,
        bind: None,
    };
    let mut req = ForwardLease {
        id: SessionId([1; 16]),
        secret: ResumeSecret([2; 32]),
        generation: 1,
        endpoint: ForwardEndpoint::Tcp {
            host: "localhost".into(),
            port: 8080,
        },
        kind: LeaseKind::Connect,
    };
    let lease = Lease {
        revoked: Default::default(),
        user: "alice".into(),
        auth: auth.clone(),
        req: req.clone(),
        tx,
    };
    assert!(!lease.permits("alice", &auth, &req));
    req.generation += 1;
    assert!(lease.permits("alice", &auth, &req));
    assert!(!lease.permits("bob", &auth, &req));
    assert!(!lease.permits(
        "alice",
        &Authority {
            uid: 1001,
            ..auth.clone()
        },
        &req
    ));
    let mut bad = req.clone();
    bad.kind = LeaseKind::Accepted;
    assert!(!lease.permits("alice", &auth, &bad));
    bad = req.clone();
    bad.endpoint = ForwardEndpoint::Unix("/tmp/example.sock".into());
    assert!(!lease.permits("alice", &auth, &bad));
    req.secret = ResumeSecret([3; 32]);
    assert!(!lease.permits("alice", &auth, &req));
}

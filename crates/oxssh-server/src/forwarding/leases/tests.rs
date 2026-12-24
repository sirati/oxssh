use super::*;

#[test]
fn reattachment_requires_the_same_authority_and_a_new_generation() {
    let (_alive_tx, alive) = watch::channel(true);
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
        grant_id: watch::channel(None).0,
        cancel: watch::channel(false).0,
        user: "alice".into(),
        auth: auth.clone(),
        req: req.clone(),
        slot: LatestSlot::default(),
        alive,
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

#[tokio::test]
async fn latest_slot_delivers_newest_stream_across_rapid_reattachments() {
    let mut slot = LatestSlot::<u64>::default();

    // Rapid burst of 5 replacement generations arriving before serve() calls await_next():
    // must supersede stale streams and preserve the newest generation (5), never drop it!
    assert_eq!(slot.deliver(1), None);
    assert_eq!(slot.deliver(2), Some(1));
    assert_eq!(slot.deliver(3), Some(2));
    assert_eq!(slot.deliver(4), Some(3));
    assert_eq!(slot.deliver(5), Some(4));

    let (tx, rx) = oneshot::channel();
    slot.await_next(tx);
    assert_eq!(rx.await.unwrap(), 5);

    // Parked waiter receives the very next generation immediately.
    let (tx2, rx2) = oneshot::channel();
    slot.await_next(tx2);
    assert_eq!(slot.deliver(6), None);
    assert_eq!(rx2.await.unwrap(), 6);

    // Dropped waiter does not lose the delivered stream — it falls back into pending!
    let (tx3, rx3) = oneshot::channel();
    slot.await_next(tx3);
    drop(rx3);
    assert_eq!(slot.deliver(7), None);
    let (tx4, rx4) = oneshot::channel();
    slot.await_next(tx4);
    assert_eq!(rx4.await.unwrap(), 7);
}

#[tokio::test]
async fn hub_rejects_inflight_open_for_revoked_grant_and_drops_accepted_socket() {
    use tokio::time::timeout;

    let hub = Hub::spawn();
    let revoked_grant = SessionId([0xA1; 16]);
    let live_grant = SessionId([0xB2; 16]);
    let auth = Authority {
        uid: 1000,
        gid: 1000,
        bind: None,
    };
    let peer: SocketAddr = "127.0.0.1:4242".parse().unwrap();

    // 1. Revoke `revoked_grant`, then deliver an in-flight `LeaseKind::Accepted` Open for it.
    hub.revoke_grant(revoked_grant);
    let accepted_id = SessionId([0x11; 16]);
    let (mut backend_peer, accepted_sock) = tokio::io::duplex(64);
    hub.0
        .send(HubCmd::Open(Open {
            peer,
            user: "alice".into(),
            req: ForwardLease {
                id: accepted_id,
                secret: ResumeSecret([0x22; 32]),
                generation: 0,
                endpoint: ForwardEndpoint::Tcp {
                    host: "127.0.0.1".into(),
                    port: 9000,
                },
                kind: LeaseKind::Accepted,
            },
            auth: auth.clone(),
            grant_id: Some(revoked_grant),
            wire: None,
            accepted: Some(Box::new(accepted_sock)),
        }))
        .await
        .unwrap();

    // Accepted backend socket MUST be dropped immediately (immediate EOF) and NOT registered in Hub.
    let mut buf = [0u8; 16];
    let n = timeout(Duration::from_secs(2), backend_peer.read(&mut buf))
        .await
        .expect("revoked Accepted socket must close immediately")
        .expect("read EOF");
    assert_eq!(n, 0);

    let (link_tx, link_rx) = oneshot::channel();
    hub.0
        .send(HubCmd::AwaitLink {
            id: accepted_id,
            reply: link_tx,
        })
        .await
        .unwrap();
    assert!(
        link_rx.await.is_err(),
        "rejected Accepted lease must not exist in Hub"
    );

    // 2. Non-revoked grant Accepted socket stays open until `revoke_grant`, then closes immediately,
    //    and any subsequent in-flight Open for that grant is also rejected.
    let live_id = SessionId([0x33; 16]);
    let (mut live_peer, live_sock) = tokio::io::duplex(64);
    hub.0
        .send(HubCmd::Open(Open {
            peer,
            user: "alice".into(),
            req: ForwardLease {
                id: live_id,
                secret: ResumeSecret([0x44; 32]),
                generation: 0,
                endpoint: ForwardEndpoint::Tcp {
                    host: "127.0.0.1".into(),
                    port: 9001,
                },
                kind: LeaseKind::Accepted,
            },
            auth: auth.clone(),
            grant_id: Some(live_grant),
            wire: None,
            accepted: Some(Box::new(live_sock)),
        }))
        .await
        .unwrap();

    // Confirm the live Accepted socket stays open until `revoke_grant`, then closes immediately.
    assert!(
        timeout(Duration::from_millis(50), live_peer.read(&mut buf))
            .await
            .is_err(),
        "live Accepted socket for non-revoked grant must remain open"
    );

    hub.revoke_grant(live_grant);
    let n2 = timeout(Duration::from_secs(2), live_peer.read(&mut buf))
        .await
        .expect("live Accepted socket must close immediately on revoke_grant")
        .expect("read EOF");
    assert_eq!(n2, 0);

    // Subsequent in-flight Open for `live_grant` must also be rejected immediately.
    let (mut late_peer, late_sock) = tokio::io::duplex(64);
    hub.0
        .send(HubCmd::Open(Open {
            peer,
            user: "alice".into(),
            req: ForwardLease {
                id: SessionId([0x55; 16]),
                secret: ResumeSecret([0x66; 32]),
                generation: 0,
                endpoint: ForwardEndpoint::Tcp {
                    host: "127.0.0.1".into(),
                    port: 9002,
                },
                kind: LeaseKind::Accepted,
            },
            auth,
            grant_id: Some(live_grant),
            wire: None,
            accepted: Some(Box::new(late_sock)),
        }))
        .await
        .unwrap();
    let n3 = timeout(Duration::from_secs(2), late_peer.read(&mut buf))
        .await
        .expect("late Accepted socket after revoke_grant must close immediately")
        .expect("read EOF");
    assert_eq!(n3, 0);
}

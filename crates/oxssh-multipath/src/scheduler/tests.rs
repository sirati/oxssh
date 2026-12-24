use super::*;

#[test]
fn balanced_paths_converge_to_exact_50_50_split() {
    let mut sched = MultipathScheduler::new(SplitPolicy::Auto);
    let p1 = PathId(1);
    let p2 = PathId(2);
    sched.update_metrics(p1, PathMetrics::new_healthy(10_000, 10_000_000));
    sched.update_metrics(p2, PathMetrics::new_healthy(10_000, 10_000_000));

    let weights = sched.compute_weights();
    assert_eq!(weights.len(), 2);
    assert!((weights[0].1 - 0.5).abs() < 1e-9);
    assert!((weights[1].1 - 0.5).abs() < 1e-9);

    let mut bytes_1 = 0usize;
    let mut bytes_2 = 0usize;
    // Mix of packet sizes to exercise byte-weighted DRR.
    for i in 0..400usize {
        let sz = 512 + (i % 4) * 512;
        match sched.select(TrafficClass::Bulk, sz).unwrap() {
            ScheduleDecision::Primary(pid) if pid == p1 => bytes_1 += sz,
            ScheduleDecision::Primary(pid) if pid == p2 => bytes_2 += sz,
            other => panic!("unexpected decision: {other:?}"),
        }
    }
    let ratio = (bytes_1 as f64) / ((bytes_1 + bytes_2) as f64);
    assert!(
        (0.49..=0.51).contains(&ratio),
        "expected ~50/50 split, got {:.4} (p1={bytes_1}, p2={bytes_2})",
        ratio
    );
}

#[test]
fn dominant_fast_path_receives_100_percent_and_fails_over_instantly() {
    let mut sched = MultipathScheduler::new(SplitPolicy::Auto);
    let fast = PathId(1);
    let slow = PathId(2);
    sched.update_metrics(fast, PathMetrics::new_healthy(5_000, 100_000_000));
    sched.update_metrics(slow, PathMetrics::new_healthy(180_000, 1_000_000));

    let weights = sched.compute_weights();
    let w_fast = weights.iter().find(|(p, _)| *p == fast).unwrap().1;
    let w_slow = weights.iter().find(|(p, _)| *p == slow).unwrap().1;
    assert!((w_fast - 1.0).abs() < 1e-9);
    assert!(w_slow.abs() < 1e-9);

    for _ in 0..100 {
        assert_eq!(
            sched.select(TrafficClass::Bulk, 1200),
            Some(ScheduleDecision::Primary(fast))
        );
    }

    // Instant failover when fast path drops!
    sched.mark_path_dead(fast);
    assert_eq!(
        sched.select(TrafficClass::Bulk, 1200),
        Some(ScheduleDecision::Primary(slow))
    );
}

#[test]
fn interactive_duplicates_across_distinct_paths_under_loss() {
    let mut sched = MultipathScheduler::new(SplitPolicy::Auto);
    let p1 = PathId(1);
    let p2 = PathId(2);
    let p3 = PathId(3);

    let mut m1 = PathMetrics::new_healthy(10_000, 10_000_000);
    let mut m2 = PathMetrics::new_healthy(12_000, 10_000_000);
    let mut m3 = PathMetrics::new_healthy(15_000, 10_000_000);

    // Clean links -> no redundant copies.
    sched.update_metrics(p1, m1);
    sched.update_metrics(p2, m2);
    assert_eq!(
        sched.select(TrafficClass::Interactive, 64),
        Some(ScheduleDecision::Primary(p1))
    );

    // 5% loss -> 2-path redundancy across distinct paths.
    m1.loss_ppm = 50_000;
    m2.loss_ppm = 50_000;
    sched.update_metrics(p1, m1);
    sched.update_metrics(p2, m2);
    assert_eq!(
        sched.select(TrafficClass::Interactive, 64),
        Some(ScheduleDecision::Redundant(vec![p1, p2]))
    );

    // 20% loss with 3 paths -> 3-path redundancy for Interactive, 2-path for Control.
    m1.loss_ppm = 200_000;
    m2.loss_ppm = 200_000;
    m3.loss_ppm = 200_000;
    sched.update_metrics(p1, m1);
    sched.update_metrics(p2, m2);
    sched.update_metrics(p3, m3);
    assert_eq!(
        sched.select(TrafficClass::Interactive, 64),
        Some(ScheduleDecision::Redundant(vec![p1, p2, p3]))
    );
    assert_eq!(
        sched.select(TrafficClass::Control, 32),
        Some(ScheduleDecision::Redundant(vec![p1, p2]))
    );
}

#[test]
fn weighted_and_equal_split_policies_respect_weights_and_failover() {
    let p1 = PathId(1);
    let p2 = PathId(2);
    let p3 = PathId(3);

    let mut sched = MultipathScheduler::new(SplitPolicy::Weighted(vec![(p1, 3), (p2, 1)]));
    sched.update_metrics(p1, PathMetrics::new_healthy(10_000, 1_000_000));
    sched.update_metrics(p2, PathMetrics::new_healthy(10_000, 1_000_000));
    sched.update_metrics(p3, PathMetrics::new_healthy(10_000, 1_000_000));

    let mut c1 = 0;
    let mut c2 = 0;
    for _ in 0..400 {
        match sched.select(TrafficClass::Bulk, 1000).unwrap() {
            ScheduleDecision::Primary(p) if p == p1 => c1 += 1,
            ScheduleDecision::Primary(p) if p == p2 => c2 += 1,
            other => panic!("unexpected {other:?}"),
        }
    }
    assert_eq!(c1, 300);
    assert_eq!(c2, 100);

    // Kill both explicitly weighted paths -> gracefully fails over to healthy p3!
    sched.mark_path_dead(p1);
    sched.mark_path_dead(p2);
    assert_eq!(
        sched.select(TrafficClass::Bulk, 1000),
        Some(ScheduleDecision::Primary(p3))
    );
}

#[test]
fn auto_policy_splits_proportionally_by_capacity_and_filters_extreme_loss() {
    let mut sched = MultipathScheduler::new(SplitPolicy::Auto);
    let p1 = PathId(1);
    let p2 = PathId(2);
    let p3 = PathId(3);

    sched.update_metrics(p1, PathMetrics::new_healthy(10_000, 20_000_000));
    sched.update_metrics(p2, PathMetrics::new_healthy(10_000, 10_000_000));
    let mut lossy = PathMetrics::new_healthy(10_000, 50_000_000);
    lossy.loss_ppm = 500_000; // 50% >= MAX_HEALTHY_LOSS_PPM -> excluded while clean paths exist
    sched.update_metrics(p3, lossy);

    let weights = sched.compute_weights();
    assert_eq!(weights.len(), 2);
    let w1 = weights.iter().find(|(p, _)| *p == p1).unwrap().1;
    let w2 = weights.iter().find(|(p, _)| *p == p2).unwrap().1;
    assert!((w1 - (2.0 / 3.0)).abs() < 1e-6, "expected 2/3, got {w1}");
    assert!((w2 - (1.0 / 3.0)).abs() < 1e-6, "expected 1/3, got {w2}");

    // If clean paths die, falls back to the surviving high-loss path rather than stalling.
    sched.mark_path_dead(p1);
    sched.mark_path_dead(p2);
    assert_eq!(
        sched.select(TrafficClass::Bulk, 1000),
        Some(ScheduleDecision::Primary(p3))
    );
}

#[test]
fn standby_path_excluded_while_any_non_standby_path_healthy_and_fails_over_cleanly() {
    let mut sched = MultipathScheduler::new(SplitPolicy::Auto);
    let udp1 = PathId(1);
    let udp2 = PathId(2);
    let tcp = PathId(3);

    // Give standby TCP QMUX companion dramatically better RTT/bandwidth to prove exclusion
    // is driven strictly by the standby flag, not metric ranking.
    sched.update_metrics(udp1, PathMetrics::new_healthy(15_000, 10_000_000));
    sched.update_metrics(udp2, PathMetrics::new_healthy(15_000, 10_000_000));
    sched.update_metrics(tcp, PathMetrics::new_healthy(1_000, 100_000_000));
    sched.set_path_standby(tcp, true);
    assert!(sched.is_path_standby(tcp));
    assert!(!sched.is_path_standby(udp1));

    // compute_weights, ranked_latency_paths, select_sibling_path, and Bulk/Interactive/Control
    // MUST exclude standby completely while direct UDP paths are healthy.
    let weights = sched.compute_weights();
    assert_eq!(weights.len(), 2);
    assert!(weights.iter().all(|(p, _)| *p != tcp));

    let ranked = sched.ranked_latency_paths();
    assert_eq!(ranked, vec![udp1, udp2]);
    assert_eq!(sched.select_sibling_path(&[udp1]), Some(udp2));
    assert_eq!(sched.select_sibling_path(&[udp2]), Some(udp1));

    for _ in 0..100 {
        match sched.select(TrafficClass::Bulk, 1200).unwrap() {
            ScheduleDecision::Primary(p) => assert_ne!(p, tcp),
            ScheduleDecision::Redundant(ps) => assert!(!ps.contains(&tcp)),
        }
    }

    // Even under 15% loss on both UDP paths, duplication operates ONLY across direct UDP paths.
    let mut lossy = PathMetrics::new_healthy(15_000, 10_000_000);
    lossy.loss_ppm = 150_000;
    sched.update_metrics(udp1, lossy);
    sched.update_metrics(udp2, lossy);
    assert_eq!(
        sched.select(TrafficClass::Interactive, 64),
        Some(ScheduleDecision::Redundant(vec![udp1, udp2]))
    );
    assert_eq!(
        sched.select(TrafficClass::Control, 32),
        Some(ScheduleDecision::Redundant(vec![udp1, udp2]))
    );

    // Kill udp2: udp1 alone is still healthy, so standby MUST STILL be excluded!
    sched.mark_path_dead(udp2);
    assert_eq!(sched.select_sibling_path(&[udp1]), Some(udp1));
    assert_eq!(sched.ranked_latency_paths(), vec![udp1]);
    assert_eq!(
        sched.select(TrafficClass::Interactive, 64),
        Some(ScheduleDecision::Primary(udp1))
    );
    assert_eq!(
        sched.select(TrafficClass::Bulk, 1200),
        Some(ScheduleDecision::Primary(udp1))
    );

    // Kill udp1 too: zero non-standby paths healthy -> immediate failover to standby TCP QMUX!
    sched.mark_path_dead(udp1);
    assert_eq!(sched.compute_weights(), vec![(tcp, 1.0)]);
    assert_eq!(sched.ranked_latency_paths(), vec![tcp]);
    assert_eq!(
        sched.select(TrafficClass::Bulk, 1200),
        Some(ScheduleDecision::Primary(tcp))
    );
    assert_eq!(
        sched.select(TrafficClass::Interactive, 64),
        Some(ScheduleDecision::Primary(tcp))
    );
    assert_eq!(
        sched.select(TrafficClass::Control, 32),
        Some(ScheduleDecision::Primary(tcp))
    );

    // Direct UDP recovers: immediately switch back to UDP and exclude standby again!
    sched.update_metrics(udp1, PathMetrics::new_healthy(30_000, 5_000_000));
    assert_eq!(sched.compute_weights(), vec![(udp1, 1.0)]);
    assert_eq!(sched.ranked_latency_paths(), vec![udp1]);
    assert_eq!(
        sched.select(TrafficClass::Bulk, 1200),
        Some(ScheduleDecision::Primary(udp1))
    );
    assert_eq!(
        sched.select(TrafficClass::Interactive, 64),
        Some(ScheduleDecision::Primary(udp1))
    );
}

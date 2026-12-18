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

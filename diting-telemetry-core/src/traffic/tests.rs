use super::*;

#[test]
fn record_ignores_unattributable_uids_and_non_positive_counts() {
    let tracker = TrafficTracker::new();
    tracker.record(0, 10, 10);
    tracker.record(-1, 10, 10);
    tracker.record(1000, 0, 0);
    tracker.record(1000, -5, -5);
    assert_eq!(tracker.unique_uids(), 0);
    assert!(tracker.tick().is_empty());
    assert_eq!(tracker.totals(1000), None);
}

#[test]
fn record_adds_both_sides_and_tick_swaps_the_deltas() {
    let tracker = TrafficTracker::new();
    tracker.record(1000, 5, 0);
    tracker.record(1000, 0, 7);
    tracker.record(1000, 1, 1);
    tracker.record(1001, 4096, 0);

    let mut deltas = tracker.tick();
    deltas.sort_by_key(|delta| delta.uid);
    assert_eq!(
        deltas,
        vec![
            Delta {
                uid: 1000,
                tx: 6,
                rx: 8,
            },
            Delta {
                uid: 1001,
                tx: 4096,
                rx: 0,
            },
        ]
    );
    assert_eq!(tracker.totals(1000), Some((6, 8)));
    assert!(tracker.tick().is_empty());
    assert_eq!(tracker.unique_uids(), 2);

    tracker.record(1000, 3, 0);
    assert_eq!(
        tracker.tick(),
        vec![Delta {
            uid: 1000,
            tx: 3,
            rx: 0,
        }]
    );
}

#[test]
fn the_tick_interval_ignores_non_positive_updates() {
    let tracker = TrafficTracker::new();
    assert_eq!(tracker.interval_ms(), DEFAULT_TICK_INTERVAL_MS);
    tracker.set_interval_ms(10_000);
    assert_eq!(tracker.interval_ms(), 10_000);
    tracker.set_interval_ms(0);
    tracker.set_interval_ms(-1);
    assert_eq!(tracker.interval_ms(), 10_000);
}

#[test]
fn only_uids_with_traffic_appear_in_a_tick() {
    let tracker = TrafficTracker::new();
    tracker.record(1, 1, 0);
    tracker.record(2, 0, 2);
    let deltas = tracker.tick();
    assert_eq!(deltas.len(), 2);
    assert_eq!(tracker.unique_uids(), 2);
    assert!(tracker.tick().is_empty());
}

#[test]
fn the_uid_table_is_bounded_and_evicts_the_least_recently_active_entry() {
    let tracker = TrafficTracker::new();
    for uid in 1..=MAX_TRACKED_UIDS as i32 {
        tracker.record(uid, 1, 0);
    }
    assert_eq!(tracker.unique_uids(), MAX_TRACKED_UIDS as u32);

    tracker.record(1, 1, 0);
    let fresh = MAX_TRACKED_UIDS as i32 + 1;
    tracker.record(fresh, 2, 0);

    assert_eq!(tracker.unique_uids(), MAX_TRACKED_UIDS as u32);
    assert_eq!(tracker.totals(1), Some((2, 0)), "the touched uid stays");
    assert_eq!(
        tracker.totals(2),
        None,
        "the least recently active uid is evicted"
    );
    assert_eq!(tracker.totals(fresh), Some((2, 0)));
}

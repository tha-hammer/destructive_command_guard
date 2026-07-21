//! Unit tests for the budget-safe cached `GraduationCounter` (Phase 1,
//! Behavior 4). Verifies the count matches seeded deny rows, the in-instance
//! cache does not re-hit the DB within its TTL, and every fail-open path
//! (no DB, near-exhausted deadline) returns `None` rather than panicking.

use std::time::Duration;

use destructive_command_guard::history::{CommandEntry, GraduationCounter, HistoryDb, Outcome};
use destructive_command_guard::perf::Deadline;

/// 24-hour window covering the freshly-seeded rows.
fn window() -> chrono::Duration {
    chrono::Duration::hours(24)
}

/// Open a fresh temp history DB at `path` and seed `n` deny rows for `command`.
fn seed_denies(path: &std::path::Path, command: &str, n: u32) {
    let db = HistoryDb::open(Some(path.to_path_buf())).expect("open seed db");
    for _ in 0..n {
        let entry = CommandEntry {
            timestamp: chrono::Utc::now(),
            command: command.to_string(),
            outcome: Outcome::Deny,
            ..Default::default()
        };
        db.log_command(&entry).expect("seed deny row");
    }
}

#[test]
fn counts_seeded_deny_rows() {
    let tmp = tempfile::tempdir().unwrap();
    let db_path = tmp.path().join("history.db");
    seed_denies(&db_path, "rm -rf /tmp/x", 3);

    let counter = GraduationCounter::open(Some(db_path), true);
    assert_eq!(counter.count("rm -rf /tmp/x", window(), None), Some(3));
    // A different command has no prior denies.
    assert_eq!(counter.count("ls -la", window(), None), Some(0));
}

#[test]
fn missing_db_fails_open_to_none() {
    // A path that cannot be opened as a DB yields no DB → fail-open None.
    let counter = GraduationCounter::with_db(None, true);
    assert_eq!(counter.count("rm -rf /tmp/x", window(), None), None);
}

#[test]
fn near_exhausted_deadline_fails_open_to_none() {
    let tmp = tempfile::tempdir().unwrap();
    let db_path = tmp.path().join("history.db");
    seed_denies(&db_path, "rm -rf /tmp/x", 3);

    let counter = GraduationCounter::open(Some(db_path), true);
    // A zero-budget deadline is already exceeded → skip the query, fail open.
    let deadline = Deadline::new(Duration::ZERO);
    assert_eq!(
        counter.count("rm -rf /tmp/x", window(), Some(&deadline)),
        None
    );
}

#[test]
fn second_query_within_ttl_does_not_rehit_the_db() {
    let tmp = tempfile::tempdir().unwrap();
    let db_path = tmp.path().join("history.db");
    seed_denies(&db_path, "rm -rf /tmp/x", 3);

    // Long TTL so the first result is memoized.
    let counter =
        GraduationCounter::open(Some(db_path.clone()), true).with_ttl(Duration::from_secs(300));
    assert_eq!(counter.count("rm -rf /tmp/x", window(), None), Some(3));

    // Add two more deny rows AFTER the first (cached) query.
    seed_denies(&db_path, "rm -rf /tmp/x", 2);

    // Still Some(3): served from the in-instance cache, the DB was not re-read.
    assert_eq!(counter.count("rm -rf /tmp/x", window(), None), Some(3));

    // A counter with a zero TTL always re-reads and sees all 5.
    let fresh = GraduationCounter::open(Some(db_path), true).with_ttl(Duration::ZERO);
    assert_eq!(fresh.count("rm -rf /tmp/x", window(), None), Some(5));
}

#[test]
fn counts_match_seeded_k_across_range() {
    // Property-style: for several k, a freshly-seeded DB reports exactly k.
    for k in [0u32, 1, 2, 5, 9, 17] {
        let tmp = tempfile::tempdir().unwrap();
        let db_path = tmp.path().join("history.db");
        if k > 0 {
            seed_denies(&db_path, "git reset --hard", k);
        } else {
            // Create an empty DB so try_open succeeds with zero rows.
            HistoryDb::open(Some(db_path.clone())).unwrap();
        }
        let counter = GraduationCounter::open(Some(db_path), true);
        assert_eq!(
            counter.count("git reset --hard", window(), None),
            Some(k),
            "seeded {k} deny rows"
        );
    }
}

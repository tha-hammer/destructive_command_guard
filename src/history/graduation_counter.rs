//! Budget-safe, fail-open counter of prior command blocks (Behavior 4).
//!
//! Wraps [`HistoryDb::count_command_blocks_in_window`] with:
//! - **fail-open**: returns `None` (never errors/panics/blocks) when the history
//!   DB is absent, the deadline is near-exhausted, or the query fails — the
//!   caller then degrades to session-only graduation;
//! - **in-instance memoization**: a second `count()` for the same command within
//!   the TTL does not re-hit the DB.
//!
//! ## Cache scope (Decision #5)
//!
//! The cache lives inside a single `GraduationCounter` instance and is **not**
//! shared across invocations. Callers construct one counter per evaluation
//! (per hook process), so a stale cached under-count can never suppress a real
//! escalation in a long-lived process. TTL is a within-instance staleness guard,
//! not a cross-call cache.

use std::cell::RefCell;
use std::collections::HashMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use crate::history::HistoryDb;
use crate::perf::Deadline;

/// Default within-instance memoization TTL. Generous because a counter is
/// per-invocation and short-lived; a second `count()` for the same command
/// (rare outside tests) reuses the first result.
const DEFAULT_TTL: Duration = Duration::from_secs(300);

/// If less than this remains on the deadline, skip the query and fail open. The
/// query is a single indexed SELECT, but the safety budget must never be blown
/// by history I/O — an escalation is a nice-to-have, a blown budget is not.
const DEADLINE_SKIP_MARGIN: Duration = Duration::from_millis(5);

/// Budgeted, fail-open, TTL-memoized cross-session block counter.
pub struct GraduationCounter {
    db: Option<HistoryDb>,
    cache: RefCell<HashMap<String, (u32, Instant)>>,
    ttl: Duration,
    /// Whether graduation is enabled in config — gates the fail-open canary so a
    /// silent wiring regression (counter always `None`) still leaves a trace.
    response_enabled: bool,
}

impl GraduationCounter {
    /// Open the history DB at `db_path` (fail-open: `None` on any open error) and
    /// build a counter. `response_enabled` should be `config.response.is_enabled()`.
    #[must_use]
    pub fn open(db_path: Option<PathBuf>, response_enabled: bool) -> Self {
        Self::with_db(HistoryDb::try_open(db_path), response_enabled)
    }

    /// Build a counter around an already-opened (or absent) history DB.
    #[must_use]
    pub fn with_db(db: Option<HistoryDb>, response_enabled: bool) -> Self {
        Self {
            db,
            cache: RefCell::new(HashMap::new()),
            ttl: DEFAULT_TTL,
            response_enabled,
        }
    }

    /// Override the in-instance memoization TTL (default [`DEFAULT_TTL`]).
    #[must_use]
    pub fn with_ttl(mut self, ttl: Duration) -> Self {
        self.ttl = ttl;
        self
    }

    /// Count prior deny occurrences of `command` within `window`.
    ///
    /// Returns `Some(k)` on success (possibly from the in-instance cache), or
    /// `None` (fail-open) when the DB is absent, the deadline is near-exhausted,
    /// or the query fails. Never panics or blocks.
    #[must_use]
    pub fn count(
        &self,
        command: &str,
        window: chrono::Duration,
        deadline: Option<&Deadline>,
    ) -> Option<u32> {
        if Self::deadline_near_exhausted(deadline) {
            self.canary("deadline near-exhausted");
            return None;
        }

        let Some(db) = self.db.as_ref() else {
            self.canary("history DB unavailable");
            return None;
        };

        if let Some(count) = self.cached(command) {
            return Some(count);
        }

        match db.count_command_blocks_in_window(command, window) {
            Ok(count) => {
                self.cache
                    .borrow_mut()
                    .insert(command.to_string(), (count, Instant::now()));
                Some(count)
            }
            Err(error) => {
                self.canary(&format!("history count query failed: {error}"));
                None
            }
        }
    }

    fn cached(&self, command: &str) -> Option<u32> {
        let cache = self.cache.borrow();
        cache
            .get(command)
            .and_then(|(count, inserted_at)| (inserted_at.elapsed() < self.ttl).then_some(*count))
    }

    fn deadline_near_exhausted(deadline: Option<&Deadline>) -> bool {
        // `remaining()` is `None` once the deadline is exceeded → treat as
        // near-exhausted. Otherwise skip when less than the margin remains.
        deadline.is_some_and(|dl| dl.remaining().is_none_or(|rem| rem < DEADLINE_SKIP_MARGIN))
    }

    /// Emit a debug canary when the counter fails open while graduation is
    /// enabled — the only production signal a seeded closure test cannot give
    /// that escalation was silently disabled by a path/DB regression.
    fn canary(&self, reason: &str) {
        if self.response_enabled {
            tracing::debug!(reason, "graduation counter fail-open on enabled config");
        }
    }
}

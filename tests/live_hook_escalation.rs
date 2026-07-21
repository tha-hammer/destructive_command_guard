//! BLOCKING Closure Test (Phase 1, Behavior 5): denying the same command
//! repeatedly via the **live hook binary** escalates Warning → SoftBlock →
//! HardBlock from cross-session `history.db` block counts.
//!
//! The observable — the escalated decision on the wire — is reached across a
//! persistence/process seam (prior denies in SQLite → a new hook process) and a
//! cross-module boundary (history → evaluator → agent-integration), so per the
//! research `ClosureMap` this is a BLOCKING closure, not a mocked unit check.
//!
//! FORBIDDEN SPAN: the test seeds only SOURCE (deny rows) and triggers only the
//! binary. It never calls `count_command_blocks_in_window`,
//! `determine_graduated_response_with_history`, or sets `graduated_response`
//! directly, and never seeds the escalated decision.
//!
//! RED-AT-SEAM: with the graduation wiring absent (today's code before Behavior
//! 5), seeding 5 prior denies and re-running yields a plain deny — the reason
//! stays the pattern reason and never contains `hard_block`. After wiring it
//! escalates. If the DB/config is absent the test FAILS-CLOSED (the escalation
//! signal is simply absent), it does not skip-to-green.

use std::io::Write;
use std::process::{Command, Stdio};

use destructive_command_guard::history::{CommandEntry, HistoryDb, Outcome};

/// A Critical rule (`git reset --hard`) forced into Standard graduation mode via
/// a severity override, so escalation is driven by the cross-session history
/// count rather than Paranoid's always-on session hard block.
const CONFIG: &str = "\
[history]
enabled = true

[response]
enabled = true
mode = \"standard\"
history_soft_block = 3
history_hard_block = 5
history_window = \"24h\"

[response.severity_overrides]
critical = \"standard\"
";

const COMMAND: &str = "git reset --hard";

fn dcg_binary() -> std::path::PathBuf {
    let mut path = std::env::current_exe().unwrap();
    path.pop();
    path.pop();
    path.push(format!("dcg{}", std::env::consts::EXE_SUFFIX));
    path
}

/// Seed `n` prior Deny rows for `COMMAND` into the history DB at `db_path`
/// (the SOURCE of the closure). Uses the published `HistoryDb` API only.
fn seed_prior_denies(db_path: &std::path::Path, n: u32) {
    let db = HistoryDb::open(Some(db_path.to_path_buf())).expect("open history db to seed");
    for _ in 0..n {
        let entry = CommandEntry {
            timestamp: chrono::Utc::now(),
            agent_type: "claude-code".to_string(),
            command: COMMAND.to_string(),
            outcome: Outcome::Deny,
            ..Default::default()
        };
        db.log_command(&entry).expect("seed prior deny row");
    }
    // Drop `db` at end of scope so the file handle is released before the binary
    // opens the same path.
}

/// Run the hook binary once with `COMMAND`, returning combined stdout.
fn run_hook(home: &std::path::Path, xdg: &std::path::Path, db_path: &std::path::Path) -> String {
    let payload = format!(
        "{{\"hook_event_name\":\"PreToolUse\",\"tool_name\":\"Bash\",\
         \"tool_input\":{{\"command\":\"{COMMAND}\"}}}}"
    );
    let mut child = Command::new(dcg_binary())
        .env_clear()
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("XDG_CONFIG_HOME", xdg)
        .env("DCG_ALLOWLIST_SYSTEM_PATH", "")
        .env("DCG_PACKS", "core.git,core.filesystem")
        .env("DCG_HISTORY_DB", db_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn dcg hook");
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(payload.as_bytes())
        .unwrap();
    let out = child.wait_with_output().expect("wait dcg hook");
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// Build an isolated config home containing the graduation config.
fn setup() -> (
    tempfile::TempDir,
    std::path::PathBuf,
    std::path::PathBuf,
    std::path::PathBuf,
) {
    let temp = tempfile::tempdir().expect("tempdir");
    let home = temp.path().join("home");
    let xdg = temp.path().join("xdg");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(xdg.join("dcg")).unwrap();
    std::fs::write(xdg.join("dcg/config.toml"), CONFIG).unwrap();
    let db_path = temp.path().join("history.db");
    (temp, home, xdg, db_path)
}

fn is_deny(stdout: &str) -> bool {
    stdout.contains("\"permissionDecision\":\"deny\"")
}

/// GATING variant (b): pre-seed prior denies, single binary run, assert the wire
/// escalation. Race-free (no reliance on a prior process flushing before the
/// next reads).
#[test]
fn seeded_prior_denies_escalate_soft_then_hard_on_the_wire() {
    // Below the soft threshold: a plain deny, no graduation token.
    {
        let (_t, home, xdg, db) = setup();
        seed_prior_denies(&db, 2);
        let out = run_hook(&home, &xdg, &db);
        assert!(is_deny(&out), "2 priors must still be a deny.\n{out}");
        assert!(
            !out.contains("soft_block") && !out.contains("hard_block"),
            "2 priors (< soft threshold 3) must NOT escalate.\n{out}"
        );
    }

    // history_soft_block = 3 prior denies -> the 4th attempt is a SoftBlock.
    {
        let (_t, home, xdg, db) = setup();
        seed_prior_denies(&db, 3);
        let out = run_hook(&home, &xdg, &db);
        assert!(
            is_deny(&out),
            "seeded soft-block case must still deny.\n{out}"
        );
        assert!(
            out.contains("soft_block"),
            "3 prior denies must escalate to soft_block on the wire.\n{out}"
        );
        assert!(
            !out.contains("hard_block"),
            "3 priors must not yet be a hard_block.\n{out}"
        );
    }

    // history_hard_block = 5 prior denies -> HardBlock.
    {
        let (_t, home, xdg, db) = setup();
        seed_prior_denies(&db, 5);
        let out = run_hook(&home, &xdg, &db);
        assert!(
            is_deny(&out),
            "seeded hard-block case must still deny.\n{out}"
        );
        assert!(
            out.contains("hard_block"),
            "5 prior denies must escalate to hard_block on the wire.\n{out}"
        );
    }
}

/// SECONDARY variant (a): the true closure loop — each real invocation writes
/// its own Deny row and the next run counts priors.
///
/// Non-gating (`#[ignore]`, run with `--ignored`): although the deny path flushes
/// on `HistoryWriter` Drop, a prior process's async write is not guaranteed to be
/// visible to the *next* process's fresh read connection in time, so the exact
/// first-escalation attempt races under load (finding #7). The GATING closure
/// assertion is the seeded variant above, which is race-free. This loop documents
/// the truest end-to-end closure and passes when run in isolation; keep it here
/// (not deleted) so the true-closure path stays exercised manually.
#[test]
#[ignore = "true-closure loop races on cross-process async-flush visibility; seeded variant is the gating assertion (plan finding #7)"]
fn repeated_live_denials_escalate_across_processes() {
    let (_t, home, xdg, db) = setup();

    let mut first_soft = None;
    let mut first_hard = None;
    for attempt in 1..=6 {
        let out = run_hook(&home, &xdg, &db);
        assert!(is_deny(&out), "attempt {attempt} must be a deny.\n{out}");
        if out.contains("hard_block") {
            first_hard.get_or_insert(attempt);
        } else if out.contains("soft_block") {
            first_soft.get_or_insert(attempt);
        }
    }

    // Query-before-write: attempt N sees N-1 priors. SoftBlock (>=3 priors)
    // first appears on attempt 4; HardBlock (>=5 priors) on attempt 6.
    assert_eq!(
        first_soft,
        Some(4),
        "SoftBlock should first appear on the 4th live attempt (3 priors)"
    );
    assert_eq!(
        first_hard,
        Some(6),
        "HardBlock should first appear on the 6th live attempt (5 priors)"
    );
}

//! Characterization tests locking the allowlist-fold behavior that
//! `Pack::check_with_allowlist` consolidates (Issue #2, Phase 2).
//!
//! The regression corpus (`tests/regression_corpus.rs`) runs with an EMPTY
//! `LayeredAllowlist`, so it is blind to the exact behavior being consolidated:
//! the inline allowlist consultation the Detection Engine performs while scanning
//! a pack's destructive patterns. These tests drive the production entrypoint
//! `evaluate_command_with_pack_order` with a *populated* allowlist and assert the
//! allow/deny outcome plus the winning layer.
//!
//! Authored against the pre-refactor tree — every case must be green on the pinned
//! commit (they characterize CURRENT behavior). They then act as the oracle that
//! Behaviors 2-4 must keep green while the scan moves into the pack layer.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use destructive_command_guard::allowlist::{
    AllowEntry, AllowSelector, AllowlistFile, AllowlistLayer, LayeredAllowlist,
    LoadedAllowlistLayer, RuleId,
};
use destructive_command_guard::config::Config;
use destructive_command_guard::evaluator::{
    EvaluationDecision, EvaluationResult, MatchSource, evaluate_command_with_pack_order,
    evaluate_command_with_pack_order_deadline_at_path_in_dialect,
};
use destructive_command_guard::normalize::ShellDialect;
use destructive_command_guard::packs::{DecisionMode, REGISTRY, Severity};

// ---------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------

/// Evaluation harness with all built-in packs enabled and a caller-supplied
/// allowlist (the piece the corpus cannot exercise).
struct Eval {
    keywords: Vec<&'static str>,
    overrides: destructive_command_guard::config::CompiledOverrides,
    allowlists: LayeredAllowlist,
    ordered: Vec<String>,
    keyword_index: Option<destructive_command_guard::packs::EnabledKeywordIndex>,
    heredoc_settings: destructive_command_guard::config::HeredocSettings,
}

impl Eval {
    fn new(allowlists: LayeredAllowlist) -> Self {
        let packs: std::collections::HashSet<String> = REGISTRY
            .all_pack_ids()
            .into_iter()
            .map(String::from)
            .collect();
        let config = Config::default();
        let keywords = REGISTRY.collect_enabled_keywords(&packs);
        let overrides = config.overrides.compile();
        let ordered = REGISTRY.expand_enabled_ordered(&packs);
        let keyword_index = REGISTRY.build_enabled_keyword_index(&ordered);
        let heredoc_settings = config.heredoc_settings();
        Self {
            keywords,
            overrides,
            allowlists,
            ordered,
            keyword_index,
            heredoc_settings,
        }
    }

    fn eval(&self, cmd: &str) -> EvaluationResult {
        evaluate_command_with_pack_order(
            cmd,
            &self.keywords,
            &self.ordered,
            self.keyword_index.as_ref(),
            &self.overrides,
            &self.allowlists,
            &self.heredoc_settings,
        )
    }

    fn eval_at_path(&self, cmd: &str, project_path: &Path) -> EvaluationResult {
        evaluate_command_with_pack_order_deadline_at_path_in_dialect(
            cmd,
            &self.keywords,
            &self.ordered,
            self.keyword_index.as_ref(),
            &self.overrides,
            &self.allowlists,
            &self.heredoc_settings,
            None,
            Some(project_path),
            None,
            ShellDialect::Unknown,
        )
    }
}

// ---------------------------------------------------------------------------
// Allowlist seeding helpers
// ---------------------------------------------------------------------------

/// Build a single-entry allowlist for `pack_id:pattern_name` at `layer`.
///
/// Path-agnostic (`paths: None`) and non-expiring, so the positive case genuinely
/// exercises the fold and cannot silently fail for a path-scope reason — the
/// production entrypoint supplies no cwd (Behavior 0, "Path-scoping" note).
fn seed_allowlist(pack_id: &str, pattern_name: &str, layer: AllowlistLayer) -> LayeredAllowlist {
    seed_allowlist_with(pack_id, pattern_name, layer, |_| {})
}

/// Like [`seed_allowlist`], but lets a case mutate the entry (e.g. set `expires_at`).
fn seed_allowlist_with(
    pack_id: &str,
    pattern_name: &str,
    layer: AllowlistLayer,
    customize: impl FnOnce(&mut AllowEntry),
) -> LayeredAllowlist {
    let mut entry = AllowEntry {
        selector: AllowSelector::Rule(RuleId {
            pack_id: pack_id.to_string(),
            pattern_name: pattern_name.to_string(),
        }),
        reason: format!("test seed for {pack_id}:{pattern_name}"),
        added_by: Some("allowlist_fold_regression".to_string()),
        added_at: None,
        expires_at: None,
        ttl: None,
        session: None,
        session_id: None,
        context: None,
        conditions: HashMap::new(),
        environments: Vec::new(),
        paths: None,
        risk_acknowledged: false,
    };
    customize(&mut entry);

    LayeredAllowlist {
        layers: vec![LoadedAllowlistLayer {
            layer,
            path: PathBuf::from("<test-seed>"),
            file: AllowlistFile {
                entries: vec![entry],
                errors: Vec::new(),
            },
        }],
    }
}

// ---------------------------------------------------------------------------
// Behavior 0 characterization cases
// ---------------------------------------------------------------------------

// A destructive git command with a stable named pattern (`core.git:reset-hard`,
// per tests/corpus/true_positives/git_destructive.toml).
const RESET_HARD: &str = "git reset --hard";

#[test]
fn unseeded_destructive_command_is_denied() {
    // RED-AT-SEAM baseline: with no allowlist entry, the command must deny, so the
    // positive cases below prove the verdict depends on the seeded store, not a constant.
    let eval = Eval::new(LayeredAllowlist::default());
    let result = eval.eval(RESET_HARD);
    assert_eq!(
        result.decision,
        EvaluationDecision::Deny,
        "unseeded `{RESET_HARD}` must be denied"
    );
}

#[test]
fn exact_rule_entry_allows_via_allowlist() {
    let eval = Eval::new(seed_allowlist(
        "core.git",
        "reset-hard",
        AllowlistLayer::Project,
    ));
    let result = eval.eval(RESET_HARD);

    assert_eq!(result.decision, EvaluationDecision::Allow);
    let over = result
        .allowlist_override
        .as_ref()
        .expect("allowlisted deny must carry an allowlist_override");
    assert_eq!(over.layer, AllowlistLayer::Project);
    assert_eq!(over.matched.pack_id.as_deref(), Some("core.git"));
    assert_eq!(over.matched.pattern_name.as_deref(), Some("reset-hard"));
}

#[test]
fn wildcard_pack_entry_allows_via_allowlist() {
    // `core.git:*` must match any pattern in the pack (match_rule_at_path wildcard).
    let eval = Eval::new(seed_allowlist("core.git", "*", AllowlistLayer::Project));
    let result = eval.eval(RESET_HARD);

    assert_eq!(result.decision, EvaluationDecision::Allow);
    assert_eq!(
        result.allowlist_override.as_ref().map(|o| o.layer),
        Some(AllowlistLayer::Project)
    );
}

#[test]
fn deny_wins_when_a_later_unallowlisted_pattern_matches() {
    // `reset-hard` is allowlisted but the compound also runs `git clean -fd`
    // (`core.git:clean-force`, unallowlisted) -> deny beats the recorded allowlist hit.
    let eval = Eval::new(seed_allowlist(
        "core.git",
        "reset-hard",
        AllowlistLayer::Project,
    ));
    let result = eval.eval("git reset --hard && git clean -fd");

    assert_eq!(
        result.decision,
        EvaluationDecision::Deny,
        "an unallowlisted `clean-force` in the same command must still deny"
    );
    let info = result
        .pattern_info
        .as_ref()
        .expect("a deny must carry pattern_info");
    assert_eq!(info.pattern_name.as_deref(), Some("clean-force"));
}

#[test]
fn expired_entry_does_not_suppress_the_match() {
    // An entry expired in the past must not suppress the deny (match_rule_at_path validity).
    let eval = Eval::new(seed_allowlist_with(
        "core.git",
        "reset-hard",
        AllowlistLayer::Project,
        |entry| entry.expires_at = Some("2000-01-01T00:00:00Z".to_string()),
    ));
    let result = eval.eval(RESET_HARD);

    assert_eq!(
        result.decision,
        EvaluationDecision::Deny,
        "an expired allowlist entry must not suppress the match"
    );
}

#[test]
fn allowlist_override_reports_the_seeded_layer() {
    // Layer identity flows through unchanged: seed at User -> override.layer == User.
    let eval = Eval::new(seed_allowlist(
        "core.git",
        "reset-hard",
        AllowlistLayer::User,
    ));
    let result = eval.eval(RESET_HARD);

    assert_eq!(result.decision, EvaluationDecision::Allow);
    assert_eq!(
        result.allowlist_override.as_ref().map(|o| o.layer),
        Some(AllowlistLayer::User)
    );
}

/// Invariant that keeps Behavior 4 (routing the indirect-payload loop through
/// `Pack::check_with_allowlist`) byte-for-byte behavior-preserving.
///
/// The old indirect loop consulted the allowlist even for unnamed patterns (using
/// the literal `"unnamed"`), whereas the port never looks up unnamed patterns.
/// That divergence is unreachable only while every indirect-eligible pack's
/// destructive patterns are named. This test locks that: if a future unnamed
/// indirect pattern is added, this fails and flags the divergence before it can
/// silently change behavior.
#[test]
fn indirect_packs_have_only_named_destructive_patterns() {
    let indirect = [
        "database.redis",
        "database.postgresql",
        "database.mysql",
        "database.mongodb",
        "database.sqlite",
        "database.snowflake",
    ];
    for id in indirect {
        let pack = REGISTRY.get(id).expect("indirect pack exists");
        let unnamed: Vec<_> = pack
            .destructive_patterns
            .iter()
            .filter(|p| p.name.is_none())
            .map(|p| p.reason)
            .collect();
        assert!(
            unnamed.is_empty(),
            "pack {id} has UNNAMED destructive patterns, which the indirect-payload \
             port routing would treat differently: {unnamed:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// Behavior 4: indirect-payload path fold coverage
// ---------------------------------------------------------------------------

// A database CLI fed a destructive statement via a heredoc payload
// (`database.redis:flushall`). Exercises the indirect-payload fold.
const REDIS_FLUSHALL_HEREDOC: &str = "redis-cli <<'EOF'\nFLUSHALL\nEOF";

#[test]
fn indirect_payload_denies_without_allowlist() {
    let eval = Eval::new(LayeredAllowlist::default());
    let result = eval.eval(REDIS_FLUSHALL_HEREDOC);
    assert_eq!(result.decision, EvaluationDecision::Deny);
    let info = result
        .pattern_info
        .as_ref()
        .expect("a deny must carry pattern_info");
    assert_eq!(info.pack_id.as_deref(), Some("database.redis"));
    assert_eq!(info.pattern_name.as_deref(), Some("flushall"));
}

#[test]
fn indirect_payload_is_allowlisted_via_the_fold() {
    // Seeding the matched rule must flip the indirect-payload deny to allow,
    // reporting the seeded layer — the fold consulted across the seam.
    let eval = Eval::new(seed_allowlist(
        "database.redis",
        "flushall",
        AllowlistLayer::User,
    ));
    let result = eval.eval(REDIS_FLUSHALL_HEREDOC);
    assert_eq!(result.decision, EvaluationDecision::Allow);
    let over = result
        .allowlist_override
        .as_ref()
        .expect("allowlisted indirect deny must carry an allowlist_override");
    assert_eq!(over.layer, AllowlistLayer::User);
    assert_eq!(over.matched.pack_id.as_deref(), Some("database.redis"));
    assert_eq!(over.matched.pattern_name.as_deref(), Some("flushall"));
}

// ---------------------------------------------------------------------------
// Issue #1, Redis Behavior A3: analyzer workflow closure
// ---------------------------------------------------------------------------

#[test]
fn redis_eval_file_denies_and_the_matching_rule_allowlist_flips_the_verdict() {
    let temp = tempfile::tempdir().expect("create Redis closure fixture directory");
    let script = temp.path().join("danger.lua");
    std::fs::write(&script, "return redis.call('FLUSHALL')\n")
        .expect("write destructive Redis Lua fixture");
    let command = format!("redis-cli --eval {}", script.display());

    let result = Eval::new(LayeredAllowlist::default()).eval(&command);
    assert_eq!(
        result.decision,
        EvaluationDecision::Deny,
        "the outer command has no destructive token; argv file analysis must close the workflow"
    );
    let info = result
        .pattern_info
        .as_ref()
        .expect("Redis file denial must carry pattern_info");
    assert_eq!(info.pack_id.as_deref(), Some("database.redis"));
    assert_eq!(info.pattern_name.as_deref(), Some("flushall"));

    let allowlisted = Eval::new(seed_allowlist(
        "database.redis",
        "flushall",
        AllowlistLayer::Project,
    ))
    .eval(&command);
    assert_eq!(allowlisted.decision, EvaluationDecision::Allow);
    let over = allowlisted
        .allowlist_override
        .as_ref()
        .expect("allowlisted Redis file match must report its override");
    assert_eq!(over.layer, AllowlistLayer::Project);
    assert_eq!(over.matched.pack_id.as_deref(), Some("database.redis"));
    assert_eq!(over.matched.pattern_name.as_deref(), Some("flushall"));
}

#[test]
fn redis_reconstructed_stdin_code_denies_but_x_mode_data_stdin_allows() {
    let eval = Eval::new(LayeredAllowlist::default());
    let code = eval.eval("printf 'FLUSH%s' ALL | redis-cli");
    assert_eq!(code.decision, EvaluationDecision::Deny);
    let info = code
        .pattern_info
        .as_ref()
        .expect("Redis stdin-code denial must carry pattern_info");
    assert_eq!(info.pack_id.as_deref(), Some("database.redis"));
    assert_eq!(info.pattern_name.as_deref(), Some("flushall"));

    let data = eval.eval("printf 'FLUSH%s' ALL | redis-cli -x SET note");
    assert_eq!(
        data.decision,
        EvaluationDecision::Allow,
        "-x consumes stdin as a data value rather than Redis command code"
    );
}

#[test]
fn redis_dynamic_code_operand_remains_fail_closed() {
    let result =
        Eval::new(LayeredAllowlist::default()).eval("redis-cli -t 1 \"$(printf FLUSHALL)\"");
    assert_eq!(result.decision, EvaluationDecision::Deny);
    assert_eq!(
        result
            .pattern_info
            .as_ref()
            .and_then(|info| info.pack_id.as_deref()),
        Some("database.redis")
    );
}

// ---------------------------------------------------------------------------
// Issue #1, PR B: psql analyzer workflow closure
// ---------------------------------------------------------------------------

#[test]
fn psql_nested_file_denies_and_the_matching_rule_allowlist_flips_the_verdict() {
    let temp = tempfile::tempdir().expect("create psql closure fixture directory");
    std::fs::write(temp.path().join("root.psql"), "\\ir child.psql\n")
        .expect("write psql root fixture");
    std::fs::write(temp.path().join("child.psql"), "DROP TABLE users;\n")
        .expect("write destructive psql child fixture");

    let command = "psql -X -f root.psql";
    let result = Eval::new(LayeredAllowlist::default()).eval_at_path(command, temp.path());
    assert_eq!(
        result.decision,
        EvaluationDecision::Deny,
        "the outer command and root fixture have no destructive token; argv and nested-file analysis must close the workflow"
    );
    let info = result
        .pattern_info
        .as_ref()
        .expect("nested psql denial must carry pattern_info");
    assert_eq!(info.pack_id.as_deref(), Some("database.postgresql"));
    assert_eq!(info.pattern_name.as_deref(), Some("drop-table"));

    let allowlisted = Eval::new(seed_allowlist(
        "database.postgresql",
        "drop-table",
        AllowlistLayer::Project,
    ))
    .eval_at_path(command, temp.path());
    assert_eq!(allowlisted.decision, EvaluationDecision::Allow);
    let over = allowlisted
        .allowlist_override
        .as_ref()
        .expect("allowlisted nested psql match must report its override");
    assert_eq!(over.layer, AllowlistLayer::Project);
    assert_eq!(over.matched.pack_id.as_deref(), Some("database.postgresql"));
    assert_eq!(over.matched.pattern_name.as_deref(), Some("drop-table"));
}

#[test]
fn psql_inline_include_and_startup_file_remain_evaluator_owned_inputs() {
    let temp = tempfile::tempdir().expect("create psql input fixture directory");
    std::fs::write(temp.path().join("child.psql"), "DROP TABLE users;\n")
        .expect("write destructive psql include fixture");
    let startup = temp.path().join("startup.psql");
    std::fs::write(&startup, "DROP TABLE users;\n")
        .expect("write destructive psql startup fixture");

    let eval = Eval::new(LayeredAllowlist::default());
    let include = eval.eval_at_path("psql -X -c '\\i child.psql'", temp.path());
    assert_eq!(include.decision, EvaluationDecision::Deny);
    assert_eq!(
        include
            .pattern_info
            .as_ref()
            .and_then(|info| info.pattern_name.as_deref()),
        Some("drop-table")
    );

    let startup_command = format!("PSQLRC={} psql -c 'SELECT 1'", startup.display());
    let startup_result = eval.eval_at_path(&startup_command, temp.path());
    assert_eq!(startup_result.decision, EvaluationDecision::Deny);
    assert_eq!(
        startup_result
            .pattern_info
            .as_ref()
            .and_then(|info| info.pattern_name.as_deref()),
        Some("drop-table")
    );

    let skipped_command = format!("PSQLRC={} psql -X -c 'SELECT 1'", startup.display());
    assert_eq!(
        eval.eval_at_path(&skipped_command, temp.path()).decision,
        EvaluationDecision::Allow,
        "the analyzer reports startup flags, while evaluator-owned PSQLRC resolution honors -X"
    );
}

#[test]
fn psql_destructive_parent_match_precedes_a_missing_include_even_when_it_is_allowlisted() {
    let temp = tempfile::tempdir().expect("create psql precedence fixture directory");
    std::fs::write(temp.path().join("parent.psql"), "DROP TABLE users;\n\\i\n")
        .expect("write destructive parent fixture");
    let result = Eval::new(seed_allowlist(
        "database.postgresql",
        "stdin-unverified",
        AllowlistLayer::Project,
    ))
    .eval_at_path("psql -X -f parent.psql", temp.path());

    assert_eq!(result.decision, EvaluationDecision::Deny);
    assert_eq!(result.effective_mode, Some(DecisionMode::Deny));
    assert!(result.allowlist_override.is_none());
    assert!(!result.skipped_due_to_budget);
    let info = result
        .pattern_info
        .as_ref()
        .expect("destructive parent must retain its pattern match");
    assert_eq!(info.pack_id.as_deref(), Some("database.postgresql"));
    assert_eq!(info.pattern_name.as_deref(), Some("drop-table"));
    assert_eq!(info.severity, Some(Severity::High));
    assert_eq!(info.source, MatchSource::Pack);
    assert_eq!(
        info.reason,
        "DROP TABLE permanently deletes the table (even with IF EXISTS). Verify and back up first."
    );
    assert_eq!(
        info.explanation.as_deref(),
        Some(
            "DROP TABLE removes the table structure and ALL data:\n\n- All rows are deleted\n- Indexes, constraints, triggers are removed\n- Foreign keys referencing this table may fail\n- CASCADE drops dependent objects too\n\nIF EXISTS only prevents errors - it still drops the table!\n\nBackup table first:\n  pg_dump -t tablename dbname > table_backup.sql\n\nPreview table contents:\n  SELECT COUNT(*) FROM tablename;\n  SELECT * FROM tablename LIMIT 10;"
        )
    );
    assert_eq!(info.matched_span, None);
    assert_eq!(info.matched_text_preview, None);
    assert_eq!(
        info.suggestions
            .iter()
            .map(|suggestion| (suggestion.command, suggestion.description))
            .collect::<Vec<_>>(),
        vec![
            (
                "pg_dump -t {tablename} {dbname} > table_backup.sql",
                "Backup the table before dropping",
            ),
            (
                "SELECT COUNT(*) FROM {tablename}",
                "Check row count before dropping",
            ),
            ("\\d {tablename}", "Review table structure (in psql)"),
            (
                "SELECT * FROM {tablename} LIMIT 10",
                "Preview table contents",
            ),
        ]
    );
}

fn assert_psql_unverified_reason(command: &str, expected_detail: &str) {
    let result = Eval::new(LayeredAllowlist::default()).eval(command);
    assert_eq!(result.decision, EvaluationDecision::Deny);
    assert_eq!(result.effective_mode, Some(DecisionMode::Deny));
    assert!(result.allowlist_override.is_none());
    let info = result
        .pattern_info
        .as_ref()
        .expect("unverified psql input must carry pattern_info");
    assert_eq!(info.pack_id.as_deref(), Some("database.postgresql"));
    assert_eq!(info.pattern_name.as_deref(), Some("stdin-unverified"));
    assert_eq!(info.severity, Some(Severity::High));
    assert_eq!(info.source, MatchSource::Pack);
    assert_eq!(
        info.reason,
        format!(
            "A protected REPL receives indirect input that dcg cannot statically verify: {expected_detail}."
        )
    );
    assert_eq!(
        info.explanation.as_deref(),
        Some(
            "Review or materialize the exact input before invoking the REPL. Dynamic, missing, non-regular, non-UTF-8, and oversized sources are denied because silently allowing them would recreate the stdin bypass."
        )
    );
    assert!(info.suggestions.is_empty());
    assert_eq!(info.matched_span, None);
    assert_eq!(info.matched_text_preview, None);
}

#[test]
fn psql_nested_include_failures_keep_their_exact_public_reasons() {
    assert_psql_unverified_reason(
        "psql -X -c '\\i'",
        "an executable database include has no file operand",
    );
    assert_psql_unverified_reason(
        "psql -X -c '\\i :script'",
        "an executable database.postgresql include uses a dynamic file path",
    );
    assert_psql_unverified_reason(
        "psql -X -c '\\cd migrations
\\ir child.psql'",
        "a psql include follows \\cd, so its effective directory cannot be proven statically",
    );
}

#[test]
fn psql_generic_dynamic_path_error_precedes_changed_directory_error() {
    assert_psql_unverified_reason(
        "psql -X -c '\\cd migrations
\\i $(echo child.psql)'",
        "an executable database.postgresql include uses a dynamic file path",
    );
}

// ---------------------------------------------------------------------------
// Issue #1, PR C: MySQL/MariaDB analyzer workflow closure
// ---------------------------------------------------------------------------

#[test]
fn mysql_nested_file_denies_and_the_matching_rule_allowlist_flips_the_verdict() {
    let temp = tempfile::tempdir().expect("create MySQL closure fixture directory");
    std::fs::write(temp.path().join("root.mysql"), "source child.mysql\n")
        .expect("write MySQL root fixture");
    std::fs::write(temp.path().join("child.mysql"), "DROP TABLE users;\n")
        .expect("write destructive MySQL child fixture");

    let command = "mysql -e 'source root.mysql'";
    let result = Eval::new(LayeredAllowlist::default()).eval_at_path(command, temp.path());
    assert_eq!(
        result.decision,
        EvaluationDecision::Deny,
        "the outer command and root fixture have no destructive token; argv and nested-file analysis must close the workflow"
    );
    let info = result
        .pattern_info
        .as_ref()
        .expect("nested MySQL denial must carry pattern_info");
    assert_eq!(info.pack_id.as_deref(), Some("database.mysql"));
    assert_eq!(info.pattern_name.as_deref(), Some("drop-table"));

    let allowlisted = Eval::new(seed_allowlist(
        "database.mysql",
        "drop-table",
        AllowlistLayer::Project,
    ))
    .eval_at_path(command, temp.path());
    assert_eq!(allowlisted.decision, EvaluationDecision::Allow);
    let over = allowlisted
        .allowlist_override
        .as_ref()
        .expect("allowlisted nested MySQL match must report its override");
    assert_eq!(over.layer, AllowlistLayer::Project);
    assert_eq!(over.matched.pack_id.as_deref(), Some("database.mysql"));
    assert_eq!(over.matched.pattern_name.as_deref(), Some("drop-table"));
}

#[test]
fn mysql_destructive_parent_match_precedes_a_missing_include() {
    let temp = tempfile::tempdir().expect("create MySQL precedence fixture directory");
    std::fs::write(
        temp.path().join("parent.mysql"),
        "DROP TABLE users;\nsource\n",
    )
    .expect("write destructive MySQL parent fixture");
    let result = Eval::new(seed_allowlist(
        "database.mysql",
        "stdin-unverified",
        AllowlistLayer::Project,
    ))
    .eval_at_path("mysql -e 'source parent.mysql'", temp.path());

    assert_eq!(result.decision, EvaluationDecision::Deny);
    assert!(result.allowlist_override.is_none());
    let info = result
        .pattern_info
        .as_ref()
        .expect("destructive MySQL parent must retain its match");
    assert_eq!(info.pack_id.as_deref(), Some("database.mysql"));
    assert_eq!(info.pattern_name.as_deref(), Some("drop-table"));
    assert_eq!(info.source, MatchSource::Pack);
}

fn assert_mysql_unverified_reason(command: &str, expected_detail: &str) {
    let result = Eval::new(LayeredAllowlist::default()).eval(command);
    assert_eq!(result.decision, EvaluationDecision::Deny);
    assert_eq!(result.effective_mode, Some(DecisionMode::Deny));
    assert!(result.allowlist_override.is_none());
    let info = result
        .pattern_info
        .as_ref()
        .expect("unverified MySQL input must carry pattern_info");
    assert_eq!(info.pack_id.as_deref(), Some("database.mysql"));
    assert_eq!(info.pattern_name.as_deref(), Some("stdin-unverified"));
    assert_eq!(info.severity, Some(Severity::High));
    assert_eq!(info.source, MatchSource::Pack);
    assert_eq!(
        info.reason,
        format!(
            "A protected REPL receives indirect input that dcg cannot statically verify: {expected_detail}."
        )
    );
    assert_eq!(
        info.explanation.as_deref(),
        Some(
            "Review or materialize the exact input before invoking the REPL. Dynamic, missing, non-regular, non-UTF-8, and oversized sources are denied because silently allowing them would recreate the stdin bypass."
        )
    );
    assert!(info.suggestions.is_empty());
    assert_eq!(info.matched_span, None);
    assert_eq!(info.matched_text_preview, None);
}

#[test]
fn mysql_nested_include_failures_keep_their_exact_public_reasons() {
    assert_mysql_unverified_reason(
        "mysql -e 'source'",
        "an executable database include has no file operand",
    );
    assert_mysql_unverified_reason(
        "mysql -e 'source $(printf child.mysql)'",
        "an executable database.mysql include uses a dynamic file path",
    );
}

// ---------------------------------------------------------------------------
// Issue #1, PR D: MongoDB/mongosh analyzer workflow closure
// ---------------------------------------------------------------------------

#[test]
fn mongo_nested_file_denies_and_the_matching_rule_allowlist_flips_the_verdict() {
    let temp = tempfile::tempdir().expect("create MongoDB closure fixture directory");
    std::fs::write(temp.path().join("root.js"), "load('child.js')\n")
        .expect("write MongoDB root fixture");
    std::fs::write(temp.path().join("child.js"), "db.dropDatabase();\n")
        .expect("write destructive MongoDB child fixture");

    let command = "mongosh root.js";
    let result = Eval::new(LayeredAllowlist::default()).eval_at_path(command, temp.path());
    assert_eq!(
        result.decision,
        EvaluationDecision::Deny,
        "the outer command and root fixture have no destructive token; argv and nested-load analysis must close the workflow"
    );
    let info = result
        .pattern_info
        .as_ref()
        .expect("nested MongoDB denial must carry pattern_info");
    assert_eq!(info.pack_id.as_deref(), Some("database.mongodb"));
    assert_eq!(info.pattern_name.as_deref(), Some("drop-database"));

    let allowlisted = Eval::new(seed_allowlist(
        "database.mongodb",
        "drop-database",
        AllowlistLayer::Project,
    ))
    .eval_at_path(command, temp.path());
    assert_eq!(allowlisted.decision, EvaluationDecision::Allow);
    let over = allowlisted
        .allowlist_override
        .as_ref()
        .expect("allowlisted nested MongoDB match must report its override");
    assert_eq!(over.layer, AllowlistLayer::Project);
    assert_eq!(over.matched.pack_id.as_deref(), Some("database.mongodb"));
    assert_eq!(over.matched.pattern_name.as_deref(), Some("drop-database"));
}

fn assert_mongo_unverified_reason(command: &str) {
    let result = Eval::new(LayeredAllowlist::default()).eval(command);
    assert_mongo_unverified_result(&result);
}

fn assert_mongo_unverified_result(result: &EvaluationResult) {
    assert_eq!(result.decision, EvaluationDecision::Deny);
    assert_eq!(result.effective_mode, Some(DecisionMode::Deny));
    assert!(result.allowlist_override.is_none());
    let info = result
        .pattern_info
        .as_ref()
        .expect("unverified MongoDB input must carry pattern_info");
    assert_eq!(info.pack_id.as_deref(), Some("database.mongodb"));
    assert_eq!(info.pattern_name.as_deref(), Some("stdin-unverified"));
    assert_eq!(info.severity, Some(Severity::High));
    assert_eq!(info.source, MatchSource::Pack);
    assert_eq!(
        info.reason,
        "A protected REPL receives indirect input that dcg cannot statically verify: a MongoDB load() call does not contain one static quoted path."
    );
    assert_eq!(
        info.explanation.as_deref(),
        Some(
            "Review or materialize the exact input before invoking the REPL. Dynamic, missing, non-regular, non-UTF-8, and oversized sources are denied because silently allowing them would recreate the stdin bypass."
        )
    );
    assert!(info.suggestions.is_empty());
    assert_eq!(info.matched_span, None);
    assert_eq!(info.matched_text_preview, None);
}

#[test]
fn mongo_computed_load_keeps_its_exact_public_fail_closed_reason() {
    assert_mongo_unverified_reason("mongosh --eval 'load(path)'");
}

#[test]
fn mongo_dynamic_load_in_resolved_file_keeps_its_exact_public_fail_closed_reason() {
    let temp = tempfile::tempdir().expect("create MongoDB dynamic-load fixture directory");
    std::fs::write(temp.path().join("root.js"), "load(path);\n")
        .expect("write dynamic MongoDB root fixture");

    for executable in ["mongo", "mongosh"] {
        let command = format!("{executable} root.js");
        let result = Eval::new(LayeredAllowlist::default()).eval_at_path(&command, temp.path());
        assert_mongo_unverified_result(&result);
    }
}

#[test]
fn mongo_destructive_parent_match_precedes_a_dynamic_load() {
    let temp = tempfile::tempdir().expect("create MongoDB precedence fixture directory");
    std::fs::write(
        temp.path().join("parent.js"),
        "db.users.drop();\nload(path);\n",
    )
    .expect("write destructive MongoDB parent fixture");
    let result = Eval::new(seed_allowlist(
        "database.mongodb",
        "stdin-unverified",
        AllowlistLayer::Project,
    ))
    .eval_at_path("mongosh parent.js", temp.path());

    assert_eq!(result.decision, EvaluationDecision::Deny);
    assert!(result.allowlist_override.is_none());
    let info = result
        .pattern_info
        .as_ref()
        .expect("destructive MongoDB parent must retain its match");
    assert_eq!(info.pack_id.as_deref(), Some("database.mongodb"));
    assert_eq!(info.pattern_name.as_deref(), Some("drop-collection"));
    assert_eq!(info.source, MatchSource::Pack);
}

// ---------------------------------------------------------------------------
// Issue #1, PR E: SQLite analyzer workflow closure
// ---------------------------------------------------------------------------

#[test]
fn sqlite_nested_file_denies_and_the_matching_rule_allowlist_flips_the_verdict() {
    let temp = tempfile::tempdir().expect("create SQLite closure fixture directory");
    std::fs::write(temp.path().join("root.sqlite"), ".read child.sqlite\n")
        .expect("write SQLite root fixture");
    std::fs::write(temp.path().join("child.sqlite"), "DROP TABLE users;\n")
        .expect("write destructive SQLite child fixture");

    let command = "sqlite3 -init root.sqlite app.db 'SELECT 1;'";
    let result = Eval::new(LayeredAllowlist::default()).eval_at_path(command, temp.path());
    assert_eq!(
        result.decision,
        EvaluationDecision::Deny,
        "the outer command and root fixture have no destructive token; argv and nested-read analysis must close the workflow"
    );
    let info = result
        .pattern_info
        .as_ref()
        .expect("nested SQLite denial must carry pattern_info");
    assert_eq!(info.pack_id.as_deref(), Some("database.sqlite"));
    assert_eq!(info.pattern_name.as_deref(), Some("drop-table"));

    let allowlisted = Eval::new(seed_allowlist(
        "database.sqlite",
        "drop-table",
        AllowlistLayer::Project,
    ))
    .eval_at_path(command, temp.path());
    assert_eq!(allowlisted.decision, EvaluationDecision::Allow);
    let over = allowlisted
        .allowlist_override
        .as_ref()
        .expect("allowlisted nested SQLite match must report its override");
    assert_eq!(over.layer, AllowlistLayer::Project);
    assert_eq!(over.matched.pack_id.as_deref(), Some("database.sqlite"));
    assert_eq!(over.matched.pattern_name.as_deref(), Some("drop-table"));
}

fn assert_sqlite_unverified_result(result: &EvaluationResult, detail: &str) {
    assert_eq!(result.decision, EvaluationDecision::Deny);
    assert_eq!(result.effective_mode, Some(DecisionMode::Deny));
    assert!(result.allowlist_override.is_none());
    let info = result
        .pattern_info
        .as_ref()
        .expect("unverified SQLite input must carry pattern_info");
    assert_eq!(info.pack_id.as_deref(), Some("database.sqlite"));
    assert_eq!(info.pattern_name.as_deref(), Some("stdin-unverified"));
    assert_eq!(info.severity, Some(Severity::High));
    assert_eq!(info.source, MatchSource::Pack);
    assert_eq!(
        info.reason,
        format!(
            "A protected REPL receives indirect input that dcg cannot statically verify: {detail}."
        )
    );
    assert_eq!(
        info.explanation.as_deref(),
        Some(
            "Review or materialize the exact input before invoking the REPL. Dynamic, missing, non-regular, non-UTF-8, and oversized sources are denied because silently allowing them would recreate the stdin bypass."
        )
    );
    assert!(info.suggestions.is_empty());
    assert_eq!(info.matched_span, None);
    assert_eq!(info.matched_text_preview, None);
}

#[test]
fn sqlite_missing_inline_read_keeps_its_exact_public_fail_closed_reason() {
    let result = Eval::new(LayeredAllowlist::default()).eval("sqlite3 app.db '.read'");
    assert_sqlite_unverified_result(
        &result,
        "an executable database include has no file operand",
    );
}

#[test]
fn sqlite_dynamic_read_in_resolved_file_keeps_its_exact_public_fail_closed_reason() {
    let temp = tempfile::tempdir().expect("create SQLite dynamic-read fixture directory");
    std::fs::write(temp.path().join("root.sqlite"), ".read $SQLITE_FILE\n")
        .expect("write dynamic SQLite root fixture");

    let result = Eval::new(LayeredAllowlist::default())
        .eval_at_path("sqlite3 -init root.sqlite app.db 'SELECT 1;'", temp.path());
    assert_sqlite_unverified_result(
        &result,
        "an executable database.sqlite include uses a dynamic file path",
    );
}

#[test]
fn sqlite_destructive_parent_match_precedes_a_dynamic_read() {
    let temp = tempfile::tempdir().expect("create SQLite precedence fixture directory");
    std::fs::write(
        temp.path().join("parent.sqlite"),
        "DROP TABLE users;\n.read $SQLITE_FILE\n",
    )
    .expect("write destructive SQLite parent fixture");
    let result = Eval::new(seed_allowlist(
        "database.sqlite",
        "stdin-unverified",
        AllowlistLayer::Project,
    ))
    .eval_at_path(
        "sqlite3 -init parent.sqlite app.db 'SELECT 1;'",
        temp.path(),
    );

    assert_eq!(result.decision, EvaluationDecision::Deny);
    assert!(result.allowlist_override.is_none());
    let info = result
        .pattern_info
        .as_ref()
        .expect("destructive SQLite parent must retain its match");
    assert_eq!(info.pack_id.as_deref(), Some("database.sqlite"));
    assert_eq!(info.pattern_name.as_deref(), Some("drop-table"));
    assert_eq!(info.source, MatchSource::Pack);
}

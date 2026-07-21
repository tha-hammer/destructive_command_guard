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
use std::path::PathBuf;

use destructive_command_guard::allowlist::{
    AllowEntry, AllowSelector, AllowlistFile, AllowlistLayer, LayeredAllowlist,
    LoadedAllowlistLayer, RuleId,
};
use destructive_command_guard::config::Config;
use destructive_command_guard::evaluator::{
    EvaluationDecision, EvaluationResult, evaluate_command_with_pack_order,
};
use destructive_command_guard::packs::REGISTRY;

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

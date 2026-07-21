//! Unit-level tests for the shared `handle_evaluation_request` service
//! (Phase 1, Behavior 1). These assert the handler produces the same
//! decision / effective mode / allow-once issuance / history entry the
//! inline `main()` hook path produced, without spawning a process.
//!
//! Wire-identity across protocols is separately asserted by the process-spawn
//! tests in `tests/agent_hook_output.rs` and `tests/cli_e2e.rs`.

use std::sync::Mutex;

use destructive_command_guard::config::Config;
use destructive_command_guard::evaluator::EvaluationDecision;
use destructive_command_guard::handler::{
    HandlerInput, HandlerOutcome, HistorySink, OutputAdapter, handle_evaluation_request,
};
use destructive_command_guard::history::CommandEntry;
use destructive_command_guard::hook::HookProtocol;
use destructive_command_guard::load_default_allowlists;
use destructive_command_guard::normalize::ShellDialect;
use destructive_command_guard::packs::{DecisionMode, REGISTRY};
use destructive_command_guard::pending_exceptions::PendingExceptionStore;

/// History sink that records every logged entry for assertions.
#[derive(Default)]
struct RecordingSink {
    entries: Mutex<Vec<CommandEntry>>,
}

impl HistorySink for RecordingSink {
    fn log(&self, entry: CommandEntry) {
        self.entries.lock().unwrap().push(entry);
    }
}

/// Output adapter that records which render method fired (no stdout).
#[derive(Default)]
struct RecordingAdapter {
    denied: usize,
    warned: usize,
    indeterminate: usize,
    allowed: usize,
}

impl OutputAdapter for RecordingAdapter {
    fn render_deny(&mut self, _outcome: &HandlerOutcome) {
        self.denied += 1;
    }
    fn render_warn(&mut self, _outcome: &HandlerOutcome) {
        self.warned += 1;
    }
    fn render_indeterminate(&mut self, _outcome: &HandlerOutcome) {
        self.indeterminate += 1;
    }
    fn render_allow(&mut self, _outcome: &HandlerOutcome) {
        self.allowed += 1;
    }
}

/// Everything the handler borrows, owned by the test for the call's lifetime.
struct Fixture {
    config: Config,
    compiled_overrides: destructive_command_guard::config::CompiledOverrides,
    allowlists: destructive_command_guard::allowlist::LayeredAllowlist,
    keywords: Vec<&'static str>,
    ordered_packs: Vec<String>,
    keyword_index: destructive_command_guard::packs::EnabledKeywordIndex,
    heredoc_settings: destructive_command_guard::config::HeredocSettings,
}

impl Fixture {
    fn new() -> Self {
        let config = Config::default();
        let compiled_overrides = config.overrides.compile();
        let allowlists = load_default_allowlists();
        let enabled_packs = config.enabled_pack_ids();
        let keywords = REGISTRY.collect_enabled_keywords(&enabled_packs);
        let ordered_packs = REGISTRY.expand_enabled_ordered(&enabled_packs);
        let keyword_index = REGISTRY
            .build_enabled_keyword_index(&ordered_packs)
            .expect("built-in packs should build a keyword index");
        let heredoc_settings = config.heredoc_settings();
        Self {
            config,
            compiled_overrides,
            allowlists,
            keywords,
            ordered_packs,
            keyword_index,
            heredoc_settings,
        }
    }

    fn input<'a>(
        &'a self,
        command: &'a str,
        working_dir: &'a str,
        sink: &'a dyn HistorySink,
        store: &'a PendingExceptionStore,
    ) -> HandlerInput<'a> {
        HandlerInput {
            command,
            hook_protocol: HookProtocol::ClaudeCompatible,
            history_agent_type: "claude-code",
            cwd_path: None,
            working_dir,
            enabled_keywords: &self.keywords,
            ordered_packs: &self.ordered_packs,
            keyword_index: Some(&self.keyword_index),
            compiled_overrides: &self.compiled_overrides,
            allowlists: &self.allowlists,
            heredoc_settings: &self.heredoc_settings,
            shell_dialect: ShellDialect::Posix,
            deadline: None,
            config: &self.config,
            history_sink: Some(sink),
            pending_store: Some(store),
            graduation_counter: None,
        }
    }
}

#[test]
fn deny_command_denies_issues_allow_once_and_logs_one_deny_entry() {
    let fixture = Fixture::new();
    let sink = RecordingSink::default();
    let tmp = tempfile::tempdir().unwrap();
    let store = PendingExceptionStore::new(tmp.path().join("pending.jsonl"));
    let mut adapter = RecordingAdapter::default();

    let input = fixture.input("rm -rf /", "/tmp/work", &sink, &store);
    let outcome = handle_evaluation_request(input, &mut adapter);

    assert_eq!(
        outcome.decision,
        EvaluationDecision::Deny,
        "rm -rf / must be denied"
    );
    assert_eq!(
        outcome.effective_mode,
        Some(DecisionMode::Deny),
        "effective mode must be Deny"
    );
    assert!(
        outcome.allow_once.is_some(),
        "deny path must issue an allow-once code"
    );
    assert_eq!(
        adapter.denied, 1,
        "the deny renderer must fire exactly once"
    );
    assert_eq!(adapter.warned + adapter.allowed + adapter.indeterminate, 0);

    let entries = sink.entries.lock().unwrap();
    assert_eq!(entries.len(), 1, "exactly one history entry expected");
    assert_eq!(
        entries[0].outcome,
        destructive_command_guard::history::Outcome::Deny,
        "the single history entry must record a Deny outcome"
    );
}

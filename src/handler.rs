//! Shared command-evaluation service (`handle_evaluation_request`).
//!
//! Phase 1 of the architecture consolidation collapses the three independent
//! command-evaluation shells (hook / batch / MCP) onto one shared handler. Each
//! protocol shell becomes a thin adapter: it builds a [`HandlerInput`], calls
//! [`handle_evaluation_request`], and renders the result through an
//! [`OutputAdapter`]. The evaluation sequence — deadline check, evaluate,
//! budget-skip, history writes, policy/confidence resolution, rebase-recovery,
//! allow-once issuance — lives here exactly once.
//!
//! Behavior 1 (this commit) extracts the inline hook body from `main()` into
//! this module with **zero behavior change**: the hook shell delegates and the
//! existing process-spawn wire-contract tests
//! (`tests/agent_hook_output.rs`, `tests/cli_e2e.rs`) stay green.
//!
//! ## Side effects are handler steps, gated on optional inputs
//!
//! History writes and allow-once issuance are performed by the handler, gated
//! on the optional [`HandlerInput::history_sink`] / [`HandlerInput::pending_store`]
//! fields — they are **not** adapter responsibilities. The adapter's only job is
//! protocol-specific serialize-out (parse-in happens in the shell). Process
//! lifecycle that needs `&mut` on the concrete writer (e.g.
//! `detach_worker_on_drop` on the indeterminate exit) stays with the caller that
//! owns the `HistoryWriter`; the caller inspects [`HandlerOutcome::decision`].

use std::time::{Duration, Instant};

use crate::config::Config;
use crate::evaluator::{
    AllowlistOverride, BranchContext, EvaluationDecision, EvaluationResult, GraduatedResponse,
    MatchSource, PatternMatch, evaluate_command_with_pack_order_deadline_at_path_in_dialect,
};
use crate::history::{CommandEntry, Outcome as HistoryOutcome};
use crate::hook::{self, AllowOnceInfo, HookProtocol};
use crate::normalize::normalize_command;
use crate::packs::DecisionMode;
use crate::pending_exceptions::{PendingExceptionStore, log_maintenance};
use crate::rebase_recovery::RecoveryReason;

/// Synthetic rule identity used for deadline/indeterminate history rows, so
/// those events stay independently queryable without a schema migration.
const INDETERMINATE_HISTORY_PACK: &str = "dcg.internal";
const INDETERMINATE_HISTORY_PATTERN: &str = "evaluation-deadline";

/// Async history-write sink.
///
/// Abstracted so both the hook (which owns a `HistoryWriter`) and — from
/// Behavior 2 — a batch worker sharing a cloned `Send` sender across rayon
/// threads can feed the shared handler.
pub trait HistorySink {
    /// Queue a history entry for asynchronous persistence.
    fn log(&self, entry: CommandEntry);
}

impl HistorySink for crate::history::HistoryWriter {
    fn log(&self, entry: CommandEntry) {
        crate::history::HistoryWriter::log(self, entry);
    }
}

impl HistorySink for crate::history::HistorySender {
    fn log(&self, entry: CommandEntry) {
        crate::history::HistorySender::log(self, entry);
    }
}

/// Protocol-agnostic evaluation request built by each shell.
///
/// Every shell (hook / batch / MCP) differs only in the [`OutputAdapter`] it
/// renders through and in which optional sinks it supplies:
/// - hook supplies `history_sink` and `pending_store`;
/// - batch supplies `history_sink`, no `pending_store`;
/// - MCP supplies neither (stateless).
pub struct HandlerInput<'a> {
    /// Raw command exactly as supplied by the client.
    pub command: &'a str,
    /// Response protocol expected by the client (drives the hook adapter).
    pub hook_protocol: HookProtocol,
    /// Agent-type label recorded on history rows.
    pub history_agent_type: &'a str,
    /// Working directory path, used to scope path-aware allowlist entries and
    /// rebase-recovery detection.
    pub cwd_path: Option<&'a std::path::Path>,
    /// Working directory string recorded on history rows.
    pub working_dir: &'a str,
    /// Enabled-pack keyword set for the bounded quick-reject fast path.
    pub enabled_keywords: &'a [&'a str],
    /// Ordered list of pack IDs to evaluate.
    pub ordered_packs: &'a [String],
    /// Optional keyword index (built-in packs only).
    pub keyword_index: Option<&'a crate::packs::EnabledKeywordIndex>,
    /// Precompiled config overrides.
    pub compiled_overrides: &'a crate::config::CompiledOverrides,
    /// Layered allowlists (project/user/system).
    pub allowlists: &'a crate::allowlist::LayeredAllowlist,
    /// Effective heredoc settings.
    pub heredoc_settings: &'a crate::config::HeredocSettings,
    /// Shell syntax proven by the tool name, or `Unknown`.
    pub shell_dialect: crate::normalize::ShellDialect,
    /// Evaluation deadline; `None` disables the deadline (MCP).
    pub deadline: Option<&'a crate::perf::Deadline>,
    /// Full configuration.
    pub config: &'a Config,
    /// History sink; `Some` => the handler writes history rows.
    pub history_sink: Option<&'a dyn HistorySink>,
    /// Pending-exception store; `Some` => the handler issues allow-once codes on
    /// deny.
    pub pending_store: Option<&'a PendingExceptionStore>,
    /// History-backed graduation counter; `Some` => the deny path may escalate
    /// Warning → SoftBlock → HardBlock from cross-session block counts (hook-only
    /// in Phase 1; batch/mcp supply `None`).
    pub graduation_counter: Option<&'a crate::history::GraduationCounter>,
}

/// Result of a shared evaluation.
///
/// Embeds the [`EvaluationResult`] projection (`pattern_info`,
/// `allowlist_override`, `severity`, `confidence`, `skipped_due_to_budget`) so
/// adapters can reproduce today's wire output / `CheckCommandResponse`
/// byte-for-byte with no protocol branching in the handler.
pub struct HandlerOutcome {
    /// The raw evaluation decision (Allow / Deny / Indeterminate). A deny that
    /// policy/confidence downgrades keeps `decision = Deny` with
    /// `effective_mode = Warn/Log`; consumers combine the two (see
    /// `mcp_decision_contract`) rather than reading `decision` alone.
    pub decision: EvaluationDecision,
    /// Effective mode after policy resolution + confidence (deny path only).
    pub effective_mode: Option<DecisionMode>,
    /// The evaluated command (owned, for adapters that render it).
    pub command: String,
    /// Matched-pattern projection (rule_id/pack_id/pattern/explanation/span/
    /// severity/suggestions). Present when a rule matched.
    pub pattern_info: Option<PatternMatch>,
    /// Allowlist override, when a deny was lifted to allow by an allowlist.
    pub allowlist_override: Option<AllowlistOverride>,
    /// Whether evaluation skipped deeper analysis due to a deadline overrun.
    pub skipped_due_to_budget: bool,
    /// Confidence score surfaced to the wire (currently always `None`, matching
    /// the pre-consolidation renderer).
    pub confidence: Option<f64>,
    /// Branch context, already gated by `should_show_branch_in_output`.
    pub branch_context: Option<BranchContext>,
    /// Allow-once metadata issued on deny (when `pending_store` was supplied).
    pub allow_once: Option<AllowOnceInfo>,
    /// Graduated response (Behavior 5); `None` in Phase-1 hook-only wiring here.
    pub graduated_response: Option<GraduatedResponse>,
    /// Overrides the deny reason string on the wire (Behavior 5 escalation).
    /// `None` => the adapter uses `pattern_info.reason`.
    pub wire_reason: Option<String>,
    /// Rendered reason for the indeterminate path.
    pub indeterminate_reason: Option<String>,
    /// The history outcome that was logged (for parity assertions).
    pub history_outcome: Option<HistoryOutcome>,
}

impl HandlerOutcome {
    fn base(decision: EvaluationDecision, command: &str) -> Self {
        Self {
            decision,
            effective_mode: None,
            command: command.to_string(),
            pattern_info: None,
            allowlist_override: None,
            skipped_due_to_budget: false,
            confidence: None,
            branch_context: None,
            allow_once: None,
            graduated_response: None,
            wire_reason: None,
            indeterminate_reason: None,
            history_outcome: None,
        }
    }
}

/// The only protocol-specific surface: pure serialize-out.
///
/// Adapters read the embedded projection from `&HandlerOutcome` and must not
/// perform side effects (history / allow-once issuance are handler steps).
pub trait OutputAdapter {
    /// Render a deny decision.
    fn render_deny(&mut self, outcome: &HandlerOutcome);
    /// Render a warn decision (command allowed, warning shown).
    fn render_warn(&mut self, outcome: &HandlerOutcome);
    /// Render an indeterminate decision (evaluation did not complete).
    fn render_indeterminate(&mut self, outcome: &HandlerOutcome);
    /// Render an allow decision (clean, allowlisted, recovery, or log-only).
    fn render_allow(&mut self, outcome: &HandlerOutcome);
}

/// Hook adapter: reproduces the `hook::output_*_for_protocol` calls exactly as
/// the pre-consolidation inline `main()` body did. Allow is silent on the wire.
pub struct HookOutputAdapter {
    protocol: HookProtocol,
}

impl HookOutputAdapter {
    /// Create a hook adapter for the given wire protocol.
    #[must_use]
    pub const fn new(protocol: HookProtocol) -> Self {
        Self { protocol }
    }
}

impl OutputAdapter for HookOutputAdapter {
    fn render_deny(&mut self, outcome: &HandlerOutcome) {
        let info = outcome.pattern_info.as_ref();
        let reason = outcome
            .wire_reason
            .as_deref()
            .or_else(|| info.map(|i| i.reason.as_str()))
            .unwrap_or("");
        hook::output_denial_for_protocol(
            self.protocol,
            &outcome.command,
            reason,
            info.and_then(|i| i.pack_id.as_deref()),
            info.and_then(|i| i.pattern_name.as_deref()),
            info.and_then(|i| i.explanation.as_deref()),
            outcome.allow_once.as_ref(),
            info.and_then(|i| i.matched_span.as_ref()),
            info.and_then(|i| i.matched_text_preview.as_deref()),
            info.and_then(|i| i.severity),
            outcome.confidence,
            info.map_or(&[], |i| i.suggestions),
            outcome.branch_context.as_ref(),
        );
    }

    fn render_warn(&mut self, outcome: &HandlerOutcome) {
        let info = outcome.pattern_info.as_ref();
        hook::output_warning_for_protocol(
            self.protocol,
            &outcome.command,
            info.map_or("", |i| i.reason.as_str()),
            info.and_then(|i| i.pack_id.as_deref()),
            info.and_then(|i| i.pattern_name.as_deref()),
            info.and_then(|i| i.explanation.as_deref()),
        );
    }

    fn render_indeterminate(&mut self, outcome: &HandlerOutcome) {
        if let Some(reason) = outcome.indeterminate_reason.as_deref() {
            hook::output_indeterminate_for_protocol(self.protocol, reason);
        }
    }

    fn render_allow(&mut self, _outcome: &HandlerOutcome) {
        // Hook mode: allow is silent on the wire (history/log side effects are
        // handled in the handler).
    }
}

/// Build a history entry from the common fields (mirrors the former
/// `main::build_history_entry`).
#[must_use]
pub fn build_history_entry(
    agent_type: &str,
    command: &str,
    working_dir: &str,
    outcome: HistoryOutcome,
    eval_duration: Duration,
    pack_id: Option<&str>,
    pattern_name: Option<&str>,
    allowlist_layer: Option<&str>,
) -> CommandEntry {
    let eval_duration_us = u64::try_from(eval_duration.as_micros()).unwrap_or(u64::MAX);

    CommandEntry {
        agent_type: agent_type.to_string(),
        working_dir: working_dir.to_string(),
        command: command.to_string(),
        outcome,
        pack_id: pack_id.map(str::to_string),
        pattern_name: pattern_name.map(str::to_string),
        eval_duration_us,
        allowlist_layer: allowlist_layer.map(str::to_string),
        ..Default::default()
    }
}

/// Compose the escalated deny reason for a history-backed graduated block.
///
/// Keeps the original pattern reason and appends the graduation label plus its
/// machine token (`soft_block` / `hard_block`, via
/// [`GraduatedResponse::decision_mode`]). The token is the pinned wire signal the
/// Behavior-5 closure test asserts on.
fn escalated_deny_reason(base_reason: &str, graduated: &GraduatedResponse) -> String {
    format!(
        "{base_reason}\n\nRepeated-attempt escalation: {} — dcg is now enforcing a {}. \
         This command has been blocked repeatedly across sessions.",
        graduated.label(),
        graduated.decision_mode(),
    )
}

/// Format the operator-facing reason for a deadline/indeterminate exit.
#[must_use]
pub fn format_indeterminate_reason(stage: &str, budget: Duration) -> String {
    format!(
        "DCG could not complete safety evaluation within {}ms (stage: {stage}); \
         command was not verified. Review manually or increase hook_timeout_ms.",
        budget.as_millis()
    )
}

/// The shared evaluation sequence. Every shell crosses this seam.
///
/// The sequence is lifted verbatim from the former inline `main()` hook body:
/// deadline-check → evaluate → budget-skip → allow/allowlist history write →
/// `resolve_mode` → confidence → rebase-recovery → deny/warn history write →
/// allow-once issuance → adapter render.
pub fn handle_evaluation_request(
    input: HandlerInput<'_>,
    adapter: &mut impl OutputAdapter,
) -> HandlerOutcome {
    let command = input.command;
    let config = input.config;

    // Deadline pre-check: exhausted before evaluation even starts.
    if let Some(deadline) = input.deadline {
        if deadline.is_exceeded() {
            return finish_indeterminate(
                &input,
                adapter,
                "pre_evaluation",
                deadline.elapsed(),
                deadline.max_duration(),
            );
        }
    }

    // Shared evaluator for parity with `dcg test`.
    let eval_start = Instant::now();
    let result = evaluate_command_with_pack_order_deadline_at_path_in_dialect(
        command,
        input.enabled_keywords,
        input.ordered_packs,
        input.keyword_index,
        input.compiled_overrides,
        input.allowlists,
        input.heredoc_settings,
        None,           // allow_once_audit
        input.cwd_path, // project_path: scopes path-aware allowlist entries (#186)
        input.deadline,
        input.shell_dialect,
    );
    let eval_duration = eval_start.elapsed();

    if result.decision == EvaluationDecision::Indeterminate || result.skipped_due_to_budget {
        let (elapsed, budget) = input
            .deadline
            .map_or((eval_duration, Duration::ZERO), |deadline| {
                (deadline.elapsed(), deadline.max_duration())
            });
        return finish_indeterminate(&input, adapter, "evaluation", elapsed, budget);
    }

    // Non-deny (clean allow or allowlisted): audit + silent allow.
    if result.decision != EvaluationDecision::Deny {
        if let Some(sink) = input.history_sink {
            let mut pack_id = None;
            let mut pattern_name = None;
            let mut allowlist_layer = None;
            if let Some(override_) = result.allowlist_override.as_ref() {
                allowlist_layer = Some(override_.layer.label());
                pack_id = override_.matched.pack_id.as_deref();
                pattern_name = override_.matched.pattern_name.as_deref();
            }
            sink.log(build_history_entry(
                input.history_agent_type,
                command,
                input.working_dir,
                HistoryOutcome::Allow,
                eval_duration,
                pack_id,
                pattern_name,
                allowlist_layer,
            ));
        }
        return finish_allow(&input, adapter, &result, HistoryOutcome::Allow);
    }

    // Deny decision, but no pattern info: fail open (hook safety wins).
    let Some(info) = result.pattern_info.clone() else {
        if let Some(sink) = input.history_sink {
            sink.log(build_history_entry(
                input.history_agent_type,
                command,
                input.working_dir,
                HistoryOutcome::Allow,
                eval_duration,
                None,
                None,
                None,
            ));
        }
        return finish_allow(&input, adapter, &result, HistoryOutcome::Allow);
    };

    let pack = info.pack_id.as_deref();
    let pattern = info.pattern_name.as_deref();

    // Resolve the effective mode from policy (pack/heredoc matches only).
    let mut mode = match info.source {
        MatchSource::Pack | MatchSource::HeredocAst => {
            config.policy().resolve_mode(pack, pattern, info.severity)
        }
        // Never downgrade explicit blocks.
        MatchSource::ConfigOverride | MatchSource::LegacyPattern => DecisionMode::Deny,
    };

    // Confidence scoring may downgrade Deny -> Warn (pack/heredoc matches only).
    if matches!(info.source, MatchSource::Pack | MatchSource::HeredocAst) {
        let sanitized = crate::sanitize_for_pattern_matching(command);
        let normalized_command = normalize_command(command);
        let normalized_sanitized = normalize_command(sanitized.as_ref());

        let mut confidence_command = command;
        let mut confidence_sanitized: Option<&str> = None;

        if normalized_command.len() == normalized_sanitized.len() {
            confidence_command = normalized_command.as_ref();
            if sanitized.as_ref() != command {
                confidence_sanitized = Some(normalized_sanitized.as_ref());
            }
        }

        let confidence_result = crate::apply_confidence_scoring(
            confidence_command,
            confidence_sanitized,
            &result,
            mode,
            &config.confidence,
        );
        mode = confidence_result.mode;
    }

    // Rebase-recovery unblock (issue #104): convert a narrow set of recovery
    // patterns into an allow when a recovery signal is active.
    if matches!(mode, DecisionMode::Deny) {
        if let Some(cwd_ref) = input.cwd_path {
            if let Some(reason) =
                crate::rebase_recovery::should_allow_recovery(cwd_ref, pack, pattern)
            {
                if matches!(reason, RecoveryReason::ActivePermit(_)) {
                    crate::rebase_recovery::consume_permit(cwd_ref);
                }
                eprintln!(
                    "[dcg] Allowing `{}` → rebase-recovery mode ({})",
                    pattern.unwrap_or("<unknown>"),
                    reason.label()
                );
                if let Some(sink) = input.history_sink {
                    sink.log(build_history_entry(
                        input.history_agent_type,
                        command,
                        input.working_dir,
                        HistoryOutcome::Allow,
                        eval_duration,
                        pack,
                        pattern,
                        Some("rebase-recovery"),
                    ));
                }
                return finish_allow(&input, adapter, &result, HistoryOutcome::Allow);
            }
        }
    }

    // Behavior 5: history-backed graduated escalation (hook-only in Phase 1).
    // Query-before-write (Decision #4): count PRIOR denies BEFORE this attempt's
    // history row is written, so the Nth attempt sees N-1 priors. Fail-open: a
    // `None` count from the budgeted counter leaves the plain deny unchanged.
    // Reuses the live `determine_graduated_response_with_history`, NOT the dead
    // `apply_graduation_with_history_db`.
    let mut graduated_response: Option<GraduatedResponse> = None;
    let mut wire_reason: Option<String> = None;
    if matches!(mode, DecisionMode::Deny) && config.response.is_enabled() {
        if let Some(counter) = input.graduation_counter {
            let window = config.response.history_window_duration();
            let severity = info.severity.unwrap_or(crate::packs::Severity::High);
            let history_count = counter.count(command, window, input.deadline);
            if let Some(response) = crate::evaluator::determine_graduated_response_with_history(
                1, // hook session_count is always 1 (fresh process per invocation)
                history_count,
                severity,
                &config.response,
            ) {
                if response.blocks() {
                    wire_reason = Some(escalated_deny_reason(&info.reason, &response));
                    graduated_response = Some(response);
                }
            }
        }
    }

    // History write for the matched decision (deny/warn/log), before render.
    let history_outcome = match mode {
        DecisionMode::Deny => HistoryOutcome::Deny,
        DecisionMode::Warn => HistoryOutcome::Warn,
        DecisionMode::Log => HistoryOutcome::Allow,
    };
    if let Some(sink) = input.history_sink {
        sink.log(build_history_entry(
            input.history_agent_type,
            command,
            input.working_dir,
            history_outcome,
            eval_duration,
            pack,
            pattern,
            None,
        ));
    }

    // Build the rendering outcome shared by all matched branches.
    let branch_context = if config.git_awareness.should_show_branch_in_output() {
        result.branch_context.clone()
    } else {
        None
    };

    let mut outcome = HandlerOutcome::base(EvaluationDecision::Deny, command);
    outcome.effective_mode = Some(mode);
    outcome
        .allowlist_override
        .clone_from(&result.allowlist_override);
    outcome.branch_context = branch_context;
    outcome.history_outcome = Some(history_outcome);
    outcome.pattern_info = Some(info.clone());
    outcome.graduated_response = graduated_response;
    // On escalation the wire deny reason carries the graduation label so the
    // agent (and the closure test) see SoftBlock/HardBlock; plain denies keep
    // the pattern reason.
    outcome.wire_reason = wire_reason;

    match mode {
        DecisionMode::Deny => {
            // Allow-once issuance (handler step, gated on pending_store).
            if let Some(store) = input.pending_store {
                let record_reason = match (pack, pattern) {
                    (Some(pack_id), Some(pattern_name)) => {
                        format!("{pack_id}:{pattern_name} - {}", info.reason)
                    }
                    _ => info.reason.clone(),
                };
                if let Ok((record, maintenance)) = store.record_block(
                    command,
                    input.working_dir,
                    &record_reason,
                    &config.logging.redaction,
                    false,
                    Some(format!("{:?}", info.source)),
                    None,
                ) {
                    outcome.allow_once = Some(AllowOnceInfo {
                        code: record.short_code,
                        full_hash: record.full_hash,
                    });
                    if let Some(log_file) = config.general.log_file.as_deref() {
                        let _ = log_maintenance(log_file, maintenance, "record_block");
                    }
                }
            }

            adapter.render_deny(&outcome);

            if let Some(log_file) = &config.general.log_file {
                let _ = hook::log_blocked_command(log_file, command, &info.reason, pack);
            }
        }
        DecisionMode::Warn => {
            // `decision` stays the raw `Deny` (a pattern matched); `effective_mode`
            // = Warn conveys that policy/confidence downgraded it to allow-with-
            // warning. Adapters dispatch on the render method, not on `decision`.
            adapter.render_warn(&outcome);
        }
        DecisionMode::Log => {
            if let Some(log_file) = &config.general.log_file {
                let _ = hook::log_blocked_command(log_file, command, &info.reason, pack);
            }
            adapter.render_allow(&outcome);
        }
    }

    outcome
}

/// Render + audit the indeterminate exit, returning an Indeterminate outcome.
/// Preserves the former order: publish the protocol response, then queue the
/// best-effort audit row. The caller detaches the history worker (needs `&mut`).
fn finish_indeterminate(
    input: &HandlerInput<'_>,
    adapter: &mut impl OutputAdapter,
    stage: &str,
    elapsed: Duration,
    budget: Duration,
) -> HandlerOutcome {
    let reason = format_indeterminate_reason(stage, budget);
    let mut outcome = HandlerOutcome::base(EvaluationDecision::Indeterminate, input.command);
    outcome.indeterminate_reason = Some(reason);

    adapter.render_indeterminate(&outcome);

    if let Some(sink) = input.history_sink {
        sink.log(build_history_entry(
            input.history_agent_type,
            input.command,
            input.working_dir,
            HistoryOutcome::Warn,
            elapsed,
            Some(INDETERMINATE_HISTORY_PACK),
            Some(INDETERMINATE_HISTORY_PATTERN),
            None,
        ));
    }

    outcome
}

/// Build the allow outcome and render it (silent for the hook adapter).
fn finish_allow(
    input: &HandlerInput<'_>,
    adapter: &mut impl OutputAdapter,
    result: &EvaluationResult,
    history_outcome: HistoryOutcome,
) -> HandlerOutcome {
    let mut outcome = HandlerOutcome::base(EvaluationDecision::Allow, input.command);
    outcome.pattern_info.clone_from(&result.pattern_info);
    outcome
        .allowlist_override
        .clone_from(&result.allowlist_override);
    outcome.effective_mode = result.effective_mode;
    outcome.skipped_due_to_budget = result.skipped_due_to_budget;
    outcome.history_outcome = Some(history_outcome);
    adapter.render_allow(&outcome);
    outcome
}

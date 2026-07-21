# PRD: Architecture Consolidation (DomainMap Findings)

> **Author:** Claude (DomainMap DDD-transition audit)
> **Date:** 2026-07-21
> **Status:** Draft — awaiting owner assignment and sequencing sign-off
> **Scope:** Four concrete defects surfaced by a DDD-transition domain analysis of `dcg`, plus one confirmed-healthy boundary to protect going forward. This is the single source of truth for planning/prioritizing/tracking that work.
> **Source material:** `specs/INDEX.md` (global gap register + context map) and the underlying domain specs: `specs/agent-integration.domain.md` §9, `specs/detection-engine.domain.md` §8/§10, `specs/rule-packs.domain.md` §8/§10, `specs/history-audit.domain.md` §8/§10. Every claim below has a `path:line` citation back to one of those files or to source directly.

---

## Executive summary

A domain analysis of the `dcg` codebase found that coupling problems here are almost entirely **duplicated code paths, not duplicated data** — allowlist/history/pack ownership is clean, and there is no shared-table violation anywhere in the system (Issue 5). The actual risk is concentrated in two places: the command-evaluation orchestrator (`evaluator.rs`) has absorbed responsibilities that belong to the pattern-pack layer and is bypassed by its own caller (Issues 1 & 2), and the three ways a command reaches evaluation (live hook, batch hook, MCP) are three independent, drifted reimplementations — one of which is silently missing safety features including the graduated-response escalation system entirely (Issues 3 & 4).

| # | Issue | Priority | Effort | Phase |
|---|---|---|---|---|
| 3 | Divergent hook-entrypoint reimplementations | **P0** | M–L | 1 |
| 4 | Graduated response dormant in production hook path | **P0** | S–M | 1 (paired with #3) |
| 2 | Duplicate/bypassing pack-matching path | P1 | M | 2 |
| 1 | Detection Engine hosts pack-specific analyzer logic | P2 | L (incremental) | 3 |
| 5 | No shared-table coupling — confirmed healthy | — | — | Guardrail, all phases |

Recommended order is **3 → 4 → 2 → 1**, not severity order, because #3 is the smallest change with the broadest blast-radius reduction and fixing it makes #4 nearly free. #2 should land before #1 so the analyzer extraction in #1 has one clean seam to extract *through*, instead of two.

---

## Goals

- Every entrypoint that can evaluate a command (hook, batch, MCP) enforces the same safety behavior: deadline budget, allow-once handling, rebase-recovery override, confidence scoring, history logging, and graduated-response escalation.
- Pattern matching against a pack has exactly one code path, owned by the Rule Packs domain.
- No regression in hook-mode p99 latency (must stay inside the existing 200ms hook evaluation budget).
- No new cross-domain shared-table or reach-in violations introduced while doing any of the above (Issue 5 stays true after this work, not just before it).

## Non-goals

- Rewriting the CLI's command surface (`test`/`scan`/`simulate`/`hook`/`mcp-server` stay as distinct user-facing subcommands — only their *internal* duplication is in scope).
- Full unification of terminal-output rendering (tracked separately; see `specs/output-reporting.domain.md` §8, not part of this PRD).
- Any change to allowlist/history storage format (TOML/JSONL/SQLite stay as-is).
- Addressing every low/medium severity item in `specs/INDEX.md` §3 — this PRD covers the five items called out explicitly; the rest of that register is reference material for later work, not committed here.

---

## Issue 1 — Detection Engine hosts pack-specific analyzer logic

**Priority:** P2 · **Phase:** 3 · **Effort:** Large, but incremental/shippable per tool

### Problem
`src/evaluator.rs` is ~21,700 lines. Beyond its stated job (normalize → classify → extract → match → decide), it contains full semantic analyzers for specific tools that duplicate the "per-tool knowledge" the Rule Packs domain is supposed to own:

- Redis/psql/MySQL/MongoDB/SQLite CLI argument analyzers — `evaluator.rs:7696-9023`
- Snowflake SQL semantic scanning — `evaluator.rs:12170-12305`
- `sed` shell-source extraction — `evaluator.rs:9359-9994`
- Full PowerShell/cmd/launcher parsing — `evaluator.rs:2373-4966`

### Why it matters
A file this size with this much tool-specific logic embedded in the generic orchestrator is hard to safely change — a Redis-specific fix risks touching code that also governs every other tool's evaluation path. It also means "how do we detect a dangerous command for tool X" has two possible answers depending on whether you look in `packs/` or `evaluator.rs`.

### Proposed solution
Introduce an `AnalyzeArgs(command) -> Option<PatternMatch>` port. Extract one analyzer cluster at a time into `packs/<category>/<tool>_analyzer.rs`, starting with Redis (smallest cluster) as the template, then repeat for psql/MySQL/MongoDB/SQLite/Snowflake/sed/PowerShell.

### Acceptance criteria
- [ ] `AnalyzeArgs` port defined and documented.
- [ ] Redis analyzer extracted; existing Redis-related tests in `tests/` pass unchanged.
- [ ] Each subsequent tool extraction ships as its own independently-reviewable PR (no big-bang rewrite).
- [ ] `evaluator.rs` line count trends down measurably after each extraction; no new tool-specific logic is added to `evaluator.rs` going forward (add a note to `CONTRIBUTING`/module doc comment enforcing this).

### Dependencies
Should follow Issue 2 — extracting analyzers is cleaner once there's one unambiguous pack-matching entrypoint to plug them behind, rather than two.

---

## Issue 2 — Duplicate/bypassing pack-matching path

**Priority:** P1 · **Phase:** 2 · **Effort:** Medium

### Problem
Each `Pack` owns its own `check()`/`might_match()`/`matches_destructive()` methods (`src/packs/mod.rs:456-699`) — that's supposed to be *the* way to test a command against a pack's patterns. But `evaluator::evaluate_pack_destructive_patterns` (`evaluator.rs:14063`) doesn't call it — it reaches directly into a matched pattern's compiled regex (`pattern.regex.is_match(payload)`), reimplementing the matching loop and its own allowlist-consultation logic inline.

### Why it matters
Two independent implementations of "does this command match this pack's pattern" exist with nothing enforcing they stay in sync. A future change to `Pack::check`'s semantics (e.g. a new match modifier, a new short-circuit rule) would silently not apply to the evaluator's bypass path unless someone remembers to update both.

### Proposed solution
Add `Pack.check_with_allowlist(command, allowlist_lookup: impl Fn(...))`, folding in the allowlist consultation the evaluator currently does inline. Migrate `evaluate_pack_destructive_patterns` to call it instead of iterating `pack.destructive_patterns` directly.

### Acceptance criteria
- [ ] `Pack.check_with_allowlist` implemented and unit-tested in isolation.
- [ ] `evaluator::evaluate_pack_destructive_patterns` routes exclusively through it; direct `pattern.regex` access removed from `evaluator.rs`.
- [ ] Full regression suite (`tests/regression_corpus.rs`, `tests/corpus/`) passes unchanged — this must be a behavior-preserving refactor.
- [ ] Benchmark (`benches/codex_deny.rs` or equivalent) shows no measurable perf regression.

### Dependencies
None blocking. Can proceed independently of Issues 3/4, but should land before Issue 1's analyzer extraction begins.

---

## Issue 3 — Divergent hook-entrypoint reimplementations

**Priority:** P0 · **Phase:** 1 · **Effort:** Medium–Large

### Problem
There are three independent, hand-written implementations of "receive a command, evaluate it, respond":

1. **Live hook mode** (`main.rs`, the default entrypoint Claude Code/Codex/etc. call per-command) — the full-featured path.
2. **Batch hook mode** (`cli.rs::evaluate_batch_line`, `cli.rs:2609-2716`) — skips deadline handling, allow-once recording, rebase-recovery, confidence scoring, **and** history writing.
3. **MCP server mode** (`mcp.rs::check_command`, `mcp.rs:196-197`) — bypasses `hook.rs` entirely, builds its own response contract from scratch.

### Why it matters
Anyone integrating via batch mode or MCP is silently getting a weaker version of `dcg`'s protection than someone using the live hook — without any indication that's the case. Every future feature (like graduated response, see Issue 4) has to be remembered and re-added to three places, and it's already been forgotten at least once (Issue 4 is a direct consequence of this).

### Proposed solution
Extract a shared `handle_evaluation_request(input, output_adapter)` service (documented as target aggregate `AG2_HookHandler` in `specs/agent-integration.domain.md` §9) that owns the full sequencing: deadline enforcement → allow-once lookup → rebase-recovery override → evaluate → confidence scoring → history write. Each of the three entrypoints becomes a thin adapter that parses its wire format, calls the shared handler, and serializes the result back to its wire format.

Migration order (each step independently shippable, behavior-preserving):
1. Extract the handler out of `main.rs`'s current inline logic; `main.rs` becomes its first caller. No external behavior change.
2. Migrate `cli.rs::evaluate_batch_line` to call the shared handler — this is where batch mode gains deadline/allow-once/history/confidence parity it currently lacks.
3. Migrate `mcp.rs::check_command` to call the shared handler with an MCP-specific output adapter.

### Acceptance criteria
- [ ] Shared handler implemented; `main.rs` migrated with zero observable behavior change (verified by existing `tests/agent_hook_output.rs`, `tests/cli_e2e.rs`).
- [ ] Batch mode, post-migration, enforces the same deadline/allow-once/rebase-recovery/confidence/history behavior as live hook mode — add an explicit parity test (`tests/` — new) that runs the same command through both entrypoints and asserts identical `EvaluationResult`-derived outcomes (excluding wire-format framing).
- [ ] MCP mode's external response schema is unchanged (no breaking change for existing MCP clients) even though its internals now route through the shared handler.
- [ ] `main.rs`'s duplicated agent→protocol mapping (`main.rs:135-160` vs `main.rs:230-240`) is collapsed into one table as part of this work.

### Dependencies
None blocking — this is the recommended starting point. Issue 4 should be done in the same phase since the shared handler is precisely where it gets wired in.

---

## Issue 4 — Graduated response dormant in production hook path

**Priority:** P0 · **Phase:** 1 (paired with Issue 3) · **Effort:** Small–Medium

### Problem
`dcg` has a graduated-response system: repeatedly denying the same command should escalate from warning → soft-block → hard-block, using cross-session counts from `HistoryDb` (`EvaluationResult::apply_graduation_with_history_db`, `evaluator.rs:906-924`). This is only called from the `dcg test` CLI path (`cli.rs:4154`). The actual live hook handler in `main.rs` — the path every real Claude Code/Codex invocation goes through — never calls it. A code comment at `evaluator.rs:1019-1028` explicitly acknowledges `session_count` is effectively always 1 in hook mode as a result.

### Why it matters
This is a shipped, tested, documented safety feature (`docs/graduated-response.md`) that provides **zero actual protection** in the primary real-world usage pattern. Anyone relying on "it'll escalate if I keep trying the same dangerous thing" is not getting that behavior today.

### Proposed solution
Add a budget-safe lookup variant of `count_command_blocks_in_window` (cached/fast enough to run within the 200ms hook deadline without risking a timeout), and wire `apply_graduation_with_history_db` into the shared evaluation handler from Issue 3's deny path.

### Acceptance criteria
- [ ] Cached/fast `count_command_blocks_in_window` variant implemented; measured cost stays within the hook's perf budget (`perf::HOOK_EVALUATION_BUDGET`) under realistic history-DB sizes.
- [ ] Graduated-response escalation is invoked from the live hook path (via the Issue 3 shared handler), not just `dcg test`.
- [ ] New integration test: deny the same command repeatedly via the live hook entrypoint across simulated sessions, assert escalation from Warning → SoftBlock → HardBlock actually occurs.
- [ ] `evaluator.rs:1019-1028`'s comment is updated or removed once no longer accurate.

### Dependencies
Sequenced together with Issue 3 — the shared handler is the natural place to wire this in; doing it before Issue 3 would mean wiring it into three places instead of one.

---

## Issue 5 — No shared-table coupling (confirmed healthy — guardrail, not a defect)

**Priority:** — · **Phase:** Applies across all phases · **Effort:** —

### Context
Unlike a typical "modular monolith gone wrong," this audit found **no** cross-domain shared-table access anywhere in `dcg`. Allowlist files, history's SQLite database, and pack definitions each have one clear owning domain (`specs/INDEX.md` §2 context map). This is worth stating explicitly and protecting, not just noting once and forgetting.

### Guardrail for this PRD
None of the work in Issues 1–4 may introduce a new direct cross-domain table/file read-or-write as a shortcut (e.g. the shared hook handler in Issue 3 must keep calling Allowlist/History through their existing published functions, not reach into their storage files directly).

### Acceptance criteria
- [ ] Code review checklist item added for PRs against this PRD: "does this change read/write another domain's storage directly, bypassing its published interface?"
- [ ] Re-run the DomainMap audit (or at minimum its INDEX.md context-map step) after Phase 1 and Phase 2 land, confirming no new shared-table edges appear.

---

## Sequencing / roadmap

| Phase | Issues | Rationale |
|---|---|---|
| **1** | #3 (hook consolidation) + #4 (graduated response) | Smallest change, largest blast-radius reduction; #4 becomes nearly free once #3's shared handler exists. |
| **2** | #2 (pack-matching consolidation) | Independent of Phase 1; removes the evaluator's bypass of `Pack.check`. |
| **3** | #1 (analyzer extraction, per-tool) | Benefits from #2 giving it one clean seam; ships incrementally, tool by tool, indefinitely. |
| **Ongoing** | #5 (guardrail) | Enforced via review checklist + periodic re-audit, not a one-time task. |

## Success metrics

- Zero feature-coverage gaps between hook/batch/MCP entrypoints, verified by the Issue 3 parity test staying green in CI.
- Graduated-response escalation verified functioning end-to-end via the live hook path (Issue 4 integration test), not just `dcg test`.
- `evaluator.rs` line count reduced measurably per completed Issue 1 extraction, with no new tool-specific analyzer code added to it afterward.
- Post-Phase-2 DomainMap re-audit shows Issue 2's gap closed (`Pack.check` as sole matching entrypoint) and confirms Issue 5's guardrail held (no new shared-table edges).
- No regression in hook-mode p99 latency across all four phases.

## Open questions (need owner input before Phase 1 starts)

- Who owns Phase 1 (Issues 3+4) — is this one engineer end-to-end, or split (handler extraction vs. graduated-response wiring)?
- Does the Issue 3 parity test belong in the existing `tests/agent_hook_output.rs` or as a new dedicated file?
- Target hook-mode p99 latency ceiling to gate Issue 4's cached lookup against — confirm against current `perf/baselines/` data before implementation.

## References

- `specs/INDEX.md` — full domain roster, context map, and complete severity-ranked gap register (this PRD covers 5 of the items there; the rest remain tracked but not committed to a phase).
- `specs/agent-integration.domain.md` §8–9 — Issues 3 & 4 detail, target design for the shared handler.
- `specs/detection-engine.domain.md` §8, §10 — Issue 1 detail.
- `specs/rule-packs.domain.md` §8, §10 — Issue 2 detail.
- `specs/history-audit.domain.md` §8 — graduated-response dormancy, independently corroborated from the History domain's side.
- `docs/graduated-response.md`, `docs/adr-002-robot-mode-api.md` — existing design docs this PRD's Phase 1 work intersects with.

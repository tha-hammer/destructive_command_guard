---
date: 2026-07-21T10:36:59-04:00
researcher: maceo (agent NavyOwl · GPT-5)
git_commit: 5e6c2ebf12151501505a8c10d3885ba3d72ab724
branch: architecture-consolidation
repository: architecture-consolidation
topic: "How Snowflake SQL semantic scanning in evaluator.rs:12170-12305 works today, what it takes as input, what it returns, and how the main evaluation pipeline invokes it"
tags: [research, codebase, architecture-consolidation, phase-3, issue-1, snowflake, evaluator, rule-packs]
status: complete
last_updated: 2026-07-21
last_updated_by: maceo (agent NavyOwl)
---

# Research: Snowflake SQL semantic scanning in the evaluator

**Date:** 2026-07-21T10:36:59-04:00
**Researcher:** maceo (agent NavyOwl · GPT-5)
**Git Commit:** `5e6c2ebf12151501505a8c10d3885ba3d72ab724`
**Branch:** `architecture-consolidation`
**Repository:** `architecture-consolidation`

## Research Question

How does the Snowflake SQL semantic scanning in `src/evaluator.rs:12170-12305`
work today—what does it take as input, what does it return, and how is it invoked
from the main evaluation pipeline?

Grounding: Phase 3 / Issue #1 of
`docs/planning/PRD_ARCHITECTURE_CONSOLIDATION.md` and
`specs/detection-engine.domain.md` §8/§10.

## Summary

The SQL lexer/classifier is already in the Rule Packs domain. The scoped block
in `src/evaluator.rs` is the evaluator-side adapter for that scanner: the
Snowflake branch of `evaluate_indirect_payload_patterns` calls
`database::snowflake::scan_sql_report_with_options`, validates every returned
byte span and rule name, consults path-aware allowlists per finding, chooses the
remaining primary denial, and builds the evaluator-owned `EvaluationResult`
with preview and a complete source-ordered finding summary
(`src/evaluator.rs:12159-12305`).

Its direct input is one already-resolved SQL payload plus pack metadata,
Snowflake rendering options, allowlist/project context, the evaluation-wide
first-allowlist-hit accumulator, and the optional deadline. Its direct output is
`Option<EvaluationResult>`: `Some` means deny or indeterminate and returns
immediately through the pack pipeline; `None` means this payload produced no
remaining denial, so the caller continues to embedded shell-command checks,
nested `!source` discovery, later packs, or the final allow/allowed-by-allowlist
result.

The sole direct caller is `evaluate_indirect_inputs_for_pack`. Production hook
mode reaches it through this synchronous chain:

```text
main hook handler
  -> evaluate_command_with_pack_order_deadline_at_path_in_dialect
  -> evaluate_command_with_pack_order_deadline_at_path_inner
  -> evaluate_packs_with_allowlists_at_depth
  -> evaluate_indirect_inputs_for_pack
  -> evaluate_indirect_payload_patterns
  -> snowflake::scan_sql_report_with_options
  -> EvaluationResult
```

## Detailed Findings

### 1. The scoped function and its inputs

`evaluate_indirect_payload_patterns` has this current contract
(`src/evaluator.rs:12158-12169`):

```rust
fn evaluate_indirect_payload_patterns(
    pack_id: &str,
    pack: &crate::packs::Pack,
    payload: &str,
    snowflake_templating: SnowflakeTemplating,
    snowflake_retain_comments: bool,
    allowlists: &LayeredAllowlist,
    project_path: Option<&Path>,
    first_allowlist_hit: &mut Option<(PatternMatch, AllowlistLayer, String)>,
    deadline: Option<&Deadline>,
) -> Option<EvaluationResult>
```

For the Snowflake branch, those inputs mean:

| Input | Current role |
|---|---|
| `pack_id` | Selects the branch only when exactly `database.snowflake` (`evaluator.rs:12170`). |
| `pack` | Supplies registered destructive-pattern metadata by stable finding name (`evaluator.rs:12207-12219`). Snowflake metadata regexes are intentionally impossible because semantic scanning is authoritative (`packs/database/snowflake.rs:327-378`). |
| `payload` | Complete, already-resolved SQL text from an inline query, pipeline/redirect, file, reconstructed template, or nested source file (`evaluator.rs:10875-10925,11842-11865`). |
| `snowflake_templating` | Whether client-side templating is enabled or explicitly disabled (`packs/database/snowflake.rs:703-716`). |
| `snowflake_retain_comments` | Whether retained comments participate in dynamic-template detection (`packs/database/snowflake.rs:1155-1159`). |
| `allowlists`, `project_path` | Perform path-aware `pack_id:pattern_name` lookups for unverified and verified findings (`evaluator.rs:12123,12221`). |
| `first_allowlist_hit` | Records the first allowlisted finding across the outer evaluation pass while scanning continues for any unallowlisted finding (`evaluator.rs:12237-12257,12633`). |
| `deadline` | Checked once per reported finding; exhaustion returns an indeterminate result (`evaluator.rs:12194-12197`). The bounded SQL scanner itself does not receive the hook deadline. |

The two Snowflake rendering values originate in `SnowSqlCliAnalysis`, alongside
query/file/stdin/local-only and ambiguity data
(`src/packs/database/snowflake.rs:718-755`). They are copied into
`IndirectInputFlow` (`src/evaluator.rs:6661-6669`) by the generic argument/flow
collectors and the dialect-specific Snowflake collector
(`src/evaluator.rs:10162-10261,10346-10466`).

### 2. The pack-owned SQL scanner contract

The evaluator calls
`scan_sql_report_with_options(payload, templating, retain_comments)`
(`src/evaluator.rs:12174-12189`). Its output contract is:

- `Safe`: no guarded semantic finding.
- `Match(SnowflakeSqlReport)`: a `primary` finding and every finding in
  deterministic source order.
- `Unverified(SnowflakeSqlError)`: analysis was ambiguous or exceeded a hard
  bound.

The report/result definitions are at
`src/packs/database/snowflake.rs:1075-1123`. Each finding contains a stable
`pattern_name: &'static str` and a byte `statement_span` into the original SQL
payload (`snowflake.rs:1075-1082`).

The scanner rejects payloads above 256 KiB, unresolved executable templating,
lexing errors, more than 512 statements, more than 32K tokens, or more than 512
guarded findings. It scans directives and statements, retains every finding,
and returns `Safe` only if none remains
(`src/packs/database/snowflake.rs:23-39,1173-1271`).

Primary selection and display order are separate contracts. Directive findings
are discovered first; the last equal-severity directive is initially primary.
Later SQL statements replace that primary only when strictly more severe.
Finally, all findings are sorted by byte range for deterministic source-order
summaries (`src/packs/database/snowflake.rs:1198-1261`).

### 3. How scanner results become evaluator results

The Snowflake branch maps the report as follows
(`src/evaluator.rs:12174-12305`):

1. `Safe` returns `None` immediately.
2. `Unverified(error)` delegates to `unverified_indirect_input_result`. Unless
   `database.snowflake:stdin-unverified` is allowlisted, that helper returns a
   high-severity denial; an allowlisted unverified result records the first
   allowlist hit and returns `None` (`evaluator.rs:12113-12155`).
3. `Match(report)` iterates every source-ordered finding. Before converting it,
   the evaluator checks the deadline, validates that its byte range slices the
   UTF-8 payload, and finds corresponding pack metadata by exact rule name.
   Invalid spans and unregistered names fail closed through the same unverified
   helper (`evaluator.rs:12192-12219`).
4. Every valid finding receives a path-aware allowlist lookup. The evaluator
   builds a newline-flattened summary for every finding, marks allowlisted rows,
   records only the first allowlisted hit in the shared accumulator, and retains
   all unallowlisted findings as denial candidates (`evaluator.rs:12220-12258`).
5. If every finding was allowlisted, the function returns `None`. Otherwise it
   preserves `report.primary` when that finding remains unallowlisted. If the
   primary was allowlisted, it selects a highest-severity remaining finding
   (`evaluator.rs:12260-12280`).
6. It creates `EvaluationResult::denied_by_pack_pattern`, then adds the chosen
   statement preview and replaces the explanation with counts plus the complete
   source-ordered summary (`evaluator.rs:12281-12304`).

The selected finding's `matched_text_preview` preserves the scanner's original
payload slice. Summary previews replace CR/LF with spaces, while the selected
preview does not (`src/evaluator.rs:12227-12235,12290-12302`). The allowlist
accumulator's stored `PatternMatch` carries a preview but deliberately has no
`matched_span` (`evaluator.rs:12240-12250`).

### 4. Invocation from the main evaluation pipeline

Hook mode builds enabled packs, ordered packs, the keyword index, allowlists,
cwd, deadline, and caller-proven shell dialect, then calls the shared evaluator
at `src/main.rs:695-774`.

The shared evaluator prevents Snowflake from being lost to quick rejection. If
`database.snowflake` is enabled, `snowflake_semantic_scan_required` forces it
through when the command exceeds the bounded CLI parser, has a recoverable
`snow sql` invocation in the current dialect, or has a dynamic PowerShell target
with a `snow sql` argument shape
(`src/evaluator.rs:6291-6345,6392-6410`;
`src/packs/database/snowflake.rs:224-286`).

After normalization/allowlist gates, the inner evaluator calls
`evaluate_packs_with_allowlists_at_depth` with both sanitized/normalized and
original command views (`src/evaluator.rs:6484-6518`). That per-pack function:

1. Repeats Snowflake force-selection for indexed and non-indexed candidate-pack
   construction (`evaluator.rs:12438-12524`).
2. When any indirect database pack is a candidate, collects generic shell flows
   from the original command and adds dialect-specific Snowflake flows
   (`evaluator.rs:12581-12600`).
3. Records exact client ownership so a generic SQL pack cannot preempt a proven
   Snowflake payload or re-block a Snowflake-allowlisted rule
   (`evaluator.rs:12602-12623`).
4. In candidate-pack order, calls `evaluate_indirect_inputs_for_pack`; any
   `Some(EvaluationResult)` returns immediately from the pack evaluator
   (`evaluator.rs:12635-12667`).

`evaluate_indirect_inputs_for_pack` is the only direct caller of the scoped
function. It filters flows to the current pack or wildcard, resolves their
sources, enforces aggregate byte/include/depth limits, and breadth-first scans
each root or nested payload (`src/evaluator.rs:11805-12110`). It calls
`evaluate_indirect_payload_patterns` before checking database shell escape
commands and before discovering nested files (`evaluator.rs:11880-11910`).

If the scoped function returns `None`, Snowflake `!source`/`!load` references are
extracted. Local files are queued for the same scanning path; remote sources
fail closed unless `--local-only` proves they cannot execute
(`src/evaluator.rs:11151-11175,11982-12107`). If no later denial appears, the
outer evaluator converts a recorded `first_allowlist_hit` into
`EvaluationResult::allowed_by_allowlist`; without one it returns a clean allow
(`src/evaluator.rs:13112-13118`).

### 5. Caller classification

| Symbol | Classification | Evidence |
|---|---|---|
| `evaluate_command_with_pack_order_deadline_at_path_in_dialect` | `production-called` | Hook at `src/main.rs:762`; batch at `src/cli.rs:2664`; simulator at `src/simulate.rs:884`. |
| `evaluate_packs_with_allowlists_at_depth` | `production-called` | Main shared evaluator call at `src/evaluator.rs:6497`. |
| `evaluate_indirect_inputs_for_pack` | `production-called` | Candidate-pack loop call at `src/evaluator.rs:12653`. |
| `evaluate_indirect_payload_patterns` | `production-called` | Sole direct caller at `src/evaluator.rs:11896`; no direct test-only caller found. |
| `scan_sql_report_with_options` | `production-called` | Evaluator call at `src/evaluator.rs:12174`; pack-local wrappers/tests also call it. |
| `evaluate_with_pack_ids*` | `test-only` | Helpers begin at `src/evaluator.rs:15381`. |

Reverse-caller searches found no registration, async worker, scheduler, event,
or queue boundary in this path. All edges are synchronous in-process calls.

### 6. Existing tests

Pack-local unit tests cover:

- CLI query/file/stdin/REPL and current option parsing
  (`src/packs/database/snowflake.rs:2389-2451`).
- Complete reports, primary selection, byte spans, source ordering, stable
  repeated results, and inert comments/strings (`snowflake.rs:2481-2555`).
- Fail-closed finding/statement limits (`snowflake.rs:2558-2578`).
- Template, malformed, and oversized payloads (`snowflake.rs:2735-2768`).
- Local/remote/dynamic source directives and rule-name registration against
  pack metadata (`snowflake.rs:2771-2837`).

Evaluator integration test
`snowflake_cli_semantics_cover_inline_stdin_files_and_nested_sources` covers
specialized Snowflake attribution, cross-pack allowlisting, inline/stdin/file
inputs, safe and fail-closed cases, multi-finding primary/preview/summary,
allowlisted-primary fallback, nested files, missing files, tasks, and remote
sources (`src/evaluator.rs:15782-15977`). Additional evaluator tests cover the
inner CLI budget and indexed/unindexed obfuscated executables
(`evaluator.rs:15979-16155`). The real hook subprocess/protocol path verifies
that a raised outer input limit cannot bypass Snowflake's inner analysis limit
(`tests/codex_hook_protocol.rs:1809-1849`).

## Architecture Documentation

Current ownership is split at a synchronous boundary:

- `src/packs/database/snowflake.rs` owns Snowflake CLI argv recovery, SQL
  lexing/classification, bounded report generation, stable rule names, semantic
  pack metadata, and nested source parsing.
- `src/evaluator.rs:12170-12305` owns conversion from that pack report into the
  generic Detection Engine result contract: deadline polling, metadata
  resolution, allowlist accumulation, denial selection, preview, explanation,
  and `EvaluationResult` construction.

The Snowflake pack intentionally supplies impossible destructive regexes; the
semantic scanner and evaluator adapter are therefore the executable matching
path for `snow sql` payloads (`src/packs/database/snowflake.rs:327-378,2798-2837`).

## Workflow Closure Map

Behavior mapped: **When an enabled Snowflake pack receives a resolved SQL
payload, guarded non-allowlisted findings become a deterministic evaluator
decision; safe or fully allowlisted payloads continue through the outer
evaluation.**

| Depth | Node | Module | Status | Adds/changes in the extraction slice? |
|---:|---|---|---|---|
| 0 | Hook command input / optional local SQL source | `main` / filesystem | production source | no |
| 1 | `evaluate_command_with_pack_order_deadline_at_path_in_dialect` | evaluator | `production-called`, public entrypoint | no |
| 2 | `evaluate_indirect_inputs_for_pack` | evaluator | `production-called` | no |
| 3 | `evaluate_indirect_payload_patterns` | evaluator | `production-called`; current adapter | **yes — highest_new_connector** |
| 4 | `scan_sql_report_with_options` | `packs::database::snowflake` | `production-called` | no |
| 5 | Returned `EvaluationResult` | evaluator | caller-visible observable | no |

All edges are synchronous. The only module boundary inside the scoped behavior
is evaluator → Snowflake pack for report scanning, followed by report conversion
back into the evaluator's result type. Runtime context carried through the
chain is enabled pack/order, shell dialect, cwd/project path, allowlist layers,
deadline, nested depth, templating mode, retained-comment mode, and local-only
state. Errors in source resolution, SQL verification, returned spans, rule-name
registration, and remote-source inspection fail closed through
`database.snowflake:stdin-unverified`; deadline exhaustion is indeterminate,
never allow.

### ClosureMap (structured — derive() input)

```json
{
  "behavior": "When an enabled Snowflake pack receives a resolved SQL payload, guarded non-allowlisted findings become a deterministic evaluator decision while safe or fully allowlisted payloads continue.",
  "git_commit": "5e6c2ebf12151501505a8c10d3885ba3d72ab724",
  "repo": "/home/maceo/ntm_Dev/architecture-consolidation",
  "nodes": [
    { "id": "hook_command_input", "module": "agent-integration/main", "is_entrypoint": true, "adds_or_changes": false, "read_path": null, "seedable_store": "HookInput command plus optional local Snowflake SQL files" },
    { "id": "evaluate_command_with_pack_order_deadline_at_path_in_dialect", "module": "evaluator", "is_entrypoint": true, "adds_or_changes": false, "read_path": null, "seedable_store": null },
    { "id": "evaluate_indirect_inputs_for_pack", "module": "evaluator", "is_entrypoint": false, "adds_or_changes": false, "read_path": null, "seedable_store": null },
    { "id": "evaluate_indirect_payload_patterns", "module": "evaluator", "is_entrypoint": false, "adds_or_changes": true, "read_path": null, "seedable_store": null },
    { "id": "scan_sql_report_with_options", "module": "packs/database/snowflake", "is_entrypoint": false, "adds_or_changes": false, "read_path": null, "seedable_store": null },
    { "id": "evaluation_result", "module": "evaluator", "is_entrypoint": false, "adds_or_changes": false, "read_path": "evaluate_command_with_pack_order_deadline_at_path_in_dialect -> EvaluationResult", "seedable_store": null }
  ],
  "edges": [
    { "is_async": false, "cross_boundary": true, "driver": null },
    { "is_async": false, "cross_boundary": false, "driver": null },
    { "is_async": false, "cross_boundary": false, "driver": null },
    { "is_async": false, "cross_boundary": true, "driver": null },
    { "is_async": false, "cross_boundary": true, "driver": null }
  ]
}
```

### Closure adapter (staged proposal — `2026-07-21-10-36-snowflake-sql-semantic-scanning.closure-adapter.py`)

The behavior has a trigger→observe seam, so a read-only proposal is staged next
to this document. It is not imported, registered, or wired into the repository.
There are no async edges and therefore no drivers.

## Verification Notes

The Semgrep citation and closure-mapper scripts named by the research workflow
are not present at `SAI/skills/ResearchSemgrep/` in this worktree. The required
fallback was used: exact-symbol `rg` reverse-caller searches followed by numbered,
targeted reads of every cited range. Claims above are pinned to the recorded HEAD.

## Code References

- `src/main.rs:695-774` — production hook setup and evaluator call.
- `src/evaluator.rs:5965-6019,6484-6518` — shared public evaluator and inner pack handoff.
- `src/evaluator.rs:6661-6669` — indirect-flow data contract.
- `src/evaluator.rs:10162-10466` — generic and dialect-specific Snowflake flow creation.
- `src/evaluator.rs:10875-11043` — payload/source resolution.
- `src/evaluator.rs:11151-11175` — Snowflake nested source handling.
- `src/evaluator.rs:11805-12110` — sole caller and breadth-first payload/include traversal.
- `src/evaluator.rs:12113-12155` — fail-closed unverified helper.
- `src/evaluator.rs:12158-12305` — scoped Snowflake report-to-result adapter.
- `src/evaluator.rs:12382-12667` — candidate selection, flow collection, and invocation.
- `src/evaluator.rs:15782-16155` — evaluator Snowflake tests.
- `src/packs/database/snowflake.rs:23-39,703-755` — bounds and CLI analysis context.
- `src/packs/database/snowflake.rs:1075-1271` — scanner report contract and algorithm.
- `src/packs/database/snowflake.rs:2389-2837` — scanner tests.
- `tests/codex_hook_protocol.rs:1809-1849` — hook-level inner-budget regression test.

## Historical Context (from thoughts/)

- `thoughts/searchable/shared/research/2026-07-21-10-25-pack-check-with-allowlist-port.md`
  documents the adjacent Phase 2 matching/allowlist consolidation. It identifies
  the Snowflake by-name lookup at `evaluator.rs:12208` as metadata-only and the
  non-Snowflake fallback at `12307-12348` as a separate direct-regex loop.
- `thoughts/searchable/shared/plans/2026-07-21-10-30-issue-2-tdd-pack-check-with-allowlist.md`
  plans edits immediately adjacent to this slice and optionally at the by-name
  lookup, establishing a same-function sequencing dependency for later work.

## Related Research

- `thoughts/searchable/shared/research/2026-07-21-10-25-pack-check-with-allowlist-port.md`
- `specs/detection-engine.domain.md` §8/§10
- `specs/rule-packs.domain.md` §8/§10

## Open Questions

None about the current runtime path. The shared Phase 3 `AnalyzeArgs` port is a
planning input owned by the Redis template slice and is not part of this
current-state research claim.

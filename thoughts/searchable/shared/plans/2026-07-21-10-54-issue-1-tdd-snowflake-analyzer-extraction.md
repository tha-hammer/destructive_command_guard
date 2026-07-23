# Issue #1 — Snowflake analyzer extraction behind `AnalyzeArgs` — TDD Implementation Plan

**Phase 3 of:** `docs/planning/PRD_ARCHITECTURE_CONSOLIDATION.md`
**Grounding research:** `thoughts/searchable/shared/research/2026-07-21-10-36-snowflake-sql-semantic-scanning.md`
**Shared-port plan:** `thoughts/searchable/shared/plans/2026-07-21-10-51-issue-1-tdd-database-cli-analyzer-extraction.md`
**Grounding spec:** `specs/detection-engine.domain.md` §8 and §10
**Git commit at planning:** `5e6c2ebf12151501505a8c10d3885ba3d72ab724`
**Branch at planning:** `architecture-consolidation`
**Status:** the fresh independent re-review accepted this amended plan as Ready
for Implementation / revision accepted against
`270f27660afb359a6a013fa7458720fbced568a1`. The authorized C1 rework and
noncritical closure work are now implemented and verified in the evidence below;
post-implementation review and merge authority remain with the orchestrator.
Phase 2 is present, the reviewed Redis contract is frozen at `9e10381`, and the
implementation inventory and pre-extraction baseline below are complete.

**Review applied:** `thoughts/searchable/shared/plans/2026-07-21-10-54-issue-1-tdd-snowflake-analyzer-extraction-REVIEW.md`

## Outcome

Move the Snowflake-specific SQL report interpretation currently embedded in
`src/evaluator.rs:12170-12305` into
`src/packs/database/snowflake_analyzer.rs`, while preserving every observable
allow, deny, allowlist, unverified, deadline, attribution, span-preview, summary,
and remediation behavior, except for two deliberate closure corrections:
deadline exhaustion during the bounded SQL scan must now win before any scanner
result (including `Safe`) is mapped, and the already-produced selected
`matched_text_preview` must reach the Claude-compatible hook message through one
distinct labeled segment instead of being dropped before serialization. The
latter changes message content only, not the JSON field shape.

The new `SnowflakeAnalyzer` must implement the exact reviewed shared
`AnalyzeArgs` port that lands with the Redis extraction. Its CLI-argument fact record identifies inline SQL,
files, stdin, templating, retained comments, local-only mode, and ambiguous argv.
The same pack-owned analyzer module also interprets resolved Snowflake SQL
payload reports. The evaluator remains responsible for shell parsing, indirect
flow construction, source resolution, allowlist state accumulation, and final
`PatternMatch` / `EvaluationResult` construction.

This is an extraction plus the explicitly specified fail-closed scanner-deadline
precedence and hook-preview closure corrections, not a rule-taxonomy or
scanner-detection change.
Existing Snowflake regex metadata and the bounded SQL lexer/classifier remain in
`src/packs/database/snowflake.rs`; the new module composes those pack-owned
facilities into the analyzer boundary consumed by the evaluator.

## Current State

At the pinned commit, the bounded Snowflake scanner is already owned by the Rule
Packs domain in `src/packs/database/snowflake.rs`:

- `analyze_snow_sql_args(&[String]) -> SnowSqlCliAnalysis<'_>` classifies the
  post-executable argv (`snowflake.rs:718-755`).
- `scan_sql_report_with_options(payload, templating, retain_comments)` returns
  `SnowflakeSqlReportScan::{Safe, Match, Unverified}`
  (`snowflake.rs:1075-1271`).
- A matched report contains a highest-severity `primary` plus every stable
  rule-name/statement-span finding in deterministic source order.
- The evaluator enforces the 64 KiB **raw-command byte** budget before argv
  recovery; the pack scanner separately bounds each SQL payload at 256 KiB,
  reports at 512 statements/findings, and nested sources at 32
  (`snowflake.rs:23-39`). The 64 KiB promise is not a decoded-argv bound.

The misplaced portion is the evaluator-side Snowflake branch inside
`evaluate_indirect_payload_patterns` (`src/evaluator.rs:12159-12349`). For the
exact pack id `database.snowflake`, it currently:

1. calls the pack scanner with the resolved payload and proven CLI rendering
   options;
2. maps `Safe` to `None`;
3. maps `Unverified`, invalid spans, and unregistered semantic rule names to the
   stable fail-closed `stdin-unverified` result;
4. checks the deadline once per finding;
5. resolves each stable scanner rule name back to the owning pack's destructive
   metadata;
6. performs a path-aware allowlist lookup for each finding and records the first
   allowlisted match without allowing it to hide later unallowlisted findings;
7. keeps the scanner's primary finding when it remains unallowlisted, otherwise
   chooses the highest-severity remaining finding;
8. constructs a denial whose preview points at the selected statement and whose
   explanation summarizes every finding in source order, including allowlisted
   status.

Its sole direct caller is `evaluate_indirect_inputs_for_pack`
(`src/evaluator.rs:11805-12110`). That caller supplies the current `Pack`, the
resolved payload, `SnowflakeTemplating`, `retain_comments`, layered allowlists,
project path, the pass-wide first-allowlist accumulator, and the current
deadline. Returned `Some(EvaluationResult)` exits immediately; `None` continues
to embedded shell evaluation and nested `!source` / `!load` traversal.

The production chain begins at
`evaluate_command_with_pack_order_deadline_at_path_in_dialect`
(`src/main.rs:695-774`, `src/evaluator.rs:5965-5992`), passes through pack
selection and indirect-flow collection (`src/evaluator.rs:6484-6518,
12581-12667`), and ends in the caller-visible `EvaluationResult`.

## Dependency and Coordination Gate

Implementation must not begin until both dependencies are merged:

1. **Phase 2 Issue #2** — the single pack-matching/allowlist entrypoint described
   in `thoughts/searchable/shared/plans/2026-07-21-10-30-issue-2-tdd-pack-check-with-allowlist.md`.
   That plan may change the adjacent generic branch at the current
   `evaluator.rs:12307-12348` and optionally the Snowflake metadata lookup near
   `12208`. Rebase and inspect the actual merged types; never code against the
   plan's provisional names.
2. **Redis contract-setting extraction** — PR A in
   `thoughts/searchable/shared/plans/2026-07-21-10-51-issue-1-tdd-database-cli-analyzer-extraction.md`.
   It introduces the shared `AnalyzeArgs` trait. Snowflake imports that exact
   trait and does not add, overload, fork, or rename it. Before that trait is
   considered frozen, the Redis review must explicitly resolve whether its GAT
   output borrows argv only or also borrows the analyzer receiver. Snowflake's
   current fact record borrows argv only and must not claim an analyzer lifetime
   that the merged signature does not express.

After both dependencies land, but before Behavior 1 or Behavior 2 production
edits, rebase and amend this section of this plan in place with a
signature-inventory block (also quote it in the implementation PR) containing
the actual merged declarations for:

- `AnalyzeArgs`, including the receiver lifetime and GAT bounds;
- the Phase 2 pack hit/outcome type and allowlist callback bound;
- the merged allowlist-hit evidence fields and their ownership;
- the Snowflake resolved-payload DTOs/signature chosen under the binding
  ownership rules in this plan.

This inventory is a blocking artifact, not an implementation TODO. If the
merged interfaces cannot satisfy the ownership rules without a Snowflake-only
fork, stop and revise/re-review this plan. Do not infer a concrete
`Pack::check_with_allowlist` signature from its current plan text.

The database CLI, Snowflake, sed, and PowerShell/cmd plans all integrate through
`src/evaluator.rs`. Their implementation PRs must therefore be serialized even
though their new module files are disjoint:

1. announce the intended extraction and merged-base SHA through Agent Mail;
2. acquire an exclusive whole-file reservation for `src/evaluator.rs` (never a
   numeric line-range lease);
3. also reserve `src/packs/database/mod.rs`,
   `src/packs/database/snowflake.rs`, and
   `src/packs/database/snowflake_analyzer.rs` for the Snowflake PR;
4. re-locate symbols with `rg` after every preceding merge;
5. merge, report shifted symbols/contracts and test/benchmark results, then
   release the reservations so the next cluster can rebase.

No cluster may resolve an `evaluator.rs` conflict by duplicating a helper or by
leaving a compatibility wrapper. The Agent Mail queue, rather than line-number
ownership, determines integration order after the Redis contract PR.

## Post-Phase-2 Implementation Signature Inventory — `270f276`

This is the exact compiled inventory at the current implementation tip. Phase 2's
pack/allowlist declarations are present, and the one shared declaration below is
imported verbatim from reviewed Redis commit `9e10381`; there is no
Snowflake-local trait. This inventory was the blocking contract before Behavior
2 and is re-audited here before fresh plan review.

### Shared Redis port (exact reviewed declaration)

```rust
pub(crate) trait AnalyzeArgs {
    type Analysis<'args>
    where
        Self: 'args;

    fn analyze_args<'args>(&self, args: &'args [String]) -> Self::Analysis<'args>;
}
```

The receiver is `&self`, not `&'args self`. `SnowSqlCliAnalysis<'args>` therefore
borrows argv only; `Self: 'args` constrains the implementing type and does not
claim an analyzer-receiver borrow.

### Phase 2 pack/allowlist port (compiled declaration on this base)

```rust
pub(crate) fn check_with_allowlist<'p, 'a>(
    &'p self,
    pattern_command: &str,
    pattern_filter: Option<fn(Option<&str>) -> bool>,
    span_mode: SpanMode,
    ignored_ranges: &[(usize, usize)],
    branch_gate: Option<BranchGate>,
    deadline: Option<&crate::perf::Deadline>,
    allowlist_lookup: impl Fn(&str) -> Option<crate::allowlist::AllowlistHit<'a>>,
) -> PackCheckOutcome<'p>;

pub(crate) struct PackDestructiveHit<'p> {
    pub pattern: &'p DestructivePattern,
    pub span_in_slice: Option<(usize, usize)>,
}

pub(crate) enum PackCheckOutcome<'p> {
    Deny(PackDestructiveHit<'p>),
    Allowlisted {
        hit: PackDestructiveHit<'p>,
        layer: crate::allowlist::AllowlistLayer,
        reason: String,
    },
    NoMatch,
    Indeterminate,
}

pub struct AllowlistHit<'a> {
    pub layer: AllowlistLayer,
    pub entry: &'a AllowEntry,
}
```

`PackCheckOutcome::Allowlisted` establishes the ownership precedent used below:
the layer is copied and the reason is owned. The borrowed `AllowlistHit<'a>`
does not escape the callback invocation. Snowflake needs ordered multi-finding
state and therefore cannot represent its report as a single
`PackCheckOutcome`, but it reuses `DestructivePattern`, `AllowlistLayer`, owned
`String` reasons, and the same pack-only output-lifetime rule.

### Snowflake resolved-payload seam (binding implementation declarations)

```rust
#[derive(Debug, Clone)]
pub(crate) struct SnowflakeFinding<'pack> {
    pub(crate) pattern: &'pack DestructivePattern,
    pub(crate) statement_span: Range<usize>,
    pub(crate) preview: String,
}

#[derive(Debug, Clone)]
pub(crate) struct SnowflakeAllowlistEvidence<'pack> {
    pub(crate) finding: SnowflakeFinding<'pack>,
    pub(crate) layer: AllowlistLayer,
    pub(crate) reason: String,
}

#[derive(Debug)]
pub(crate) enum SnowflakeAnalysisOutcome<'pack> {
    Safe,
    Deny {
        selected: SnowflakeFinding<'pack>,
        finding_count: usize,
        unallowlisted_count: usize,
        summary: String,
        first_allowlisted: Option<SnowflakeAllowlistEvidence<'pack>>,
    },
    AllowlistedOnly {
        first_allowlisted: SnowflakeAllowlistEvidence<'pack>,
        finding_count: usize,
        summary: String,
    },
    Unverified {
        reason: String,
        first_allowlisted: Option<SnowflakeAllowlistEvidence<'pack>>,
    },
    Indeterminate {
        first_allowlisted: Option<SnowflakeAllowlistEvidence<'pack>>,
    },
}

impl SnowflakeAnalyzer {
    pub(crate) fn analyze_resolved_payload<'pack, 'allowlist>(
        &self,
        pack: &'pack Pack,
        payload: &str,
        templating: SnowflakeTemplating,
        retain_comments: bool,
        allowlist_lookup: impl FnMut(&str) -> Option<AllowlistHit<'allowlist>>,
        deadline: Option<&Deadline>,
    ) -> SnowflakeAnalysisOutcome<'pack> {
        self.analyze_resolved_payload_with(
            pack,
            payload,
            templating,
            retain_comments,
            allowlist_lookup,
            super::snowflake::scan_sql_report_with_options,
            || deadline.is_some_and(Deadline::is_exceeded),
        )
    }
}
```

`'pack` is the sole output lifetime. Finding ranges and previews, scanner
reasons, summary text, and allowlist reasons are owned. The callback may borrow
allowlist storage under `'allowlist`, but every hit is copied/snapshotted before
the next callback and no `'allowlist`, argv, payload, project-path, or deadline
borrow appears in the outcome. The operation and DTOs are `pub(crate)`; report
validation, selection, rendering, scanner injection, and budget-probe helpers
remain private.

### Pre-extraction baseline

- Base SHA: `1737734d8f59937ab134ca6eefa3bbef9793e881`.
- `src/evaluator.rs`: 23,000 lines.
- Old-path verification: 22 Snowflake-filtered tests, the real-hook inner-budget
  regression, and all 8 regression-corpus tests passed.
- Immutable 30-warmup/300-run artifact:
  `perf/baselines/1737734d8f59937ab134ca6eefa3bbef9793e881-snowflake-pre-extraction.json`.
- Release binary SHA-256:
  `fa240601192c0699ea75964a0f6399956e21764589639a15e19b7dafb9b01888`.
- Baseline Snowflake p99: safe 9.380 ms, destructive 17.818 ms, unverified
  23.415 ms; all are below the 50 ms absolute cap.
- A synthetic `snowflake_safe` p99 of 50.01 ms was rejected by the exact
  relative-plus-absolute comparison, whose computed limit was 12.256 ms.

## Resolved Shared Port Dependency

The Redis contract-setting extraction resolved the receiver ambiguity before
Snowflake imported the port. The exact declaration is reproduced in the
inventory above and compiled at `src/packs/mod.rs:62-69`: the receiver is
`&self`, `args` is `&'args [String]`, and the output may borrow argv only. The
`Self: 'args` GAT bound constrains the implementing type; it does not make the
receiver `&'args self`.

The resulting Snowflake contract is:

```text
SnowflakeAnalyzer implements the one merged AnalyzeArgs trait
Analysis<'args> = SnowSqlCliAnalysis<'args>
all SnowSqlCliAnalysis borrowed fields derive from the &'args [String] input
```

The trait name, receiver, generic associated type, borrowed `&[String]` input,
and fact-record output match the reviewed Redis implementation verbatim. Every
borrowed Snowflake fact derives from `args`; `SnowSqlCliAnalysis<'args>` makes no
analyzer-receiver lifetime claim. Do not introduce a second trait or a
raw-command overload.

## Binding Resolved-Payload Ownership Contract

The exact post-Phase-2 Rust vocabulary is fixed in the compiled signature
inventory above. The following ownership and visibility rules are binding and
are audited against those declarations:

| Value crossing `SnowflakeAnalyzer::analyze_resolved_payload` | Binding representation rule |
|---|---|
| Analyzer operation and DTO visibility | `pub(crate)` at most; fold/validation helpers remain private. |
| Allowlist callback | Uses the exact merged Phase 2 callback vocabulary and is callable as `FnMut`, so scripted tests and stateful adapters are supported. |
| Callback `AllowlistHit<'_>` | Borrow is consumed inside the callback invocation and never escapes the analyzer call or appears in its outcome. |
| Allowlist evidence in an outcome | Owned snapshot containing the copied layer and an owned reason `String`; no borrow of `AllowEntry`, `LayeredAllowlist`, or project path. |
| Registered rule metadata | Reuse the merged Phase 2 hit DTO if it satisfies these rules. The outcome may otherwise borrow only from `&'pack Pack` under one explicit `'pack` lifetime, or intentionally copy the pattern's static name/reason/explanation/suggestions and `Severity`; it must never clone/carry the regex. |
| Finding spans | Owned byte offsets/ranges, never borrowed payload slices. |
| Scanner/unverified reasons | Owned `String` when carried in an outcome. |
| Selected and summary previews | Owned `String` rendered through the single preview owner defined below. |
| Rendered multi-finding summary | Owned `String` (or owned summary rows rendered once in the analyzer); it cannot borrow the payload. |
| Output lifetimes | No allowlist, callback, argv, payload, or project-path lifetime may escape. If merged Phase 2 metadata is borrowed, `'pack` is the sole permitted output lifetime. |

The inventory above pastes the exact compiled Rust DTOs and method signature.
`SnowflakeFinding`, `SnowflakeAllowlistEvidence`, and
`SnowflakeAnalysisOutcome` are the binding implemented names, not provisional
placeholders. They realize this table without carrying callback, allowlist,
argv, payload, path, or deadline borrows into the outcome.

The PRD notation `AnalyzeArgs(command) -> Option<PatternMatch>` is the
end-to-end promise, not a literal Rust return type. A pack module must not depend
on evaluator-owned `PatternMatch`, and a single option cannot represent
Snowflake's multiple queries/files/findings, fail-closed state, allowlist fold,
or deadline exhaustion. The observable chain is:

```text
raw command
  -> evaluator shell parsing / post-executable argv
  -> SnowflakeAnalyzer::analyze_args
  -> evaluator IndirectInputFlow construction and bounded source resolution
  -> SnowflakeAnalyzer resolved-payload analysis
  -> Phase 2 pack/allowlist outcome mapping
  -> evaluator PatternMatch / EvaluationResult
```

## Resolved Ownership Design

### `snowflake_analyzer.rs` owns

- `SnowflakeAnalyzer`, its `AnalyzeArgs` implementation, and the borrowed
  `SnowSqlCliAnalysis` fact record;
- Snowflake CLI flag spellings, option arity, query/file/stdin classification,
  templating, comment-retention, local-only, and ambiguous-argv facts currently
  exposed by `analyze_snow_sql_args`;
- invocation of the existing bounded SQL report scanner for a resolved payload;
- validation that scanner spans are valid and semantic rule names are registered
  in the Snowflake pack;
- per-finding rule selection, deterministic source-order summary facts, and the
  primary-versus-last-source-ordered-highest-remaining choice;
- fail-closed deadline checkpoints at analyzer entry, after the scanner, and
  before every finding;
- allowlist folding through the same callback/outcome style established by the
  merged Phase 2 pack API, without loading allowlist files or owning project-path
  resolution; borrowed callback hits are immediately converted to owned
  allowlist evidence before being retained;
- the Snowflake distinction between newline-flattened summary/allowlist
  previews and newline-preserving selected-denial previews.

The resolved-payload API is an inherent Snowflake analyzer operation, not a
second shared port. It accepts the already resolved SQL payload plus the proven
Snowflake rendering facts and returns pack-domain outcome data. It must reuse
the actual merged Phase 2 hit/allowlist outcome vocabulary wherever that
vocabulary represents the case; Snowflake may add a private/module-local report
summary DTO for its multi-finding explanation, but must not define another
generic matching trait or another `AnalyzeArgs` signature.

### `snowflake.rs` continues to own

- `create_pack` and stable destructive-pattern metadata;
- the bounded Snowflake raw-command/CLI recovery primitives needed before argv
  analysis, including `MAX_SNOWFLAKE_CLI_BYTES`,
  `snowflake_cli_exceeds_analysis_budget`, and `OVERSIZED_CLI_REASON`;
- the SQL lexer, directive scanner, statement classifier, finding bounds, stable
  rule names, and raw `SnowflakeSqlReportScan` types;
- nested `!source` / `!load` discovery primitives.

### `evaluator.rs` continues to own

- raw shell parsing, normalization, executable recovery, quick-reject forcing,
  and exact-client arbitration;
- pipeline, redirect, heredoc, command-argument, and dialect-recovered flow
  construction;
- filesystem/path resolution, symlink/non-regular/non-UTF-8/size checks, nested
  source queues, depth/cycle bounds, and recursive shell evaluation;
- project-path selection and the pass-wide first-allowlist accumulator;
- conversion of pack-domain analyzer outcomes into evaluator-owned
  `PatternMatch`, `AllowlistOverride`, `EvaluationResult`, placement of the
  analyzer-rendered previews, effective modes, and `Indeterminate`;
- the generic non-Snowflake indirect-payload path after Phase 2 consolidation.

The evaluator must not retain Snowflake report iteration, Snowflake severity
ranking, stable-rule metadata lookup, or Snowflake summary formatting after the
extraction.

### Single preview-rendering owner

Move the existing UTF-8-safe bounded match-preview primitive out of its private
evaluator-only location into `src/packs/mod.rs`, the existing lower-layer module
that both the evaluator and `snowflake_analyzer` can depend on without a Rule
Packs → Detection Engine dependency; do not create another file solely for this
helper. This is the single shared owner and defines one named
`MAX_MATCH_PREVIEW_CHARS: usize = 80` bound and one byte-range renderer. The
existing evaluator callers and tests migrate to that owner; no second truncator
or literal `80` is added.

The Snowflake analyzer composes that primitive into two named outputs:

- summary rows and the first-allowlist accumulator preview: truncate to 80
  Unicode scalar values UTF-8-safely, including the existing `...` behavior,
  then replace each CR or LF with one space;
- selected denial preview: the same UTF-8-safe truncation with CR/LF preserved.

The first-allowlist `PatternMatch.matched_span` remains `None`. Contract tests
cover ASCII, multibyte UTF-8, exactly-at-bound, over-bound, CR, LF, and CRLF
cases for both preview forms. This small shared move is part of the extraction,
not permission for unrelated output cleanup.

## Planned Interface & Contract Boundary Map

This map narrows the cited Detection Engine and Rule Packs domain notation to
the flows changed by this plan. `IN*` and `OUT*` labels identify a callable seam,
`AG*` labels identify state or a fact aggregate that crosses/anchors a seam, and
`C*` labels identify the governing contract. The public evaluator, source
resolver, allowlist store, scanner, and Phase 2 generic pack port already exist;
the solid path through `IN2` and `IN4` is the Snowflake flow introduced by this
extraction.

```mermaid
flowchart LR
    classDef aggregate fill:#ffe6cc,stroke:#d79b00,color:#000;
    classDef iface     fill:#dae8fc,stroke:#6c8ebf,color:#000;
    classDef contract  fill:#d5e8d4,stroke:#82b366,color:#000,stroke-dasharray:4 3;
    classDef external  fill:#f5f5f5,stroke:#999,color:#666;
    classDef dependency fill:#e1d5e7,stroke:#9673a6,color:#000,stroke-dasharray:4 3;

    Caller["External: hook / evaluator caller"]:::external
    Filesystem["External: bounded filesystem resolution"]:::external
    Allowlist["External: LayeredAllowlist"]:::external
    Deadline["External: evaluation Deadline"]:::external

    subgraph DETECTION["Detection Engine boundary"]
        IN1(["IN1 EvaluateSnowflakeCommand"]):::iface
        IN3(["IN3 BuildIndirectFlows"]):::iface
        OUT1(["OUT1 ResolveIndirectSources"]):::iface
        IN5(["IN5 MapAnalyzerOutcome"]):::iface
        AG1["AG1 IndirectInputFlow queue"]:::aggregate
        AG2["AG2 EvaluationResult"]:::aggregate
        AG5["AG5 first_allowlist_hit"]:::aggregate
    end

    subgraph PACKS["Rule Packs boundary"]
        IN2(["IN2 AnalyzeArgs"]):::iface
        IN4(["IN4 AnalyzeResolvedPayload"]):::iface
        IN6(["IN6 Pack.check_with_allowlist\nPhase 2 generic path"]):::dependency
        OUT2(["OUT2 ScanSqlReport"]):::iface
        OUT3(["OUT3 ResolvePatternMetadata"]):::iface
        OUT4(["OUT4 MatchAllowlistAtPath\nthrough supplied callback"]):::iface
        OUT5(["OUT5 CheckDeadline"]):::iface
        AG3["AG3 SnowSqlCliAnalysis"]:::aggregate
        AG4["AG4 SnowflakeAnalysisOutcome"]:::aggregate
        SnowPack["Snowflake pack metadata + bounded scanner"]:::aggregate
    end

    Caller --> IN1
    IN1 --> IN2 --> AG3 --> IN3 --> AG1 --> OUT1 --> Filesystem
    OUT1 -->|resolved payload + rendering facts| IN4
    IN4 --> OUT2 --> SnowPack
    IN4 --> OUT3 --> SnowPack
    IN4 --> OUT4 --> Allowlist
    IN4 --> OUT5 --> Deadline
    IN4 --> AG4 --> IN5
    IN5 --> AG5
    IN5 --> AG2 --> Caller
    IN5 -->|Safe / allowlisted-only: continue traversal| AG1
    IN1 -.->|non-Snowflake indirect payload only| IN6
    IN6 -.->|uses the same supplied callback vocabulary| OUT4

    C1{{"C1 · public closure"}}:::contract -.governs.-> IN1
    C2{{"C2 · borrowed argv facts"}}:::contract -.governs.-> IN2
    C3{{"C3 · evaluator-owned flow construction"}}:::contract -.governs.-> IN3
    C4{{"C4 · bounded source resolution"}}:::contract -.governs.-> OUT1
    C5{{"C5 · evaluator-neutral semantic port"}}:::contract -.governs.-> IN4
    C6{{"C6 · valid registered findings"}}:::contract -.governs.-> OUT2
    C6 -.governs.-> OUT3
    C7{{"C7 · path-aware deny-wins fold"}}:::contract -.governs.-> OUT4
    C8{{"C8 · deadline is fail-closed"}}:::contract -.governs.-> OUT5
    C9{{"C9 · outcome mapping parity"}}:::contract -.governs.-> IN5
    C10{{"C10 · generic-path isolation"}}:::contract -.governs.-> IN6
    C11{{"C11 · first-hit set once"}}:::contract -.governs.-> AG5
```

### Boundary placement decisions

- `AnalyzeArgs` is the only shared CLI-argv analyzer port. The resolved-payload
  operation is Snowflake-specific and inherent on `SnowflakeAnalyzer`.
- The allowlist callback crosses Rule Packs → Detection Engine → Allowlist
  without transferring ownership of `LayeredAllowlist`, project-path selection,
  or the pass-wide accumulator into the analyzer.
- `Pack::check_with_allowlist` is shown because the rebased
  `evaluate_indirect_payload_patterns` contains that Phase 2 dependency for the
  generic non-Snowflake branch. It is not a second semantic scan for Snowflake:
  Snowflake semantic regexes are deliberately unsatisfiable and the bounded
  scanner already emits stable rule names.
- `OUT3` is a semantic interface name, not permission to add a new public API.
  Implement it with the exact merged Phase 2 by-name helper/outcome vocabulary
  if one exists; otherwise keep the registered-rule lookup module-private.
- No hook JSON field-shape or `handle_evaluation_request` decision-contract
  change is permitted. The existing matched preview must be threaded into one
  distinct labeled segment of `permissionDecisionReason` so the hook can prove
  the already-modeled selected preview was not dropped.

## Planned Interface & Contract Grammar

The grammar uses the same plan-level EBNF style as the cited domain specs. Names
such as `AllowlistedOnly` describe the binding implemented semantic variants and
must remain aligned with the exact post-Phase-2 inventory above rather than fork
that vocabulary. `IN4` is backed by that exact compiled signature; the grammar
is a semantic projection of it, not a guessed Phase 2 signature.

```ebnf
(* vocabulary and values *)
Command                 = ? UTF-8 raw shell command ? ;
Arg                     = ? one post-executable argv String ? ;
BorrowedArg             = ? str slice borrowed from Arg ? ;
PostExecutableArgv      = { Arg } ;
PackId                  = "database.snowflake" ;
PatternName             = ? stable Snowflake destructive-pattern name ? ;
ProjectPath             = ? evaluator-selected path ? ;
Deadline                = ? optional pass-wide evaluation deadline ? ;
ByteSpan                = start:Unsigned , end:Unsigned ;
SnowflakeTemplating     = "Enabled" | "Disabled" ;

SnowSqlCliAnalysis      = query_values:{ BorrowedArg } ,
                          file_values:{ BorrowedArg } ,
                          reads_stdin_as_code:Boolean ,
                          local_only:Boolean ,
                          templating:SnowflakeTemplating ,
                          retain_comments:Boolean ,
                          unverified_reason:( StaticReason | "none" ) ;

IndirectInputSource     = InlineQuery | FileOperand | Stdin | Template |
                          UnverifiedSource ;
IndirectInputFlow       = pack_id:PackId , source:IndirectInputSource ,
                          snowflake_templating:SnowflakeTemplating ,
                          snowflake_retain_comments:Boolean ,
                          snowflake_local_only:Boolean , provenance:Provenance ;
ResolvedPayload         = payload:Utf8Sql , origin:( Path | "none" ) ,
                          ancestry:{ CanonicalPath } , depth:Unsigned ;
ResolvedSnowflakeInput  = payload:Utf8Sql , templating:SnowflakeTemplating ,
                          retain_comments:Boolean , pack:SnowflakePackRef ;

ScannerFinding          = pattern_name:PatternName , statement_span:ByteSpan ;
ScannerReport           = primary:ScannerFinding ,
                          findings:{ ScannerFinding } ;
SnowflakeSqlReportScan  = "Safe" | ( "Match" , ScannerReport ) |
                          ( "Unverified" , Reason ) ;
RegisteredRule          = pattern_name:PatternName , severity:Severity ,
                          reason:Reason , [ explanation ] , { suggestion } ;
AllowlistHit            = ? callback-scoped borrowed allowlist-domain view ? ;
AllowlistEvidence       = owned_layer:AllowlistLayer , owned_reason:String ;
AllowlistLookup         = "fn" , "(" , PatternName , ")" , "->" ,
                          ( AllowlistHit | "none" ) ;
AllowlistedFinding      = finding:ScannerFinding , rule:RegisteredRule ,
                          allowlist_evidence:AllowlistEvidence ;
UnallowlistedFinding    = finding:ScannerFinding , rule:RegisteredRule ;
FindingDisposition      = ( "Allowlisted" , AllowlistedFinding ) |
                          ( "Unallowlisted" , UnallowlistedFinding ) ;
SummaryFact             = owned_span:ByteSpan , PatternName , AllowlistStatus ,
                          owned_flattened_preview:String ;
SelectedFinding         = UnallowlistedFinding , selected_by:( "Primary" |
                          "LastHighestRemainingSeverity" ) ,
                          owned_selected_preview:String ;

SnowflakeAnalysisOutcome = "Safe"
                          | ( "Deny" , SelectedFinding , { SummaryFact } ,
                              first_allowlisted:( AllowlistedFinding | "none" ) )
                          | ( "AllowlistedOnly" , first_allowlisted:AllowlistedFinding ,
                              { SummaryFact } )
                          | ( "Unverified" , owned_reason:String ,
                              first_allowlisted:( AllowlistedFinding | "none" ) )
                          | ( "Indeterminate" ,
                              first_allowlisted:( AllowlistedFinding | "none" ) ) ;

FirstAllowlistHit       = "none" | ( PatternMatch , AllowlistLayer , owned_reason:String ) ;
MappingControl          = "ContinueTraversal" | ( "Return" , EvaluationResult ) ;
PackCheckOutcome        = ( "Deny" , PackDestructiveHit )
                          | ( "Allowlisted" , PackDestructiveHit , AllowlistHit )
                          | "NoMatch"
                          | "Indeterminate" ;

(* interface signatures *)
AnalyzeArgsPort = ? exact reviewed declaration imported from the merged Redis extraction ? ;

IN1_EvaluateSnowflakeCommand =
    "evaluate_command_with_pack_order_deadline_at_path_in_dialect" , "(" ,
    Command , EnabledKeywords , OrderedPacks , KeywordIndex , CompiledOverrides ,
    LayeredAllowlist , HeredocSettings , AllowOnceAudit , ProjectPath , Deadline ,
    ShellDialect , ")" , "->" , EvaluationResult ;

IN2_AnalyzeArgs =
    "AnalyzeArgs::analyze_args" , "(" , ? exact merged receiver ? , "," ,
    "&'args PostExecutableArgv" , ")" , "->" , "SnowSqlCliAnalysis<'args>" ;

IN3_BuildIndirectFlows =
    "collect_indirect_input_flows" , "(" , Command , SegmentRanges ,
    ShellDialect , ")" , "->" , { IndirectInputFlow } ;

OUT1_ResolveIndirectSources =
    "resolve_indirect_inputs" , "(" , IndirectInputSource , ProjectPath , ")" ,
    "->" , ( { ResolvedPayload } | "Unverified" , Reason ) ;

IN4_AnalyzeResolvedPayload =
    "SnowflakeAnalyzer::analyze_resolved_payload" , "(" ,
    ResolvedSnowflakeInput , AllowlistLookup , Deadline , ")" ,
    "->" , SnowflakeAnalysisOutcome ;

OUT2_ScanSqlReport =
    "scan_sql_report_with_options" , "(" , Utf8Sql , SnowflakeTemplating ,
    RetainComments , ")" , "->" , SnowflakeSqlReportScan ;

OUT3_ResolvePatternMetadata =
    "resolve_registered_snowflake_rule" , "(" , SnowflakePackRef ,
    PatternName , ")" , "->" , ( RegisteredRule | "none" ) ;

OUT4_MatchAllowlistAtPath =
    "LayeredAllowlist::match_rule_at_path" , "(" , PackId , PatternName ,
    ProjectPath , ")" , "->" , ( AllowlistHit | "none" ) ;

OUT5_CheckDeadline =
    "deadline_exceeded" , "(" , Deadline , ")" , "->" ,
    ( "Ready" | "Exhausted" ) ;

PrivateBudgetProbe = "FnMut" , "(" , ")" , "->" ,
                     ( "Ready" | "Exhausted" ) ;

IN5_MapAnalyzerOutcome =
    "map_snowflake_analyzer_outcome" , "(" , SnowflakeAnalysisOutcome ,
    ResolvedPayload , "&mut FirstAllowlistHit" , ")" ,
    "->" , MappingControl ;

IN6_CheckWithAllowlist =
    ? exact merged Phase 2 Pack::check_with_allowlist declaration and outcome ? ;

(* contracts *)
C1 = governs IN1_EvaluateSnowflakeCommand
     requires  OrderedPacks contains PackId and inputs come through the production evaluator
     ensures   observable decision, attribution, preview, summary, allowlist override,
               remediation, and budget state are returned only as EvaluationResult ;

C2 = governs IN2_AnalyzeArgs
     requires  argv begins after the recovered snow executable
     requires  every returned string slice borrows from PostExecutableArgv
     invariant Analysis<'args> cannot outlive the borrowed argv
     ensures   repeated query/file values retain argv order
     ensures   unknown arity and missing values become unverified argv facts
     invariant analyzer performs no raw-shell parsing, argument cloning,
               filesystem lookup, or evaluator-type construction ;

C3 = governs IN3_BuildIndirectFlows
     requires  shell topology, provenance, and executable identity remain evaluator-owned
     requires  raw Command length is checked against MAX_SNOWFLAKE_CLI_BYTES before argv recovery
     ensures   an over-budget raw Command emits UnverifiedSource(OVERSIZED_CLI_REASON)
               before AnalyzeArgs and cannot be reinterpreted as decoded-argv ambiguity
     ensures   every SnowSqlCliAnalysis source fact becomes the equivalent bounded flow
     ensures   templating, retained-comments, and local-only facts travel with every flow ;

C4 = governs OUT1_ResolveIndirectSources
     requires  path selection, symlink/file-kind/UTF-8/size checks, nesting, and cycles
               remain evaluator-owned
     ensures   each success is a bounded UTF-8 payload with origin and ancestry
     ensures   every dynamic, missing, invalid, oversized, cyclic, or remote-disallowed
               source becomes Unverified rather than Safe ;

C5 = governs IN4_AnalyzeResolvedPayload
     requires  payload is already resolved and rendering facts were proven by IN2/IN3
     requires  pack is the owning database.snowflake metadata
     ensures   entry Exhausted returns Indeterminate with zero OUT2 scanner invocations
     ensures   scanner invocation count is at most one overall and exactly one only after entry Ready
     ensures   result contains pack-domain facts only
     invariant analyzer performs no filesystem/environment access and constructs no
               evaluator-owned PatternMatch or EvaluationResult ;

C6 = governs OUT2_ScanSqlReport and OUT3_ResolvePatternMetadata
     requires  a Match report has at least one finding, contains its primary,
               and is nondecreasing by (span.start, span.end), preserving input order for ties
     ensures   malformed report structure maps to outcome Unverified without panic
     ensures   scanner Safe maps to outcome Safe only after the post-scan deadline checkpoint
     ensures   scanner Unverified, invalid UTF-8 byte boundaries/ranges, or an
               unregistered stable rule maps to outcome Unverified
     ensures   verified findings retain source order and registered rule metadata
     ensures   selected denial is the unallowlisted primary when present, otherwise
               the last source-ordered finding among the highest-severity remaining findings
     ensures   summary facts retain byte spans, previews, stable rule names, and
               allowlisted status in source order ;

C7 = governs OUT4_MatchAllowlistAtPath
     requires  callback is supplied by Detection Engine for PackId and ProjectPath
     ensures   exactly one consultation for each span-valid registered finding
               reached before deadline, in source order
     ensures   each borrowed AllowlistHit is snapshotted to owned layer/reason before return
     ensures   first allowlisted finding is retained in every later terminal outcome
               but cannot hide a later denial
     invariant no AllowEntry/LayeredAllowlist borrow escapes and analyzer owns no
               LayeredAllowlist, ProjectPath, or pass-wide state ;

C8 = governs OUT5_CheckDeadline
     ensures   checkpoint occurs at entry before scanning, after scanning before mapping
               every scanner variant, and before every finding
     ensures   Exhausted at any checkpoint maps to Indeterminate, carrying the first owned
               allowlist evidence observed so far, and never maps to Safe, Unverified,
               Deny, or AllowlistedOnly
     ensures   private folds accept PrivateBudgetProbe for deterministic call-order tests ;

C9 = governs IN5_MapAnalyzerOutcome
     ensures   any carried first_allowlisted finding updates AG5 iff AG5 is empty
     ensures   Safe continues embedded-shell and nested-source traversal
     ensures   Unverified uses the existing stdin-unverified fail-closed mapping
     ensures   Indeterminate uses indeterminate_due_to_budget
     ensures   Deny uses evaluator constructors and the analyzer-rendered selected-span preview
     ensures   AllowlistedOnly updates AG5 iff empty and continues traversal
     ensures   public explanation, suggestion, severity, rule, pack, and preview
               remain behaviorally identical ;

C10 = governs IN6_CheckWithAllowlist
      requires  only the rebased generic non-Snowflake indirect branch calls this port
      requires  source_map_decoded is false, branch_gate is none, and
                INDIRECT_INPUT_RULE is excluded by PatternFilter
      ensures   Phase 2 Deny, Allowlisted, NoMatch, and Indeterminate mapping is preserved
      invariant Snowflake semantic findings never re-enter unsatisfiable regex matching ;

C11 = governs AG5_FirstAllowlistHit
      invariant first_allowlist_hit changes only from none to the first observed hit
      invariant a later unallowlisted finding wins over any recorded allowlist hit
      ensures   all-allowlisted traversal reaches the existing outer allowed-by-allowlist result ;

(* aggregate composition *)
AG1_IndirectInputFlowQueue = { IndirectInputFlow } ;
AG2_SnowflakeProjection    = decision , [ pattern_info ] , allowlist_override ,
                             effective_mode , skipped_due_to_budget ;
AG2_EvaluationResult       = AG2_SnowflakeProjection , quick_rejected , branch_context ,
                             session_occurrence , graduated_response , bypass_method ;
AG3_SnowSqlCliAnalysis     = SnowSqlCliAnalysis ;
AG4_SnowflakeAnalysisOutcome = SnowflakeAnalysisOutcome ;
AG5_FirstAllowlistHit      = FirstAllowlistHit ;
```

`map_snowflake_analyzer_outcome` and
`resolve_registered_snowflake_rule` above name logical seams so the contract is
reviewable. They may remain as small private match/helper bodies rather than
literal functions. `SnowflakeAnalyzer::analyze_resolved_payload` is the planned
inherent operation name; if review changes that name, update `IN4` and every
diagram together without changing the contract.

`AG2_SnowflakeProjection` is only the subset this extraction changes and
asserts directly; it is not a replacement model for `EvaluationResult`.
Closure assertions must also prove that `quick_rejected`, `branch_context`,
`session_occurrence`, `graduated_response`, and `bypass_method` retain their
pre-extraction values/defaults for each fixture.

## Planned Data-Flow Diagrams

### Data flow A — raw command to bounded Snowflake payloads

```mermaid
flowchart LR
    classDef data fill:#fff2cc,stroke:#d6b656,color:#000;
    classDef transform fill:#dae8fc,stroke:#6c8ebf,color:#000;
    classDef failure fill:#f8cecc,stroke:#b85450,color:#000;

    D1["Raw command"]:::data --> B0["C3 raw-byte budget check\nMAX_SNOWFLAKE_CLI_BYTES"]:::transform
    B0 -->|over budget| F0["UnverifiedSource\nOVERSIZED_CLI_REASON"]:::failure
    B0 -->|within budget| T1["Evaluator shell parse + executable recovery"]:::transform
    T1 --> D2["Post-executable argv\nborrowed String slice"]:::data
    D2 --> T2["IN2 AnalyzeArgs"]:::transform
    T2 --> D3["AG3 SnowSqlCliAnalysis\nqueries, files, stdin, render facts, ambiguity"]:::data
    D3 --> T3["IN3 BuildIndirectFlows\nattach pack id + provenance"]:::transform
    T3 --> D4["AG1 IndirectInputFlow queue"]:::data
    D4 --> T4["OUT1 bounded source resolution\npath, kind, UTF-8, size, depth, cycle"]:::transform
    T4 --> D5["Resolved UTF-8 payload + origin + ancestry\nrender facts preserved"]:::data
    D5 --> T5["IN4 AnalyzeResolvedPayload"]:::transform
    D3 -->|unverified_reason| F1["Existing stdin-unverified mapping"]:::failure
    T4 -->|resolution failure| F1
```

The analyzer never sees the raw command, shell topology, unresolved path, or
filesystem handle. Each resolved root and nested `!source` / `!load` payload
re-enters `IN4` independently under the evaluator's existing queue bounds.

### Data flow B — scanner report to evaluator-neutral analyzer outcome

```mermaid
flowchart TB
    classDef data fill:#fff2cc,stroke:#d6b656,color:#000;
    classDef transform fill:#dae8fc,stroke:#6c8ebf,color:#000;
    classDef outcome fill:#d5e8d4,stroke:#82b366,color:#000;
    classDef failure fill:#f8cecc,stroke:#b85450,color:#000;

    P["ResolvedSnowflakeInput"]:::data --> E["OUT5 entry deadline checkpoint"]:::transform
    E -->|Exhausted| OI0["Outcome Indeterminate\nzero scans"]:::failure
    E -->|Ready| S["OUT2 bounded report scanner\nexactly once after entry Ready"]:::transform
    S --> PS["OUT5 post-scan deadline checkpoint\nbefore mapping any variant"]:::transform
    PS -->|Exhausted| OI["Outcome Indeterminate"]:::failure
    PS -->|Ready + Safe| OS["Outcome Safe"]:::outcome
    PS -->|Ready + Unverified| OU["Outcome Unverified(reason)"]:::failure
    PS -->|Ready + Match(report)| R["Validate nonempty, primary present,\nsource order + stable equal-position order"]:::transform
    R -->|malformed| OU
    R -->|valid| F["Findings in source order"]:::data
    F --> D["OUT5 deadline checkpoint per finding"]:::transform
    D -->|Exhausted| OIF["Outcome Indeterminate\n+ owned first allowlisted evidence"]:::failure
    D -->|Ready| V["Validate UTF-8 span + OUT3 registered rule"]:::transform
    V -->|invalid / missing rule| OUV["Outcome Unverified(reason)\n+ first allowlisted so far"]:::failure
    V --> L["OUT4 path-aware allowlist callback\nexactly once per finding"]:::transform
    L --> A["FindingDisposition list + owned first allowlisted evidence"]:::data
    A --> M["Primary if unallowlisted; else last source-ordered\nhighest-severity remaining + rendered summary facts"]:::transform
    M -->|unallowlisted remains| OD["Outcome Deny(selected, summary, first hit)"]:::outcome
    M -->|all findings allowlisted| OA["Outcome AllowlistedOnly(first hit, summary)"]:::outcome
```

### Data flow C — analyzer outcome to public evaluation state

```mermaid
flowchart LR
    classDef data fill:#fff2cc,stroke:#d6b656,color:#000;
    classDef transform fill:#dae8fc,stroke:#6c8ebf,color:#000;
    classDef terminal fill:#d5e8d4,stroke:#82b366,color:#000;
    classDef failure fill:#f8cecc,stroke:#b85450,color:#000;

    O["AG4 SnowflakeAnalysisOutcome"]:::data --> H["If carried, set AG5 first_allowlist_hit iff empty"]:::transform
    H --> M["IN5 evaluator-owned variant mapping"]:::transform
    M -->|Safe| C["Continue embedded shell + nested-source traversal"]:::terminal
    M -->|AllowlistedOnly| C
    C -->|no later denial + hit exists| AA["Existing allowed-by-allowlist EvaluationResult"]:::terminal
    C -->|later unallowlisted match| DD["Deny EvaluationResult"]:::failure
    M -->|Deny| D["denied_by_pack_pattern\nselected span preview + full summary"]:::failure
    M -->|Unverified| U["unverified_indirect_input_result\nstdin-unverified may itself be allowlisted"]:::failure
    M -->|Indeterminate| I["indeterminate_due_to_budget"]:::failure
```

## Planned Sequence Diagrams

### Sequence A — argv classification and source resolution

```mermaid
sequenceDiagram
    autonumber
    actor Caller as Hook / production evaluator caller
    participant Eval as IN1 Detection Engine evaluator
    participant Args as IN2 SnowflakeAnalyzer AnalyzeArgs
    participant Flows as IN3/AG1 indirect-flow builder
    participant Resolve as OUT1 bounded source resolver
    participant Payload as IN4 Snowflake resolved-payload analyzer

    Caller->>Eval: command + enabled packs + allowlists + path + deadline + dialect
    Eval->>Eval: check raw command bytes against MAX_SNOWFLAKE_CLI_BYTES
    Note over Eval,Args: Over budget emits OVERSIZED_CLI_REASON before argv recovery; AnalyzeArgs is not called
    Eval->>Eval: parse shell, recover snow executable, produce post-executable argv
    Eval->>Args: analyze_args(borrowed argv)
    Args-->>Eval: AG3 borrowed SnowSqlCliAnalysis facts
    Eval->>Flows: facts + shell topology + provenance
    Flows-->>Eval: AG1 query/file/stdin/unverified flows
    loop each bounded flow and nested source
        Eval->>Resolve: source + project path + ancestry/bounds
        alt source cannot be verified
            Resolve-->>Eval: Unverified(reason)
            Eval->>Eval: existing stdin-unverified mapping
        else source resolves
            Resolve-->>Eval: UTF-8 payload + origin + preserved render facts
            Eval->>Payload: analyze_resolved_payload(input, lookup, deadline)
            Payload-->>Eval: AG4 SnowflakeAnalysisOutcome
        end
    end
```

### Sequence B — one resolved payload report fold

```mermaid
sequenceDiagram
    autonumber
    participant Eval as Detection Engine
    participant Analyzer as IN4 SnowflakeAnalyzer
    participant Scanner as OUT2 Snowflake scanner
    participant Pack as OUT3 Snowflake metadata
    participant Budget as OUT5 Deadline
    participant Lookup as OUT4 supplied allowlist callback
    participant Allow as LayeredAllowlist

    Eval->>Analyzer: resolved payload + render facts + pack + callback + deadline
    Analyzer->>Budget: entry checkpoint
    alt entry exhausted
        Budget-->>Analyzer: Exhausted
        Analyzer-->>Eval: Indeterminate(no allowlist evidence), zero scans
    else entry ready
        Budget-->>Analyzer: Ready
        Analyzer->>Scanner: scan_sql_report_with_options(payload, templating, retain_comments)
        Scanner-->>Analyzer: Safe / Unverified / Match report
        Analyzer->>Budget: post-scan checkpoint before mapping the returned variant
        alt post-scan exhausted
            Budget-->>Analyzer: Exhausted
            Analyzer-->>Eval: Indeterminate(no allowlist evidence)
        else post-scan ready
            Budget-->>Analyzer: Ready
            alt scanner Safe
                Analyzer-->>Eval: Safe
            else scanner Unverified
                Analyzer-->>Eval: Unverified(owned reason)
            else scanner Match
                Analyzer->>Analyzer: validate nonempty report, primary membership, and source order
                alt malformed report
                    Analyzer-->>Eval: Unverified(owned reason)
                else structurally valid report
                    loop every finding in source order
                        Analyzer->>Budget: per-finding checkpoint
                        alt finding checkpoint exhausted
                            Budget-->>Analyzer: Exhausted
                            Analyzer-->>Eval: Indeterminate(owned first allowlist evidence so far)
                        else finding checkpoint ready
                            Budget-->>Analyzer: Ready
                            Analyzer->>Analyzer: validate UTF-8 statement span
                            Analyzer->>Pack: resolve stable pattern name
                            alt invalid span or unregistered rule
                                Analyzer-->>Eval: Unverified(reason, owned first evidence so far)
                            else valid registered finding
                                Pack-->>Analyzer: severity + static metadata; never regex
                                Analyzer->>Lookup: pattern_name
                                Lookup->>Allow: match_rule_at_path(pack_id, name, project_path)
                                Allow-->>Lookup: borrowed AllowlistHit or none
                                Lookup-->>Analyzer: borrowed hit consumed immediately
                                Analyzer->>Analyzer: snapshot layer/reason; append rendered summary fact
                            end
                        end
                    end
                    Analyzer->>Analyzer: retain unallowlisted primary; else select last source-ordered maximum-severity finding
                    alt an unallowlisted finding remains
                        Analyzer-->>Eval: Deny(selected preview, summary, owned first evidence)
                    else every finding is allowlisted
                        Analyzer-->>Eval: AllowlistedOnly(owned first evidence, summary)
                    end
                end
            end
        end
    end
```

### Sequence C — analyzer outcome mapping and deny-wins continuation

```mermaid
sequenceDiagram
    autonumber
    participant Analyzer as IN4 SnowflakeAnalyzer
    participant Map as IN5 evaluator outcome mapper
    participant First as AG5 first_allowlist_hit
    participant Traverse as Existing nested traversal
    participant Result as AG2 EvaluationResult

    Analyzer-->>Map: SnowflakeAnalysisOutcome
    opt outcome carries a first allowlisted finding
        Map->>First: set only when empty
    end
    alt Safe
        Map->>Traverse: continue embedded shell and nested sources
    else AllowlistedOnly
        Map->>Traverse: continue; allowlisted hit does not terminate the pass
        alt later unallowlisted finding exists
            Traverse-->>Result: Deny
        else pass completes with first hit
            Traverse-->>Result: existing allowed-by-allowlist result
        end
    else Deny
        Map->>Map: construct evaluator PatternMatch with analyzer-rendered selected preview
        Map-->>Result: Deny with exact metadata, summary, and remediation
    else Unverified
        Map->>Map: call unverified_indirect_input_result
        Map-->>Result: stdin-unverified Deny, or continue if that sentinel is allowlisted
    else Indeterminate
        Map-->>Result: indeterminate_due_to_budget
    end
```

<!-- System-map consistency check: every IN/OUT/AG/C node in the boundary map
has one matching grammar production or contract above. The three data-flow and
three sequence diagrams cover argv classification, bounded source resolution,
resolved-report interpretation, allowlist/deadline folding, outcome mapping,
and deny-wins continuation. -->

## Non-Goals

- No rule, severity, explanation, suggestion, scanner bound, or allowlist
  semantic change. The intentional corrections are C8's fail-closed post-scan
  deadline precedence and carrying the existing selected preview into a labeled
  segment of the existing hook message; neither changes the hook JSON field
  shape.
- No change to Snowflake shell-dialect recovery, pack forcing, exact-client
  attribution, or indirect source discovery.
- No filesystem or environment lookup from the analyzer module.
- No movement of `PatternMatch`, `EvaluationResult`, `MatchSpan`, or
  `AllowlistOverride` into `src/packs`.
- No compatibility wrapper for `analyze_snow_sql_args` in `snowflake.rs` or for
  the current evaluator branch.
- No redesign of the SQL lexer/classifier or merger with generic SQL regex
  packs.
- No implementation of database CLI, sed, or PowerShell/cmd extraction in this
  PR.
- No broad cleanup of adjacent evaluator code merely because line numbers move.

## TDD and Verification Strategy

Use three test layers:

1. **Pure analyzer tests** beside `snowflake_analyzer.rs` lock argv grammar and
   semantic report folding without filesystem I/O.
2. **Evaluator integration tests** use existing production evaluator entrypoints
   and lock pack attribution, allowlist behavior, payload sources, recursion,
   previews, summaries, and fail-closed results.
3. **Real hook E2E** preserves both the configurable outer-limit versus bounded
   inner Snowflake analysis behavior and a destructive multi-finding serialized
   denial in `tests/codex_hook_protocol.rs`.

Run the existing tests before modifying production code and record the baseline:

```bash
cargo test snowflake
cargo test --test codex_hook_protocol raised_outer_limit_cannot_bypass_snowflake_inner_analysis_budget
cargo test --test regression_corpus
cargo bench --bench hook_latency
cargo build --release
python3 scripts/perf_baseline.py --bin target/release/dcg --output <pre-extraction-artifact> --warmup 30 --runs 300 --skip-trace
wc -l src/evaluator.rs
```

Every behavior below follows Red → Green → Refactor. Characterization tests may
start green against the old code; the closure fixture must be demonstrated red
twice after the new seams exist: once with only `AnalyzeArgs` dispatch
disconnected, and once with only resolved-payload dispatch disconnected. Restore
each dispatch before the next proof. Do not commit either intentional break.

## Workflow Closure

The research closure map classifies this behavior as synchronous but crossing
the Detection Engine → Rule Packs boundary. Closure coverage is therefore
**blocking**: direct calls to the analyzer or scanner do not prove the production
seam is connected.

### Production operation chain

```text
hook command + enabled Snowflake pack + allowlists + deadline
  -> evaluate_command_with_pack_order_deadline_at_path_in_dialect
  -> evaluate_packs_with_allowlists_at_depth
  -> collect_indirect_input_flows
  -> SnowflakeAnalyzer::analyze_args
  -> evaluate_indirect_inputs_for_pack / bounded source resolution
  -> SnowflakeAnalyzer resolved-payload analysis
  -> evaluator result mapping
  -> EvaluationResult.decision + pattern_info + allowlist_override
```

### Blocking closure test: multi-finding Snowflake query

- **Seed:** enable `database.snowflake`; seed no evaluator internals. For the
  allowlist variants, seed only real `LayeredAllowlist` entries by stable rule
  id.
- **Trigger:** call the production pack-order evaluator with
  `snow sql -q 'DROP TABLE prod.users; DELETE FROM prod.audit'`.
- **Observe:** inspect only the returned `EvaluationResult`:
  - with no allowlist, decision is Deny, pack is `database.snowflake`, primary
    rule is `drop-table`, preview names the drop statement, and the explanation
    lists both guarded findings in source order;
  - with only `database.snowflake:drop-table` allowlisted, decision remains Deny
    and the selected rule is `delete-all`, while the explanation marks the drop
    as allowlisted;
  - with every matched rule allowlisted, the public result is allowed through
    the current first-hit/allowlist-override semantics.
- **Untouched result fields:** for each variant, also assert the characterized
  values/defaults of `quick_rejected`, `branch_context`, `session_occurrence`,
  `graduated_response`, and `bypass_method`; AG2's five-field grammar is only a
  Snowflake projection.
- **Negative/control:** `snow sql -q 'SELECT 1; SHOW TABLES'` remains a clean
  allow.
- **Two red-at-seam proofs:** the Snowflake pack's semantic regex metadata is
  intentionally unsatisfiable (`(?!)`). First disconnect only the production
  `AnalyzeArgs` call so no query flow is constructed; the destructive fixture
  must become an allow and the test must fail. Restore it, then disconnect only
  resolved-payload dispatch; the fixture must again become an allow and fail.
  Restore both before commit. A repository-wide structural gate additionally
  rejects direct production calls to the obsolete free argv parser, so neither
  seam can be bypassed accidentally.
- **Forbidden shortcuts:** the closure test must not call
  `SnowflakeAnalyzer`, `scan_sql_report_with_options`, the indirect source
  resolver, allowlist matcher, `PatternMatch` constructor, or
  `EvaluationResult` constructor directly.
- **Drivers:** none; the chain is synchronous. A public entry-exhausted deadline
  test observes `EvaluationDecision::Indeterminate`; the private scripted budget
  probe separately proves post-scan and mid-fold ordering without wall-clock
  flakiness.

Retain the existing file/nested-source cases as additional closure coverage:
destructive `-f` input, safe file, missing file fail-closed, transitive local
`!source`, remote source denial, and `--local-only` remote-source suppression
(`src/evaluator.rs:15919-15976`).

---

## Behavior 0 — Lock the pre-extraction contract

### Test specification

**Given** the current Snowflake evaluator integration suite, **when** inline,
stdin, file, nested-source, templated, obfuscated-executable, multi-finding,
allowlisted-primary, safe, missing, and oversized commands are evaluated,
**then** record their exact decision, pack/rule identity, preview, summary,
allowlist layer, and budget behavior before moving code.

Extend characterization only where the current suite lacks an explicit assertion:

- all findings allowlisted returns the same allowed-by-allowlist result and first
  hit as today;
- a report whose primary is allowlisted chooses the highest-severity remaining
  finding and chooses the **last source-ordered** finding when maximum
  severities tie; assert the selected rule, span, explanation header, and
  remediation;
- empty findings, missing primary, out-of-order spans, scanner-invalid spans,
  and unregistered-rule defensive paths fail closed (cover these through the
  report-fold helper in module tests because the production scanner cannot emit
  malformed reports);
- an entry-exhausted deadline performs zero scans; elapsed-during-scan
  exhaustion wins over `Safe`; and a scripted finding-1-ready/finding-2-
  exhausted fold is Indeterminate while retaining finding 1's owned first
  allowlist evidence.

### Red / Green / Refactor

- **Red/characterization:** add the missing assertions against the old production
  path; resolve any discrepancy in favor of observed current behavior.
- **Green:** no production changes in this behavior.
- **Refactor:** consolidate fixture builders only when an existing helper already
  fits; do not add a competing test harness.

### Success criteria

- Existing and added Snowflake characterizations pass at the pinned/rebased
  baseline.
- The closure fixture is demonstrably dependent on semantic analysis rather than
  raw regex matching.
- Baseline evaluator line count and hook-latency results are recorded.

---

## Behavior 1 — Put Snowflake argv analysis behind the shared port

### Test specification

**Given** post-executable argv for `snow`, **when** the shared
`AnalyzeArgs::analyze_args` operation is called on `SnowflakeAnalyzer`, **then**
it returns the same borrowed `SnowSqlCliAnalysis` facts as the current
`analyze_snow_sql_args` function for:

- `-q` / `--query` and repeated query operands;
- `-f` / `--filename`, repeated files, and stdin aliases;
- bare `snow sql`, `-i`, pipelines, and REPL stdin behavior;
- `--enable-templating`, `--retain-comments`, and `--local-only`;
- global options before `sql`, SQL options, `--`, help/version, and aliases;
- missing values, unknown/future option arity, and unexpected positionals that
  must fail closed.

The 64 KiB case is deliberately absent from direct `AnalyzeArgs` tests. Add or
retain an evaluator-owned characterization proving that a raw command longer
than `MAX_SNOWFLAKE_CLI_BYTES` emits
`UnverifiedSource(OVERSIZED_CLI_REASON)` before argv recovery, plus the existing
real-hook outer-limit/inner-limit test. The call-order proof must show that no
Snowflake `command_tokens`, dialect argv recovery, or `AnalyzeArgs` invocation
occurs for the over-budget command; an output-only denial assertion is not
sufficient. A decoded-argv cap would be a separate detection change and is out
of scope.

The `270f276` audit found code rework is still required after fresh re-review:
`collect_indirect_input_flows` currently reaches `command_argument_payloads`
and calls `SnowflakeAnalyzer::analyze_args` before the later guard in
`collect_dialect_snowflake_flows`. Hoist or propagate the evaluator-owned C3
guard so it dominates **every** Snowflake argv-recovery path while preserving
independent flow collection for other enabled database packs. Do not move the
raw-byte bound into `AnalyzeArgs`.

### Files

- Add `src/packs/database/snowflake_analyzer.rs`.
- Modify `src/packs/database/mod.rs` to declare the module.
- Modify `src/packs/database/snowflake.rs` to move the CLI fact type/parser and
  retain scanner/pack primitives.
- Modify every production caller of `analyze_snow_sql_args`, including evaluator
  call sites and `powershell_dynamic_snow_sql_target` inside `snowflake.rs`, to
  import `AnalyzeArgs` and call the zero-sized analyzer. Update the module docs
  that currently name the free function.

The sibling call from `snowflake.rs` to `SnowflakeAnalyzer` is intentionally
accepted: both modules are inside the same Rule Packs/Snowflake boundary, the
analyzer's reverse call is limited to scanner/metadata primitives, and neither
path recursively calls the other. This keeps a single argv grammar and avoids a
compatibility wrapper. The compile test and repository-wide call-site audit
must prove the dependency remains bounded to this same-domain use.

### Red / Green / Refactor

- **Red:** add compile-time/unit assertions that `SnowflakeAnalyzer` implements
  the merged `AnalyzeArgs` trait and move/reproduce the existing CLI grammar
  tests against the trait. They fail before the module/implementation exists.
- **Green:** move the argv fact record and parser without semantic changes;
  implement the exact trait; rewire every evaluator caller. Preserve borrowing
  and avoid re-tokenizing or cloning argument strings.
- **Refactor:** remove the old free-function API and any transitional adapter;
  keep public/crate visibility no broader than current production callers need.

### Success criteria

```bash
rg -n 'analyze_snow_sql_args' src tests benches
rg -n 'SnowSqlCliAnalysis' src tests benches
```

Expected after the move: zero `analyze_snow_sql_args` matches anywhere—no
definition, wrapper, or caller. `SnowSqlCliAnalysis` production definitions and
direct unit tests live in `snowflake_analyzer.rs`; legitimate trait-based uses
may appear in that module and imports. Existing command recovery and integration
tests remain green.

---

## Behavior 2 — Extract resolved SQL report interpretation into the analyzer

### Test specification

**Given** a resolved SQL payload, proven `SnowflakeTemplating` and
`retain_comments` facts, the owning Snowflake pack metadata, an allowlist lookup
callback, and an optional deadline, **when** the pack-owned analyzer interprets
the bounded scanner report, **then** it returns evaluator-neutral outcome data
with these exact semantics:

- Safe produces no match.
- An exhausted entry checkpoint produces Indeterminate with zero scanner calls.
  After an entry-ready scan, a second checkpoint occurs before mapping `Safe`,
  `Unverified`, or `Match`; exhaustion there produces Indeterminate.
- Scanner Unverified, invalid UTF-8 byte span boundaries/ranges, or an
  unregistered stable rule name produces an unverified reason for fail-closed
  mapping.
- A Match report must be nonempty, contain its primary, and already be
  nondecreasing by `(span.start, span.end)`; equal-position entries retain their
  input discovery order. Empty, missing-primary, or out-of-order reports are
  Unverified, never panic, Safe, or accidental Deny.
- Every finding is checked in source order and receives one path-aware rule
  allowlist consultation.
- The first allowlisted finding is retained for the caller's pass-wide
  accumulator as owned layer/reason evidence, but any unallowlisted finding
  still wins with a denial. No callback `AllowlistHit<'_>` borrow escapes.
- If the scanner's primary remains unallowlisted, it remains selected.
- If the primary is allowlisted, the highest-severity remaining finding is
  selected using Critical > High > Medium > Low; among equal maximum severities,
  the **last source-ordered** remaining finding wins, matching current
  `max_by_key` behavior.
- The selected statement span and the source-ordered summary facts are retained;
  summary status identifies allowlisted findings exactly as today. Summary and
  first-allowlist previews are 80-character UTF-8-safe then newline-flattened;
  the selected denial preview uses the same truncation without flattening.
- If all findings are allowlisted, the outcome carries the first allowlisted hit
  and no denial.
- A deadline exhausted at entry, after scanning, or before any finding yields
  Indeterminate and carries the first owned allowlist evidence observed before
  exhaustion, if any.

### Files

- Modify `src/packs/database/snowflake_analyzer.rs` with the resolved-payload
  operation, module-private report-fold helpers, outcome facts, and inline unit
  tests.
- Modify `src/packs/mod.rs` to own the named 80-character UTF-8-safe preview
  primitive currently private to the evaluator; migrate existing evaluator
  callers/tests instead of duplicating it.
- Reuse the merged Phase 2 pack hit/allowlist outcome vocabulary where it fits.
  If Snowflake needs report-summary facts, keep that DTO private or
  `pub(crate)` in this module; do not add a second generic port to
  `src/packs/mod.rs`.
- Keep `src/packs/database/snowflake.rs` as the scanner/pack metadata provider.

### Red / Green / Refactor

- **Red:** after completing the blocking post-rebase signature inventory, write
  table-driven report-fold tests for safe, unverified, one match, multiple
  matches, primary allowlisted, all allowlisted, empty report, missing primary,
  out-of-order spans, stable equal-position order, invalid span, unregistered
  rule, last-equal-severity selection, and every deadline checkpoint. Inject a
  `FnMut` budget probe: the mid-fold test scripts Ready at entry, Ready after
  scan, Ready before finding 1, then Exhausted before finding 2; assert one scan,
  one allowlist callback, Indeterminate, and finding 1's owned evidence. Add
  preview tables covering ASCII, UTF-8 boundaries, 80/81-character limits,
  CR/LF/CRLF, selected-versus-summary output, and `matched_span: None` for the
  accumulator. The tests fail before the operation exists.
- **Green:** lift the current branch logic into the analyzer module, using the
  existing scanner and pack metadata. Return facts/outcomes only; do not construct
  evaluator types.
- **Refactor:** isolate report validation, severity selection, and deterministic
  summary generation into small private functions. Keep at most one scanner
  invocation (exactly one only after entry Ready) and one metadata
  lookup/allowlist consultation per reached finding. Control expressions remain
  pure questions; budget/lookup effects occur as explicit serial steps so call
  order and short-circuit behavior are reviewable.

### Success criteria

- Analyzer unit tests cover every old branch, including defensive states that
  the production scanner normally cannot emit.
- `snowflake_analyzer.rs` has no filesystem/environment access and no dependency
  on `crate::evaluator` types, callback borrows, or allowlist storage.
- The scanner's existing lexer/classifier tests remain unchanged and green.

---

## Behavior 3 — Replace the evaluator branch with generic outcome mapping

### Test specification

**Given** any current Snowflake indirect payload, **when**
`evaluate_indirect_payload_patterns` reaches `database.snowflake`, **then** it
delegates to the pack-owned analyzer and maps its outcome without changing the
public `EvaluationResult`:

- Safe continues nested shell/source traversal.
- Unverified uses the existing `unverified_indirect_input_result`, including
  `stdin-unverified` allowlisting.
- Indeterminate returns `indeterminate_due_to_budget`.
- A deny uses `denied_by_pack_pattern`, preserves rule metadata/suggestions,
  installs the analyzer-rendered preview for the selected payload span, and
  preserves the exact multi-finding explanation.
- Allowlisted facts update `first_allowlist_hit` only when it is empty; a later
  unallowlisted denial still wins; all-allowlisted results continue and are
  surfaced by the outer allowed-by-allowlist result.

### Files

- Modify `src/evaluator.rs` at the rebased equivalent of
  `evaluate_indirect_payload_patterns` and its imports.
- Modify the existing Snowflake evaluator tests in `src/evaluator.rs` only for
  added characterization/closure assertions; do not create a second integration
  harness.

### Red / Green / Refactor

- **Red:** keep Behavior 0 and closure tests green on the old path, then wire the
  call to the not-yet-complete analyzer outcome so the semantic fixture fails at
  the seam.
- **Green:** replace the Snowflake-specific report loop with one analyzer call and
  a small outcome-to-evaluator mapping. Preserve the generic non-Snowflake branch
  produced by Phase 2.
- **Refactor:** remove Snowflake-only imports, severity ranking, report iteration,
  metadata lookup, and summary construction from the evaluator. Do not leave the
  old branch commented out or behind a compatibility wrapper.

### Structural gate

After rewiring, inspect and require no production Snowflake report conversion in
the evaluator:

```bash
rg -n 'scan_sql_report_with_options|SnowflakeSqlReportScan|report\.findings|Snowflake semantic analysis found' src/evaluator.rs
rg -n 'analyze_snow_sql_args|SnowSqlCliAnalysis' src/evaluator.rs
```

Any residual test string must be reviewed manually; production matches fail the
gate. Record `wc -l src/evaluator.rs` before/after and confirm the file shrank by
the extracted logic rather than duplicating it.

### Success criteria

- The blocking multi-finding closure test passes through the public evaluator.
- Existing inline/stdin/file/nested/unverified/obfuscation tests pass unchanged.
- `evaluate_indirect_payload_patterns` contains orchestration and outcome mapping,
  not Snowflake semantic policy.

---

## Behavior 4 — Preserve hook E2E, platform behavior, and performance

### Test specification

**Given** the completed extraction, **when** the full hook and cross-platform
verification suites run, **then** Snowflake behavior remains identical and each
Snowflake process-level p99 satisfies the numeric gate below.

Add
`snowflake_multi_finding_semantic_denial_preserves_hook_contract` to
`tests/codex_hook_protocol.rs`. Through the real Claude-compatible subprocess
hook with only `database.snowflake` enabled, evaluate
`snow sql -q 'DROP TABLE prod.users; DELETE FROM prod.audit'` and assert:

- normal exit 0, nonempty stdout, and `permissionDecision == "deny"`;
- serialized `packId == "database.snowflake"`,
  `ruleId == "database.snowflake:drop-table"`, and
  `severity == "critical"`;
- `permissionDecisionReason` contains the selected `DROP TABLE prod.users`
  preview in a distinct `Matched statement: ...` segment, the exact two-finding
  source-order summary header, and the `drop-table` row before the `delete-all`
  row. The test must isolate the labeled segment; finding the same SQL in the raw
  `Command:` line or a summary row is not a selected-preview oracle;
- the remediation object is present, its explanation retains the selected rule
  explanation/summary, and `allowOnceCommand` has the existing
  `dcg allow-once ` prefix.

This is a hook serialization assertion, not a new hook field or wire-version
change. Thread `PatternInfo::matched_text_preview` through `HookOutputAdapter`
and the denial formatter, and emit the optional labeled segment inside the
existing `permissionDecisionReason`; pack/rule/severity/remediation continue to
use their existing JSON fields. Add formatter coverage proving the segment is
absent when no preview exists. Do not synthesize the segment from the raw
command or rerender it from summary text.

Add focused Snowflake cases to the existing `benches/hook_latency.rs` benchmark
rather than creating another Criterion harness:

- safe `snow sql -q 'SELECT 1; SHOW TABLES'`;
- destructive multi-statement semantic analysis;
- templated/unverified SQL that must fail closed.

Criterion remains a diagnostic microbenchmark with functional decision
assertions; it is not the p99 gate because Criterion does not report the
process-level percentile used here.

Extend the existing `scripts/perf_baseline.py` case table with the same three
commands and `env: {"DCG_PACKS": "database.snowflake"}`. On the merged/rebased
base **before extraction**, build `target/release/dcg` and commit a new immutable
baseline artifact named
`perf/baselines/<merged-base-sha>-snowflake-pre-extraction.json`; do not overwrite
an older baseline. Record the release binary SHA/toolchain and host metadata
already emitted by the harness, use 30 warmups and 300 measured process
invocations per case, and capture/compare it in the existing
`perf-regression` job's `ubuntu-latest` runner class so pre/post host class,
toolchain setup, release build, commands, environment, warmups, and samples are
identical.

For each of the three Snowflake cases, CI must enforce both:

```text
current_p99_ms <= baseline_p99_ms * 1.20 + 1.0 ms
current_p99_ms <= 50.0 ms
```

The existing p50/RSS checks remain. Update the existing perf-regression
comparison in `.github/workflows/ci.yml` to read/report/gate p99 for these case
IDs; do not rely on the non-blocking benchmark workflow. If the pre-extraction
baseline already exceeds 50 ms, stop and record that pre-existing performance
failure rather than weakening the cap or relabeling it as extraction noise.

### Red / Green / Refactor

- **Red:** add the destructive hook assertion and capture the immutable
  pre-extraction 30/300 p99 baseline. Demonstrate that the CI comparison fails
  against a synthetic over-limit Snowflake measurement before trusting the
  gate.
- **Green:** run the targeted analyzer, evaluator, hook-protocol, Windows, full
  suite, and e2e gates after wiring.
- **Refactor:** remove redundant imports/allocations identified by clippy or the
  benchmark without changing scanner/report semantics.

### Required verification

```bash
cargo test snowflake
cargo test --test codex_hook_protocol raised_outer_limit_cannot_bypass_snowflake_inner_analysis_budget
cargo test --test codex_hook_protocol snowflake_multi_finding_semantic_denial_preserves_hook_contract
cargo test --test regression_corpus
cargo test
cargo check --all-targets
cargo clippy --all-targets -- -D warnings
cargo fmt --check
cargo check --target x86_64-pc-windows-gnu --lib
./scripts/e2e_test.sh
cargo bench --bench hook_latency
cargo build --release
python3 scripts/perf_baseline.py --bin target/release/dcg --output perf-current-snowflake.json --warmup 30 --runs 300 --skip-trace
```

Run the commands in this order after focused Red/Green cycles. Carefully diagnose
every failure; run the existing CI comparator against the committed
pre-extraction artifact and require all three p99 rows to pass. Do not weaken
assertions, bounds, or lints to make a refactor pass.

## Implementation Order

### Implementation progress

- [x] Behavior 0 — pre-extraction characterization, signature inventory,
      immutable p99 baseline, and CI comparison gate.
- [x] Behavior 1 — Snowflake argv analysis behind `AnalyzeArgs`.
- [x] Behavior 2 — pack-owned resolved SQL report interpretation.
- [x] Behavior 3 — evaluator outcome mapping and old policy removal.
- [x] Behavior 4 — hook E2E, cross-platform, full-suite, and performance closure.
- [x] Review-directed C1 call-order rework — the evaluator-owned raw-byte guard
      now emits the stable oversized unverified flow before either collector and
      disables every Snowflake token/argv recovery path while preserving other
      database flows (`7a99ace`).
- [x] Review-warning closure — the equal-severity test asserts the exact selected
      statement span, hook denials carry a distinct labeled selected preview with
      an unambiguous E2E oracle, and both analyzer seams have independent durable
      disconnect/red proofs (`7a99ace`, `9f3e13a`, `20198a8`).

Behavior 4 verification completed on 2026-07-22. The unchanged CI comparator
passed the isolated 30/300 process run with Snowflake p99 values of 8.71 ms
(safe; 12.26 ms limit), 15.69 ms (destructive; 22.38 ms limit), and 23.33 ms
(unverified; 29.10 ms limit). The isolation overlaid the append-only pending
exceptions file with a fresh file and pinned the harness while sibling
worktrees were compiling; neither the committed baseline nor the CI thresholds
changed. A same-host control build of untouched `1737734` demonstrated that
the unisolated shared store/load made the base miss its own committed limits.
The final Criterion run used an isolated Cargo target to avoid sibling-worktree
artifact collisions and measured the three in-process Snowflake cases at
102.54 us, 139.64 us, and 106.20 us, respectively.

### C1 rework and review-warning closure evidence — 2026-07-22

- Strict C1 RED: before the guard rework,
  `cargo test snowflake_cli_input_over_the_inner_budget_fails_closed --lib`
  reached the public evaluator but observed
  `SnowflakeArgvRecoveryCounts { command_tokens: 1, dialect_recovery: 0,
  analyze_args: 4 }` instead of zero.
- C1 GREEN: the same test now covers direct-command, pipeline, and redirect
  forms and observes zero command tokenization, dialect recovery, and
  `AnalyzeArgs` calls for every oversized Snowflake command. The adjacent
  `oversized_snowflake_guard_preserves_other_database_flows` test still maps an
  independent PostgreSQL payload to `database.postgresql:drop-table` while the
  Snowflake recovery counts remain zero.
- Equal-severity GREEN: the analyzer fallback test asserts
  `selected.statement_span == expected_fallback_span` in addition to the rule,
  header, and remediation.
- Hook RED/GREEN: the real hook E2E initially failed because no line began with
  `Matched statement: `. It now extracts that independently labeled line and
  requires the exact value `Matched statement: DROP TABLE prod.users;`; hook
  goldens lock the same message-shape change without adding a JSON field.
- Independent `AnalyzeArgs` seam RED: temporarily replacing only the evaluator
  call to `SnowflakeAnalyzer::analyze_args` with a default analysis made
  `cargo test snowflake_cli_semantics_cover_inline_stdin_files_and_nested_sources --lib`
  fail because expected Snowflake attribution became `database.postgresql`.
- Independent resolved-payload seam RED: temporarily replacing only
  `SnowflakeAnalyzer::analyze_resolved_payload_with` with `Safe` made the same
  public closure test fail because expected `database.snowflake` attribution
  became `None`. Both temporary mutations were restored; the connected closure
  test then passed.
- Final native gates: `cargo fmt --check`, `cargo check --all-targets`,
  `cargo clippy --all-targets -- -D warnings`, full `cargo test`,
  `cargo build --release`, and `./scripts/e2e_test.sh` all passed. E2E passed
  356/356 checks. Criterion measured the Snowflake safe, destructive, and
  fail-closed cases at 97.856-101.82 us, 126.09-127.26 us, and
  101.85-102.51 us, respectively.
- The isolated 30/300 process run passed the unchanged eight-case CI comparator.
  Snowflake p99 values were 7.97 ms (safe; 12.26 ms limit), 22.28 ms
  (destructive; 22.38 ms limit), and 24.07 ms (unverified; 29.10 ms limit).
  The pre-existing untracked `perf-current-snowflake.json` was not touched.
- The Windows target is installed, but this host cannot execute the documented
  cross-check because `x86_64-w64-mingw32-gcc` is not installed; Cargo stopped
  in `aws-lc-sys` tool discovery before compiling project code. The earlier
  Behavior 4 Windows verification remains the available platform evidence.

1. Merge Phase 2 Issue #2 and inspect its actual pack outcome API.
2. Merge/review Redis PR A, confirm its analyzer-lifetime decision, and import
   its exact `AnalyzeArgs` trait.
3. Rebase, amend this plan with the exact compiled post-rebase signature
   inventory, and stop for re-review if any binding ownership rule cannot be
   satisfied without a fork.
4. Join the Agent Mail serialization queue and reserve whole files.
5. Behavior 0: record baseline and add missing characterizations.
6. Behavior 1: move Snowflake argv classification behind `AnalyzeArgs` and
   rewire the internal PowerShell-target caller/module docs.
7. Behavior 2: add and test pack-owned resolved-payload interpretation.
8. Behavior 3: wire the evaluator and remove its Snowflake semantic branch.
9. Behavior 4: run structural, full-suite, Windows, hook e2e, and numeric p99
   gates.
10. Send the merge handoff, release reservations, and let the next analyzer
   cluster rebase.

Each numbered behavior must leave the branch compile-clean and test-green before
the next begins. If Phase 2 or Redis changes the shared types, update this plan's
references during implementation review; never introduce a Snowflake-only fork
of the shared contract.

## Final Acceptance Criteria

- `SnowflakeAnalyzer` implements the exact shared `AnalyzeArgs` port from the
  reviewed merged Redis extraction, with its actual receiver/GAT lifetime
  recorded in this plan.
- The exact post-Phase-2 resolved-payload DTOs/signature are recorded in this
  plan; callback allowlist borrows do not escape, carried allowlist evidence is
  owned, and `'pack` is the only permitted output lifetime if any.
- `src/packs/database/snowflake_analyzer.rs` owns Snowflake argv facts and
  resolved SQL report interpretation.
- `src/packs/database/snowflake.rs` still owns rule metadata and the bounded SQL
  scanner/lexer/classifier; its PowerShell dynamic-target caller and module docs
  use the trait rather than an obsolete free-function wrapper.
- The shared preview owner has one named 80-character bound; summary/allowlist
  previews flatten CR/LF after truncation, selected previews preserve them, and
  the allowlist accumulator span remains `None`.
- `src/evaluator.rs` contains no Snowflake report loop, severity selection,
  stable-rule metadata lookup, or multi-finding summary formatting and no
  compatibility wrappers.
- The evaluator still owns shell orchestration, indirect source resolution,
  path/depth/size/cycle controls, pass-wide allowlist state, deadlines at the
  orchestration boundary, and final result types.
- Safe, destructive, all-allowlisted, primary-only-allowlisted, unverified,
  malformed-report structure, last-equal-severity selection, every deadline
  checkpoint, inline, stdin, file, nested-source, obfuscated, and raw-command
  oversized behaviors are covered, including zero Snowflake argv-recovery calls
  when the raw command is over budget.
- The closure test proves the public evaluator crosses both new analyzer seams;
  independently disconnecting `AnalyzeArgs` and resolved-payload dispatch makes
  it fail.
- A destructive multi-finding real-hook test locks serialized pack/rule,
  severity, the distinct labeled selected-preview segment, summary ordering,
  and remediation; the assertion cannot pass from the raw command or summary
  row alone.
- Existing rule names, severities, explanations, suggestions, previews, and
  source-ordered summaries remain byte-for-byte equivalent where asserted.
- Format, check, clippy, regression corpus, full tests, hook E2E, Windows compile,
  shell e2e, Criterion diagnostics, and all three CI-enforced process p99 gates
  pass (`<= baseline * 1.20 + 1.0 ms` and `<= 50.0 ms`).
- The extraction was serialized with the database CLI, sed, and PowerShell/cmd
  PRs through a whole-file `src/evaluator.rs` Agent Mail reservation and a
  documented rebase/handoff.

## Critical Resolution and Code-Rework Audit — `270f276`

This author-side audit records whether the already-present implementation meets
each amended critical contract. It is evidence for the fresh review, not an
approval decision.

| Critical | Binding plan resolution | Current implementation evidence | Code-vs-plan verdict |
|---|---|---|---|
| C1 — raw 64 KiB ownership | C2 and direct `AnalyzeArgs` tests contain no oversized-argv promise. C3 requires `command.len()` against `MAX_SNOWFLAKE_CLI_BYTES` and `UnverifiedSource(OVERSIZED_CLI_REASON)` before every Snowflake argv-recovery path. | `src/evaluator.rs:12627-12658` now computes the raw-byte result before either collector, seeds the stable oversized Snowflake unverified flow, disables Snowflake recovery throughout the generic collector, and skips dialect recovery. `snowflake_cli_input_over_the_inner_budget_fails_closed` observes zero token/dialect/`AnalyzeArgs` calls for direct, pipeline, and redirect forms; `oversized_snowflake_guard_preserves_other_database_flows` proves PostgreSQL remains unchanged. | **resolved-by-7a99ace** — C3 dominates every Snowflake argv-recovery path and the zero-recovery oracle is green. |
| C2 — scanner/deadline precedence | C5 says at most one scan overall and exactly one only after entry Ready. C8 requires entry, post-scan-before-any-variant, and per-finding checkpoints; any Exhausted result is Indeterminate. | The deterministic `FnMut` scan/checkpoint seam is at `src/packs/database/snowflake_analyzer.rs:74-86`; entry zero-scan, the sole scan, post-scan checkpoint, and per-finding checkpoint are at `88-128`. Scripted zero/one-scan, mid-fold evidence, and Safe/Unverified precedence tests are at `1200-1285`. | **resolved-by-existing-code** — no code rework needed. |
| I1 — ownership-safe resolved-payload seam | The exact `pub(crate)` DTOs and method signature are binding above. Callback `AllowlistHit<'allowlist>` never escapes; `'pack` is the sole output lifetime; ranges, previews, summaries, scanner reasons, and allowlist layer/reason snapshots are owned; the callback is `FnMut`. | The compiled DTOs/signature are at `src/packs/database/snowflake_analyzer.rs:12-62`; each allowlist hit is copied/cloned into owned evidence at `163-173`. The lifetime test drops the source `AllowEntry` before reading the outcome at `880-899`. | **resolved-by-existing-code** — no code rework needed. |

## Review Amendment Traceability

| Review finding | Binding plan amendment | Current implementation / closure evidence |
|---|---|---|
| ❌ Raw 64 KiB bound assigned to argv | C2 removes it; C3 and Behavior 1 require exact raw-command bytes/reason before **all** Snowflake argv recovery and a zero-recovery call-order proof. | Resolved in `7a99ace`: the evaluator checks raw bytes before both collectors, emits `OVERSIZED_CLI_REASON`, suppresses all Snowflake recovery, and preserves other DB flows. The direct/pipeline/redirect oracle observes zero recovery calls. |
| ❌ Scanner/deadline precedence | C5/C8 choose entry → at most one scan → post-scan → per-finding fail-closed precedence. | `snowflake_analyzer.rs:74-128,1200-1285`. |
| ⚠️ Preview/summary ownership | One named 80-character pack-neutral renderer; summary/allowlist previews flatten newlines after truncation while selected previews preserve them; accumulator span remains `None`. | Single owner `src/packs/mod.rs:71-112`; Snowflake use/tests `snowflake_analyzer.rs:151-180,1134-1197`; mapping keeps `matched_span: None` at `evaluator.rs:12118`. |
| ❌ Resolved-payload lifetimes/ownership | Exact post-Phase-2 DTO/signature inventory and ownership table; callback hits cannot escape and carried evidence is owned. | `snowflake_analyzer.rs:12-62,163-173,880-899`. |
| ⚠️ Shared GAT analyzer lifetime | The Redis decision is resolved verbatim as `&self` plus argv-borrowed `&'args [String]`; no analyzer borrow is claimed. | `src/packs/mod.rs:62-69`; `snowflake_analyzer.rs:288-296,713-720`. |
| ⚠️ Internal `snowflake.rs` caller/docs | Behavior 1 rewires `powershell_dynamic_snow_sql_target`, updates docs, accepts the bounded same-domain sibling dependency, and forbids a compatibility free function. | Docs and trait-based caller are at `snowflake.rs:1-14,185-200`; repository-wide `rg 'analyze_snow_sql_args'` has zero matches. |
| ⚠️ Mid-iteration deadline seam | Private `FnMut` probes script entry/post-scan/per-finding states and assert scan/lookup order plus carried evidence. | `snowflake_analyzer.rs:74-86,682-710,1200-1285`. |
| ⚠️ Equal-severity oracle | The last source-ordered maximum-severity remaining finding wins; selected rule, exact statement span, header, and remediation must be asserted. | Resolved in `7a99ace`: `snowflake_analyzer.rs:957` asserts the exact fallback `selected.statement_span` alongside the selected rule, header, and remediation. |
| ⚠️ Non-operational p99 | Three process cases use an immutable 30/300 baseline and a blocking relative-plus-absolute CI gate: `p99 <= baseline * 1.20 + 1 ms` and `p99 <= 50 ms`. | Cases are at `scripts/perf_baseline.py:225-240`; numeric CI enforcement is at `.github/workflows/ci.yml:1200-1257`. |
| ⚠️ Report invariants | Match reports must be nonempty, contain the primary, be source ordered, and preserve equal-position input order; malformed reports are Unverified. | Validation is at `snowflake_analyzer.rs:223-237`; malformed/equal-position tests are at `1006-1067`. |
| ⚠️ Incomplete AG2 | AG2 is explicitly a Snowflake projection; closure characterizes untouched `EvaluationResult` fields. | `evaluator.rs:15929-15935` asserts `quick_rejected`, `branch_context`, `session_occurrence`, `graduated_response`, and `bypass_method`. |
| ⚠️ Missing destructive hook E2E | Behavior 4 requires a real multi-finding serialized denial covering pack/rule/severity, an unambiguous labeled selected-preview segment in the existing message field, summary ordering, and remediation. | Resolved in `9f3e13a` and `20198a8`: `format_denial_message` carries an optional `Matched statement:` segment, the E2E isolates the line and requires the exact selected statement, and all hook goldens lock the existing-field contract. No JSON field was added. |
| ⚠️ Both seams not independently proved | Workflow Closure requires separate temporary disconnect/red proofs for `AnalyzeArgs` and resolved-payload dispatch, restoration before commit, and a repository-wide obsolete-parser structural gate. | Resolved by the durable C1 closure evidence above: independently defaulting `AnalyzeArgs` changed public attribution to PostgreSQL; independently forcing resolved-payload `Safe` changed it to `None`; the restored connected test passes and the obsolete parser symbol remains absent. |
| ⚠️ CodeCleanup duplicate-literal risk | The single preview owner/named bound closes Maintainability Recovery and Named Constants; fold effects remain serial and control predicates pure. | `src/packs/mod.rs:71-112`; serial fold/checkpoint/lookup order at `snowflake_analyzer.rs:121-181`. |

## Approval Status — Fresh Re-review Complete

The independent re-review accepts the amended plan. No critical plan defect
remains. The author-side implementation evidence above now closes C1 and the
three noncritical gates that were still open at approval time. This records
implementation completion against the approved plan; it does not replace any
orchestrator-requested post-implementation review or merge decision.

- [x] **Ready for Implementation / revision accepted** — the binding C1 rework
      and remaining closure gates were executed under this authorization.
- [ ] **Needs Minor Revision** — not selected.
- [ ] **Needs Major Revision** — not selected.

## Implementation / Re-review Closure Checklist

- [x] Phase 2 Issue #2 implementation is merged on the coordinated base.
- [x] Redis `AnalyzeArgs` implementation is complete and reviewed at `9e10381`.
- [x] The implementation branch is rooted at the coordinated `1737734` tip;
      Phase 3 branch merge sequencing is intentionally deferred by owner direction.
- [x] Redis's argv-only versus analyzer-borrowing lifetime decision is recorded.
- [x] Exact Phase 2 pack outcome/callback names, ownership, and the binding
      Snowflake DTO/signature are pasted into the implementation inventory.
- [x] Baseline tests and `evaluator.rs` line count are recorded; the existing
      Criterion benchmark is run in final Behavior 4 verification.
- [x] Immutable pre-extraction Snowflake 30/300 p99 artifact is recorded and the
      CI comparator is proven to reject a synthetic over-limit result.
- [x] Blocking closure test is green on the connected path, and each temporary
      analyzer-seam disconnect was re-run red, restored, and durably documented
      in the C1 closure evidence above.
- [x] Exclusive reservations cover all shared files before edits.
- [x] Peer analyzer-cluster owners have received the lease/order announcement.
- [x] Every requested critical/warning amendment and current-code audit is present.
- [x] Fresh re-review is complete and has selected the authoritative approval status.

## References

- `docs/planning/PRD_ARCHITECTURE_CONSOLIDATION.md:43-68`
- `specs/detection-engine.domain.md:145-155,193-227`
- `specs/rule-packs.domain.md`
- `thoughts/searchable/shared/research/2026-07-21-10-36-snowflake-sql-semantic-scanning.md`
- `thoughts/searchable/shared/research/2026-07-21-10-36-snowflake-sql-semantic-scanning.closure-adapter.py`
- `thoughts/searchable/shared/research/2026-07-21-10-38-database-cli-analyzers.md`
- `thoughts/searchable/shared/plans/2026-07-21-10-51-issue-1-tdd-database-cli-analyzer-extraction.md`
- `thoughts/searchable/shared/research/2026-07-21-10-25-pack-check-with-allowlist-port.md`
- `thoughts/searchable/shared/plans/2026-07-21-10-30-issue-2-tdd-pack-check-with-allowlist.md`
- `src/evaluator.rs`
- `src/packs/mod.rs`
- `src/packs/database/mod.rs`
- `src/packs/database/snowflake.rs`
- `tests/codex_hook_protocol.rs`
- `benches/hook_latency.rs`
- `scripts/perf_baseline.py`
- `.github/workflows/ci.yml`
- `perf/baselines/README.md`

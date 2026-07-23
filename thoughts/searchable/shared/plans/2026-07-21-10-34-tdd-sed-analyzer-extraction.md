---
date: 2026-07-21T10:52:00-04:00
planner: SageBeaver
git_commit: 5e6c2ebf12151501505a8c10d3885ba3d72ab724
source_verification_commit: 770431da0cc2bbbd0756f98dd40494138840ea1c
branch: architecture-consolidation
repository: architecture-consolidation
topic: "Phase 3 Issue #1: extract GNU sed shell-source analysis into packs/system/sed_analyzer.rs"
tags: [plan, tdd, architecture-consolidation, phase-3, evaluator, rule-packs, sed]
status: ready_for_implementation
last_updated: 2026-07-22
last_updated_by: FrostyPond
---

# Phase 3 — GNU sed analyzer extraction — TDD Implementation Plan

**Phase 3 / Issue #1 of** `docs/planning/PRD_ARCHITECTURE_CONSOLIDATION.md`
**Grounding research:** `thoughts/searchable/shared/research/2026-07-21-10-34-sed-shell-source-extraction.md`
**Shared-port research:** `thoughts/searchable/shared/research/2026-07-21-10-38-database-cli-analyzers.md`
**Shared-port plan:** `thoughts/searchable/shared/plans/2026-07-21-10-51-issue-1-tdd-database-cli-analyzer-extraction.md`
**Grounding spec:** `specs/detection-engine.domain.md` §8/§10
**Git commit at planning:** `5e6c2ebf12151501505a8c10d3885ba3d72ab724`
**Status:** the amended plan passed a fresh independent re-review against
committed `HEAD` `770431da0cc2bbbd0756f98dd40494138840ea1c`; Approval Status
is **Ready for Implementation** because no critical issues remain. The
operational prerequisites and canonical shared `AnalyzeArgs` port are present
on that source baseline. The re-review began no implementation work; remaining
nonblocking findings are recorded in the paired `-REVIEW.md`.

## Review Amendment Record (2026-07-22)

The three blocking findings and all paired-review warnings are resolved in the
plan text; the orchestrator-highlighted warnings are summarized below. These
were plan amendments rather than self-approval. The fresh independent review is
now recorded at the top of the paired `-REVIEW.md`, with the superseded prior
review preserved below it for audit history.

1. **OUT4 is the exact private nested evaluator boundary.** The grammar and
   concrete API pin the full signature of
   `evaluate_command_with_pack_order_deadline_at_path_inner`, require
   `ShellDialect::Posix`, `nested_command_depth + 1`, and unchanged
   `inherited_automated_stdin`, and forbid the public dialect wrapper. Committed
   source proves why: the public wrapper supplies `0, false` at
   `src/evaluator.rs:5978-6005`, while the private function accepts both state
   values at `src/evaluator.rs:6010-6024` and the existing sed consumer passes
   the inherited values at `src/evaluator.rs:8310-8324`. Behavior 0 cases 9-10
   characterize depth and automated-stdin inheritance.
2. **The existing two-accumulator precedence is explicit.** The semantic sed
   path receives `heredoc_allowlist_hit` at `src/evaluator.rs:6479-6492` and
   records into it at `src/evaluator.rs:8345-8368`; ordinary pack evaluation
   owns a separate `first_allowlist_hit` at `src/evaluator.rs:11396` and returns
   that ordinary override at `src/evaluator.rs:11867-11869`. The earlier
   sed/heredoc hit is fallback only (`src/evaluator.rs:6525-6529`), so an
   ordinary override supersedes it. Behavior 0 case 11 pins the two-allowlisted
   result. The separately declared clean-Allow-only fallback correction is a
   deliberate fail-closed behavior change, not an invented single accumulator.
3. **Sed collection has an evaluator-owned bounded outcome.** The planned
   collector accepts the shared deadline and returns `SedCollectionOutcome`,
   with named 32-segment, 32-file, 256-KiB cumulative-program, and 384-KiB work
   limits. Checks surround segment enumeration, tokenization, analyzer calls,
   and file dispatch, with mandatory post-read/post-analyzer checks. This closes
   the committed collector's unbounded `Vec` contract at
   `src/evaluator.rs:8191-8229`. Behavior 0 cases 19-25 and the existing
   full-evaluator benchmark provide adversarial repeated-`-f` closure.
4. **Review warnings are concretized.** OUT2 returns the reader's exact owned
   opaque `Err(String)` (`src/evaluator.rs:9839-9889`); synthetic-rule metadata
   has one canonical owner in `core.filesystem`; the formal call order includes
   early outer authorization (`src/evaluator.rs:6102-6117`); program-file I/O is
   bound to `let read_result` before its `match`; and this PR explicitly
   **retains** the three argv state machines. They differ in `--` termination,
   positional-program handling, sandbox short-circuiting, partial malformed
   results, and first arity-bearing cluster consumption. Consolidation is out of
   scope for this behavior-preserving extraction; module documentation and the
   exhaustive malformed-argv table must record those differences.

## Overview

This is an ownership refactor with behavior preservation across the normal
bounded domain plus two explicit fail-closed corrections required by review.
Move GNU sed command-line and program-language
knowledge out of `src/evaluator.rs:8185-8823` into a new pack-owned module,
`src/packs/system/sed_analyzer.rs`, behind the one shared `AnalyzeArgs` port
introduced by the Redis/template extraction. Keep the Detection Engine
responsible for orchestration: call placement, quick-reject forcing, bounded
collection and deadline enforcement, recursive evaluation, the existing
two-stage allowlist accumulation, and final `PatternMatch`/`EvaluationResult`
construction. First, inputs that exceed the new named collection limits return
`Indeterminate` rather than continuing unbounded work or being treated as safe.
Second, a terminal ordinary-pack `Deny` or `Indeterminate` is returned before
fallback to an earlier allowlisted sed/heredoc fact; fallback is limited to a
truly clean ordinary `EvaluationDecision::Allow` with no ordinary override.
Ordinary matches keep `decision == Deny`
even when `effective_mode` is Warn or Log, so they remain terminal here and
downstream mode handling is unchanged. The latter closes the current
unsafe case where `allowlist_override.is_none()` also matches a denial.

The TDD spine is coverage-first:

1. Add missing characterization tests against the current implementation.
2. Add `SedCliAnalyzer` as an implementation of the exact Redis-defined shared port.
3. Move GNU sed argv and program-language parsing into the pack module.
4. Split the current collector so raw-shell parsing and bounded file reads remain evaluator-owned while sed classification is delegated through the port.
5. Switch the production evaluator adapter to the pack-owned analyzer at the exact existing pipeline points.
6. Bound aggregate sed collection and prove overloads fail closed within the hook deadline.
7. Remove the old definitions and prove ordinary behavior, platform support, coverage, and latency are unchanged.

No compatibility shim or second analyzer API is permitted.

## Hard Prerequisites and Port Binding

Both prerequisites are now satisfied:

1. Phase 2 Issue #2 landed through `d38ec5198e6a0baed903e6eed466c7da7fed5ba9`;
   `Pack::check_with_allowlist` was introduced by
   `feae84da620b17565aa0ac95a35a6ef06fcecfa0`.
2. The Redis/template extraction introduced the canonical `AnalyzeArgs` port in
   `9e10381de078b0fb269bb0ea173d7b1c0c552479`; it is unchanged through the
   completed PR D head `96939cec7017fc3507a0f6f5c8a9b887f4d05df1`.

The exact landed canonical port in `src/packs/mod.rs` is:

```rust
pub(crate) trait AnalyzeArgs {
    type Analysis<'args>
    where
        Self: 'args;

    fn analyze_args<'args>(
        &self,
        args: &'args [String],
    ) -> Self::Analysis<'args>;
}
```

This landed contract is authoritative and must not be modified by the sed
extraction. The input is evaluator-produced post-executable argv and the
associated output is a tool-specific borrowed fact record. `SedCliAnalyzer` returns a
`SedCliAnalysis<'args>` carrying ordered inline `SedShellSource` results and
borrowed program-file operands. This associated output is not a second port.

The Redis ownership boundary is also authoritative: the evaluator retains raw shell parsing, executable identification, segment topology, filesystem resolution and bounded reads, deadlines, allowlists, recursion, and final result construction. The sed module owns GNU sed option grammar and sed-program classification. Loaded program text may be passed to a narrow pack-owned `SedCliAnalyzer::analyze_program` helper; that helper is language classification under the same analyzer type, not another trait or evaluator callback.

Before the first implementation edit:

- Rebase onto the Redis/template port commit.
- Record that commit SHA and the canonical `AnalyzeArgs` module/signature in the implementation PR description.
- Compile a no-op import of that exact port before writing sed code.
- Reconfirm the landed signature and visibility shown above and compile a no-op
  use of that exact `AnalyzeArgs` contract before writing sed code; do not
  revise the shared port from this plan.
- Do not extend `AnalyzeArgs` with tokenization, filesystem, deadline, allowlist, or result-construction capabilities. Those remain evaluator-owned by the reviewed contract.
- If the associated analysis cannot preserve current source ordering without changing the shared trait, coordinate the analyzer-specific result shape with the Redis owner. Do not add a sed-only trait, overload, wrapper, or parallel `AnalyzeArgs` type.

The exact landed Phase 2 ordinary-pack boundary is
`Pack::check_with_allowlist<'p, 'a>(&'p self, pattern_command: &str,
pattern_filter: Option<fn(Option<&str>) -> bool>, span_mode: SpanMode,
ignored_ranges: &[(usize, usize)], branch_gate: Option<BranchGate>, deadline:
Option<&Deadline>, allowlist_lookup: impl Fn(&str) -> Option<AllowlistHit<'a>>)
-> PackCheckOutcome<'p>`. Its outcome variants are `Deny(PackDestructiveHit)`,
`Allowlisted { hit, layer, reason }`, `NoMatch`, and `Indeterminate`. The sed PR
consumes the existing evaluator mapping and does not modify this interface.

These are prerequisite gates, not open design decisions: the merged Phase 2
and Redis-owned APIs are authoritative.

## Current State Analysis

### Pipeline placement

- Hook mode builds the shared deadline/evaluation context in
  `src/main.rs:560-697`; `handler::handle_evaluation_request` calls the
  dialect-aware evaluator with packs, allowlists, project path, and deadline at
  `src/handler.rs:319-346`.
- Commands that may recurse through launchers, substitutions, backticks,
  heredocs, carets, or backslashes first take the existing early whole-command
  allow-once/exact/prefix/pattern authorization branch at
  `src/evaluator.rs:6102-6117`; it runs after explicit block/allow
  overrides, self-inspection handling, and the initial deadline check, and a hit
  terminates before nested evaluation or sed collection.
- The inner evaluator collects sed sources at `src/evaluator.rs:6283-6288`,
  after nested launcher/substitution/heredoc handling and before quick
  rejection.
- A nonempty source collection suppresses the indexed, non-indexed, and
  normalized quick-reject exits at `src/evaluator.rs:6326-6423`.
- Outer allow-once and exact/prefix/pattern allowlists run before extracted sed
  source evaluation at `src/evaluator.rs:6429-6477`.
- Extracted sources are evaluated at `src/evaluator.rs:6479-6495`, before
  ordinary pack matching.

### Pack-specific logic to move

- `SedShellSource` and top-level collection: `src/evaluator.rs:8185-8230`.
- Sandbox/option arity: `src/evaluator.rs:8232-8281`.
- Expression and program-file argv parsing: `src/evaluator.rs:8389-8549`.
- Sed program parsing, address handling, `e`/`s///e` classification, static
  decoding, and byte helpers: `src/evaluator.rs:8551-8823`.

### Detection Engine logic to retain

The evaluator must continue to own the concerns currently concentrated in
`evaluate_sed_shell_sources` (`src/evaluator.rs:8284-8387`):

- deadline and remaining-budget checks;
- recursive entry into the complete evaluator in POSIX dialect;
- recursion depth and inherited automated-stdin state;
- mutation/construction of `PatternMatch` and `EvaluationResult`;
- `LayeredAllowlist` lookup and the existing two accumulator scopes: sed and
  heredoc semantic hits share `heredoc_allowlist_hit`, while ordinary pack
  matching owns a separate `first_allowlist_hit`;
- deny/indeterminate short-circuiting and final result precedence.

Current source performs the sed/heredoc fallback whenever the ordinary result
has no `allowlist_override`, which includes ordinary `Deny` and `Indeterminate`
results (`src/evaluator.rs:6525-6531`). This plan intentionally narrows fallback
to a clean ordinary `EvaluationDecision::Allow` without an override. Ordinary
pack matches—including Warn/Log effective modes—retain `decision == Deny` at
this boundary and therefore win before fallback; downstream mode handling is
unchanged. The two accumulator scopes remain intact.

During the refactor, consume the `SedCliAnalysis` associated output without
moving result construction into the pack. Synthetic unverified-rule metadata is
canonically owned by `src/packs/core/filesystem.rs` and imported by the
evaluator; sed grammar/file-detail and nested-translation text is owned by
`system::sed_analyzer`. Neither set is duplicated as evaluator parsing policy.
The pack module must not depend on evaluator-owned `PatternMatch`, `MatchSpan`,
`MatchSource`, or `EvaluationResult`.

### Existing reusable seams and unresolved ownership

- `packs::split_command_segments` is already public and pack-owned
  (`src/packs/mod.rs:2855-2874`), while the evaluator's
  `command_segment_ranges` wrapper recovers the exact slices passed to
  `command_tokens` (`src/evaluator.rs:11956-11964`). Preserve this existing
  segmentation path in the evaluator.
- `command_tokens` is evaluator-private (`src/evaluator.rs:7445-7492`) and uses
  other private helpers. It continues to identify executable `sed` and produce
  the post-executable argv passed to `SedCliAnalyzer::analyze_args`.
- `read_indirect_input_file` and its no-follow/nonblocking bounded reader are
  evaluator-private (`src/evaluator.rs:9839-9912`), with the 256 KiB cap declared
  at `src/evaluator.rs:6534`. It continues to resolve/read each returned
  program-file operand; successful text is then classified by the pack-owned
  sed program helper.
- The reviewed Redis port intentionally does not carry tokenizer or source-loader capabilities. Do not duplicate or move those capabilities to satisfy this extraction.
- The current collector has no aggregate operand, byte, work, or in-loop
  deadline bound. This plan closes that evaluator-owned resource gap with
  `SedCollectionOutcome`, the named limits below, and cooperative checks around
  every synchronous collection operation. None of those capabilities cross
  `AnalyzeArgs`.

### Stable rule ownership

`core.filesystem:sed-exec-unverified` remains registered in
`src/packs/core/filesystem.rs:3129-3138` with an intentionally unsatisfiable
regex. That registering module becomes the single canonical owner of the stable
core-filesystem pack ID, sed-unverified pattern name, registered/dynamic rule
reason, explanation, severity, and suggestions; the registration and evaluator
import those crate-visible constants. The sed analyzer owns semantic
classification plus stable sed program-file/compound/nested detail constants.
The evaluator remains responsible for path-aware allowlist lookup and final
decision construction.

## Desired End State

### Observable Behaviors

- Given a static GNU sed `e` or `s///e` payload, evaluating the outer command recursively evaluates the extracted shell command in POSIX dialect and returns the same nested pack/rule/severity as today.
- Given a dynamic or uninspectable sed shell source and `core.filesystem` enabled, evaluation returns the same High-severity `core.filesystem:sed-exec-unverified` denial unless the rule is allowlisted.
- Given an allowlisted unverified source followed by a later static destructive source, the later denial wins.
- Given an allowlisted sed-unverified fact and a later allowlisted ordinary-pack
  match, the ordinary evaluator's override is reported. The earlier
  sed/heredoc override is used only when ordinary evaluation returns no
  override **and** its decision is clean `Allow`. Warn/Log effective modes still
  arrive as ordinary `Deny` results and are preserved for downstream handling.
  No single pass-wide accumulator is introduced.
- Given an allowlisted sed-unverified fact followed by an unallowlisted ordinary
  destructive hit or an ordinary incomplete result, the ordinary `Deny` or
  `Indeterminate` wins. This is an explicit fail-closed correction, not a claim
  about the old fallback.
- Given `core.filesystem` absent, an unverified source is ignored exactly as today.
- Given an active GNU `--sandbox`, no executable source is returned; a `--sandbox` operand after `--` does not activate sandbox mode.
- Given a safe, dangerous, dynamic, missing, non-regular, symlinked, oversized, or non-UTF-8 `-f` program file, the same static/unverified classification and final decision occur.
- Given a non-sed command or inert sed program, quick rejection and ordinary pack matching behave exactly as before.
- Given budget exhaustion, the result is Indeterminate and never Allow.
- Given repeated segments or `-f` operands that exhaust the deadline or a named
  collection limit, collection terminates as `Indeterminate`; no partial fact
  set is treated as complete or allowed.

### Structural End State

- `src/packs/system/sed_analyzer.rs` owns GNU sed argv parsing, program-file
  operand extraction, sed grammar parsing, and `Static`/`Unverified` semantic
  output through the exact crate-visible API pinned below.
- `src/packs/system/mod.rs` registers the module with the narrowest visibility required by the canonical port.
- `src/evaluator.rs` retains an orchestration-only collection adapter that
  performs raw-command segmentation, executable identification,
  compound-command policy, aggregate work accounting, deadline checks, and
  bounded file reads; it returns `SedCollectionOutcome`, invokes the shared
  analyzer port before quick rejection, and consumes complete sources after
  outer allowlists.
- No GNU sed option or program-language parser helper from the committed
  `8185-8823` block remains in `evaluator.rs`; `collect_sed_shell_sources` may
  remain only as the evaluator-owned adapter described above.
- No packs→evaluator dependency, duplicate file reader, second port, or compatibility wrapper is introduced.
- The private nested sed call uses
  `evaluate_command_with_pack_order_deadline_at_path_inner`; it never uses the
  public dialect wrapper that resets nesting/provenance state.
- `evaluator.rs` shrinks by the moved option/program parser code, while its collection and decision orchestration remain explicit.

## System Map: Sed Analyzer Extraction Seams

This map is scoped to the ownership changes in this plan. `OUT1 AnalyzeSedArgs`
and `OUT3 AnalyzeSedProgram` are the new evaluator→Rule Packs crossings. `OUT2`
remains evaluator-owned and is shown because `-f` operands leave the analyzer for
bounded I/O before program text re-enters pack-owned classification. `OUT4` through
`OUT6` are existing downstream boundaries whose order and contracts the new sed
facts must preserve. In particular, `Pack::check_with_allowlist` is an unchanged
Phase 2 prerequisite reached only when sed-source consumption does not terminate
evaluation. This plan introduces no `handle_evaluation_request` seam.

<!-- Notation follows specs/detection-engine.domain.md. Every IN/OUT/AG/C ID in the boundary map has a 1:1 definition in the grammar below. -->

### Interface & Contract Boundary Map

```mermaid
flowchart LR
    classDef aggregate fill:#ffe6cc,stroke:#d79b00,color:#000;
    classDef iface     fill:#dae8fc,stroke:#6c8ebf,color:#000;
    classDef contract  fill:#d5e8d4,stroke:#82b366,color:#000,stroke-dasharray:4 3;
    classDef event     fill:#fff2cc,stroke:#d6b656,color:#000;
    classDef external  fill:#f5f5f5,stroke:#999,color:#666;
    classDef gap       fill:#f8cecc,stroke:#b85450,color:#000,stroke-width:2px;

    subgraph DETECTION["Detection Engine (boundary)"]
        IN1(["«in» IN1 EvaluateSedAwareCommand"]):::iface
        PRELUDE["existing block/allow/self-inspection checks<br/>and initial deadline guards"]
        EARLYAUTH["existing early whole-command authorization<br/>for envelopes that may recurse"]
        COLLECT["collect_sed_shell_sources<br/>segment, tokenize, admit exact sed,<br/>order facts; recheck bounds before/after operations"]
        BOUNDS["collection deadline + named aggregate<br/>segment/file/byte/work gate"]
        QUICK["three quick-reject gates<br/>nonempty sed facts force continuation"]
        AUTH["existing outer allow-once and<br/>exact/prefix/pattern authorization"]
        OUT1(["«out» OUT1 AnalyzeSedArgs"]):::iface
        OUT2(["«out» OUT2 ReadSedProgramFile"]):::iface
        OUT3(["«out» OUT3 AnalyzeSedProgram"]):::iface
        CONSUME["evaluate_sed_shell_sources<br/>deadline, pack gate, recursion,<br/>allowlist accumulation, result mapping"]
        OUT4(["«out» OUT4 EvaluateNestedPosix"]):::iface
        OUT5(["«out» OUT5 MatchSedRuleAllowlist"]):::iface
        OUT6(["«out» OUT6 CheckOrdinaryPacks"]):::iface
        MAP6["evaluator-owned mapping of exact merged<br/>Phase 2 outcome to ordinary EvaluationResult"]
        FINAL6["terminal/ordinary-override/<br/>semantic-fallback precedence"]
        AG1["«aggregate» AG1 EvaluationResult"]:::aggregate
    end

    Caller["External: hook / CLI evaluation caller"]:::external
    SED["Rule Packs: system::sed_analyzer<br/>SedCliAnalyzer / SedCliAnalysis"]:::external
    PACKS["Rule Packs: ordinary pack matcher<br/>exact landed Phase 2 port"]:::external
    FILESYSTEM["External: project/current-directory filesystem"]:::external
    ALLOW["Allowlist domain: LayeredAllowlist"]:::external
    NESTED["Detection Engine: same evaluator<br/>POSIX dialect, depth + 1"]:::external

    Caller -->|raw command + evaluation context| IN1
    IN1 --> PRELUDE
    PRELUDE -->|terminal result| AG1
    PRELUDE -->|continue| EARLYAUTH
    EARLYAUTH -->|whole command authorized| AG1
    EARLYAUTH -->|not applicable / no hit| BOUNDS
    BOUNDS -->|limit/deadline exhausted| AG1
    BOUNDS -->|budget available| COLLECT
    COLLECT -->|post-executable argv| OUT1 -->|direct call| SED
    SED -->|SedCliAnalysis borrowing argv| COLLECT
    COLLECT -->|single-segment program-file operand| OUT2 -->|bounded read| FILESYSTEM
    FILESYSTEM -->|program text or opaque Err(String)| COLLECT
    COLLECT -->|loaded UTF-8 sed program| OUT3 -->|direct call| SED
    SED -->|ordered program SedShellSource values| COLLECT
    COLLECT -->|ordered SedShellSource values| QUICK
    QUICK -->|quick-rejected allow| AG1
    QUICK -->|continue| AUTH
    AUTH -->|outer command authorized| AG1
    AUTH -->|not authorized| CONSUME
    CONSUME -->|Static shell text + inherited context| OUT4 -->|recursive call| NESTED
    NESTED -->|nested EvaluationResult| CONSUME
    CONSUME -->|unverified stable rule + project path| OUT5 -->|path-aware lookup| ALLOW
    ALLOW -->|AllowlistHit or none| CONSUME
    CONSUME -->|no terminal sed result| OUT6 -->|Phase 2 port| PACKS
    PACKS -->|exact merged Phase 2 outcome| MAP6
    MAP6 -->|ordinary EvaluationResult + accumulator state| FINAL6
    FINAL6 --> AG1
    CONSUME -->|deny or indeterminate| AG1
    AG1 --> Caller

    C1{{"C1 · guards IN1"}}:::contract -.governs.-> IN1
    C2{{"C2 · guards OUT1"}}:::contract -.governs.-> OUT1
    C3{{"C3 · guards OUT2"}}:::contract -.governs.-> OUT2
    C4{{"C4 · guards OUT3"}}:::contract -.governs.-> OUT3
    C5{{"C5 · guards OUT4"}}:::contract -.governs.-> OUT4
    C6{{"C6 · guards OUT5"}}:::contract -.governs.-> OUT5
    C7{{"C7 · guards OUT6"}}:::contract -.governs.-> OUT6
    C8{{"C8 · invariant of AG1"}}:::contract -.governs.-> AG1
```

### Interface and Contract Grammar

```ebnf
(* 3a — vocabulary crossing the sed extraction seams *)
Command                = ? raw UTF-8 shell command string ? ;
OwnedArg               = ? owned UTF-8 Rust String ? ;
OwnedShellText         = ? owned shell source string classified as input-independent ? ;
OwnedDetail            = ? owned stable explanation of an input-dependent or unreadable source ? ;
OwnedReaderErrorString = ? exact owned Err(String) returned by read_indirect_input_file,
                           including resolved path and OS detail ? ;
Utf8ProgramText        = ? bounded UTF-8 contents of one sed program file ? ;
Path                   = ? platform path used only by evaluator-owned resolution ? ;
ProjectPath            = Path | "none" ;
PostExecutableArgv     = "[" , { OwnedArg } , "]" ;
BorrowedProgramFile    = "&'args str" ;
SedCliAnalysis         = inline_sources:OrderedSedSources ,
                         program_files:"[" , { BorrowedProgramFile } , "]" ;
AnalyzeArgsPort         = "trait AnalyzeArgs" , "{" ,
                          "type Analysis<'args> where Self:'args" ,
                          "analyze_args(&'args [String]) -> Self::Analysis<'args>" , "}" ;
SedAnalyzeArgsBinding   = "Self=SedCliAnalyzer" ,
                          "Self::Analysis<'args>=SedCliAnalysis<'args>" ;
OrderedSedSources      = "[" , { SedShellSource } , "]" ;
SedShellSource         = ( "Static" , "(" , OwnedShellText , ")" )
                       | ( "Unverified" , "(" , OwnedDetail , ")" ) ;
SedProgramRead         = "Result" , "<" , Utf8ProgramText , "," ,
                         OwnedReaderErrorString , ">" ;
SedCollectionOutcome   = ( "Complete" , "(" , OrderedSedSources , ")" )
                       | "Indeterminate" ;
SedCollectionLimits    = max_segments:32 , max_program_file_operands:32 ,
                         max_cumulative_program_bytes:262144 ,
                         max_work_bytes:393216 ;
ShellDialect           = "Posix" ;
SedPackId              = "core.filesystem" ;
SedPatternName         = "sed-exec-unverified" ;
QualifiedSedRuleId     = SedPackId , ":" , SedPatternName ;
Deadline               = ? shared evaluator time budget ? ;
AllowlistHit           = layer , borrowed_allow_entry ;
EvaluationContext      = KeywordSet , PackOrder , OptionalKeywordIndex , CompiledOverrides ,
                         LayeredAllowlist , HeredocSettings , AllowOnceAudit , ProjectPath ,
                         Deadline , ShellDialect ;
MergedPhase2PackContract = "Pack::check_with_allowlist<'p, 'a>" , "(" ,
                           pattern_command:"&str" ,
                           pattern_filter:"Option<fn(Option<&str>) -> bool>" ,
                           span_mode:SpanMode , ignored_ranges:"&[(usize,usize)]" ,
                           branch_gate:"Option<BranchGate>" ,
                           deadline:"Option<&Deadline>" ,
                           allowlist_lookup:"impl Fn(&str) -> Option<AllowlistHit<'a>>" ,
                           ")" , "->" , "PackCheckOutcome<'p>" ;

(* 3b — interface signatures *)
IN1_EvaluateSedAwareCommand =
    "evaluate_command_with_pack_order_deadline_at_path_in_dialect" , "(" ,
    Command , EvaluationContext , ")" , "->" , EvaluationResult ;

OUT1_AnalyzeSedArgs =
    AnalyzeArgsPort , SedAnalyzeArgsBinding ;
    (* exact binding to the canonical port landed in src/packs/mod.rs *)

OUT2_ReadSedProgramFile =
    "read_indirect_input_file" , "(" , "Path::new(" , BorrowedProgramFile , ")" ,
    ProjectPath , ")" , "->" , "Result<String,String>" ;
    (* MAX_INDIRECT_INPUT_BYTES=262144 is enforced inside the retained reader,
       not supplied as an adapter argument. *)

OUT3_AnalyzeSedProgram =
    "SedCliAnalyzer.analyze_program" , "(" , "&self" , Utf8ProgramText , ")" ,
    "->" , OrderedSedSources ;

OUT4_EvaluateNestedPosix =
    "evaluate_command_with_pack_order_deadline_at_path_inner" , "(" ,
    OwnedShellText , KeywordSet , PackOrder , OptionalKeywordIndex ,
    CompiledOverrides , LayeredAllowlist , HeredocSettings , AllowOnceAudit ,
    ProjectPath , Deadline , "shell_dialect=Posix" ,
    "nested_command_depth=current+1" ,
    "inherited_automated_stdin=current_inherited_state" , ")" ,
    "->" , EvaluationResult ;
    (* Never call the public ..._in_dialect wrapper here: it resets depth to 0
       and inherited_automated_stdin to false. *)

OUT5_MatchSedRuleAllowlist =
    "LayeredAllowlist.match_rule_at_path" , "(" ,
    "pack_id=SedPackId" , "pattern_name=SedPatternName" , ProjectPath ,
    ")" , "->" , "Option<AllowlistHit<'_>>" ;

OUT6_CheckOrdinaryPacks =
    MergedPhase2PackContract ;
    (* Exact landed boundary. This plan reuses its existing evaluator mapping
       and does not change the interface or PackCheckOutcome variants. *)

(* 3d — contracts *)
C1 = governs IN1_EvaluateSedAwareCommand
     requires  Command is UTF-8
     ensures   the existing early whole-command allow-once/exact/prefix/pattern branch terminates before sed collection when the command may recurse before ordinary authorization
     ensures   the shared Deadline is checked at evaluator entry, immediately before and after segment enumeration, and before every segment tokenization, analyzer dispatch, and program-file dispatch
     ensures   Deadline is checked immediately after every synchronous file read and analyzer dispatch
     ensures   exceeding Deadline or any SedCollectionLimits value returns SedCollectionOutcome.Indeterminate and no partial fact set reaches quick rejection
     ensures   sed collection occurs after launcher/substitution/heredoc discovery
     ensures   sed collection occurs before indexed, non-indexed, and normalized quick rejection
     ensures   the three-byte prefilter and exact case-insensitive sed/sed.exe executable admission are unchanged
     ensures   inert sed text and shell-tokenization failures contribute no source facts
     invariant nonempty OrderedSedSources suppress all three quick-reject exits
     invariant outer allow-once and exact/prefix/pattern authorization precedes sed-source consumption
     invariant segment order is preserved and each segment contributes inline sources before file-derived sources ;

C2 = governs OUT1_AnalyzeSedArgs
     requires  argv begins after an evaluator-admitted executable whose basename is exactly sed or sed.exe, case-insensitively
     ensures   GNU sed positional, separate, attached, long, clustered, option-arity, and "--" behavior is unchanged
     ensures   active "--sandbox" before "--" yields no executable source facts
     ensures   "--sandbox" after "--" is an operand and does not activate sandbox mode
     ensures   returned program-file operands borrow from PostExecutableArgv for exactly lifetime 'args
     ensures   returned inline sources preserve expression order
     ensures   analysis is deterministic and infallible for identical argv bytes: it never panics and has no error channel
     ensures   missing -e/--expression, -f/--file, or -l/--line-length operands add no fact for the missing value while preserving facts already emitted
     ensures   unknown long options/clusters and lone "-" retain current skip/positional behavior pinned by the malformed-argv table; "--" ends option parsing
     invariant no raw-shell tokenization, filesystem I/O, deadline, allowlist, recursion, PatternMatch, or EvaluationResult capability crosses this port ;

C3 = governs OUT2_ReadSedProgramFile
     requires  the operand came from a single command segment's SedCliAnalysis
     invariant compound-command program-file operands never cross OUT2 and become Unverified without a read
     ensures   relative operands resolve from explicit ProjectPath or current-directory fallback
     ensures   symlinks and non-regular files are rejected
     ensures   Unix reads retain O_NOFOLLOW and O_NONBLOCK
     ensures   reads are bounded to 256 KiB and accepted text is UTF-8
     ensures   the exact owned Err(String), including resolved path and OS detail, is appended after the existing stable Unverified detail prefix without categorization or rewriting
     ensures   missing, symlink, non-regular, oversized, non-UTF-8, and open/read-error labels are test partitions only
     ensures   file collection is a best-effort snapshot: relative resolution may use process CWD when ProjectPath is absent and external mutation may race the read
     invariant Unix has open-time O_NOFOLLOW while Windows retains the current pre-open symlink check; this refactor promises parity, not stronger Windows atomicity ;

C4 = governs OUT3_AnalyzeSedProgram
     requires  input is successfully loaded UTF-8 sed program text
     ensures   direct e and s///e statements produce ordered Static or Unverified facts exactly as before
     ensures   address, range, negation, brace, line-consuming-command, delimiter, escape, and substitution-flag behavior is unchanged
     ensures   identical input bytes produce identical owned SedShellSource values
     invariant returned source strings own their data and do not borrow the temporary program buffer
     invariant classification is pure and performs no filesystem access or evaluator result construction ;

C5 = governs OUT4_EvaluateNestedPosix
     requires  source is SedShellSource.Static
     requires  shared Deadline has not expired and retains at least one PATTERN_MATCH budget
     ensures   recursive dialect is Posix and recursion depth is current + 1
     ensures   pack order, keyword index, overrides, allowlists, project path, deadline, heredoc settings, allow-once audit, and automated-stdin state are inherited
     ensures   nested results satisfying is_indeterminate() || skipped_due_to_budget propagate unchanged
     ensures   nested denial retains every EvaluationResult and PatternMatch field except that it prefixes pattern_info.reason and clears pattern_info.matched_span
     invariant nested sed evaluation calls the private inner entrypoint and never the public dialect wrapper that resets depth and inherited automated-stdin state ;

C6 = governs OUT5_MatchSedRuleAllowlist
     requires  source is SedShellSource.Unverified
     invariant lookup occurs only when core.filesystem is enabled
     invariant SedPackId, SedPatternName, reason prefix, explanation, High severity, and empty suggestions come from the canonical core.filesystem metadata constants
     ensures   a missing allowlist hit returns the stable unverified denial
     ensures   a hit copies AllowlistHit.layer, clones hit.entry.reason into the first sed/heredoc accumulator hit, and continues scanning
     invariant a later static or unallowlisted source denial wins over any recorded hit
     invariant the ordinary-pack accumulator is separate and supersedes the sed/heredoc hit when ordinary evaluation returns an override ;

C7 = governs OUT6_CheckOrdinaryPacks
     requires  all sed sources were nonterminating, ignored, or allowlisted
     ensures   ordinary pack matching begins only after sed-source consumption returns none
     ensures   the exact landed Phase 2 interface, outcome mapping, and ordinary first-hit fold are reused unchanged
     ensures   fallback branches inspect only the evaluator-mapped ordinary EvaluationResult/override state, never guessed raw Phase 2 outcome variants
     ensures   an ordinary Deny or Indeterminate is returned before any semantic-hit fallback
     ensures   an ordinary allowlist override is returned as-is
     ensures   only a clean ordinary EvaluationDecision::Allow with no override permits fallback to the earlier sed/heredoc hit
     ensures   ordinary matches with effective_mode Warn or Log retain their Deny decision at this boundary and are returned for unchanged downstream mode handling
     invariant this plan does not move pattern scanning, offsets, previews, or final result construction across this boundary ;

C8 = governs AG1_EvaluationResult
     requires  Deadline is checked during collection as defined by C1 and before every SedShellSource
     ensures   budget or collection-limit exhaustion returns Indeterminate with skipped_due_to_budget and never Allow
     ensures   a sed terminal result returns synchronously to the original caller
     ensures   no terminal sed result falls through to ordinary pack evaluation
     invariant accumulator scopes and ordinary-override attribution remain unchanged
     invariant terminal ordinary Deny/Indeterminate precedes semantic-hit fallback ;

(* 3e — aggregate composition, matching specs/detection-engine.domain.md *)
AG1_EvaluationResult = decision:EvaluationDecision ,
                       pattern_info:Option<PatternMatch> ,
                       allowlist_override:Option<AllowlistOverride> ,
                       effective_mode:Option<DecisionMode> ,
                       skipped_due_to_budget:bool , quick_rejected:bool ,
                       branch_context:Option<BranchContext> ,
                       session_occurrence:Option<OccurrenceSnapshot> ,
                       graduated_response:Option<GraduatedResponse> ,
                       bypass_method:Option<BypassMethod> ;
```

### Concrete Crate-Visible Sed API

The declarations below are the exact sed-owned surface bound to the landed
canonical `AnalyzeArgs` trait. Do not change that trait and do not widen any
item to public library API.

```rust
// src/packs/system/mod.rs
pub(crate) mod sed_analyzer;

// src/packs/system/sed_analyzer.rs
const MAX_SED_ADDRESSES: usize = 2;
pub(crate) const SED_PROGRAM_FILE_ERROR_PREFIX: &str =
    "sed program file cannot be safely inspected: ";
pub(crate) const SED_COMPOUND_PROGRAM_FILE_DETAIL: &str =
    "sed program file is consumed in a compound command and could be modified after inspection";
pub(crate) const SED_NESTED_REASON_PREFIX: &str =
    "GNU sed executes an embedded shell command: ";

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct SedCliAnalyzer;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SedCliAnalysis<'args> {
    pub(crate) inline_sources: Vec<SedShellSource>,
    pub(crate) program_files: Vec<&'args str>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SedShellSource {
    Static(String),
    Unverified(String),
}

impl SedCliAnalyzer {
    pub(crate) fn analyze_program(&self, program: &str) -> Vec<SedShellSource>;
}

// src/evaluator.rs (private orchestration outcome and bounds)
const SED_PREFILTER_WIDTH: usize = 3;

enum SedCollectionOutcome {
    Complete(Vec<SedShellSource>),
    Indeterminate,
}

fn should_apply_semantic_allowlist_fallback(result: &EvaluationResult) -> bool {
    result.decision == EvaluationDecision::Allow && result.allowlist_override.is_none()
}

const MAX_SED_COLLECTION_SEGMENTS: usize = 32;
const MAX_SED_PROGRAM_FILE_OPERANDS: usize = MAX_INDIRECT_INPUT_FLOWS; // 32
const MAX_SED_CUMULATIVE_PROGRAM_BYTES: u64 = MAX_INDIRECT_INPUT_BYTES; // 256 KiB
const MAX_SED_COLLECTION_WORK_BYTES: usize =
    (2 * crate::config::DEFAULT_MAX_COMMAND_BYTES) + MAX_INDIRECT_INPUT_BYTES as usize;
```

OUT4 is not provisional. Its exact current private evaluator signature is:

```rust
fn evaluate_command_with_pack_order_deadline_at_path_inner(
    command: &str,
    enabled_keywords: &[&str],
    ordered_packs: &[String],
    keyword_index: Option<&crate::packs::EnabledKeywordIndex>,
    compiled_overrides: &crate::config::CompiledOverrides,
    allowlists: &LayeredAllowlist,
    heredoc_settings: &crate::config::HeredocSettings,
    allow_once_audit: Option<&crate::pending_exceptions::AllowOnceAuditConfig<'_>>,
    project_path: Option<&Path>,
    deadline: Option<&Deadline>,
    shell_dialect: crate::normalize::ShellDialect,
    nested_command_depth: usize,
    inherited_automated_stdin: bool,
) -> EvaluationResult;
```

The sed consumer passes its current values for every argument, except
`shell_dialect = Posix` and `nested_command_depth = current + 1`; it passes
`inherited_automated_stdin` unchanged. The public
`evaluate_command_with_pack_order_deadline_at_path_in_dialect` wrapper is
forbidden at this seam because it supplies `0, false`.

`should_apply_semantic_allowlist_fallback` is a private, pure question used at
the actual post-OUT6 branch. Its table test may construct results to exhaust the
selection truth table, but production closure is supplied separately by the
real evaluator deny/override/effective-mode tests.

Counters use saturating arithmetic. Work bytes comprise the raw segment bytes
before tokenization, the post-executable argv bytes before `analyze_args`, and
the loaded program bytes before `analyze_program`. Known segment count,
file-operand count, and command/argv work bounds are checked before the
operation that would exceed them. Loaded program size is unknowable before
OUT2: cumulative program and corresponding work bytes are charged and checked
immediately after each successful read and before `analyze_program`.
The 32-operand limit reuses the existing indirect-flow policy. The new
cumulative program-byte limit reuses `MAX_INDIRECT_INPUT_BYTES` (256 KiB),
while the existing per-file 256 KiB reader cap remains C3 behavior: an
oversized individual file produces its opaque `Err(String)` and therefore an
`Unverified` fact rather than collection-limit `Indeterminate`. The 384 KiB work-byte cap is the default
64 KiB command budget charged across raw/argv parsing plus the 256 KiB program
budget. These are new fail-closed sed collection bounds, not claims about old
behavior. Every exhaustion path returns
`SedCollectionOutcome::Indeterminate`, and the caller maps that to
`EvaluationResult::indeterminate_due_to_budget()` before any quick-reject or
authorization fallthrough can treat partial analysis as complete.

`src/packs/core/filesystem.rs` is the sole owner of crate-visible constants for
the generic core-filesystem pack ID (`"core.filesystem"`), sed-unverified pattern
name, registered/dynamic rule reason, explanation, `Severity::High`, and empty
`PatternSuggestion` slice. Both pattern registration and evaluator result
construction consume them. `system::sed_analyzer` separately owns the
program-file error prefix, compound-file detail, and nested static reason prefix
because those describe sed analysis/orchestration rather than the synthetic
core-filesystem rule. A parity test compares registration metadata,
`EvaluationResult`, and rich Claude hook JSON. The separate Codex test asserts
only its minimal envelope and stable `permissionDecisionReason` content because
that protocol intentionally exposes no structured sed metadata fields.

The canonical values are exact:

| Owner | Metadata | Exact value |
|---|---|---|
| `core.filesystem` | pack ID | `core.filesystem` |
| `core.filesystem` | pattern name | `sed-exec-unverified` |
| derived | qualified rule ID | `core.filesystem:sed-exec-unverified` |
| `core.filesystem` | registration reason | `GNU sed executes shell input that dcg cannot statically verify.` |
| `core.filesystem` | dynamic evaluator reason | `GNU sed executes shell input that dcg cannot statically verify: {detail}.` |
| `system::sed_analyzer` | program-file error prefix | `sed program file cannot be safely inspected: ` |
| `system::sed_analyzer` | compound-file detail | `sed program file is consumed in a compound command and could be modified after inspection` |
| `system::sed_analyzer` | nested static reason prefix | `GNU sed executes an embedded shell command: ` |
| `core.filesystem` | explanation | ``Use a literal sed replacement or inspect the fully rendered shell command before allowing execution. Backreferences, '&', and an empty `e` command depend on runtime input.`` |
| `core.filesystem` | severity | `Severity::High` |
| `core.filesystem` | suggestions | `&[]` |

Expose the synthetic-rule values from `src/packs/core/filesystem.rs` under these
exact crate-visible names: `CORE_FILESYSTEM_PACK_ID`,
`SED_EXEC_UNVERIFIED_PATTERN_NAME`, `SED_EXEC_UNVERIFIED_REGISTERED_REASON`,
`SED_EXEC_UNVERIFIED_DYNAMIC_REASON_PREFIX`,
`SED_EXEC_UNVERIFIED_EXPLANATION`, `SED_EXEC_UNVERIFIED_SEVERITY`, and
`SED_EXEC_UNVERIFIED_SUGGESTIONS`. The suggestions constant has type
`&[PatternSuggestion]` (a `const` reference is static without an explicit,
Clippy-redundant lifetime). `create_pack().id` must consume
`CORE_FILESYSTEM_PACK_ID` so the pack ID is actually single-source.

The current `destructive_pattern!` macro requires literal text and an identifier
severity, so constants cannot be substituted into the existing invocation.
Replace only the synthetic sed invocation with the same explicit construction
pattern used by `src/packs/windows/filesystem.rs:1505-1518`:

```rust
DestructivePattern {
    regex: crate::packs::regex_engine::LazyCompiledRegex::new(r"(?!)"),
    reason: SED_EXEC_UNVERIFIED_REGISTERED_REASON,
    name: Some(SED_EXEC_UNVERIFIED_PATTERN_NAME),
    severity: SED_EXEC_UNVERIFIED_SEVERITY,
    explanation: Some(SED_EXEC_UNVERIFIED_EXPLANATION),
    suggestions: SED_EXEC_UNVERIFIED_SUGGESTIONS,
}
```

Expose `SED_PROGRAM_FILE_ERROR_PREFIX`, `SED_COMPOUND_PROGRAM_FILE_DETAIL`, and
`SED_NESTED_REASON_PREFIX` from `system::sed_analyzer` for evaluator
orchestration. No evaluator duplicate literals remain.

### Boundary Ownership and Verification

| ID | Caller → owner | Data crossing the seam | Plan coverage |
|---|---|---|---|
| `IN1` | hook/CLI → Detection Engine | raw command plus the existing evaluation context and shared deadline | Behavior 0 early-authorization/collection-outcome characterizations; Behavior 4 production oracle |
| `OUT1` | Detection Engine → `system::sed_analyzer` | borrowed post-executable argv; borrowed analyzer fact record returns | Behaviors 1-2 analyzer tests; Behavior 3 dispatch-disconnection proof |
| `OUT2` | collection adapter → evaluator-owned bounded reader/filesystem | `Path::new(borrowed -f operand)`, project path; exact `Result<String, String>` returns | Behavior 0 exact-error cases; Behavior 3 file-safety/resource tests |
| `OUT3` | collection adapter → `system::sed_analyzer` | successfully loaded UTF-8 sed program; ordered semantic sources return | Behaviors 1 and 3 analyzer/program tests plus evaluator file smoke tests |
| `OUT4` | sed consumer → private recursive Detection Engine entrypoint | static shell text, POSIX dialect, depth + 1, inherited automated-stdin and full context | Behavior 0 nested-state/completeness cases; Behavior 4 evaluator matrix |
| `OUT5` | sed consumer → Allowlist domain | separate stable pack/pattern identity and project path; `Option<AllowlistHit<'_>>` returns | Behavior 0 metadata/two-accumulator cases |
| `OUT6` | Detection Engine → Rule Packs | exact unchanged merged Phase 2 contract, recorded after prerequisite landing; raw outcome returns to the landed evaluator mapping before fallback decisions | Existing Phase 2 closure tests plus Behavior 4 fallthrough regressions |
| `AG1` | Detection Engine → original caller | exact ten-field terminal `EvaluationResult` | Behaviors 0, 4, hook-process, and retained corpus tests |

## Data-Flow Diagrams

### DFD 1: Raw Command to Ordered Pack-Owned Sed Facts

```mermaid
flowchart TD
    RAW["Raw outer command + optional project path + shared deadline"] --> PRELUDE{"existing block/allow/self-inspection<br/>or initial deadline terminal?"}
    PRELUDE -->|yes| PRELUDE_RESULT["existing terminal EvaluationResult"]
    PRELUDE -->|continue| EARLY{"may recurse before ordinary authorization<br/>and whole command is allow-once/exact/prefix/pattern authorized?"}
    EARLY -->|yes| EARLYALLOW["terminal allowed EvaluationResult<br/>before nested or sed work"]
    EARLY -->|no / not applicable| PREFILTER{"contains case-insensitive sed bytes?"}
    PREFILTER -->|no| EMPTY["empty source collection"]
    PREFILTER -->|yes| PRESEG{"deadline and initial<br/>work-byte budget available?"}
    PRESEG -->|no| INDET["SedCollectionOutcome::Indeterminate"]
    PRESEG -->|yes| SEGMENTS["evaluator command_segment_ranges"]
    SEGMENTS --> POSTSEG{"deadline still valid and<br/>ranges.len() <= 32?"}
    POSTSEG -->|no| INDET
    POSTSEG -->|yes| RANGECHECK{"next existing range and<br/>deadline/work available?"}
    RANGECHECK -->|no more ranges| COMPLETE["SedCollectionOutcome::Complete<br/>ordered source accumulator"]
    RANGECHECK -->|budget unavailable| INDET
    RANGECHECK -->|next range| TOKENS["charge segment bytes;<br/>evaluator command_tokens"]
    TOKENS --> ADMIT{"exact executable basename sed or sed.exe?<br/>assignments / bounded exec handled"}
    ADMIT -->|no or tokenization failure| NEXTSEG["next segment"]
    ADMIT -->|yes| PREARGS{"deadline + argv work bytes available?"}
    PREARGS -->|no| INDET
    PREARGS -->|yes| ARGV["post-executable Vec<String> argv"]
    ARGV --> ANALYZE["charge argv bytes; OUT1 SedCliAnalyzer::analyze_args"]
    ANALYZE --> POSTARGS{"deadline valid after analyzer return?"}
    POSTARGS -->|no| INDET
    POSTARGS -->|yes| SANDBOX{"active --sandbox before --?"}
    SANDBOX -->|yes| NOFACTS["no executable source facts"]
    SANDBOX -->|no| FACTS["SedCliAnalysis<'args>"]
    FACTS --> INLINE["append ordered inline Static / Unverified sources"]
    INLINE --> FILES{"next borrowed program-file operand?"}
    FILES -->|no more files| NEXTSEG
    FILES -->|next file| FILEBOUND{"file-count/work-byte bounds<br/>and deadline available?"}
    FILEBOUND -->|no| INDET
    FILEBOUND -->|yes| COMPOUND{"more than one command segment?"}
    COMPOUND -->|yes| TOCTOU["append Unverified for each operand<br/>do not read"]
    COMPOUND -->|no| READ["OUT2 exact bounded read<br/>Path::new(operand), project_path"]
    READ --> READRESULT{"Result<String, String>"}
    READRESULT -->|opaque Err(String)| POSTREADERR{"deadline valid immediately after read?"}
    POSTREADERR -->|no| INDET
    POSTREADERR -->|yes| READFAIL["append stable prefix + exact error text"]
    READRESULT -->|loaded UTF-8 text| POSTREADOK{"deadline valid; charge/check cumulative<br/>program + work bytes?"}
    POSTREADOK -->|no| INDET
    POSTREADOK -->|yes| PROGRAM["OUT3 SedCliAnalyzer::analyze_program"]
    PROGRAM --> POSTPROGRAM{"deadline valid after analyzer return?"}
    POSTPROGRAM -->|no| INDET
    POSTPROGRAM -->|yes| PROGRAMFACTS["append ordered program Static / Unverified sources"]
    TOCTOU --> FILEDONE["file operand complete"]
    READFAIL --> FILEDONE
    PROGRAMFACTS --> FILEDONE
    FILEDONE --> FILES
    NEXTSEG --> RANGECHECK
    NOFACTS --> NEXTSEG
    COMPLETE --> QUICK{"collection nonempty?"}
    QUICK -->|yes| CONTINUE["suppress indexed, non-indexed,<br/>and normalized quick-reject exits"]
    QUICK -->|no| NORMAL["retain ordinary quick-reject behavior"]
    INDET --> RESULTINDET["EvaluationResult::indeterminate_due_to_budget<br/>before quick rejection"]
```

The collector, not the analyzer, owns cross-segment ordering and the
inline-before-file-derived merge. The analyzer owns only GNU sed argv/program
grammar and semantic classification.

### DFD 2: Ordered Sed Facts to the Caller-Visible Decision

```mermaid
flowchart TD
    EARLYNOTE["early whole-command authorization for<br/>pre-ordinary recursive envelopes already missed"] --> SOURCES
    SOURCES["Complete ordered Vec<SedShellSource>"] --> OUTERAUTH["later ordinary outer allow-once and<br/>exact/prefix/pattern authorization"]
    OUTERAUTH -->|outer command allowed| OUTERALLOW["terminal allowed EvaluationResult"]
    OUTERAUTH -->|not allowed| NEXT["next source in order"]
    NEXT --> DEADLINE{"deadline valid and at least<br/>one PATTERN_MATCH budget remains?"}
    DEADLINE -->|no| INDET["terminal Indeterminate<br/>skipped_due_to_budget"]
    DEADLINE -->|yes| KIND{"SedShellSource kind"}
    KIND -->|Static shell text| RECURSE["OUT4 recursive full evaluator<br/>POSIX, depth + 1"]
    RECURSE -->|nested Deny| MAPDENY["preserve every other result/match field<br/>prefix sed reason; clear span"]
    RECURSE -->|is_indeterminate OR skipped_due_to_budget| INCOMPLETE["terminal original incomplete<br/>EvaluationResult unchanged"]
    RECURSE -->|nonterminal| MORE{"more sources?"}
    KIND -->|Unverified detail| PACKON{"core.filesystem enabled?"}
    PACKON -->|no| MORE
    PACKON -->|yes| RULEALLOW["OUT5 path-aware lookup for<br/>core.filesystem:sed-exec-unverified"]
    RULEALLOW -->|no hit| SYNTHDENY["terminal High-severity<br/>stable unverified denial"]
    RULEALLOW -->|AllowlistHit| RECORD["record first sed/heredoc hit once<br/>copy layer + clone entry.reason"]
    RECORD --> MORE
    MORE -->|yes| NEXT
    MORE -->|no| ORDINARY["OUT6 ordinary Pack::check_with_allowlist flow"]
    ORDINARY --> RAWOUT["exact landed Phase 2 PackCheckOutcome"]
    RAWOUT --> MAPORDINARY["evaluator-owned Phase 2 mapping<br/>to ordinary EvaluationResult + accumulator"]
    MAPORDINARY --> MAPOUTCOME{"mapped ordinary decision<br/>and override state"}
    MAPOUTCOME -->|Deny| PACKDENY["ordinary pack result wins<br/>effective mode preserved"]
    MAPOUTCOME -->|Indeterminate| INDET
    MAPOUTCOME -->|ordinary override| ORDINARYALLOW["ordinary allowlist override supersedes<br/>earlier sed/heredoc hit"]
    MAPOUTCOME -->|clean Allow, no ordinary override| FALLBACK{"earlier sed/heredoc hit exists?"}
    FALLBACK -->|yes| SEDFALLBACK["allowed by earlier sed/heredoc hit"]
    FALLBACK -->|no| FINALALLOW["existing clean allowed result"]
    MAPDENY --> RESULT["caller-visible EvaluationResult"]
    SYNTHDENY --> RESULT
    PACKDENY --> RESULT
    INDET --> RESULT
    INCOMPLETE --> RESULT
    OUTERALLOW --> RESULT
    FINALALLOW --> RESULT
    ORDINARYALLOW --> RESULT
    SEDFALLBACK --> RESULT
```

## Sequence Diagrams

### Sequence 1: Inline Static Source Crosses the New Analyzer Port

```mermaid
sequenceDiagram
    autonumber
    actor Caller as Hook / CLI caller
    participant Eval as Detection Engine entrypoint
    participant Collect as evaluator collection adapter
    participant Analyzer as OUT1 SedCliAnalyzer
    participant Quick as quick-reject gates
    participant OuterAuth as outer authorization
    participant Consume as sed-source consumer
    participant Nested as OUT4 recursive evaluator

    Caller->>Eval: raw sed command + evaluation context
    Eval->>Eval: block/allow/self-inspection prelude + initial deadline guards
    alt prelude returns terminal result
        Eval-->>Caller: existing terminal EvaluationResult
    else prelude continues
    Eval->>Eval: early whole-command authorization when pre-ordinary recursion is possible
    alt early allow-once/exact/prefix/pattern hit
        Eval-->>Caller: allowed EvaluationResult before collection
    else no early authorization
    Eval->>Collect: command, project_path, shared deadline
    Collect->>Collect: precheck; enumerate segments; recheck deadline/count; tokenize
    Collect->>Analyzer: analyze_args(post-executable argv)
    Analyzer-->>Collect: SedCliAnalysis { inline sources, borrowed file operands }
    Collect->>Collect: enforce named segment/file/byte/work limits and deadline checks
    alt collection deadline/limit exhausted
        Collect-->>Eval: SedCollectionOutcome::Indeterminate
        Eval-->>Caller: Indeterminate, skipped_due_to_budget
    else collection complete
    Collect-->>Eval: Complete(ordered nonempty SedShellSource collection)
    Eval->>Quick: evaluate indexed / non-indexed / normalized exits
    Quick-->>Eval: continue because sed source collection is nonempty
    Eval->>OuterAuth: allow-once + exact/prefix/pattern checks
    alt outer command is authorized
        OuterAuth-->>Caller: allowed EvaluationResult
    else outer command is not authorized
        Eval->>Consume: ordered sed sources + shared context
        Consume->>Consume: deadline / remaining-budget check
        Consume->>Nested: private inner evaluator, Posix, depth + 1, inherited automated-stdin
        alt nested denial
            Nested-->>Consume: denied EvaluationResult
            Consume->>Consume: preserve all fields except prefix reason and clear span
            Consume-->>Caller: transformed denial
        else nested is_indeterminate or skipped_due_to_budget
            Nested-->>Consume: incomplete EvaluationResult
            Consume-->>Caller: original incomplete EvaluationResult unchanged
        else nested nonterminal result
            Nested-->>Consume: nonterminal EvaluationResult
            Consume->>Consume: continue with next sed source
        end
    end
    end
    end
    end
```

### Sequence 2: `-f` Operand Leaves and Re-enters Pack-Owned Classification

```mermaid
sequenceDiagram
    autonumber
    participant Eval as Detection Engine
    participant Collect as evaluator collection adapter
    participant Analyzer as OUT1/OUT3 SedCliAnalyzer
    participant Reader as OUT2 bounded reader
    participant FS as project/current-dir filesystem

    Eval->>Collect: raw command, project_path, shared deadline
    Collect->>Collect: precheck; enumerate ranges; postcheck count/deadline; tokenize exact sed
    Collect->>Analyzer: analyze_args(post-executable argv)
    alt active --sandbox before --
        Analyzer-->>Collect: empty executable-source facts
        Collect-->>Eval: no sources from this sed invocation
    else sandbox inactive or occurs after --
        Analyzer-->>Collect: ordered inline sources + borrowed program-file operands
        Collect->>Collect: append inline sources first
        alt compound command
            loop each returned program-file operand
                Collect->>Collect: append stable Unverified detail without reading
            end
        else single command segment
            loop each returned program-file operand
                Collect->>Collect: check deadline, file-count, cumulative-byte, work bounds
                Collect->>Reader: Path::new(operand), project_path
                Reader->>FS: no-follow/nonblocking bounded regular-file read
                alt safe UTF-8 program loaded
                    FS-->>Reader: program text
                    Reader-->>Collect: Ok(String)
                    Collect->>Collect: immediately recheck deadline and charge exact loaded bytes
                    Collect->>Analyzer: analyze_program(program text)
                    Analyzer-->>Collect: ordered Static / Unverified sources
                else unsafe or unreadable input
                    FS-->>Reader: owned reader error
                    Reader-->>Collect: Err(String)
                    Collect->>Collect: immediately recheck deadline; append stable prefix + exact error
                end
            end
        end
        Collect-->>Eval: Complete(inline sources followed by file-derived sources)
    end
```

### Sequence 3: Unverified Source, Allowlist Accumulation, and Ordinary Fallthrough

```mermaid
sequenceDiagram
    autonumber
    participant Eval as Detection Engine
    participant Consume as sed-source consumer
    participant Deadline as shared Deadline
    participant Allow as OUT5 LayeredAllowlist
    participant Nested as OUT4 recursive evaluator
    participant Packs as OUT6 Pack.check_with_allowlist

    Eval->>Consume: ordered sources after outer authorization
    loop each source in order
        Consume->>Deadline: expired? remaining < PATTERN_MATCH?
        alt budget exhausted
            Deadline-->>Consume: exhausted
            Consume-->>Eval: Indeterminate, skipped_due_to_budget
        else Unverified source and core.filesystem disabled
            Deadline-->>Consume: available
            Consume->>Consume: ignore source and continue
        else Unverified source and core.filesystem enabled
            Deadline-->>Consume: available
            Consume->>Allow: match_rule_at_path(core.filesystem, sed-exec-unverified, project_path)
            alt no allowlist hit
                Allow-->>Consume: none
                Consume-->>Eval: stable High-severity denial
            else rule allowlisted
                Allow-->>Consume: AllowlistHit { layer, entry }
                Consume->>Consume: record first sed/heredoc hit if absent; continue
            end
        else later Static source
            Deadline-->>Consume: available
            Consume->>Nested: private inner evaluator, Posix, depth + 1, inherited state
            alt later source denies
                Nested-->>Consume: denied EvaluationResult
                Consume-->>Eval: nested denial wins over recorded sed allowlist hit
            else nested is_indeterminate or skipped_due_to_budget
                Nested-->>Consume: incomplete EvaluationResult
                Consume-->>Eval: propagate unchanged
            else source is nonterminal
                Nested-->>Consume: nonterminal EvaluationResult
                Consume->>Consume: continue
            end
        end
    end
    opt no sed source terminates evaluation
        Consume-->>Eval: none
        Eval->>Packs: exact merged Phase 2 check_with_allowlist contract
        Packs-->>Eval: exact merged Phase 2 outcome (opaque here)
        Eval->>Eval: map with landed Phase 2 adapter to ordinary EvaluationResult + override
        alt mapped ordinary result is Deny or Indeterminate
            Eval->>Eval: return terminal result; do not apply earlier semantic fallback
        else mapped ordinary result has an allowlist override
            Eval->>Eval: return ordinary override; it supersedes earlier sed/heredoc hit
        else mapped ordinary result is clean Allow with no override
            Eval->>Eval: fall back to earlier sed/heredoc hit, if any
        end
    end
```

## What We Are Not Doing

- No new sed syntax support, rule renames, severity changes, or error-message
  rewrites. The named aggregate limits and terminal ordinary-result precedence
  are deliberate fail-closed additions: overloads become `Indeterminate`, and
  a later ordinary `Deny`/`Indeterminate` can no longer be converted to Allow by
  an earlier sed/heredoc allowlist fallback.
- No movement of deadline, allowlist, recursive evaluation, or final decision construction into Rule Packs.
- No change from the current splitter to dialect-aware splitting.
- No relocation of `core.filesystem:sed-exec-unverified` pattern registration,
  docs row, or suggestion registry entry. A narrow edit to
  `src/packs/core/filesystem.rs` makes its existing metadata the canonical
  crate-visible source of truth.
- No unrelated DB, Snowflake, PowerShell/cmd, launcher, context-sanitizer, or indirect-input refactor.
- No implementation is performed as part of plan review. The now-approved
  implementation remains a separately coordinated task and must use the
  committed prerequisite interfaces verified by the fresh reviewer.

## Testing Strategy

- **Framework:** Rust inline `#[cfg(test)]` unit tests plus the existing regression corpus.
- **Analyzer unit tests:** live beside `src/packs/system/sed_analyzer.rs`; cover happy path, edge cases, and error classification.
- **Evaluator integration tests:** remain inline in `src/evaluator.rs`; prove call placement, quick-reject suppression, recursive evaluation, allowlisting, pack gating, deadline propagation, and result attribution.
- **Collector boundary tests:** remain inline in `src/evaluator.rs`; prove every
  named segment/file-count/cumulative-byte/work boundary and an already-expired
  deadline return `Indeterminate` without using a partial fact set. Branch
  coverage plus structural review confirms the required deadline recheck sites
  immediately after synchronous reads and analyzer calls; the cumulative-byte
  case specifically proves that post-read checks occur before program parsing.
- **Real-process hook tests:** extend the existing process/E2E harness with one
  safe sed case and one stable denial in both the rich Claude hook envelope and
  Codex minimal envelope. `dcg test` output is not made a stable contract by
  this plan and needs no new assertion. Add and run these green against the
  current binary before the extraction, then keep them green through the move.
  - `sed_safe_command_is_silent_for_claude_and_codex`
  - `sed_unverified_claude_denial_preserves_rich_fields`
  - `sed_unverified_codex_denial_uses_minimal_envelope` (exit 0, existing stderr
    warning behavior, root object containing only `hookSpecificOutput`, and
    exactly its three currently accepted fields: `hookEventName`,
    `permissionDecision`, and `permissionDecisionReason`)
- **Sanitizer contract tests:** existing tests in `src/context.rs` stay unchanged.
- **Regression corpus:** existing sed safe/deny/heredoc-data cases stay unchanged.
- **Windows:** compile the bounded path/file branch through the installed GNU target; Unix sed command strings remain test data.
- **Performance:** record before/after sed and ordinary quick-reject p99; add a
  repeated-`-f` bounded-work benchmark. The collector's named
  `SED_PREFILTER_WIDTH` value remains three bytes and runs on every command.

## Workflow Closure

The research ClosureMap is a single-node, synchronous value-level map: the
production evaluator call directly returns the observable `EvaluationResult`;
there is no source store, queue, async driver, or independently seedable
downstream read model. Downstream closure classification is therefore LEAF.
LEAF waives no cross-module or process-boundary evidence.

The production seam is guarded by:

1. analyzer unit tests against the canonical port; and
2. retained evaluator/corpus tests that enter through the production evaluation pipeline and assert the returned result;
3. named outer-authorization and ordinary-pack fallthrough production tests;
4. real-process safe/deny hook tests for the rich and Codex-minimal envelopes.

The test suite must not hand-construct an `EvaluationResult` to claim production parity.

Internal `EvaluationResult` parity covers all ten fields. Its nested
`PatternMatch` parity covers pack/pattern identity, severity, source, preview,
explanation, suggestions, and all other fields except the deliberately prefixed
reason and cleared matched span; `AllowlistOverride` layer/reason parity is also
internal.

The rich Claude JSON contract is semantic, not byte-for-byte object ordering:
`permissionDecision`, `ruleId`, `packId`, severity, reason, explanation, and
suggestions/remediation must remain equal when present. The minimal Codex
contract is only the root `hookSpecificOutput` object with
`hookEventName=PreToolUse`, `permissionDecision=deny`, and a nonempty
`permissionDecisionReason` containing the qualified sed rule and stable reason.
It does not promise structured metadata, `skipped_due_to_budget`, or allowlist
fields. Incidental whitespace and JSON member order are not frozen, and dynamic
allow-once codes/hashes are asserted by shape rather than byte value.

## Behavior 0: Characterize missing current behavior before moving code

### Test Specification

Add the following focused behavior-preservation characterizations against the
current implementation before changing production definitions:

1. `sed_analyzer_preserves_source_order` — multiple inline `-e` sources and a program-file source remain in segment order, with inline expressions before files.
2. `sed_analyzer_resolves_relative_program_file_from_project_path` — relative `-f` resolves from the explicit project path; missing/non-regular input becomes `Unverified` with the stable prefix.
3. `sed_analyzer_ignores_non_executable_sed_text_and_active_sandbox` — `echo sed`, executable names containing `sed`, and active `--sandbox` return no source; post-`--` operands remain analyzable.
4. `sed_analyzer_classifies_exact_static_and_unverified_sources` — table-drive exact variants/details for empty direct `e`, runtime expansion, `&`, backreferences, GNU case conversion, and a static replacement.
5. `static_sed_denial_preserves_nested_rule_and_clears_span` — assert nested pack/rule/severity, sed reason prefix, and `matched_span == None`.
6. `unverified_sed_requires_filesystem_pack` — the same dynamic source is ignored without `core.filesystem` and denied with it.
7. `allowlisted_unverified_sed_records_override_and_continues` — only unverified source yields an allowlist override; allowlisted unverified source followed by static destructive source still denies by the nested rule.
8. `sed_source_budget_exhaustion_is_indeterminate` — exercise the source-consumption budget branch with less than one `PATTERN_MATCH` budget remaining; assert `Indeterminate` and `skipped_due_to_budget`.
9. `sed_nested_evaluation_increments_existing_depth` — enter the private inner
   evaluator at `MAX_EMBEDDED_SHELL_DEPTH`; a static sed source must recurse at
   depth + 1 and hit the nesting guard. This fails if the public wrapper resets
   depth.
10. `sed_nested_evaluation_inherits_automated_stdin` — compare inherited state
    `true` and `false` for a static sed source executing interactive `rm -ri`;
    assert only the inherited-input path is classified with automated-stdin
    provenance.
11. `ordinary_allowlist_override_supersedes_earlier_sed_hit` — allowlist both an
    unverified sed rule and a later ordinary destructive rule; assert the final
    override identifies the ordinary rule, pinning the current two-accumulator
    precedence.
12. `outer_authorization_precedes_sed_source_consumption` — table-test
    allow-once, exact, prefix, and pattern authorization with substitution,
    backtick, and backslash triggers; assert the authorized outer envelope
    terminates before nested or sed evaluation.
13. `nonterminal_static_sed_then_outer_pack_hit_denies` proves a nonterminal
    static sed fact reaches OUT6 and preserves the current ordinary denial.
14. `sed_program_file_error_preserves_reader_payload_verbatim` — obtain each
    actual `Err(String)` from `read_indirect_input_file` and assert the sed detail
    is exactly the stable prefix plus that opaque string for missing,
    non-regular, symlink, oversized, non-UTF-8, and open/read-error partitions.
15. `sed_unverified_metadata_matches_registered_rule` — in the pre-move phase,
    compare the current registration with the current final evaluator result;
    after canonical constants are introduced, run the same assertion through
    those constants. Compare pack ID, pattern name, dynamic reason prefix,
    explanation, severity, and suggestions.
16. `sed_nested_denial_preserves_all_other_result_fields` — compare direct
    nested evaluation with the sed-wrapped result; only reason and
    `matched_span` may differ. Assert all ten `EvaluationResult` fields,
    including `bypass_method`, and all other `PatternMatch` fields.
17. `sed_nested_incomplete_result_propagates` — exercise the currently supported
    `indeterminate_due_to_budget` producer and assert both
    `is_indeterminate()` and `skipped_due_to_budget`; after extraction the sed
    consumer must call the established `nested_evaluation_incomplete` predicate
    so future decision-only producers are also complete.

The ordinary-terminal precedence and aggregate collection bounds are new
fail-closed safety requirements. Their tests are intentionally red on current
source and must not be mislabeled as green baseline characterization:

18. `allowlisted_semantic_hit_does_not_override_ordinary_pack_result` is the
    production regression. Table-test an earlier allowlisted sed-unverified hit
    followed by an ordinary match configured for Deny, Warn, and Log effective
    modes; assert the ordinary `PatternMatch`, `decision == Deny`, and
    `effective_mode` survive for unchanged downstream handling. Repeat one Deny
    row with an earlier allowlisted heredoc hit because the corrected fallback
    predicate is shared by heredoc and sed.
    `semantic_allowlist_fallback_selection_is_fail_closed` is a focused unit
    table for the private fallback predicate: clean Allow/no override is true;
    Allow/ordinary override, Deny with Deny/Warn/Log effective modes, and
    Indeterminate are false.
    Hand-constructed results in this focused unit prove only the pure selection
    rule, not production closure; the first test proves production wiring.
19. `sed_collection_expired_before_first_segment_is_indeterminate`.
20. `sed_collection_segment_limit_is_indeterminate`.
21. `sed_collection_file_operand_limit_is_indeterminate`.
22. `sed_collection_cumulative_program_bytes_limit_is_indeterminate`.
23. `sed_collection_work_bytes_limit_is_indeterminate`.
24. `sed_collection_rechecks_limits_after_read_before_program_analysis` — make
    a successful loaded file cross the cumulative cap and contain a destructive
    program; `Indeterminate`, rather than a nested denial, proves the post-read
    limit gate runs before `analyze_program`. Structural/coverage review pins the
    adjacent post-read deadline check required by C1.
25. `repeated_sed_program_files_are_bounded_and_never_allow` — boundary and
    boundary-plus-one repeated `-f` operands complete inside the hook budget;
    the latter is `Indeterminate`.

### TDD Cycle

#### Baseline characterization — Green on current code

Tests 1-17 lock existing behavior and must pass before relocation. A failure
means the test's understanding is wrong; correct the test from source evidence,
not production behavior. Tests 18-25 establish the fail-closed precedence and
resource closures and are the deliberate red phase until terminal ordinary
results, `SedCollectionOutcome`, and the bounds are wired into the sed path.
Before moving any helper, also run the Behavior 2 malformed argv
fixtures against the current three helpers, the Behavior 3 filesystem-snapshot
case against the current collector, and all three real-process hook cases; each
is a green baseline that is reused after extraction.

**Files:** `src/evaluator.rs` test module initially. Use the existing
`evaluate_with_pack_ids*` and `project_allowlists_for_rule` helpers at
`src/evaluator.rs:14145-14214`.

#### Refactor

After the module exists, move only the pure argv/program-classification
portions of cases 3-4 beside the analyzer. Keep file/admission/order portions of
cases 1-3 and all decision/resource-level cases 5-25 in the evaluator test
module.

### Success Criteria

**Automated:** behavior-preservation cases 1-17 are green before and after each
extraction cycle; safety cases 18-25 are demonstrably red before the
precedence/bounded-collector corrections and green afterward. Structural review confirms the sed consumer uses
`nested_evaluation_incomplete`.
**Manual:** inspect the test inputs to ensure each invokes executable sed syntax rather than matching documentation text.

## Behavior 1: `SedCliAnalyzer` implements the exact shared port

### Test Specification

**Given** evaluator-produced post-executable argv containing inline sed source text with direct `e`, `s///e`, addresses/ranges/negation, braces, line-consuming commands, escapes, substitutions, and malformed delimiters,
**When** `SedCliAnalyzer::analyze_args(&args)` is invoked through the canonical `AnalyzeArgs` trait,
**Then** its `SedCliAnalysis<'args>` associated output returns the same ordered `Static`/`Unverified` inline-source data and borrowed program-file operands as the current helpers.

**Edge cases:** empty program; no-space `e`; two addresses; alternate-delimiter address; `#`/`a`/`c`/`i`/`r`/`R`/`w`/`W`; escaped delimiter; unescaped `&`; numeric backreference; `\L`/`\l`/`\U`/`\u`/`\E`; unknown/dangling escape; unmatched quote; `$`/backtick inside versus outside single quotes; `w/W` flag tail.

Add `analyze_args_is_deterministic_and_does_not_mutate_argv` and
`analyze_program_is_deterministic_and_returns_owned_sources`. Repeated calls
with byte-identical inputs must compare equal. Drop the temporary program
buffer before asserting returned sources to prove their strings are owned.

### TDD Cycle

#### Red

Create `src/packs/system/sed_analyzer.rs` with inline tests importing `crate::packs::AnalyzeArgs` and calling `SedCliAnalyzer.analyze_args(&args)`. Add a compile-time assertion that its associated analysis type borrows from the argv. Tests fail to compile because the module/implementation does not exist.

#### Green

After the Redis prerequisite lands and this plan records its actual signature,
add the zero-sized `SedCliAnalyzer` and implement that exact merged
`AnalyzeArgs` port. Use the crate-visible declarations and owned
`analyze_program(&self, &str) -> Vec<SedShellSource>` surface pinned above;
keep parser helpers private. Move, without semantic edits, the current source
type and pure sed-language helpers from
`src/evaluator.rs:8185-8189,8551-8823`.

#### Refactor

Remove the moved definitions from `evaluator.rs`. Preserve exact strings and ordering. Do not generalize the parser during the ownership move.

### Success Criteria

**Automated:** new module tests and retained evaluator sed tests pass.
**Structural:** pure sed grammar helpers exist only in `sed_analyzer.rs`.

## Behavior 2: Pack-owned GNU sed argv parsing preserves option arity

### Test Specification

**Given** positional, separate, attached, long, and clustered GNU sed `-e`, `-f`, and `-l` forms, plus `--` and `--sandbox`,
**When** the post-executable argv is analyzed through the canonical shared port,
**Then** expression values, program-file paths, and sandbox state match the current implementation exactly.

**Edge cases:** multiple expressions/files; `-ne SCRIPT`; `-neSCRIPT`; `-nfPATH`; `--expression=`; `--file=`; `--line-length=`; option-consuming flag at cluster end; `--sandbox` before and after `--`; `-e '-f'` where `-f` is expression text.

The malformed/incomplete argv table is contractual and infallible:

| Input class | Required current result |
|---|---|
| missing operand after `-e`/`--expression`, `-f`/`--file`, or `-l`/`--line-length` | no new fact for the missing value; preserve any earlier facts |
| empty `--expression=` | empty script contributes no shell fact |
| empty `--file=` | no program-file operand |
| empty `--line-length=` | the option itself contributes no fact; with no explicit expression/file, the first later non-option remains the positional program |
| unknown long option or unknown short cluster | skip the unknown option; with no earlier explicit expression/file, analyze the first later non-option as the positional program |
| lone `-` | alone returns no facts/files; with a later non-option and no explicit expression/file, that later token is the positional program |
| `--` followed by `-f` | end option parsing; `-f` becomes the positional program token, produces no shell fact, and is not returned as a file operand |
| `--sandbox` before/after `--` | before `--`, return no executable facts/files; after `--`, do not activate sandbox and treat it under positional-program rules |
| `-e -f` | treat `-f` as expression text; it produces no shell fact and no file operand |
| valid operand followed by missing arity option | retain the valid partial result |
| cluster containing `e`/`f`/`l` | preserve first arity-bearing option and attached-tail/next-argument consumption exactly |

Each row must contain explicit input/output fixtures derived from the current
helpers before relocation; “no panic” alone is insufficient.

### TDD Cycle

#### Red

First run the exact argv table green against the current
`sed_sandbox_option_is_active`, `sed_expression_scripts`, and
`sed_program_files` helpers and record those outputs as fixtures. Then move the
same table beside `sed_analyzer.rs`; it fails to compile/run until the parser is
ported. Do not derive expected values from the new implementation.

#### Green

Move `sed_sandbox_option_is_active`, `sed_expression_scripts`, and
`sed_program_files` from `src/evaluator.rs:8232-8281,8389-8549` without
behavior changes.

#### Refactor

**Decision: retain the three private argv state machines in this PR.** They do
not have one interchangeable state model: sandbox discovery terminates at `--`
and can short-circuit the entire analysis; expression discovery continues past
`--` to positional-program semantics and tracks whether any explicit
expression/file suppresses that positional program; file discovery stops at
`--`, has no positional-program output, and borrows only file operands. Their
malformed partial-result and first arity-bearing cluster consumption also
differ. Consolidating them during an ownership extraction would therefore mix
behavior change with relocation. Add module documentation stating these
differences and keep the exhaustive happy-path/malformed table as evidence.
Any later consolidation requires its own reviewed change. Use the pinned
`SED_PREFILTER_WIDTH = 3` and `MAX_SED_ADDRESSES = 2` constants without changing
their values. Do not rewrite idiomatic iterator consumption such as
`while let Some(flag) = chars.next()`.

### Success Criteria

**Automated:** argv tables green; existing sandbox and program-file integration cases green.
**Structural:** no GNU sed option parser remains in `evaluator.rs`; the three
retained analyzer-private state machines document their distinct semantics,
and named structural constants are recorded.

## Behavior 3: The evaluator collection adapter delegates sed grammar and preserves bounded file semantics

### Test Specification

**Given** a raw compound command and project path,
**When** the evaluator segments/tokenizes it, invokes
`SedCliAnalyzer::analyze_args` for each executable `sed`, resolves returned
program-file operands with the existing bounded reader, calls the pack-owned
program classifier, and accounts the shared deadline and named aggregate
limits,
**Then** it returns `Complete` with current segment/source order for bounded
inputs, resolves a single-segment `-f` through the reader, marks every
compound-command `-f` source unverified without reading it, and returns
`Indeterminate` before partial facts escape when a deadline or limit is reached.

**Edge cases:** case-insensitive executable/path/`.exe` normalization; leading assignments; bounded nested `exec`; shell tokenization failure; relative and absolute files; symlink/non-regular/missing/oversized/non-UTF-8 input; more than one command segment; inert occurrences of the bytes `sed`.

Add `sed_file_collection_observes_each_filesystem_snapshot`: mutate a program
file between two collection calls and assert each call reflects its own read.
Within one call, repeated operands retain ordered individual reads; no cache or
deduplication is permitted.

### TDD Cycle

#### Red

Move only pure argv/program-classification portions of characterization cases 3-4 to the analyzer's inline tests. Keep cases 1-3's executable-admission, source-order, project-path, and file-safety assertions in evaluator integration tests because those cross evaluator-owned shell and filesystem seams. The analyzer tests fail until the port implementation exists; disconnecting the analyzer dispatch must make the integration cases fail.

#### Green

Register `sed_analyzer` in `src/packs/system/mod.rs`. Split
`collect_sed_shell_sources` at `src/evaluator.rs:8191-8230` rather than moving
it wholesale:

- keep the three-byte prefilter, `command_segment_ranges`, `command_tokens`, exact executable admission, compound-command determination, project-path handling, and `read_indirect_input_file` calls in the evaluator;
- change the private adapter to
  `collect_sed_shell_sources(command, project_path, deadline) -> SedCollectionOutcome`;
- use saturating counters for the named 32-segment, 32-file, 256 KiB
  cumulative-program, and 384 KiB work-byte bounds; check deadline/work before
  `command_segment_ranges`, then immediately recheck the deadline and
  `segment_ranges.len() <= 32`; thereafter check the shared deadline and
  appropriate bound before every segment tokenization, analyzer dispatch, and
  file dispatch, and immediately after every synchronous read/analyzer return;
- replace `sed_sandbox_option_is_active`, `sed_expression_scripts`, and `sed_program_files` calls with one `SedCliAnalyzer::analyze_args(&args)` invocation;
- append the associated output's inline sources first, then its program-file-derived sources, matching current ordering;
- for a compound command, convert each returned program-file operand directly to the existing unverified detail without reading it;
- for a single segment, call
  `read_indirect_input_file(Path::new(program_file), project_path)` exactly once,
  bind the effect before branching, and preserve the opaque error payload:

  ```rust
  let read_result = read_indirect_input_file(Path::new(program_file), project_path);
  match read_result {
      // existing ordered Ok/Err mapping
  }
  ```

  On `Ok`, charge exact bytes and recheck the deadline before
  `SedCliAnalyzer::analyze_program`; on `Err(detail)`, append the stable prefix
  plus `detail` verbatim. Do not categorize or rewrite the reader error.

Preserve all current source-loader guarantees:

- project-path/current-directory fallback;
- symlink and non-regular rejection;
- Unix `O_NOFOLLOW | O_NONBLOCK` behavior;
- 256 KiB cap;
- UTF-8 requirement;
- compound-command time-of-check classification without reading the file.

Analyzer methods are deterministic for identical bytes; filesystem collection
is only a best-effort snapshot. Relative paths may depend on process CWD when
no project path is supplied, external mutation can race a read, Unix retains
open-time `O_NOFOLLOW`, and Windows retains the current pre-open symlink check.
Repeated operands remain ordered reads—do not deduplicate or cache them, because
that would change snapshot semantics.

#### Refactor

Remove only the old sed grammar from `evaluator.rs`. Retain the collection
adapter as Detection Engine orchestration; rename it only if the new name
clarifies that role. Keep file I/O outside the `match` scrutinee as shown above
so its count/order/error is explicit. Do not extend the port or add a pack
callback for tokenizer/source-loader/deadline access.

### Success Criteria

**Automated:** analyzer argv/program tests, evaluator admission/order/file tests,
and all collection deadline/limit boundary tests are green on Linux; the
Windows compile-check passes.
**Structural:** `collect_sed_shell_sources` contains no option/program grammar,
returns the bounded outcome, performs no I/O in a control expression, and
introduces no duplicate reader/tokenizer or packs→evaluator reference.

## Behavior 4: The production evaluator consumes the shared analyzer without unplanned drift

### Test Specification

**Given** the complete current sed test matrix,
**When** commands run through the production evaluator,
**Then** the early and later outer-authorization branches, quick-reject forcing,
recursive POSIX evaluation, stable unverified denial, two-accumulator allowlist
precedence, pack gating, deadline propagation, and final rule attribution are
unchanged for inputs outside the two declared safety corrections; terminal
ordinary Deny/Indeterminate precedence and bounded-collection overloads fail
closed as specified.

### TDD Cycle

#### Red / migration oracle

Behavior-preservation cases 1-17 and existing integration tests are the
migration oracle; any red there is a defect and no expected output is updated.
Safety cases 18-25 are the separate intentional-red set and turn green only from
the declared terminal-result/resource corrections.

#### Green

Preserve the existing early whole-command authorization branch before nested
launcher/substitution/heredoc/sed work. At the existing collection point
(`src/evaluator.rs:6283-6288`), preserve the evaluator adapter call before all three
quick-reject branches. Inside that adapter, invoke the merged shared
`AnalyzeArgs` implementation only after the evaluator has identified executable
`sed` and produced post-executable argv. Map
`SedCollectionOutcome::Indeterminate` immediately to
`EvaluationResult::indeterminate_due_to_budget()`; only `Complete(sources)` may
participate in quick-reject forcing and later authorization.

At the existing consumption point (`src/evaluator.rs:6479-6495`), translate
pack-owned analyzer output into evaluator-owned orchestration:

- check the shared deadline before each result;
- recursively evaluate static shell text only through
  `evaluate_command_with_pack_order_deadline_at_path_inner`, passing POSIX,
  `nested_command_depth + 1`, and unchanged `inherited_automated_stdin`; never
  call the public dialect wrapper;
- propagate a nested result unchanged when
  `nested_evaluation_incomplete(&result)` is true
  (`is_indeterminate() || skipped_due_to_budget`);
- on a nested denial, change only `pattern_info.reason` and
  `pattern_info.matched_span`; preserve every other `PatternMatch` and all ten
  `EvaluationResult` fields;
- apply the stable unverified rule only when `core.filesystem` is enabled;
- use path-aware rule allowlisting returning `Option<AllowlistHit<'_>>`, copy its
  layer and clone `hit.entry.reason` into the existing sed/heredoc accumulator, and preserve
  deny-wins behavior;
- fall through to ordinary pack evaluation when no result terminates evaluation.

Consume the exact landed Phase 2 OUT6 contract without guessing or changing its
signature. Preserve the independent ordinary `first_allowlist_hit`: an ordinary
override supersedes the earlier sed/heredoc hit, and only an ordinary result
whose decision is clean `Allow` and which has no override falls back to the
earlier hit. Return ordinary `Deny` (including Warn/Log effective modes) and
`Indeterminate` first; downstream effective-mode handling remains unchanged. This is the
intentional fail-closed precedence correction characterized separately from the
behavior-preserving migration oracle.

Use `SedCliAnalysis` as the merged trait's associated output and the canonical
`core.filesystem` constants for the synthetic rule plus the sed-analyzer
constants for file/compound/nested details. Do not recreate sed parsing or
hard-code a second metadata contract in the evaluator.

#### Refactor

Rename/generalize the retained consumer only if the resulting function
expresses Detection Engine concepts rather than sed syntax. Remove evaluator
ownership of `SED_EXEC_UNVERIFIED_RULE` and import all synthetic-rule metadata
from `core.filesystem` and orchestration text from `system::sed_analyzer`, while
keeping result construction in the evaluator.

### Success Criteria

**Automated:** all evaluator sed tests, sanitizer tests, and corpus cases retain
the explicit stable fields listed under Workflow Closure. Named production
tests prove early exact/prefix/pattern/allow-once termination, both ordinary
fallthrough edges, sed/heredoc terminal-result precedence, the two-allowlisted
override precedence, nested state/completeness, and metadata parity. Real-process safe/deny tests prove rich and
Codex-minimal hook envelopes.
**Structural:** the evaluator contains orchestration only; the pack contains sed knowledge only.

## Behavior 5: Remove the old cluster and prove performance/coverage parity

### Test Specification

**Given** the completed extraction and bounded collector,
**When** structural, full-suite, cross-platform, coverage, hook-process, and
benchmark gates run,
**Then** no old sed analyzer definition remains, stable bounded-input results
do not change, overloads return `Indeterminate`, coverage thresholds remain
satisfied, and ordinary/sed evaluation latency does not regress.

### TDD Cycle

#### Red

Run structural searches before cleanup; they still find the old local helpers or duplicate definitions.

#### Green

Manually remove only the now-unused definitions/imports/constants from `evaluator.rs`. Do not use script-based code transformations.

#### Refactor

Run formatting and Clippy, remove dead imports, and ensure module docs describe
the ownership boundary. Confirm the documented decision to retain the three
semantically distinct argv state machines. Add static, unverified, repeated-`-f`
boundary, and repeated-`-f` boundary-plus-one cases to the existing
full-evaluator benchmark that already measures this pipeline; do not create a
duplicate harness. Require the overload case to finish inside the hook budget
and investigate any repeatable p99 regression.

### Success Criteria

**Structural searches:**

```bash
rg -n 'fn (sed_sandbox_option_is_active|sed_expression_scripts|sed_program_files|sed_script_shell_sources|skip_sed_addresses|parse_sed_substitution_shell_source|sed_shell_command_is_static|decode_static_sed_replacement|parse_sed_substitution_flags|find_unescaped_byte|next_sed_statement|sed_line_end)' src/evaluator.rs
rg -n 'crate::evaluator|evaluator::' src/packs/system/sed_analyzer.rs
rg -n 'AnalyzeArgs' src/packs src/evaluator.rs
rg -n 'SedCliAnalyzer|analyze_args|analyze_program|read_indirect_input_file|command_tokens' src/evaluator.rs src/packs/system/sed_analyzer.rs
```

The first two commands must return no forbidden ownership leaks. The third must show one canonical shared definition and its implementations/callers, not multiple port definitions. The fourth must show the intended direction: evaluator tokenization/file reading around calls into the pack analyzer, with no inverse dependency.

## Test Placement Plan

| Current coverage | Final location | Reason |
|---|---|---|
| `sed_executable_scripts_are_evaluated_as_shell_commands` (`evaluator.rs:15794-15826`) | retain in evaluator | proves production pipeline and recursive result |
| `input_dependent_sed_execution_fails_closed_with_stable_rule` (`15829-15849`) | retain in evaluator | pins final pack/rule/severity |
| `sed_line_consuming_commands_do_not_manufacture_exec_sources` (`15852-15863`) | move to analyzer inline tests | pure sed grammar |
| `sed_program_files_are_inspected_for_shell_execution` (`15866-15919`) | split | argv/classification in analyzer; safe/dangerous/compound smoke in evaluator |
| Behavior 0 nested-state, authorization, precedence, metadata, exact-error, and resource cases | retain in evaluator | exercise private orchestration and real production ordering |
| malformed/incomplete argv and analyzer determinism/ownership tables | analyzer inline tests | pure infallible argv/program contract |
| rich Claude and Codex-minimal safe/deny sed cases | `tests/e2e_real_service.rs` | real-process agent-facing closure |
| sanitizer sed tests (`context.rs:3458-3524`) | unchanged | cross-module masking contract |
| corpus sed cases (`tests/corpus/edge_cases/quoting.toml:169-189`, `false_positives/heredoc_data.toml:49-61`) | unchanged | end-to-end regression oracle |

## File-Level Change Plan

- **Introduce** `src/packs/system/sed_analyzer.rs`: canonical shared-port implementation, pack-owned source/result data, GNU sed argv/program parser, inline tests.
- **Modify** `src/packs/system/mod.rs`: register the analyzer module with canonical visibility.
- **Modify** `src/packs/core/filesystem.rs`: expose the existing synthetic sed
  registration metadata as the one crate-visible source of truth, make
  `create_pack().id` consume `CORE_FILESYSTEM_PACK_ID`, and replace only the sed
  macro invocation with explicit `DestructivePattern` construction so the
  constants compile; no value changes.
- **Modify** `src/evaluator.rs`: delegate from the current collection adapter to
  `SedCliAnalyzer`, add `SedCollectionOutcome` and named aggregate bounds,
  retain raw-shell/file/deadline/allowlist/recursive orchestration, consume
  canonical core-filesystem and sed-analyzer metadata, add decision/resource
  characterizations, and remove moved definitions/tests/imports.
- **Do not modify** the merged canonical shared-port definition in
  `src/packs/mod.rs` as part of the sed PR. Use the merged extension mechanism
  unchanged; under the current reviewed proposal, `SedCliAnalysis<'args>` is
  the trait's associated output.
- **Extend** the existing full-evaluator benchmark (choose
  `benches/heredoc_perf.rs`, `benches/hook_latency.rs`, or its post-prerequisite
  successor at implementation time) with static, unverified, and repeated-file
  boundary cases.
- **Modify** `tests/e2e_real_service.rs` for rich Claude and Codex-minimal sed
  safe/deny hook closure; reuse its `RealServiceEnv`/`run_hook` harness.
- **Do not change** `src/context.rs`, corpus TOML, docs, or suggestions except
  for compile/path references. Rule IDs, metadata values, and bounded-input
  behavior remain fixed.

## Verification Commands

### Focused Red/Green loop

```bash
cargo test --lib sed_ -- --nocapture
cargo test --lib input_dependent_sed_execution_fails_closed_with_stable_rule -- --nocapture
cargo test --lib sanitize_masks_sed -- --nocapture
cargo test --lib sanitize_keeps_shell_code_inside_sed_script_visible -- --nocapture
cargo test --test regression_corpus corpus_false_positives_isomorphism -- --nocapture
cargo test --test regression_corpus corpus_edge_cases_isomorphism -- --nocapture
cargo test --test e2e_real_service sed_ -- --nocapture
```

### Mandatory repository gates

```bash
cargo check --all-targets
cargo clippy --all-targets -- -D warnings
cargo fmt --check
cargo test
./scripts/e2e_test.sh
```

### Feature/platform gates

```bash
cargo check --all-targets --no-default-features
cargo check --target x86_64-pc-windows-gnu --lib
```

### Coverage/performance gates

- Confirm CI thresholds remain at overall ≥70%, `src/evaluator.rs` ≥65%, and `src/hook.rs` ≥70%.
- Record before/after p50 and p99 for an ordinary quick-reject command, a static
  destructive sed payload, an unverified sed payload, and repeated-`-f`
  boundary/boundary-plus-one payloads.
- Require both repeated-file cases to complete within the 200 ms hook budget;
  boundary-plus-one must be `Indeterminate`, never `Allow`.
- The PRD requires no hook-mode p99 regression. Treat noise within the repository's established benchmark tolerance as unchanged; investigate any repeatable regression before merge.

The review-session baseline `cargo test --lib sed_ -- --nocapture` passed 32
tests with 0 failures on commit `5e6c2ebf12151501505a8c10d3885ba3d72ab724`.
Re-run it after rebasing onto the prerequisite commits because that recorded
result predates both merged interfaces.

## Implementation Sequencing and Agent Mail Coordination

The four Phase 3 analyzer extractions all modify `src/evaluator.rs`; nominally different definition ranges do not make their call-site/helper edits independent.

Required sequence:

1. Land Phase 2 Issue #2.
2. Land Redis/template extraction and the canonical `AnalyzeArgs` port.
3. Serialize the remaining analyzer PRs. Before sed begins, rebase on all earlier Phase 3 extraction commits that have landed.
4. Re-run symbol searches because line numbers will drift.
5. Claim the Phase 3 sed task and obtain an exclusive Agent Mail reservation
   for `src/evaluator.rs`, `src/packs/system/mod.rs`,
   `src/packs/system/sed_analyzer.rs`, `src/packs/core/filesystem.rs`, the
   selected existing benchmark, and `tests/e2e_real_service.rs` for the
   implementation window.
6. Do not edit `evaluator.rs` while another cluster holds a reservation. Parallel preparation is limited to nonconflicting new module files.
7. On completion, send the next owner the commit SHA, changed symbols, shared-port version, and exact test results, then release reservations promptly.

Shared-helper ownership must be explicit. Sed continues to use evaluator-private tokenization and file reading around the shared port; database and PowerShell clusters also share helpers outside their nominal ranges. Keep those generic helpers in their current/common Detection Engine owner, never copy them into a pack or add them to `AnalyzeArgs` merely to make sed self-contained.

## Approval Status

- [x] **Ready for Implementation** — fresh independent re-review against
  committed `770431da0cc2bbbd0756f98dd40494138840ea1c` found no remaining
  critical issues.
- [ ] **Needs Minor Revision**
- [ ] **Needs Major Revision**
- [x] **Operational prerequisite gate satisfied** — Phase 2
  and Redis interfaces are present at the source-verification commit, and this
  plan replaces the former provisional OUT6/`AnalyzeArgs` descriptions with
  their exact landed interfaces. The paired review records one nonblocking
  typo in the textual Phase 2 completion SHA.

All former criticals are resolved. The paired review also records nonblocking
test-precision, semantic-fallback scope, performance-enforcement, and commit-SHA
cleanup findings; none makes the implementation contract ambiguous. No
implementation was begun during this review.

## Final Acceptance Checklist

- [x] Phase 2 and Redis/shared-port prerequisites are landed and recorded by SHA.
- [x] Provisional OUT6 and `AnalyzeArgs` text has been replaced with the exact
  merged interfaces; sed consumes them unchanged and only one `AnalyzeArgs`
  definition exists.
- [x] Behavior-preservation cases 1-17 are green before and after extraction;
  fail-closed cases 18-25 are red on current precedence/unbounded collection and
  green after the terminal-result and bounded-outcome corrections.
- [x] Nested sed evaluation uses the private inner entrypoint, increments the
  existing depth, inherits automated-stdin state, and propagates both
  incompleteness predicates.
- [x] Early whole-command authorization and later ordinary authorization retain
  their exact production order; both ordinary fallthrough edges are covered.
- [x] The two allowlist accumulators retain current precedence: an ordinary
  override supersedes the earlier sed/heredoc hit; terminal ordinary
  Deny/Indeterminate wins, and semantic fallback applies to any ordinary
  clean `EvaluationDecision::Allow` without an override. Warn/Log effective
  modes remain ordinary Deny results for unchanged downstream handling.
- [x] Production sed and heredoc semantic-hit regressions prove terminal
  ordinary Deny/Warn/Log-mode results are not replaced by semantic fallback.
- [x] `SedCollectionOutcome`, 32-segment/32-file/256-KiB-cumulative/384-KiB-work
  bounds, saturating counters, and before/after synchronous deadline checks are
  implemented outside `AnalyzeArgs`; exhaustion is never Allow.
- [x] Exact opaque reader `Err(String)` text, filesystem snapshot semantics,
  analyzer determinism, and owned program-source results are tested.
- [x] `core.filesystem` canonically owns the pack ID and synthetic-rule
  name/reasons/explanation/High severity/empty suggestions; its explicit
  `DestructivePattern` registration consumes those constants.
- [x] `system::sed_analyzer` owns the program-file, compound-file, and nested
  reason constants; registration/evaluator/rich-Claude parity passes, while
  Codex preserves its minimal envelope and stable permission-decision reason.
- [x] GNU sed argv/program parser code lives in `src/packs/system/sed_analyzer.rs` with inline tests; the evaluator retains only the orchestration-only collection adapter.
- [x] The malformed/incomplete argv table is exhaustive and `analyze_args`
  remains infallible with exact partial-result semantics.
- [x] Nested denial translation changes only reason and matched span; all ten
  `EvaluationResult` fields and all other `PatternMatch` fields are preserved.
- [x] Rich Claude and Codex-minimal real-process sed safe/deny closure tests pass
  in `tests/e2e_real_service.rs` using the explicit stable-field contract.
- [x] This extraction adds no packs→evaluator dependency, duplicate
  tokenizer/reader, compatibility shim, or parallel analyzer port.
- [x] The three semantically distinct argv state machines are retained and
  documented; file I/O is bound before its `match`, and named structural
  constants are used if touched.
- [x] Existing sanitizer and regression-corpus cases remain unchanged and green.

## Implementation Evidence (2026-07-22)

- Baseline characterization commit: `f99a4fb`.
- Analyzer extraction and bounded evaluator integration commit: `e2f94e7`.
- Focused sed suite: 67 passed; production precedence and fallback-predicate
  regressions passed separately.
- Full Rust suite: 3,376 library tests passed with 4 ignored, followed by all
  integration targets with no failures.
- Repository E2E: 356 passed, 0 failed.
- `cargo check --all-targets`, `cargo check --all-targets
  --no-default-features`, `cargo clippy --all-targets -- -D warnings`, and
  `cargo fmt --check` passed.
- `x86_64-pc-windows-gnu` library check passed using the installed Zig compiler
  because the documented mingw compiler was absent from the environment.
- Criterion sed latency smoke: static safe ~55 µs, static destructive ~111 µs,
  unverified ~61 µs, 32 program files ~260 µs, and the 33-file
  `Indeterminate` overload ~213 µs.
- Coverage threshold definitions remain unchanged at overall 70%, evaluator
  65%, and hook 70%; the full suite's threshold/documentation sync test passed.
  A local percentage report was not produced because `cargo-llvm-cov` is not
  installed in this environment.
- [x] Linux, no-default-features, and Windows GNU compile gates pass.
- [x] Format, Clippy, all-target check, full tests, and E2E pass.
- [ ] Coverage thresholds remain satisfied.
- [x] Ordinary and sed p99 show no repeatable regression; repeated-`-f`
  boundary/boundary-plus-one complete within the hook budget.
- [x] The production sed parser surface is removed from `evaluator.rs` and
  structural ownership searches pass.
- [x] Implementation PR records serialized Agent Mail reservation/handoff details.

## References

- PRD: `docs/planning/PRD_ARCHITECTURE_CONSOLIDATION.md:44-68,150-157`
- Detection Engine spec: `specs/detection-engine.domain.md:135-155,188-218`
- Sed research: `thoughts/searchable/shared/research/2026-07-21-10-34-sed-shell-source-extraction.md`
- Source review requiring the fresh approval pass:
  `thoughts/searchable/shared/plans/2026-07-21-10-34-tdd-sed-analyzer-extraction-REVIEW.md`
- DB/Redis port research: `thoughts/searchable/shared/research/2026-07-21-10-38-database-cli-analyzers.md`
- DB/Redis port plan and canonical signature: `thoughts/searchable/shared/plans/2026-07-21-10-51-issue-1-tdd-database-cli-analyzer-extraction.md`
- Phase 2 research: `thoughts/searchable/shared/research/2026-07-21-10-25-pack-check-with-allowlist-port.md`
- Phase 2 plan: `thoughts/searchable/shared/plans/2026-07-21-10-30-issue-2-tdd-pack-check-with-allowlist.md`
- Key source anchors: `src/evaluator.rs:5978-6024,6102-6117,6283-6531,7445-7492,8185-8823,9839-9912,11396-11869,14145-14214,15794-15919`
- Pack rule metadata: `src/packs/core/filesystem.rs:3129-3138`
- Sanitizer contract: `src/context.rs:1400-1403,1744-1819,3458-3525`

---
date: 2026-07-21T10:56:43-04:00
planner: maceo (agent CyanReef · gpt-5-codex)
git_commit: 5e6c2ebf12151501505a8c10d3885ba3d72ab724
branch: architecture-consolidation
repository: architecture-consolidation
topic: "Phase 3 Issue #1 PowerShell, cmd, and launcher analyzer extraction"
tags: [plan, tdd, architecture-consolidation, phase-3, powershell, cmd, launchers, rule-packs]
status: approved-dependency-gated
---

# Issue #1 — PowerShell, cmd, and launcher analyzer extraction — TDD Implementation Plan

**Phase 3 of:** `docs/planning/PRD_ARCHITECTURE_CONSOLIDATION.md`  
**Grounding research:** `thoughts/searchable/shared/research/2026-07-21-10-35-powershell-cmd-launcher-parsing.md`  
**Shared-port source of truth:** `thoughts/searchable/shared/plans/2026-07-21-10-51-issue-1-tdd-database-cli-analyzer-extraction.md`  
**Grounding spec:** `specs/detection-engine.domain.md` §8 and §10  
**Git commit at planning:** `5e6c2ebf12151501505a8c10d3885ba3d72ab724`  
**Status:** approved plan — implementation remains blocked until every dependency
and post-rebase inventory gate below is satisfied.

## Outcome

Move the pack-specific parsing centered in `src/evaluator.rs:2373-4966` into the
Rule Packs domain while preserving the public evaluator's exact behavior. The
generic Detection Engine remains responsible for ordering, recursive evaluation,
deadlines, allowlists, result construction, and synthetic-source span handling.

The current range is not one coherent parser. It contains three independently
reviewable ownership units, so this plan uses three modules rather than placing
cmd and POSIX shell grammar in a PowerShell-named file:

1. `src/packs/windows/launcher_analyzer.rs` — PowerShell/pwsh and cmd launcher
   envelopes, host options, encoded payloads, and Windows launcher discovery.
2. `src/packs/core/shell_source_analyzer.rs` — obfuscated POSIX inline
   launchers and POSIX `eval`/pipeline-shell source classification.
3. `src/packs/windows/powershell_analyzer.rs` — PowerShell statements, visible
   alias and ScriptBlock state, static source parsing, IEX/ScriptBlock sink
   discovery, substitutions, executable-block traversal, and matching-view
   restoration/masking.

Each module owns parsing facts only. The evaluator consumes those facts through
small adapters and keeps returning the existing `EvaluationResult`.

## Current State and Load-Bearing Order

The full behavior extends beyond the nominal line range. Visible PowerShell
state starts at `src/evaluator.rs:1423`, recursive adapters continue through
`:5392`, production wiring is at `:6106-6225`, and matching-view application is
at `:6351-6380`. Database indirect-input analysis also calls two PowerShell
lexical helpers at `:6924-7040`.

The production order is a contract:

1. standalone static PowerShell literal allowance;
2. exact outer allow-once/full-command authorization;
3. visible alias evaluation;
4. visible assigned-ScriptBlock evaluation;
5. Windows launcher evaluation;
6. obfuscated POSIX inline-launcher evaluation;
7. executable-text sink evaluation;
8. command-substitution evaluation;
9. heredoc extraction, quick rejection, sanitization, matching-view restoration
   and masking, then ordinary pack matching.

Evidence: `src/evaluator.rs:6065-6225,6351-6380`. No extraction PR may reorder,
combine, or short-circuit these passes differently.

The parser layers currently produce borrowed slices, owned reconstructed source,
or explicit unverifiable states. Evaluator adapters map those facts to
`Option<EvaluationResult>`: `None` means continue the outer pipeline and
`Some(...)` is terminal. Reconstructed-source denials preserve nested pack/rule
identity but have context-specific reason/span handling
(`src/evaluator.rs:3125-3257,5110-5183,5205-5392`).

## Dependency and Cross-Cluster Landing Gate

Implementation is blocked until both prerequisites have merged:

1. Phase 2 Issue #2, based on
   `thoughts/searchable/shared/plans/2026-07-21-10-30-issue-2-tdd-pack-check-with-allowlist.md`.
2. Database PR A (Redis), which lands the canonical `AnalyzeArgs` trait specified
   in
   `thoughts/searchable/shared/plans/2026-07-21-10-51-issue-1-tdd-database-cli-analyzer-extraction.md`.

At implementation start, inspect the merged code rather than copying provisional
names from either plan. If the merged signature differs, this plan adopts that
merged signature exactly and does not add an overload or another analyzer trait.

The Phase 2 plan deliberately leaves the `Pack::check_with_allowlist` names,
lifetimes, callback shape, outcome representation, and hit/span representation
open until its own review and merge. Therefore every `OUT4` reference in this
plan is a **symbolic dependency on the merged Phase 2 port**, not a declaration
of a Rust signature or concrete enum. W1 must not begin against the provisional
shape shown in the Phase 2 planning document.

### Blocking post-rebase API inventory

After Phase 2 Issue #2 and database PR A merge, but before the first W1 Red
commit, amend this plan in place with a committed inventory copied from the
merged Rust definitions and compiler/test discovery. Do not fill any field from
the prerequisite plans. The inventory is complete only when it records:

| Boundary | Required merged evidence |
|---|---|
| Phase 2 pack port (`OUT4`) | Fully qualified symbol and source path; visibility; exact Rust signature; all generic and lifetime parameters; callback/lookup bounds and return borrowing; exact outcome type and exhaustive variants; hit ownership; span coordinate space and absence rules; deadline representation and exhaustion semantics. |
| Shared argv port (`IN3`) | Fully qualified `AnalyzeArgs` path; visibility; exact GAT and method signature from merged database PR A; borrow/own behavior demonstrated by its existing tests. |
| W1/W2/W3 analyzer seams (`OUT1`/`OUT2`/`OUT3`) | The logical-to-concrete symbol map chosen by that PR, including visibility, full Rust signatures, input/output lifetimes, source-coordinate contract, and the evaluator call sites that replace the removed definitions. |
| Shared token seam (`OUT7`) | Exact `NormalizeToken`, `NormalizeTokenKind`, `NormalizeTokens`, `ShellTokenRole`, and `ShellTokenDecoder::decode` paths/signatures after rebase, including the control-token sentinel and byte-range semantics. |
| Verification entrypoints | Actual focused test names discovered with `cargo test -- --list`, the production public evaluator/hook closure tests, and the structural grep target for the current PR. |

This table is the committed inventory artifact. `UNRESOLVED` is an intentional
blocking value, never permission to infer a contract from this plan:

| Status | Merged SHA | Boundary / legacy handoff | Exact merged/final symbol and contract | Production callers, compile proof, and exact tests |
|---|---|---|---|---|
| **RESOLVED at W1 inventory gate** | `feae84d` (present in rebased `1737734`) | Phase 2 `OUT4` plus the merged allowlist-consultation seam (`OUT5`) | `crate::packs::Pack::check_with_allowlist<'p, 'a>(&'p self, pattern_command: &str, pattern_filter: Option<fn(Option<&str>) -> bool>, span_mode: crate::packs::SpanMode, ignored_ranges: &[(usize, usize)], branch_gate: Option<crate::packs::BranchGate>, deadline: Option<&crate::perf::Deadline>, allowlist_lookup: impl Fn(&str) -> Option<crate::allowlist::AllowlistHit<'a>>) -> crate::packs::PackCheckOutcome<'p>`; crate-visible method and types. `PackCheckOutcome<'p>` is exhaustively `Deny(PackDestructiveHit<'p>)`, `Allowlisted { hit, layer, reason: String }`, `NoMatch`, or `Indeterminate`. `PackDestructiveHit<'p>` borrows the matched `DestructivePattern` from the pack and carries `span_in_slice: Option<(usize, usize)>`, a half-open range in the exact `pattern_command` slice; semantic/spanless modes deliberately return `None`. The lookup closure may return a hit borrowing captured layered allowlists for `'a`; the outcome owns the copied layer and cloned reason, so it does not borrow that hit. `Indeterminate` is returned when the optional absolute `Deadline` trips before or after a pattern scan. | Production callers: `src/evaluator.rs` ordinary evaluation, near-duplicate segment scan, and indirect-payload scan. Exhaustive compile proof: `packs::check_with_allowlist_tests` plus evaluator exhaustive matches. Exact tests: all `packs::check_with_allowlist_tests::*`, `tests/allowlist_fold_regression.rs`, and `tests/evaluator_no_direct_regex_gate.rs`. |
| **RESOLVED from canonical Redis PR A** | `9e10381` | Database PR A `IN3 AnalyzeArgs` | `pub(crate) trait crate::packs::AnalyzeArgs { type Analysis<'args> where Self: 'args; fn analyze_args<'args>(&self, args: &'args [String]) -> Self::Analysis<'args>; }`. The GAT may borrow argv for exactly `'args`; the trait adds no callback, evaluator result, error, deadline, or I/O contract. This dedicated branch starts at `1737734`, so W1 adds this exact canonical definition at the same path, matching the already-completed Redis and parallel Snowflake integrations; it does not define another trait or compatibility wrapper. | W1: `PowerShellHostAnalyzer` and `CmdHostAnalyzer`; W2: `PosixShellHostAnalyzer`. Each module has a generic compile-time conformance assertion and borrow tests. Canonical evidence: Redis analyzer tests at `9e10381`; local focused tests are added with each analyzer module. |
| **RESOLVED at W1 inventory gate** | `1737734` | Existing normalize `OUT7` | `crate::normalize::{NormalizeToken, NormalizeTokenKind, NormalizeTokens, ShellTokenRole, ShellTokenDecoder, tokenize_for_shell_dialect}`. `NormalizeToken { pub kind, pub byte_range: Range<usize> }`; `NormalizeToken::text<'a>(&self, command: &'a str) -> Option<&'a str>`; `NormalizeTokens = SmallVec<[NormalizeToken; 16]>`; `pub(crate) fn tokenize_for_shell_dialect(&str, ShellDialect) -> NormalizeTokens`; `pub(crate) const fn ShellTokenDecoder::new(ShellDialect) -> Self`; `pub(crate) fn decode<'a>(&mut self, &'a str, ShellTokenRole) -> Option<Cow<'a, str>>`. Ranges are start-inclusive/end-exclusive bytes in the exact tokenizer input. `Separator` is syntax, never argv. Decoder `None` consumes PowerShell `--%` control and later tokens remain visible. `Data` and `Unknown` stay borrowed/byte-identical. | Current callers include evaluator launcher/PowerShell/POSIX parsing and core/windows/database packs. Exact tests: `normalize::tests::{shell_dialect_tokenizer_delegates_posix_and_unknown_unchanged,powershell_raw_tokenizer_honors_stop_parsing_until_newline,powershell_stop_parsing_treats_semicolon_as_literal_and_pipe_as_boundary,powershell_decoder_honors_continuations_and_stop_parsing,shell_decoder_never_changes_data_tokens_or_arms_stop_parsing}`. W1-W3 add analyzer non-dropping/range tests. |
| **RESOLVED design — compile proof lands in W1.1 Red/Green** | `1737734` | W1 legacy `WindowsLauncherEnvelope`, `WindowsLauncherParse`, `parse_powershell_launcher`, `parse_cmd_launcher`, `parse_windows_launcher_segment`, `windows_launcher_envelopes` | Final crate-visible seam: zero-sized `crate::packs::windows::launcher_analyzer::{PowerShellHostAnalyzer, CmdHostAnalyzer}` implement the exact `AnalyzeArgs` GAT and return borrowed `HostArgsAnalysis<'args>` facts; `pub(crate) fn analyze_windows_launchers<'src>(command: &'src str, outer_dialect: ShellDialect, max_payload_bytes: usize) -> LauncherAnalysis<'src>`. `LauncherAnalysis<'src>` is `NotApplicable`, `Verified { envelopes: Vec<LauncherEnvelope<'src>>, all_segments_are_envelopes: bool }`, or `ApplicableButUnverified(LauncherDiagnostic<'src>)`. An envelope source is `Cow<'src, str>`: only an exact contiguous input payload may borrow; shell-decoded, joined, ScriptBlock-trimmed, substituted, cmd-wrapper, and UTF-16 decoded sources own. Diagnostics carry `AnalyzerOrigin::WindowsLauncher`, exact legacy reason `Cow`, and an optional half-open range in the current analyzer input. Decoded/reconstructed sources establish a new zero-based nested coordinate root; `origin` remains in the current command. | Evaluator caller: `evaluate_windows_launcher_envelopes`, replacing only discovery/parsing while retaining candidate masking, recursion, deadline/result mapping, allowlist accumulation, and context/span decoration. Compile proof: W1 module generic `AnalyzeArgs` assertions and exhaustive fact match. Closure tests: `evaluator::tests::{windows_launcher_envelopes_block_destructive_commands_across_dialects,windows_launcher_envelopes_preserve_safe_commands_and_allowlists,windows_launcher_envelopes_fail_closed_when_payloads_are_not_verifiable,windows_launcher_host_tokens_are_decoded_strictly}` plus `codex_hook_protocol::{codex_powershell_wrapped_destructive_command_blocked,codex_powershell_wrapped_safe_command_allowed}`. Structural grep is the W1 command below. |
| **RESOLVED at W2 inventory gate** | `2d121c6` | W2 legacy `PosixInlineLauncherEnvelope`, `PosixInlineLauncherParse`, `parse_obfuscated_posix_inline_launcher_segment`, `posix_eval_word_has_dynamic_source`, `static_posix_eval_source`, `collect_posix_eval_sinks`, `PipelineShellInputMode`, `pipeline_shell_input_mode`, `push_posix_pipeline_shell_source`, and `collect_posix_pipeline_shell_sinks` | Final crate-visible seam: zero-sized `crate::packs::core::shell_source_analyzer::PosixShellHostAnalyzer` implements the exact `AnalyzeArgs` GAT and returns `PosixHostArgsAnalysis<'args>` borrowing the post-executable argv slice. Zero-sized `ShellSourceAnalyzer` exposes `pub(crate) fn analyze_inline_launchers<'src>(&self, command: &'src str, outer_dialect: ShellDialect, max_payload_bytes: usize, inherited_automated_stdin: bool) -> CoreShellAnalysis<'src>` and `pub(crate) fn collect_executable_sources<'src>(&self, command: &'src str, outer_dialect: ShellDialect, max_payload_bytes: usize, inherited_automated_stdin: bool) -> CoreShellAnalysis<'src>`. `CoreShellAnalysis<'src>` is `NotApplicable` or `Facts(Vec<CoreShellFact<'src>>)`, where each ordered fact is `Source(NestedShellSource<'src>)` or `Unverified(ShellSourceDiagnostic<'src>)`. Sources carry `Cow<'src, str>`, proven `ShellDialect::Posix`, exact context `Cow`, inherited-or-segment automated-stdin, input-local half-open `origin`, and a zero-based `nested_source_origin`. Diagnostics identify `AnalyzerOrigin::{CoreInlineLauncher, CoreExecutableSource}`, retain exact legacy reason text, and carry any available input-local span. Exact contiguous source may borrow; decoded, concatenated, substituted, eval, and pipeline-producer source owns. | Evaluator callers: `evaluate_obfuscated_posix_inline_launchers` consumes `analyze_inline_launchers`; the POSIX branch of `collect_executable_text_sinks` consumes `collect_executable_sources`, while recursion, deadline/result mapping, allowlist accumulation, and reason/span decoration remain evaluator-owned. Compile proof: a module-local generic `AnalyzeArgs` assertion and exhaustive fact matches. Red-at-seam/public closure: `evaluator::tests::{obfuscated_inline_launchers_are_recursively_evaluated,executable_text_sinks_recurse_or_fail_closed_without_treating_construction_as_execution,posix_pipeline_shell_source_is_checked_across_protected_packs}`. Pure tests are `packs::core::shell_source_analyzer::tests::*`. Structural gate reviews `rg -n 'PosixInlineLauncher|parse_obfuscated_posix_inline_launcher_segment|posix_eval_word_has_dynamic_source|static_posix_eval_source|collect_posix_eval_sinks|PipelineShellInputMode|pipeline_shell_input_mode|push_posix_pipeline_shell_source|collect_posix_pipeline_shell_sinks' src/evaluator.rs`; only evaluator adapter/test names may remain. |
| **UNRESOLVED — blocks W3 deletion** | — | W3 PowerShell lexer/state/sink/substitution/view symbols plus final database and core-filesystem reverse callers | Populate every final `OUT3` path, visibility, full signature/lifetimes, fact/view ownership, diagnostics, and coordinate roots. | Populate all evaluator/database/core-filesystem callers, compile/type assertions, per-operation disconnection closures, exact focused tests, and structural grep. |

The W1 compile gate must call the merged `OUT4` port using type inference and
exhaustively handle its merged outcome. Its unit/closure tests must demonstrate
the merged callback and span semantics. This is a contract probe, not an adapter
to a guessed shape. Each of W1-W3 must add its concrete `OUT1`/`OUT2`/`OUT3`
symbol map to the inventory and make its public closure test green before any
corresponding evaluator-local definition is deleted. Any later dependency rebase
that changes one of these entries invalidates the inventory and blocks coding
until it is refreshed and the contract probe compiles again.

All Phase 3 efforts integrate through `src/evaluator.rs`. The database plan is
five ordered PRs, followed by independent Snowflake, sed, and this three-PR
PowerShell/cmd sequence. The preferred low-conflict order is:

```text
Phase 2 -> database A-E -> Snowflake -> sed -> launcher PR W1
        -> core shell-source PR W2 -> PowerShell PR W3
```

PowerShell goes last because its statement splitter and dynamic-word predicate
currently have reverse callers in database indirect-input logic. A different
serial order is acceptable only if every owner agrees on the handoff and all
callers are migrated atomically; concurrent `src/evaluator.rs` integration is
not acceptable.

For every implementation PR:

- rebase on the immediately preceding merged SHA;
- locate definitions and callers with `rg`, never stale numeric line ranges;
- claim the concrete task in Agent Mail;
- reserve the whole `src/evaluator.rs` exclusively, plus the module index and
  analyzer files being edited;
- announce affected symbols to the database, Snowflake, and sed owners;
- report the merged SHA, removed symbols, port version, tests, and benchmarks in
  the handoff before releasing the reservation.

## Resolved Shared-Port Design

The Redis/database plan defines the canonical port in `src/packs/mod.rs`:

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

This plan reuses that signature verbatim. It does not introduce
`AnalyzePowerShell`, a callback-bearing variant, an `EvaluationResult`-returning
pack trait, or any compatibility wrapper.

This follows the same resolved pattern as the Snowflake plan at
`thoughts/searchable/shared/plans/2026-07-21-10-54-issue-1-tdd-snowflake-analyzer-extraction.md`:
the shared trait classifies post-executable argv, while richer pack-owned
analysis is exposed as inherent module operations rather than a second port.

### Where `AnalyzeArgs` applies

`AnalyzeArgs` is a post-executable argv classifier. It applies to the portions
of this slice that become argv after the existing shell/dialect layer has proved
their syntax static:

- PowerShell/pwsh host options and payload selection;
- cmd host switches and `/c`/`/k` payload selection;
- POSIX shell/interpreter option and stdin-source classification.

Those classifiers are zero-sized implementations returning pack-owned fact
records. Raw-token safety checks happen before decoded argv is handed to the
trait, so PowerShell backtick roles, cmd carets/expansion, and dynamic launcher
assembly are never erased by lossy token conversion. The analysis result retains
the current three-way meaning: not applicable, verified facts, or applicable but
unverified.

### Where `AnalyzeArgs` does not apply

PowerShell statement/state analysis consumes raw script text, byte ranges,
comments, here-strings, `$()` syntax, and same-length matching views. Converting
that input to `&[String]` would lose behavior. Those parsers therefore live as
inherent crate-visible operations and pack-owned fact types in
`powershell_analyzer.rs`; they do not define a second trait. This is the resolved
design for this extraction. Do not encode an entire raw script as a fake
one-element argv, overload `AnalyzeArgs`, or add a local trait.

### Ownership boundary

The analyzer modules own:

- tool/shell-specific option spelling, abbreviation, arity, and terminators;
- lexical/static-source grammars and their named bounds;
- decoded embedded-source facts, inner dialect, execution context, and explicit
  unverified reasons;
- PowerShell state tracking and matching-view ranges/transformations;
- conservative `Unknown`-dialect parsing facts.

The evaluator continues to own:

- outer pipeline sequencing and exact full-command authorization;
- recursive calls into the production evaluator and recursion depth;
- deadlines and current deny-versus-Indeterminate mapping;
- enabled packs, keyword index, configuration overrides, allow-once audit, and
  layered allowlists;
- first nested allowlist accumulation;
- `PatternMatch`, `EvaluationResult`, effective mode, spans/previews, and result
  decoration;
- heredoc masking needed before launcher discovery and generic command
  sanitization/normalization.

This preserves dependency direction `evaluator -> packs`. No pack module imports
`evaluator::EvaluationResult` or invokes the evaluator recursively.

## System Map and Boundary Contracts

This section uses the `IN*`/`OUT*`/`AG*`/`C*` notation and Mermaid/EBNF style
from `specs/detection-engine.domain.md`. Every identified interface, aggregate,
and contract node in the diagrams has one corresponding grammar rule below.
Logical operation names for new inherent analyzer calls describe the required
seam; implementation adopts the names present after the dependency rebase. The
`AnalyzeArgs` signature itself is fixed by the database PR and is reproduced
exactly.

The flows are synchronous, in-process value flows. They introduce no event,
queue, persisted state, retry, or worker boundary. Existing Agent Integration
request parsing and protocol-specific response serialization are upstream and
are not added or changed by W1-W3; this plan enters through the existing
dialect-aware evaluator port.

### Interface and contract boundary map

```mermaid
flowchart LR
    classDef aggregate fill:#ffe6cc,stroke:#d79b00,color:#000;
    classDef iface     fill:#dae8fc,stroke:#6c8ebf,color:#000;
    classDef contract  fill:#d5e8d4,stroke:#82b366,color:#000,stroke-dasharray:4 3;
    classDef external  fill:#f5f5f5,stroke:#999,color:#666;
    classDef facts     fill:#e1d5e7,stroke:#9673a6,color:#000;

    Agent["External: existing Agent Integration parsing/policy (out of scope)"]:::external
    Database["External caller: database indirect-input analyzers"]:::external
    Allowlist["External: Allowlist and Exceptions"]:::external
    Normalize["External shared syntax kernel: normalize.rs"]:::external

    subgraph DETECTION["Detection Engine boundary"]
        IN1(["in IN1 EvaluateCommand"]):::iface
        IN2(["in IN2 EvaluateEmbeddedSource"]):::iface
        AG1["aggregate AG1 EvaluationResult"]:::aggregate
        Adapters["evaluator-owned ordered adapters"]
        OUT1(["out OUT1 AnalyzeWindowsLaunchers"]):::iface
        OUT2(["out OUT2 AnalyzeCoreShellSources"]):::iface
        OUT3(["out OUT3 AnalyzePowerShellScript"]):::iface
        OUT4(["out OUT4 CheckPackWithAllowlist"]):::iface
        OUT5(["out OUT5 MatchRuleAllowlist"]):::iface
        OUT6(["out OUT6 AuthorizeOuterCommand"]):::iface
    end

    subgraph PACKS["Rule Packs boundary"]
        Windows["windows launcher_analyzer"]
        Core["core shell_source_analyzer"]
        PowerShell["windows powershell_analyzer"]
        CoreFilesystem["core.filesystem per-segment matching caller"]
        IN3(["in IN3 AnalyzeArgs"]):::iface
        IN4(["in IN4 SharedShellSyntax"]):::iface
        OUT7(["out OUT7 DecodeShellTokens"]):::iface
        Facts["borrowed or owned pack facts"]:::facts
        PackMatch["Pack matching implementation"]
    end

    Agent -->|validated command plus constructed EvaluationContext| IN1
    IN1 --> Adapters
    Adapters -->|raw command, dialect, bounds| OUT1 --> Windows
    Adapters -->|raw command, dialect, provenance| OUT2 --> Core
    Adapters -->|raw script or matching view| OUT3 --> PowerShell
    Windows -->|static post-executable argv| IN3
    Core -->|static post-executable argv| IN3
    Windows -->|segment and substitution queries| IN4
    Core -->|substitution and stdin-provenance queries| IN4
    Windows -->|raw words, dialect, syntax/data role| OUT7 --> Normalize
    Core -->|raw words, dialect, syntax/data role| OUT7
    PowerShell -->|raw words, PowerShell role| OUT7
    IN3 -->|ArgAnalysis| Facts
    IN4 -->|borrowed segments and bounded view| Windows
    IN4 -->|bounded view and provenance| Core
    Windows -->|LauncherAnalysis| Facts
    Core -->|CoreShellAnalysis| Facts
    PowerShell -->|PowerShellAnalysis| Facts
    Facts -->|ordered facts only| Adapters
    Adapters -->|NestedSource plus depth+1| IN2
    IN2 --> Adapters
    Adapters --> OUT4 --> PackMatch
    OUT5 -->|stable existing allowlist capability; OUT4 adapter unspecified| Allowlist
    Adapters -->|exact/prefix/regex and allow-once| OUT6 --> Allowlist
    PackMatch -->|merged Phase 2 result| Adapters
    Adapters --> AG1
    AG1 --> IN1
    AG1 --> IN2
    Database -->|raw script or raw word| PowerShell
    PowerShell -->|borrowed statements or dynamic flag| Database
    CoreFilesystem -->|original and sanitized per-segment view| PowerShell
    PowerShell -->|same-length restored view| CoreFilesystem

    C1{{"C1 guards IN1 and AG1"}}:::contract -.governs.-> IN1
    C2{{"C2 guards IN3"}}:::contract -.governs.-> IN3
    C3{{"C3 guards OUT1"}}:::contract -.governs.-> OUT1
    C4{{"C4 guards OUT2"}}:::contract -.governs.-> OUT2
    C5{{"C5 guards OUT3 analysis"}}:::contract -.governs.-> OUT3
    C6{{"C6 guards OUT3 matching views"}}:::contract -.governs.-> OUT3
    C7{{"C7 governs IN2 adapters"}}:::contract -.governs.-> IN2
    C8{{"C8 guards OUT4"}}:::contract -.governs.-> OUT4
    C9{{"C9 guards OUT5 and OUT6"}}:::contract -.governs.-> OUT5
    C9 -.governs.-> OUT6
    C10{{"C10 governs shared PowerShell lexing"}}:::contract -.governs.-> PowerShell
    C11{{"C11 guards IN4 shared shell syntax"}}:::contract -.governs.-> IN4
    C12{{"C12 guards OUT7 token decoding"}}:::contract -.governs.-> OUT7
```

### Boundary vocabulary and fact grammar

```ebnf
(* Vocabulary carried by the mapped interfaces. *)
Text                = ? UTF-8 text ? ;
Boolean             = "true" | "false" ;
Integer             = ? non-negative integer ? ;
BorrowedString      = ? &'src str borrowing the current analyzer input ? ;
BorrowedSegment     = BorrowedString ;
CowString           = ? Cow<'src, str>; borrowed only when byte-identical to an
                        input slice, owned when decoded, concatenated, or
                        reconstructed ? ;
AnalyzerOrigin      = "WindowsLauncher" | "CoreInlineLauncher" |
                      "CoreExecutableSource" | "PowerShellAlias" |
                      "PowerShellScriptBlock" | "PowerShellSink" |
                      "PowerShellSubstitution" | "PowerShellLexical" |
                      "PowerShellMatchingView" ;
UnverifiedDiagnostic = origin:AnalyzerOrigin , legacy_reason:CowString ,
                       [ source_span:SourceSpan ] ;
OptionFact          = option_name:Text , [ option_value:BorrowedString ] ;
BorrowedStatement   = ? borrowed top-level statement slice ? ;
RestoredRange       = ByteRange ;
MaskedRange         = ByteRange ;
Severity            = "critical" | "high" | "medium" | "low" ;
EvaluationDecision  = "Allow" | "Deny" | "Indeterminate" ;
EffectiveMode       = ? effective enforcement mode ? ;
MatchSource         = "ConfigOverride" | "LegacyPattern" | "Pack" |
                      "HeredocAst" ;
PatternInfo         = [ PackId ] , [ PatternName ] , [ Severity ] , reason:Text ,
                      MatchSource , [ matched_span:ByteRange ] ,
                      [ matched_text_preview:Text ] ;
AllowlistOverride   = matched:PatternInfo , AllowlistLayer , reason:Text ;
AllowlistLayer      = ? matching system, user, project, session, or environment layer ? ;
AllowOnceEntry      = ? matched, active allow-once record ? ;
PackId              = Text ;
PatternName         = Text ;
PackSelection       = ? ordered enabled packs and keyword set ? ;
KeywordIndex        = ? optional precomputed keyword-to-pack index ? ;
CompiledOverrides   = ? compiled configuration block/allow overrides ? ;
LayeredAllowlists   = ? ordered allowlist layers ? ;
HeredocSettings     = ? configured extraction switches and bounds ? ;
AllowOnceAudit      = ? allow-once consumption audit context ? ;
Analyzer            = ? zero-sized pack-owned AnalyzeArgs implementation ? ;
PosixSubstitutionView = command:CowString , changed:Boolean ;
SharedSyntaxFailure = "BoundedParseFailure" ;
ShellTokenRole      = "Syntax" | "Data" ;
NormalizeTokenKind  = "Word" | "Separator" ;
NormalizeToken      = kind:NormalizeTokenKind , byte_range:ByteRange ;
NormalizeTokens     = ? SmallVec<[NormalizeToken; 16]> ? ;
RawToken            = BorrowedString ;
Command             = ? UTF-8 shell command or reconstructed embedded source ? ;
RawScript           = Command ;
RawWord             = ? byte-preserving slice of RawScript ? ;
Path                 = ? project path used for scoped allowlist lookup ? ;
Deadline             = ? optional absolute evaluation deadline ? ;
Depth                = Integer ;
PayloadBound         = Integer ;
ByteRange            = start:Integer , end:Integer ;
SourceSpace          = "OriginalOuterCommand" | "CurrentRawScript" |
                       "DecodedPayload" | "ReconstructedNestedSource" |
                       "SameLengthMatchingView" ;
SourceSpan           = space:SourceSpace , range:ByteRange ;
ShellDialect         = "Posix" | "PowerShell" | "Cmd" | "Unknown" ;
EmbeddedSourceKind   = "VisibleAlias" | "AssignedScriptBlock" |
                       "WindowsLauncher" | "PosixInlineLauncher" |
                       "ExecutableTextSink" | "Substitution" ;
EvaluationContext    = PackSelection , KeywordIndex , CompiledOverrides ,
                       LayeredAllowlists , HeredocSettings ,
                       [ AllowOnceAudit ] , Path , [ Deadline ] ,
                       ShellDialect , Depth , AutomatedStdin ;

StaticArgv           = executable:BorrowedString , { argument:BorrowedString } ;
ArgAnalysis          = "NotApplicable" |
                       "Verified" , HostFacts |
                       "ApplicableButUnverified" , UnverifiedDiagnostic ;
HostFacts            = PowerShellHostFacts | CmdHostFacts | PosixHostFacts ;
PowerShellHostFacts  = { OptionFact } ,
                       ( "NoExecutablePayload" |
                         "CommandPayload" , PayloadFact |
                         "EncodedCommandPayload" , PayloadFact ) ;
CmdHostFacts         = { OptionFact } ,
                       ( "NoExecutablePayload" |
                         ( "SlashC" | "SlashK" ) , PayloadFact ) ;
PosixHostFacts       = { OptionFact } ,
                       ( "NoExecutableSource" |
                         "InlineSource" , PayloadFact |
                         "StdinSource" , StdinMode |
                         "ScriptOperand" , BorrowedString |
                         "ExitOnly" ) ;
PayloadFact          = source:CowString , dialect:ShellDialect , context:CowString ,
                       origin:SourceSpan ;
StdinMode            = "NoExecutableStdin" | "AutomatedExecutableStdin" |
                       "DynamicStdin" ;

NestedSource         = kind:EmbeddedSourceKind , source:CowString ,
                       dialect:ShellDialect , context:CowString , AutomatedStdin ,
                       origin:SourceSpan ;
AnalysisFact         = "Source" , NestedSource |
                       "Unverified" , UnverifiedDiagnostic ;
LauncherEnvelope     = source:CowString , dialect:( "PowerShell" | "Cmd" ) ,
                       launcher:CowString , origin:SourceSpan ;
LauncherAnalysis     = "NotApplicable" |
                       "Verified" , { LauncherEnvelope } , AllSegmentsAreEnvelopes |
                       "ApplicableButUnverified" , UnverifiedDiagnostic ;
CoreShellAnalysis    = "NotApplicable" |
                       AnalysisFact , { AnalysisFact } ;
PowerShellAnalysis   = StandaloneLiteralClass | VisibleAliasAnalysis |
                       ScriptBlockStateAnalysis | ExecutableSinkAnalysis |
                       SubstitutionAnalysis |
                       StatementSplit | DynamicWordClass | MatchingView ;
StandaloneLiteralClass = "InertStandaloneLiteral" | "NotStandaloneLiteral" ;
VisibleAliasAnalysis = "NotApplicable" | AnalysisFact , { AnalysisFact } ;
ScriptBlockStateAnalysis = "NotApplicable" | AnalysisFact , { AnalysisFact } ;
ExecutableSinkAnalysis = "NotApplicable" |
                         AnalysisFact , { AnalysisFact } ;
SubstitutionAnalysis = "NotApplicable" |
                       AnalysisFact , { AnalysisFact } ;
StatementSplit       = { BorrowedStatement , SourceSpan } | UnverifiedDiagnostic ;
DynamicWordClass     = "StaticWord" | "DynamicWord" ;
MatchingView         = bytes:CowString , { RestoredRange } , { MaskedRange } ;
AllSegmentsAreEnvelopes = Boolean ;
AutomatedStdin       = Boolean ;

Phase2PackCheckContract = ? exact merged Phase 2 Rust port, callback, output,
                            ownership, lifetimes, and span semantics recorded
                            by the blocking post-rebase API inventory ? ;
AllowlistHit         = AllowlistLayer , reason:Text ;
EvaluationResult     = EvaluationDecision , [ PatternInfo ] ,
                       [ AllowlistOverride ] , [ EffectiveMode ] ,
                       skipped_due_to_budget:Boolean ;
```

### Interface grammar

```ebnf
(* Existing Detection Engine entry; signature details are grouped as EvaluationContext. *)
IN1_EvaluateCommand =
    "evaluate_command_with_pack_order_deadline_at_path_in_dialect" ,
    "(" , Command , EvaluationContext , ")" , "->" , EvaluationResult ;

(* Existing recursive entry retained by the evaluator; never called by a pack. *)
IN2_EvaluateEmbeddedSource =
    "evaluate_command_with_pack_order_deadline_at_path_inner" ,
    "(" , NestedSource , EvaluationContext , depth:Depth , ")" ,
    "->" , EvaluationResult ;

(* Canonical shared port supplied by the merged database PR. *)
IN3_AnalyzeArgs = "AnalyzeArgs.analyze_args" ,
    "(" , self:Analyzer , args:"&[String]" , ")" ,
    "->" , "Self::Analysis<'args>" ;

(* Existing shared Rule Pack syntax/provenance helpers reused by W1 and W2. *)
IN4_SharedShellSyntax =
      "split_command_segments_in_dialect" ,
      "(" , Command , ShellDialect , ")" , "->" , { BorrowedSegment }
    | "core.git.posix_substitution_view" ,
      "(" , Command , ")" ,
      "->" , ( PosixSubstitutionView | SharedSyntaxFailure )
    | "core.filesystem.rm_segment_receives_automated_stdin" ,
      "(" , Command , offset:Integer , ShellDialect , ")" , "->" , Boolean ;

(* New W1 logical entry; exact inherent function name is selected after rebase. *)
OUT1_AnalyzeWindowsLaunchers = "LauncherAnalyzer.analyze" ,
    "(" , Command , ShellDialect , PayloadBound , ")" ,
    "->" , LauncherAnalysis ;

(* New W2 logical entry with two operations behind one owned module boundary. *)
OUT2_AnalyzeCoreShellSources =
      "ShellSourceAnalyzer.analyze_inline_launchers" ,
      "(" , Command , ShellDialect , PayloadBound , AutomatedStdin , ")" ,
      "->" , CoreShellAnalysis
    | "ShellSourceAnalyzer.collect_executable_sources" ,
      "(" , Command , ShellDialect , PayloadBound , AutomatedStdin , ")" ,
      "->" , CoreShellAnalysis ;

(* New W3 inherent operations. These preserve raw script input instead of faking argv. *)
OUT3_AnalyzePowerShellScript =
      ClassifyStandaloneLiteral | AnalyzeVisibleAliases |
      AnalyzeAssignedScriptBlocks | CollectExecutableSinks |
      CollectSubstitutions | RestoreHereStringView |
      MaskInertScriptBlockSources | SplitPowerShellStatements |
      ClassifyPowerShellDynamicWord ;
ClassifyStandaloneLiteral = "PowerShellAnalyzer.classify_standalone_literal" ,
    "(" , RawScript , PayloadBound , ")" , "->" , StandaloneLiteralClass ;
AnalyzeVisibleAliases = "PowerShellAnalyzer.analyze_visible_aliases" ,
    "(" , RawScript , PayloadBound , ")" , "->" , VisibleAliasAnalysis ;
AnalyzeAssignedScriptBlocks = "PowerShellAnalyzer.analyze_assigned_scriptblocks" ,
    "(" , RawScript , PayloadBound , ")" , "->" , ScriptBlockStateAnalysis ;
CollectExecutableSinks = "PowerShellAnalyzer.collect_executable_sinks" ,
    "(" , RawScript , PayloadBound , ")" , "->" , ExecutableSinkAnalysis ;
CollectSubstitutions = "PowerShellAnalyzer.collect_substitutions" ,
    "(" , RawScript , PayloadBound , ")" , "->" , SubstitutionAnalysis ;
RestoreHereStringView = "PowerShellAnalyzer.restore_here_string_substitution_text" ,
    "(" , original:RawScript , sanitized:MatchingView , ")" ,
    "->" , MatchingView ;
MaskInertScriptBlockSources = "PowerShellAnalyzer.mask_inert_scriptblock_sources" ,
    "(" , original:RawScript , restored:MatchingView , ")" ,
    "->" , MatchingView ;
SplitPowerShellStatements = "PowerShellAnalyzer.split_top_level_statements" ,
    "(" , RawScript , ")" , "->" , StatementSplit ;
ClassifyPowerShellDynamicWord = "PowerShellAnalyzer.word_is_dynamic" ,
    "(" , RawWord , ")" , "->" , DynamicWordClass ;

(* Symbolic Phase 2 dependency. This rule intentionally declares no Rust
   parameters, lifetimes, callback shape, outcome type, or variants. *)
OUT4_CheckPackWithAllowlist = Phase2PackCheckContract ;

OUT5_MatchRuleAllowlist = "LayeredAllowlist.match_rule_at_path" ,
    "(" , PackId , PatternName , Path , ")" ,
    "->" , ( AllowlistHit | "none" ) ;

OUT6_AuthorizeOuterCommand =
      "outer_command_allowlisted_before_nested_evaluation" ,
      "(" , Command , LayeredAllowlists , Path , ")" , "->" , Boolean
    | "allow_once_match" ,
      "(" , Command , [ AllowOnceAudit ] , ")" ,
      "->" , ( AllowOnceEntry | "none" ) ;

(* Existing normalize.rs shared kernel used after raw byte-role proof. *)
OUT7_DecodeShellTokens =
      "tokenize_for_shell_dialect" ,
      "(" , Command , ShellDialect , ")" , "->" , NormalizeTokens
    | "NormalizeToken.text" ,
      "(" , token:"&NormalizeToken" , command:"&'src str" , ")" ,
      "->" , ( "Some(&'src str)" | "None" )
    | "ShellTokenDecoder.decode" ,
      "(" , decoder:"&mut ShellTokenDecoder" , token:"&'src str" ,
              ShellTokenRole , ")" ,
      "->" , ( "Some(Cow<'src, str>)" | "None" ) ;
```

`OUT5` records the stable existing `LayeredAllowlist::match_rule_at_path`
capability only. It does not declare that merged `OUT4` invokes that method
directly or prescribe an OUT4-facing callback/adapter. Any such adapter,
arguments, borrowing, and result shape are part of the symbolic Phase 2 contract
and must come from the post-rebase inventory.

`IN0` is intentionally absent. Agent Integration request parsing,
protocol-specific denial serialization, silent-allow behavior, stdout/stderr and
exit behavior, and parse/configuration error envelopes are upstream existing
contracts and are outside W1-W3. Hook/schema tests remain mandatory regression
checks, but they do not imply that a serialized hook response is an
`EvaluationResult`.

`OUT7` describes the existing concrete normalize kernel rather than a new
combined token type. `NormalizeToken::byte_range` is a start-inclusive,
end-exclusive UTF-8 byte range into the exact `command` passed to
`tokenize_for_shell_dialect`; `NormalizeToken::text` slices that same command.
`NormalizeTokenKind::Separator` never becomes argv data. Decoder `None` is not a
decode error: it means a shell-only control token (currently PowerShell `--%`)
was consumed, and later tokens must still be processed. `Data` and `Unknown`
input remain borrowed and byte-for-byte unchanged. Invalid ranges, malformed
role proof, or syntax the analyzer cannot verify must emit the operation's
`UnverifiedDiagnostic`; callers must never drop such input or silently
reclassify it as argv data. The post-rebase inventory confirms these exact types
before W1.

### Contract grammar

```ebnf
C1 = governs IN1_EvaluateCommand and AG1_EvaluationResult
     requires  Command is UTF-8
     invariant evaluation order == standalone PowerShell literal allowance,
               outer exact/allow-once authorization for commands that may recurse,
               visible alias analysis,
               assigned ScriptBlock analysis,
               Windows launcher analysis,
               POSIX inline-launcher analysis,
               executable-text sink analysis,
               substitution analysis,
               heredoc/quick-reject/sanitization/view transforms/pack matching
     invariant embedded Depth <= 8
     ensures   every terminal decision is built by evaluator-owned constructors ;

C2 = governs IN3_AnalyzeArgs
     requires  args are post-executable argv proven static by the raw dialect parser
     requires  raw PowerShell backtick and cmd caret/expansion roles were checked
               before conversion to String argv
     ensures   result preserves NotApplicable, Verified, and
               ApplicableButUnverified as distinct states
     ensures   ApplicableButUnverified carries its AnalyzerOrigin, non-empty
               exact legacy reason text, and any available input-local span
     ensures   result borrows argv wherever the merged associated type permits
     invariant analyzer performs no recursion, filesystem I/O, allowlist lookup,
               deadline mapping, or EvaluationResult construction ;

C3 = governs OUT1_AnalyzeWindowsLaunchers
     requires  outer ShellDialect and effective PayloadBound are explicit
     ensures   PowerShell and cmd option spelling, abbreviation, arity,
               terminators, payload decoding, and launcher labels are preserved
     ensures   Unknown dialect selects ApplicableButUnverified when any candidate
               interpretation is unverified, even if another is Verified
     ensures   every unverified result identifies WindowsLauncher origin and
               preserves the exact current launcher reason text
     ensures   Verified result retains every deduplicated envelope and
               AllSegmentsAreEnvelopes
     invariant encoded and decoded payloads obey the existing 256 KiB absolute
               cap and configured body-size cap ;

C4 = governs OUT2_AnalyzeCoreShellSources
     requires  dialect is Posix or Unknown for applicable launcher/source flows
     ensures   bounded substitution and stdin provenance are reused, not copied
     ensures   static shell source is distinguished from dynamic source,
               script operands, help/version exits, and stdin data
     ensures   an obfuscated non-shell executable source emits an ordered
               Unverified fact unless already supported
     ensures   every unverified fact identifies CoreInlineLauncher or
               CoreExecutableSource origin and preserves exact current reason text
     invariant module returns facts only and does not recursively evaluate them ;

C5 = governs OUT3_AnalyzePowerShellScript except matching-view operations
     requires  RawScript byte layout, comments, here-strings, quotes, escapes,
               nesting, and byte ranges remain available to the analyzer
     invariant visible statement count <= 256 and lexical nesting <= 64
     invariant decoded words <= 256, aliases and ScriptBlock variables <= 64,
               alias-chain depth <= 16
     invariant sinks and substitutions <= 32, static terms <= 128,
               aggregate static source <= 256 KiB
     ensures   visible-state facts retain source order, kind, context, and dialect
     ensures   relevant malformed, ambiguous, dynamic, or over-bound syntax is
               emitted as an ordered Unverified fact rather than omitted
     ensures   each Unverified fact identifies the specific PowerShell operation
               and preserves the exact current legacy reason text
     invariant analyzer state is local to one submitted script
     invariant no operation imports or constructs EvaluationResult ;

C6 = governs OUT3_AnalyzePowerShellScript matching-view operations
     requires  original and sanitized/restored inputs have equal byte length
     ensures   output byte length equals original byte length
     ensures   CR and LF bytes retain their original indices
     invariant transform order == restore here-string substitution text,
               then mask proven-inert ScriptBlock source,
               then evaluator-owned dialect normalization
     ensures   unchanged or unverifiable input takes the existing Cow fast/fallback
               path without introducing a false allow ;

C7 = governs IN2_EvaluateEmbeddedSource
     requires  NestedSource was returned as Verified by a pack analyzer
     ensures   evaluator increments Depth and supplies the complete EvaluationContext
     ensures   packs never invoke IN2 directly
     ensures   visible alias nested results propagate directly, including spans and
               skipped_due_to_budget
     ensures   assigned ScriptBlock, launcher, sink, and substitution denials retain
               nested pack/rule identity, prepend their context, and clear synthetic
               matched_span and matched_text_preview
     ensures   visible assigned-ScriptBlock budget exhaustion propagates, while
               launcher, sink, and substitution budget exhaustion maps to the
               existing contextual legacy denial
     ensures   only the first nested allowlist hit is accumulated where current
               behavior permits it ;

C8 = governs OUT4_CheckPackWithAllowlist
     requires  the blocking post-rebase inventory is complete and its compile-time
               contract probe passes against the merged Phase 2 implementation
     ensures   observable behavior remains first unallowlisted destructive hit;
               otherwise first allowlisted hit; otherwise no match
     ensures   a merged Phase 2 deadline-exhaustion result is mapped to the existing
               evaluator-owned Indeterminate/budget result
     invariant offsets, previews, outer first-hit accumulation, branch context,
               and EvaluationResult construction remain evaluator-owned ;

C9 = governs OUT5_MatchRuleAllowlist and OUT6_AuthorizeOuterCommand
     requires  OUT5 calls carry explicit PackId, PatternName, and project Path
     requires  OUT6 calls carry the literal outer Command, layered allowlists,
               project Path, and allow-once audit context needed by that operation
     ensures   existing layer/path/session/environment/risk-acknowledgement rules
               select AllowlistHit or none without semantic change
     invariant outer exact/prefix/regex and allow-once authorization occurs before
               recursive analysis passes for every command classified as possibly
               recursively executable
     invariant analyzer Unverified denials have no rule selector and are authorized
               only by existing outer full-command authorization ;

C10 = governs shared PowerShell lexical callers
      ensures   the PowerShell analyzer and database indirect-input analyzers call
                one split_top_level_statements implementation and one
                word_is_dynamic implementation
      ensures   borrowed statement slices, byte ranges, casing, and malformed-input
                behavior are identical for both callers
      invariant helpers are synchronous, deadline-free, I/O-free, and bounded by
                the named lexical/statement limits; exhaustion is Unverified,
                never an analyzer-created Indeterminate
      invariant no forwarding shim or copied lexical implementation remains in
                evaluator.rs or a database analyzer ;

C11 = governs IN4_SharedShellSyntax
      ensures   W1 and W2 reuse the existing dialect segmentation, bounded POSIX
                substitution, and automated-stdin provenance implementations
      ensures   segment and substitution views preserve borrowed input and existing
                malformed/bounds behavior
      invariant no copied helper algorithm or analyzer-local behavioral variant is
                introduced ;

C12 = governs OUT7_DecodeShellTokens
      requires  caller supplies the proven ShellDialect and Syntax-versus-Data role
      ensures   Data-role bytes are never decoded
      ensures   Unknown-dialect tokens remain byte-for-byte conservative
      ensures   PowerShell stop-parsing state is scoped to one command segment and
                shell-only control tokens do not enter post-executable argv
      ensures   token byte ranges are half-open ranges into the exact tokenizer
                input and decoder None means shell control, not decode failure
      ensures   invalid slicing, role uncertainty, and malformed static proof are
                surfaced as Unverified by the calling analyzer, never dropped
      invariant analyzer performs raw-role and dynamic-syntax checks before passing
                decoded String argv to IN3_AnalyzeArgs ;

AG1_EvaluationResult = EvaluationResult ;
```

### Normative fact ownership and lifetime contract

The logical grammar above maps to lifetime-parameterized crate-private Rust
facts. The following rules are normative for W1-W3 even if the final concrete
type names differ after rebase:

| Value | Borrow/own rule | Lifetime and disposal promise |
|---|---|---|
| Raw argv entries, option values, raw words, statement slices, and segments | Borrow the exact analyzer input as `&'src str`; ranges are stored separately. | Cannot outlive `'src`; never retained after the adapter finishes. |
| Decoded token | `Cow<'src, str>`; borrow only when bytes are unchanged, own when shell syntax decoding changes bytes. `Data` and `Unknown` stay borrowed. | The decoder result is consumed while the raw token remains alive; no cache/global retention. |
| Payload, launcher envelope source, and other nested executable source | `Cow<'src, str>` is permitted only for an exact contiguous input slice. Base64/UTF-16 decode, concatenation, alias-tail composition, ScriptBlock/source composition, or any reconstruction must be `Cow::Owned(String)`. | The fact or its owning collection owns reconstructed buffers. The evaluator borrows `source.as_ref()` only for the synchronous nested call and drops it after the fact/collection is consumed. |
| Unverified diagnostic reason | Borrow a stable literal or own the formatted current reason text; never borrow a temporary. | Lives with the ordered fact and is dropped after evaluator mapping. |
| Fact collections | `Vec<Fact<'src>>`/the selected bounded collection owns fact records and every owned buffer, and preserves source order. | Evaluator-local only; no static, cache, queue, callback retention, or cross-thread transfer. Normal Rust drop frees buffers after synchronous consumption. |
| Matching view | `Cow<'src, str>` borrows unchanged input; owns only a transformed buffer of identical byte length. | Restored/masked ranges borrow the original coordinate system and are dropped after ordinary pack matching. |
| Merged Phase 2 request/hit/outcome | Not specified here. | Exact ownership and lifetimes must be copied from merged code into the blocking API inventory and proven by its compile-time contract test. |

No extraction PR may turn a borrow into unconditional allocation merely to make
movement easier. Conversely, no reconstructed buffer may be exposed through a
borrow whose owner dies before recursive evaluation.

### Normative source-coordinate contract

Every `ByteRange` is a start-inclusive, end-exclusive UTF-8 byte range. Tests
must prove that `input.get(start..end)` succeeds, including multibyte text and
CRLF cases. The coordinate root is never implicit across a boundary:

| Fact/value | Coordinate space |
|---|---|
| `NormalizeToken.byte_range`, raw option/word spans, and a launcher segment origin | The exact outer command/current analyzer input passed to that operation. |
| `BorrowedStatement` and PowerShell lexical diagnostics | The current raw PowerShell script. Trimming may narrow the span but must not change its root. |
| `PayloadFact`, `LauncherEnvelope`, and `AnalysisFact::Source` origin | A tagged span in the current analyzer input that caused the fact. If the emitted source is decoded or reconstructed, that source starts a new zero-based `DecodedPayload` or `ReconstructedNestedSource` coordinate root. |
| Recursive pack match on a nested source | The nested source's local zero-based coordinate space. Visible-alias direct propagation deliberately retains this nested-local result; launcher, invoked ScriptBlock, sink, and substitution adapters deliberately clear synthetic span/preview fields under C7. |
| `MatchingView` restored/masked ranges | The original raw script's coordinates. Same-length transforms preserve every index and CR/LF byte. |
| Merged Phase 2 hit span | Whatever exact slice/root and absence semantics the merged Phase 2 contract defines. The post-rebase inventory must name that input slice and the evaluator mapping; this plan does not guess it. |

Module model tests must assert origin tags, exact slices, new-root-at-zero behavior,
same-length alignment, and the C7 propagate-versus-clear rules. A span from one
root must never be attached to text from another without an explicit existing
mapping.

### Unverified diagnostic and legacy-result mapping

`AnalyzerOrigin` is an internal fact discriminator, not a new public rule ID,
error code, severity, or allowlist selector. `ApplicableButUnverified` and
`AnalysisFact::Unverified` must carry that origin plus the exact non-empty reason
text produced by current behavior. The evaluator adapter applies the existing
flow-specific prefix/context and constructs the existing `LegacyPattern` result:

- `decision = Deny`, `MatchSource::LegacyPattern`, and effective deny mode;
- `pack_id`, `pattern_name`, `severity`, explanation, suggestions, and
  allowlist override remain absent/empty;
- `matched_span` and `matched_text_preview` remain absent for these unverified
  flows, even when the internal diagnostic names an input-local origin span;
- `skipped_due_to_budget = false`; and
- no rule selector is created, so authorization remains limited to the existing
  earlier outer full-command/allow-once path.

Fact tests assert the analyzer origin and exact reason. Public closure tests
assert every field above plus each flow's exact current reason prefix. This gives
callers a stable internal discriminator and required payload without changing
the external hook protocol or inventing a rule/error code.

### Bound exhaustion, deadlines, and cancellation promises

All W1-W3 analyzers are synchronous, in-process, I/O-free, and cancellation-
token-free. They do not accept, inspect, or translate an evaluator `Deadline`.
They terminate through the named structural/size bounds and report a recognized
operation that exceeds such a bound as ordered `Unverified`; they never create
`EvaluationResult::Indeterminate`. W1-W3 preserve the evaluator's currently
characterized deadline checkpoints rather than adding a new clock or moving
deadline policy into packs.

| Operation | Local exhaustion result | Deadline owner and required proof |
|---|---|---|
| `OUT1` launcher discovery and its host `AnalyzeArgs` classifiers | Windows-launcher `Unverified` with exact legacy reason. | Evaluator entry/recursive checkpoints own time. Test every named exact/one-over payload and collection bound plus launcher nested-budget conversion. |
| Both `OUT2` operations and their host classifiers | Core-inline/core-source `Unverified` with exact legacy reason. | Evaluator owns time. Test exact/one-over bounds and the inline/sink nested-budget mappings. |
| `OUT3` literal, alias, assigned-ScriptBlock, sink, and substitution operations | Operation-tagged PowerShell `Unverified` with exact reason. | Evaluator owns time. Test exact/one-over statement, nesting, word, state, chain, sink/substitution, term, and aggregate-source bounds; separately test each C7 nested propagation/conversion branch. |
| `OUT3` statement splitter and dynamic-word helper, including database callers | `Unverified`/dynamic classification under their existing named lexical bounds; never `Indeterminate`. | Helpers have no deadline context. Module tests cover malformed/exact/one-over input; database integration proves the same result through the shared caller. |
| `OUT3` matching-view helpers | Existing unchanged/fallback `Cow` path; never `Indeterminate` or false allow. | Evaluator owns time. Same-length/overflow/unbalanced tests prove bounded fallback behavior. |
| `OUT7` tokenizer/decoder | Token/control result; caller emits `Unverified` when static proof fails. | No deadline/cancellation input. Range, control-token, malformed-role, and non-dropping tests are required. |
| Symbolic `OUT4` Phase 2 pack port | Defined only by merged Phase 2. | Inventory and contract probe record how merged matcher deadline exhaustion is represented and verify evaluator mapping. |

At an existing evaluator checkpoint, absolute deadline exhaustion produces the
existing evaluator-owned Indeterminate result with
`skipped_due_to_budget = true`. A budget result returned by recursive evaluation
is then handled exactly by C7: visible aliases and assigned ScriptBlock-variable
flows propagate as characterized, while launcher, sink, and substitution flows
convert it to their exact contextual legacy denial. Tests must enter the real
public evaluator and exercise each nested branch; an already-zero outer deadline
only proves the outer checkpoint and is not accepted as evidence for nested
conversion behavior.

### Contract-to-PR ownership

| PR | New or moved interfaces | Governing contracts | Evaluator-owned adapter obligations |
|---|---|---|---|
| W1 | `IN3`, `IN4`, `OUT1`, `OUT7` | C2, C3, C7-C9, C11-C12 | candidate gate/masking, recursion, deadline conversion, context/reason/span mapping, nested allowlist accumulation |
| W2 | `IN3`, `IN4`, `OUT2`, `OUT7` | C2, C4, C7-C9, C11-C12 | pass ordering, recursion, automated-stdin propagation, result mapping, combined sink sequencing |
| W3 | `OUT3`, `OUT6`, `OUT7`, plus database and core-filesystem shared callers | C5-C10, C12 | early literal gate, recursion, per-flow deadline/span distinctions, matching-view order, ordinary pack matching |
| Phase 2 dependency | `OUT4`, `OUT5` | C8-C9 | pass-wide accumulator, offsets/previews, `PatternMatch` and `EvaluationResult` construction |

## Flow Diagrams

### W1 data flow — Windows launcher discovery and evaluation

```mermaid
flowchart TD
    Raw["raw command, outer dialect, configured bounds"]
    Gate["evaluator: quoted-data heredoc mask and candidate gate"]
    OUT1(["OUT1 AnalyzeWindowsLaunchers"])
    IN4(["IN4 SharedShellSyntax"])
    OUT7(["OUT7 DecodeShellTokens"])
    Segment["pack: dialect-aware segmentation, wrappers, call operator, call and @"]
    Static["pack: raw-token static-safety proof"]
    IN3(["IN3 AnalyzeArgs"])
    Merge["pack: Unknown-dialect precedence and envelope deduplication"]
    Facts{"LauncherAnalysis"}
    Legacy["evaluator: contextual LegacyPattern denial"]
    Loop["evaluator: ordered envelope loop"]
    IN2(["IN2 EvaluateEmbeddedSource at depth+1"])
    OUT4(["OUT4 CheckPackWithAllowlist"])
    Result["nested EvaluationResult"]
    Map["evaluator: deadline, reason, span and allowlist mapping"]
    All{"all segments are envelopes?"}
    Terminal["terminal clean, allowlisted, or deny result"]
    Continue["continue outer evaluation"]

    Raw --> Gate --> OUT1 --> IN4 --> Segment --> OUT7 --> Static --> IN3 --> Merge --> Facts
    Facts -->|ApplicableButUnverified| Legacy --> Terminal
    Facts -->|NotApplicable| Continue
    Facts -->|Verified envelopes| Loop --> IN2 --> OUT4 --> Result --> Map
    Map -->|deny or mapped budget result| Terminal
    Map -->|all nested sources safe| All
    All -->|yes| Terminal
    All -->|no| Continue
```

### W1 sequence — port call, recursive evaluation, and terminality

```mermaid
sequenceDiagram
    autonumber
    actor Caller as Existing evaluator caller
    participant IN1 as IN1 EvaluateCommand
    participant Eval as evaluator Windows adapter
    participant OUT1 as OUT1 LauncherAnalyzer
    participant IN4 as IN4 SharedShellSyntax
    participant OUT7 as OUT7 ShellTokenDecoder
    participant IN3 as IN3 AnalyzeArgs
    participant IN2 as IN2 Embedded evaluator
    participant OUT4 as OUT4 symbolic merged Phase 2 pack port

    Caller->>IN1: Command plus EvaluationContext
    IN1->>Eval: ordered Windows-launcher pass
    Eval->>OUT1: raw command, dialect, effective payload bound
    OUT1->>IN4: segment by dialect and obtain bounded POSIX substitution view
    IN4-->>OUT1: borrowed segments or bounded view/error
    OUT1->>OUT7: tokenize and decode words with syntax/data roles
    OUT7-->>OUT1: raw spans and decoded-or-control tokens
    OUT1->>OUT1: process wrappers and prove dynamic roles absent
    OUT1->>IN3: post-executable argv
    IN3-->>OUT1: ArgAnalysis
    OUT1->>OUT1: merge dialect candidates and deduplicate
    OUT1-->>Eval: LauncherAnalysis
    alt ApplicableButUnverified
        Eval-->>IN1: contextual LegacyPattern denial
    else NotApplicable
        Eval-->>IN1: continue outer pipeline
    else Verified envelopes
        loop each envelope in source order
            Eval->>IN2: NestedSource, depth+1, full context
            IN2->>OUT4: ordinary nested pack matching
            OUT4-->>IN2: merged Phase 2 result
            IN2-->>Eval: nested EvaluationResult
            Eval->>Eval: apply C7 deadline/reason/span/allowlist policy
        end
        alt every outer executable segment was an envelope
            Eval-->>IN1: terminal safe, allowlisted, or denial result
        else an ordinary outer segment remains
            Eval-->>IN1: continue outer pipeline
        end
    end
    IN1-->>Caller: EvaluationResult
```

### W2 data flow — POSIX inline launchers and executable shell sources

```mermaid
flowchart TD
    Raw["raw Posix or Unknown command"]
    OUT2(["OUT2 AnalyzeCoreShellSources"])
    IN4(["IN4 SharedShellSyntax"])
    OUT7(["OUT7 DecodeShellTokens"])
    Reuse["reuse core.git bounded substitution view and core.filesystem stdin provenance"]
    InlineProof["wrapper, executable and raw-token static proof"]
    HostProof["shell host option and stdin-source proof"]
    LexicalProof["static eval and pipeline-group source proof"]
    IN3(["IN3 AnalyzeArgs"])
    InlineFacts{"inline CoreShellAnalysis"}
    SinkFacts{"sink CoreShellAnalysis"}
    Legacy["evaluator: contextual LegacyPattern denial"]
    Inline["inline-launcher adapter"]
    Sink["combined executable-sink adapter"]
    IN2(["IN2 EvaluateEmbeddedSource at depth+1"])
    OUT4(["OUT4 CheckPackWithAllowlist"])
    Map["evaluator: provenance, deadline, reason, span and allowlist mapping"]
    Terminal["terminal result"]
    Continue["continue ordered outer pipeline"]

    Raw --> OUT2 --> IN4 --> Reuse
    Reuse --> InlineProof --> OUT7 --> IN3 --> InlineFacts
    Reuse --> HostProof --> OUT7
    Reuse --> LexicalProof --> SinkFacts
    IN3 --> SinkFacts
    InlineFacts -->|ordered Unverified fact| Legacy --> Terminal
    InlineFacts -->|NotApplicable| Continue
    InlineFacts -->|verified inline source| Inline --> IN2
    SinkFacts -->|ordered Unverified fact| Legacy
    SinkFacts -->|NotApplicable| Continue
    SinkFacts -->|verified eval, pipeline group or stdin shell source| Sink --> IN2
    IN2 --> OUT4 --> Map
    Map -->|deny or mapped budget result| Terminal
    Map -->|safe facts exhausted| Continue
```

### W2 sequence — source classification and evaluator-owned policy

```mermaid
sequenceDiagram
    autonumber
    participant IN1 as IN1 EvaluateCommand
    participant Eval as evaluator POSIX adapters
    participant OUT2 as OUT2 ShellSourceAnalyzer
    participant IN4 as IN4 SharedShellSyntax
    participant OUT7 as OUT7 ShellTokenDecoder
    participant IN3 as IN3 AnalyzeArgs
    participant IN2 as IN2 Embedded evaluator
    participant OUT4 as OUT4 symbolic merged Phase 2 pack port

    IN1->>Eval: ordered POSIX inline-launcher pass
    Eval->>OUT2: command, dialect, bound, inherited stdin
    OUT2->>IN4: bounded substitution view and automated-stdin provenance
    IN4-->>OUT2: view/provenance or bounded parse error
    OUT2->>OUT2: wrapper proof and source classification
    OUT2->>OUT7: tokenize/decode static candidate argv with explicit roles
    OUT7-->>OUT2: decoded-or-control tokens with raw spans retained
    OUT2->>IN3: static post-executable argv
    IN3-->>OUT2: host option and stdin-source facts
    OUT2-->>Eval: CoreShellAnalysis
    alt inline launcher source
        Eval->>IN2: Posix NestedSource plus automated-stdin provenance
        IN2->>OUT4: nested pack matching
        OUT4-->>IN2: merged Phase 2 result
        IN2-->>Eval: EvaluationResult
        Eval->>Eval: apply inline-launcher C7 mapping
    else no inline launcher
        Eval-->>IN1: continue to executable-sink pass
    else unverified applicable launcher
        Eval-->>IN1: LegacyPattern denial
    end
    IN1->>Eval: ordered executable-text sink pass
    Eval->>OUT2: collect POSIX eval, group, shell-c, shell-s and stdin sources
    OUT2-->>Eval: ordered CoreShellAnalysis facts
    loop each verified executable source
        Eval->>IN2: NestedSource, depth+1
        IN2->>OUT4: nested pack matching
        OUT4-->>IN2: merged Phase 2 result
        IN2-->>Eval: EvaluationResult
        Eval->>Eval: apply sink C7 mapping and first allowlist accumulation
    end
    Eval-->>IN1: terminal result or continue
```

### W3 data flow — raw PowerShell state, sinks, substitutions, and views

```mermaid
flowchart TD
    Raw["raw PowerShell or Unknown command with byte layout"]
    Literal["OUT3 standalone-literal classification"]
    OuterAuth["OUT6 outer exact, prefix, regex and allow-once authorization"]
    Aliases["OUT3 visible-alias state analysis"]
    DecodeAlias(["OUT7 DecodeShellTokens"])
    AliasFacts{"VisibleAliasAnalysis"}
    AliasIN2(["IN2 evaluate alias source"])
    AliasOUT4(["OUT4 nested pack matching"])
    AliasMap["C7 direct nested-result propagation"]
    ScriptBlocks["OUT3 assigned-ScriptBlock state analysis"]
    DecodeBlock(["OUT7 DecodeShellTokens"])
    BlockFacts{"ScriptBlockStateAnalysis"}
    BlockIN2(["IN2 evaluate invoked ScriptBlock source"])
    BlockOUT4(["OUT4 nested pack matching"])
    BlockMap["C7 ScriptBlock context/span mapping"]
    Interleave["W1 Windows and W2 POSIX passes remain in fixed positions"]
    Sinks["OUT3 IEX, executed ScriptBlock and executable-block sink collection"]
    DecodeSink(["OUT7 DecodeShellTokens"])
    Subs["OUT3 executable and conservatively retained substitution collection"]
    SinkFacts{"ExecutableSinkAnalysis"}
    SubFacts{"SubstitutionAnalysis"}
    Legacy["evaluator: flow-specific LegacyPattern denial"]
    SinkIN2(["IN2 evaluate sink source"])
    SinkOUT4(["OUT4 nested pack matching"])
    SinkMap["C7 sink result mapping"]
    SubIN2(["IN2 evaluate substitution source"])
    SubOUT4(["OUT4 nested pack matching"])
    SubMap["C7 substitution result mapping"]
    Heredoc["heredoc extraction, quick reject and sanitization"]
    Restore["OUT3 restore here-string substitution text"]
    Mask["OUT3 mask proven-inert ScriptBlock source"]
    Normalize["evaluator dialect normalization"]
    Match["OUT4 ordinary pack matching"]
    Result["AG1 EvaluationResult"]

    Raw --> Literal
    Literal -->|inert standalone literal| Result
    Literal -->|continue| OuterAuth
    OuterAuth -->|authorized| Result
    OuterAuth -->|not authorized| Aliases --> DecodeAlias --> AliasFacts
    AliasFacts -->|ordered Unverified fact| Legacy --> Result
    AliasFacts -->|verified nested source| AliasIN2 --> AliasOUT4 --> AliasMap
    AliasFacts -->|not applicable or sources exhausted| ScriptBlocks
    AliasMap -->|terminal nested result| Result
    AliasMap -->|nested source safe| ScriptBlocks
    ScriptBlocks --> DecodeBlock --> BlockFacts
    BlockFacts -->|ordered Unverified fact| Legacy
    BlockFacts -->|verified nested source| BlockIN2 --> BlockOUT4 --> BlockMap
    BlockFacts -->|not applicable or sources exhausted| Interleave
    BlockMap -->|terminal mapped result| Result
    BlockMap -->|nested source safe| Interleave
    Interleave --> Sinks --> DecodeSink --> SinkFacts
    SinkFacts -->|ordered Unverified fact| Legacy
    SinkFacts -->|verified nested source| SinkIN2 --> SinkOUT4 --> SinkMap
    SinkFacts -->|not applicable or verified-safe sinks exhausted| Subs --> SubFacts
    SinkMap -->|terminal mapped result| Result
    SinkMap -->|nested source safe| Subs
    SubFacts -->|ordered Unverified fact| Legacy
    SubFacts -->|verified nested source| SubIN2 --> SubOUT4 --> SubMap
    SubFacts -->|not applicable or verified-safe substitutions exhausted| Heredoc
    SubMap -->|terminal mapped result| Result
    SubMap -->|nested source safe| Heredoc
    Heredoc --> Restore --> Mask --> Normalize --> Match --> Result
```

### W3 sequence — load-bearing global order and per-flow result policy

```mermaid
sequenceDiagram
    autonumber
    participant IN1 as IN1 EvaluateCommand
    participant Eval as evaluator ordered pipeline
    participant OUT3 as OUT3 PowerShellAnalyzer
    participant OUT7 as OUT7 ShellTokenDecoder
    participant OUT6 as OUT6 AuthorizeOuterCommand
    participant IN2 as IN2 Embedded evaluator
    participant OUT4 as OUT4 symbolic merged Phase 2 pack port

    IN1->>OUT3: classify_standalone_literal(raw script)
    OUT3-->>IN1: StandaloneLiteralClass
    alt inert standalone literal
        IN1-->>IN1: terminal allow
    else evaluation continues
        IN1->>OUT6: outer full-command and allow-once authorization
        OUT6-->>IN1: authorization or none
        IN1->>OUT3: analyze_visible_aliases(raw script)
        OUT3->>OUT7: decode alias statement words with PowerShell roles
        OUT7-->>OUT3: decoded words with raw byte ranges retained
        OUT3-->>IN1: ordered VisibleAliasAnalysis facts
        loop each visible-alias NestedSource
            IN1->>IN2: source, PowerShell dialect, depth+1
            IN2->>OUT4: nested pack matching
            OUT4-->>IN2: merged Phase 2 result
            IN2-->>IN1: EvaluationResult
            IN1->>IN1: apply alias direct-result C7 policy
        end
        IN1->>OUT3: analyze_assigned_scriptblocks(raw script)
        OUT3->>OUT7: decode assignment and invocation words with PowerShell roles
        OUT7-->>OUT3: decoded words with raw byte ranges retained
        OUT3-->>IN1: ordered ScriptBlockStateAnalysis facts
        loop each invoked-ScriptBlock NestedSource
            IN1->>IN2: source, PowerShell dialect, depth+1
            IN2->>OUT4: nested pack matching
            OUT4-->>IN2: merged Phase 2 result
            IN2-->>IN1: EvaluationResult
            IN1->>IN1: apply ScriptBlock context/span C7 policy
        end
        Note over IN1: W1 Windows launcher pass, then W2 POSIX inline-launcher pass
        IN1->>OUT3: collect_executable_sinks(raw script)
        OUT3->>OUT7: decode sink command words with explicit roles
        OUT7-->>OUT3: decoded words or shell-control tokens
        OUT3-->>IN1: ordered ExecutableSinkAnalysis
        loop each sink source
            IN1->>IN2: NestedSource, depth+1
            IN2-->>IN1: nested EvaluationResult
            IN1->>IN1: sink deadline/context/span/allowlist mapping
        end
        IN1->>OUT3: collect_substitutions(raw script)
        OUT3-->>IN1: ordered SubstitutionAnalysis
        loop each substitution source
            IN1->>IN2: NestedSource, depth+1
            IN2-->>IN1: nested EvaluationResult
            IN1->>IN1: substitution deadline/context/span/allowlist mapping
        end
        IN1->>IN1: heredoc extraction, quick reject, sanitization
        IN1->>OUT3: restore_here_string_substitution_text(original, sanitized)
        OUT3-->>IN1: same-length restored MatchingView
        IN1->>OUT3: mask_inert_scriptblock_sources(original, restored)
        OUT3-->>IN1: same-length masked MatchingView
        IN1->>IN1: dialect normalization
        IN1->>OUT4: ordinary pack matching
        OUT4-->>IN1: merged Phase 2 result
    end
```

### W3 shared-caller data flow — database indirect-input lexical reuse

```mermaid
flowchart LR
    Script["database-bearing raw PowerShell script"]
    Word["candidate raw executable word"]
    OUT3(["OUT3 AnalyzePowerShellScript"])
    Lex["single pack-owned PowerShell lexical implementation"]
    Statements["borrowed statements plus source spans or UnverifiedDiagnostic"]
    Dynamic["StaticWord or DynamicWord"]
    DB["database indirect-input classification"]

    Script -->|split_top_level_statements| OUT3 --> Lex --> Statements --> DB
    Word -->|word_is_dynamic| OUT3 --> Lex --> Dynamic --> DB
```

### W3 shared-caller sequence — database indirect-input lexical reuse

```mermaid
sequenceDiagram
    autonumber
    participant DB as database indirect-input analyzer
    participant OUT3 as OUT3 PowerShellAnalyzer
    participant Lex as single pack-owned lexical implementation

    DB->>OUT3: split_top_level_statements(raw script)
    OUT3->>Lex: byte-preserving scan with PowerShell lexical state
    Lex-->>OUT3: borrowed statements plus source spans or UnverifiedDiagnostic
    OUT3-->>DB: StatementSplit
    loop each candidate database executable word
        DB->>OUT3: word_is_dynamic(raw word)
        OUT3->>Lex: classify escapes, variables and substitutions
        Lex-->>OUT3: StaticWord or DynamicWord
        OUT3-->>DB: DynamicWordClass
    end
    Note over DB,Lex: C10 forbids an evaluator shim or a copied database parser
```

### Shared recursive data flow — pack matching and allowlist consultation

```mermaid
flowchart LR
    Fact["Verified NestedSource from W1, W2, or W3"]
    IN2(["IN2 EvaluateEmbeddedSource"])
    Pipeline["ordered nested evaluator pipeline"]
    OUT4(["OUT4 CheckPackWithAllowlist"])
    OUT5(["OUT5 MatchRuleAllowlist"])
    Lookup["AllowlistHit or none"]
    Outcome["merged Phase 2 result"]
    Nested["nested EvaluationResult"]
    Policy["C7 kind-specific adapter policy"]
    Outer["outer AG1 EvaluationResult or continue"]

    Fact -->|source, dialect, context, stdin, depth+1| IN2 --> Pipeline --> OUT4
    OUT5 -->|stable existing capability, not an asserted OUT4 adapter| Lookup
    OUT4 -->|merged result after its inventoried allowlist consultation| Outcome
    Outcome --> Pipeline --> Nested --> Policy --> Outer
```

### Shared recursive sequence — pack matching and allowlist consultation

```mermaid
sequenceDiagram
    autonumber
    participant Adapter as W1, W2 or W3 evaluator adapter
    participant IN2 as IN2 EvaluateEmbeddedSource
    participant OUT4 as OUT4 symbolic merged Phase 2 pack port

    Adapter->>IN2: Verified NestedSource plus complete EvaluationContext
    IN2->>IN2: increment depth, enforce deadline and run ordered pipeline
    IN2->>OUT4: exact merged Phase 2 call from the committed API inventory
    Note over IN2,OUT4: allowlist consultation occurs per the merged contract; no callback/adapter shape is asserted here
    OUT4-->>IN2: merged Phase 2 result (exact representation inventoried)
    IN2->>IN2: construct evaluator-owned PatternMatch and EvaluationResult
    IN2-->>Adapter: nested EvaluationResult
    Adapter->>Adapter: apply EmbeddedSourceKind-specific C7 policy
```

The maps deliberately show `OUT4` and `OUT5` although they land in prerequisite
work: every reconstructed source re-enters the production evaluator and reaches
those ports. Closure tests therefore have to observe the final public
`EvaluationResult`; analyzer-only fact assertions cannot prove these seams are
wired. The arrows assert the required dependency direction and observable
allowlist consultation only; they do not assert the provisional Phase 2 callback
signature, arguments, return type, or outcome variants.

<!-- System-map consistency check: IN1-IN4, OUT1-OUT7, AG1, and C1-C12 each have exactly one defining grammar rule above. -->

## Behavior Contracts That Must Not Drift

### Bounds and failure precedence

Keep one definition for each current limit: 256 visible statements, nesting 64,
256 decoded words, 64 aliases/ScriptBlock variables, alias-chain depth 16, 32
sinks/substitutions, 128 static-source terms, 256 KiB static payload, and embedded
evaluation depth 8 (`src/evaluator.rs:1423-1424,1689-1691,2368-2370,3949-3950,
5319-5337,6523`).

Once a relevant execution form is recognized, malformed syntax, ambiguous `#`,
dynamic source, unknown host switches, invalid base64/UTF-16/NUL, and exceeded
bounds retain their current fail-closed legacy denial. `Unknown` dialect remains
a conservative union: any unverified candidate interpretation wins over a
verified envelope (`src/evaluator.rs:3076-3122`).

### Deadline distinctions

- Visible aliases and assigned ScriptBlock-variable flows propagate a nested
  `skipped_due_to_budget`/Indeterminate result unchanged
  (`src/evaluator.rs:1984-1988,2316-2319`).
- Windows launcher, executable-text sink, and substitution adapters convert
  nested budget exhaustion to their existing contextual legacy denials
  (`src/evaluator.rs:3211-3216,5147-5155,5364-5367`).

The evaluator adapters remain in place, so this plan does not add a test-only
clock or move these policies into packs. General deadline regression coverage is
still mandatory; a zero-duration outer-deadline test must not be presented as
proof of nested conversion branches.

### Allowlist distinctions

- Outer exact/prefix/regex and allow-once authorization remains before every
  recursive pass (`src/evaluator.rs:6089-6104`).
- Launcher, sink, and substitution adapters preserve only the first nested
  allowlist hit and clear synthetic offsets (`:3230-3241,5173-5180,5382-5389`).
- Visible alias and assigned-ScriptBlock flows retain their current behavior;
  this refactor does not add safe nested allowlist propagation to them.
- Unverified legacy denials have no rule selector. They can only be preauthorized
  by the existing outer full-command authorization.

### Span and reason distinctions

- Launcher, invoked ScriptBlock-variable, sink, and substitution denials retain
  nested pack/rule identity, prepend current context, and clear both
  `matched_span` and `matched_text_preview`.
- Visible alias expansion currently returns its nested result directly, without
  clearing or rewriting nested spans. Preserve that difference.
- Same-length restoration/masking must retain byte layout and CR/LF bytes.

## Implementation Code-Hygiene Gates

- Invoke analyzer/tokenizer/decoder operations as standalone statements; then
  branch or `match` on stored facts. Conditions and match guards remain pure
  questions—no I/O, state change, iterator advancement, assignment, or
  effecting call hidden in `if`/`while` or short-circuit expressions.
- Use early-return/`continue` guards for already-produced terminal or failure
  facts while preserving the global pass order, first-error precedence, and
  side-effect order. Never hoist a guard above the operation that produces the
  state it reads.
- Keep pack analyzers fact-only with local state and evaluator adapters
  policy-only and serial. Extract logic-bearing blocks into named private
  helpers when necessary, but do not introduce forwarding/test-only wrappers or
  copy the shared PowerShell lexer, ScriptBlock grammar, substitution kernel, or
  stdin-provenance logic.
- Give every structural limit one named `const` owned by the layer that enforces
  it: analyzer-owned parser/collection limits and evaluator-owned recursion-depth
  and deadline limits. Test exact and one-over values. Continue deriving the
  effective payload cap from existing configuration plus the named absolute cap.
  Do not scatter numeric bounds or create new tunables.
- Preserve current diagnostic strings byte-for-byte. Configuration/text
  externalization is deliberately deferred and out of scope because it would
  change the exact-reason contract of this behavior-preserving extraction.
- If flattening or operation separation would alter intentional short-circuit,
  state-machine, counter-final-value, or first-hit semantics, characterize that
  behavior and leave it unchanged. Cleanup is never permission to reorder a
  load-bearing path.

## Non-Goals

- No rule, severity, explanation, suggestion, or allowlist behavior change.
- No PatternMatch unification or movement into `src/packs`.
- No change to the public evaluator signatures or external hook protocol.
- No new shell syntax support and no “cleanup” of existing conservative cases.
- No movement of recursive evaluation, deadlines, or filesystem I/O into packs.
- No forwarding wrappers, deprecated aliases, or duplicated helper copies.
- No reordering of the recursive passes or ordinary pack matching.
- No combined implementation PR with database, Snowflake, or sed extraction.

## Testing and Workflow-Closure Strategy

The research ClosureMap is a synchronous value-level leaf: no store, queue,
worker, retry, or async edge exists. No closure adapter is warranted. The target
does add evaluator-to-packs delegation, so direct analyzer tests alone are not
sufficient. Blocking closure tests must trigger
`evaluate_command_with_pack_order_deadline_at_path_in_dialect` and observe the
returned `EvaluationResult`.

Every behavior uses three layers:

1. pure module/model tests for extracted grammar, exact/one-over bounds,
   diagnostic origin/reason, borrow/own behavior, and coordinate roots;
2. evaluator integration tests for adapter ordering and metadata;
3. public-entrypoint closure cases whose destructive source is absent or inert
   in the outer text, so disconnecting the analyzer makes the test fail.

Before those layers, the current PR's committed inventory row and compile-time
port/type assertion must pass. Exact focused names come from the rebased test
binary listing, not this plan's historical spelling. Hook-protocol/schema cases
remain external-regression checks for the unchanged Agent Integration boundary;
they do not replace public evaluator closure coverage for `OUT1`-`OUT4`.

Run indexed and unindexed evaluator variants where current tests support both.
Tests must not hand-build analyzer facts, invoke pack regexes directly, or treat
a structural grep as workflow closure.

## PR W1 — Windows PowerShell/cmd launcher extraction

### Files

- Add `src/packs/windows/launcher_analyzer.rs`.
- Modify `src/packs/windows/mod.rs` to declare the module.
- Modify `src/evaluator.rs` to import analyzer facts, retain the recursive
  adapter, and remove migrated parser definitions/tests.
- Strengthen existing inline evaluator tests; extend the Phase 2 closure-test
  file only if its merged test harness is the established cross-boundary home.

### Behavior W1.0 — characterize the current contract

**Inventory gate before Red:** on the dependency-complete rebased SHA, fill and
commit the Phase 2 `OUT4`/`OUT5`, `IN3`, `OUT7`, and W1 `OUT1` rows in the
blocking inventory. Discover actual focused tests with `cargo test -- --list`.
Add compile-time/type-inference assertions that the zero-sized host analyzers
implement the merged `AnalyzeArgs` port and that the evaluator adapter can call
and exhaustively consume the merged Phase 2 port. The assertions must use the
merged types directly—no local mirror type, wrapper, overload, or guessed
callback signature.

**Given** a launcher-shaped or ordinary command, **when** current private parser
helpers run, **then** freeze the exact three-way result, reconstructed source,
inner dialect, launcher label, and `all_segments_are_envelopes` value before
moving code.

Characterize missing cases:

- exact reconstructed envelope fields, not only final allow/deny;
- W1 diagnostic origin, exact legacy reason, half-open origin spans, and
  borrowed-exact-slice versus owned-decoded/reconstructed source behavior,
  including a multibyte launcher input;
- one envelope, two envelopes, and envelope plus ordinary segment;
- missing `-Command`, `-EncodedCommand`, value-taking host-option, `/c`, `/k`,
  `call`, and `@` payloads;
- valid/invalid base64, odd UTF-16 bytes, invalid surrogate, NUL, empty payload,
  exact configured/absolute bounds, and one-over-limit cases;
- cmd `!name!`, caret-escaped expansion, and `/e:`, `/f:`, `/v:` switches;
- valid envelope under one `Unknown` interpretation plus an unverified candidate
  under another;
- exact launcher reason prefix and cleared span/preview in final results.

This is a green characterization gate against the current code. Record it before
the extraction's compile-failing Red step.

### Behavior W1.1 — introduce exact-port host analyzers

**Red:** add module-local tests that require the PowerShell-host and cmd-host
zero-sized analyzers to implement the merged `AnalyzeArgs` trait and return
pack-owned facts that obey the normative ownership contract: unchanged argv
slices may borrow, while decoded or reconstructed payloads own their buffers.
The module does not yet exist.

**Green:** move host-option classification, `-Command`, strict
`-EncodedCommand`, `/c`, and `/k` argv semantics. Retain exact prefix ambiguity,
dynamic-payload, stdin-backed, and size behavior. Raw-dialect token validation
must prove static argv before calling the trait.

**Refactor:** share one launcher fact representation; keep cmd in this module
rather than creating an unjustified third Windows analyzer file. Do not expose
private lexical helpers merely for tests.

### Behavior W1.2 — extract envelope discovery and rewire recursion

**Red:** add module tests for executable basename/`.exe` recognition, POSIX
wrapper/substitution-assisted discovery, call-operator/`call`/`@` handling,
multi-segment collection, deduplication, and conservative `Unknown` precedence.
Add public evaluator closure cases:

- a UTF-16LE encoded launcher whose destructive source does not appear in the
  outer command denies with the same pack/rule, launcher context, and no span;
- malformed/dynamic companion input remains a `LegacyPattern` denial;
- a nested rule allowlist records the same layer and cleared synthetic offsets;
- mixed envelope/non-envelope input continues through outer evaluation, while
  all-envelope safe input returns terminal clean/allowlisted.

**Green:** move parser/envelope discovery into the pack module and change
`evaluate_windows_launcher_envelopes` to consume its facts. Keep recursive entry,
budget mapping, allowlist accumulation, reason decoration, and result creation in
the evaluator.

**Refactor / gate:** remove the moved definitions without wrappers and require:

```bash
rg -n 'WindowsLauncherEnvelope|WindowsLauncherParse|parse_powershell_launcher|parse_cmd_launcher|parse_windows_launcher_segment|windows_launcher_envelopes' src/evaluator.rs
```

Only evaluator adapter references to pack-owned names may remain; no local
definition or forwarding function may remain.

### PR W1 success criteria

- Phase 2, `AnalyzeArgs`, `OUT7`, and W1 inventory rows are complete and their
  compile-time/public closure contract probes pass.
- Pure host/launcher grammar tests cover happy, boundary, and error cases.
- Public closure cases prove actual evaluator-to-pack delegation.
- Existing launcher, hook, and PowerShell E2E behavior is unchanged.
- Structural, full-suite, Windows cross-compile, and performance gates pass.

## PR W2 — POSIX inline launcher and shell-source extraction

### Files

- Add `src/packs/core/shell_source_analyzer.rs`.
- Modify `src/packs/core/mod.rs` to declare the module.
- Modify `src/evaluator.rs` to consume facts and remove migrated POSIX parser
  definitions while retaining recursive adapters.

### Behavior W2.1 — obfuscated inline launchers

**Inventory gate before Red:** after rebasing on merged W1, fill and commit the
W2 `OUT2` row with exact paths, visibility, full signatures/lifetimes,
ownership/coordinates, evaluator callers, and test entrypoints. Add the
compile-time `AnalyzeArgs` conformance/type-reachability assertion and make the
red-at-seam public inline-launcher closure test fail when `OUT2` delegation is
disconnected. Do not delete a legacy W2 definition until both proofs pass.

**Given** POSIX wrappers/substitutions that statically or dynamically assemble a
shell/interpreter invocation, **when** analyzed, **then** preserve the current
not-launcher/envelope/unverified result, decoded source, inner dialect, and
automated-stdin provenance (`src/evaluator.rs:3261-3539`).

**Red:** move the existing static/dynamic/safe/non-shell matrix into module-local
port tests and add exact source/context assertions plus bound/error cases. Assert
the W2 diagnostic origin, exact legacy reason, source-coordinate root, and
borrowed-direct versus owned-reconstructed behavior, including multibyte input.

**Green:** implement the post-executable option classifier through the exact
`AnalyzeArgs` trait and move raw wrapper/substitution proof into the core module.
Keep recursive evaluation and contextual result mapping in the evaluator.

**Refactor:** reuse the existing core.git bounded substitution view and
core.filesystem stdin-provenance helpers. Do not copy either algorithm.

### Behavior W2.2 — POSIX `eval` and pipeline shells

**Given** static/dynamic `eval`, brace/subshell pipeline groups, and shell stdin
modes, **when** executable sources are collected, **then** return the same
payload/unverified facts and preserve data-versus-code distinctions.

**Red:** add pure cases for quoted/concatenated eval source, dynamic source,
shell `-c`, `-s`, script operands, help/version, bare stdin-consuming shells,
and pipeline grouping. Strengthen existing public sink tests so a destructive
source absent from ordinary outer pack matching fails when the collector is
disconnected.

**Green:** move POSIX source parsing and classification into the core module.
The evaluator's combined sink adapter continues to sequence and recursively
evaluate returned facts.

**Refactor / gate:** require no local POSIX inline-launcher, static-eval, or
pipeline-shell grammar definition in `src/evaluator.rs`; review each `rg` result
because generic pipeline orchestration legitimately remains.

### PR W2 success criteria

- The W2 inventory row is complete and its compile/type and red-at-seam closure
  probes pass before legacy definitions are removed.
- Obfuscated inline launchers and POSIX executable sinks are pack-owned.
- The evaluator still owns recursion/deadline/allowlist/result policy.
- Existing obfuscated-launcher and executable-sink matrices remain green.
- Structural, full-suite, cross-platform, and performance gates pass.

## PR W3 — PowerShell raw-script analyzer extraction

### Files

- Add `src/packs/windows/powershell_analyzer.rs`.
- Modify `src/packs/windows/mod.rs` to declare the module.
- Modify `src/evaluator.rs` to use pack-owned facts/functions and remove all
  migrated PowerShell parser/state/collector definitions and tests.
- Update database indirect-input imports/callers to the final pack-owned helper
  paths after rebasing on database A-E; do not add forwarding shims.

### Behavior W3.0 — lexical characterization and shared callers

**Inventory gate before Red:** after rebasing on merged W2 and database A-E,
fill and commit the W3 `OUT3` row for every operation plus the final database and
core-filesystem reverse callers. Record exact visibility, full
signatures/lifetimes, ownership/coordinate contracts, and focused/public test
entrypoints discovered from that tree. Add compile-time import/type assertions
from each production-owning module and a public red-at-seam closure for each
logical analyzer group before removing its evaluator definition. No forwarding
shim may satisfy this gate.

**Red / characterization first:** add direct tests for the statement splitter,
dynamic-word classification, and source scanners before relocation:

- every top-level separator (`;`, CR/LF, `|`, `|&`, `||`, `&&`, separating `&`)
  versus call-operator `&`;
- separators inside quotes, here-strings, comments, and nested `()[]{}`;
- malformed quote/backtick/block-comment/here-string/nesting;
- exact nesting, statement-count, and decoded-word limits;
- borrowed statement boundaries and half-open raw-script source spans, including
  multibyte and CRLF inputs;
- operation-specific diagnostic origin and exact legacy reason for malformed and
  over-bound cases; and
- owned reconstructed sources versus borrowed exact slices, including the rule
  that no fact buffer is retained after synchronous adapter consumption.

Run the PowerShell cases in
`literal_substitution_and_exported_database_executables_preserve_indirect_flows`
(`src/evaluator.rs:16158-16342`) as a cross-slice baseline.

**Green:** move shared lexical helpers once. Make both the PowerShell analyzer and
the rebased database callers import that one implementation.

**Refactor:** keep only the minimum `pub(crate)` surface required by the final
database callers. Preserve casing and byte-layout semantics.

### Behavior W3.1 — visible alias state

**Given** ordered PowerShell statements, **when** aliases are defined, removed,
redefined, chained, and invoked, **then** reconstruct and recursively evaluate
the same target and original argument tail.

**Red:** expand coverage for `Remove-Alias`/`ral`, redefinition, multi-hop chain,
cycle, dynamic name/target, unsafe multi-token target, malformed parameters,
case-insensitive lookup with original target spelling, and the 64-alias,
256-word, and 16-link bounds.

**Green:** move alias facts/state traversal to `powershell_analyzer.rs`. The
evaluator adapter consumes reconstructed sources and retains direct nested-result
propagation, including current span and Indeterminate behavior.

**Refactor:** keep state local to one submitted script and preserve
first-word-only invocation semantics.

### Behavior W3.2 — assigned ScriptBlock state and executable blocks

**Given** static/dynamic `[ScriptBlock]::Create(...)` assignments and later
execution, **when** invoked through call/dot operators, `.Invoke*`, or supported
consumer parameters, **then** preserve static reconstruction, inert cases, and
fail-closed uncertainty.

**Red:** add missing cases for `.InvokeReturnAsIs`, `.InvokeWithContext`,
Start-Job/Start-ThreadJob, `InitializationScript`, `FilterScript`, assignment
redefinition, typed/braced variables, dynamic invoked source, the 64-variable
and body-size limits, and all executable control prefixes (`if`/`elseif`/`else`,
`switch`, loops, `try`/`catch`/`finally`, `trap`). Cover unmatched braces and the
256-body limit. Assert context and cleared synthetic spans for invoked variable
source, while inert ScriptBlock literals stay allowed.

**Green:** move assignment/invocation facts, static-source parsing, consumer
classification, and executable-block traversal. The evaluator adapter retains
recursive calls and current deadline/result policy.

**Refactor:** share the ScriptBlock.Create finder/consumer grammar with direct
sink discovery; do not duplicate it inside the same module.

### Behavior W3.3 — IEX and direct ScriptBlock executable sinks

**Given** Invoke-Expression or an executed ScriptBlock.Create source, **when** the
source is static, dynamic, immediately executed, consumed as a ScriptBlock, or
inert data, **then** preserve current payload/unverified/no-sink facts.

**Red:** retain the broad matrix in
`executable_text_sinks_recurse_or_fail_closed_without_treating_construction_as_execution`
(`src/evaluator.rs:19666-19947`) and add a red-at-seam pair:

- `Invoke-Expression ('r'+'m -r ./tree')` denies with sink context and cleared
  synthetic spans;
- `& ([scriptblock]::Create('r'+'m -r ./tree'))` denies, while inert
  `[scriptblock]::Create('rm -r ./tree')` remains allowed.

Also verify a nested allowlisted rule does not hide a later unallowlisted sink.

**Green:** move IEX/ScriptBlock collectors and static-source grammar into the
PowerShell module. Keep the combined sink evaluator and first-allowlist
accumulator in `src/evaluator.rs`.

**Refactor:** preserve current sink ordering and reason text; no collector
coalescing or control-flow rewrite.

### Behavior W3.4 — substitutions and static literals

**Given** `$()` in executable, expandable, and conservatively retained verbatim
contexts, **when** collected, **then** preserve which bodies recurse and which
standalone literals are inert.

**Red:** retain and strengthen
`dollar_substitutions_execute_under_powershell_and_unknown_dialects`
(`src/evaluator.rs:20820-21106`) with exact source/context/span assertions for
unquoted, double-quoted, expandable here-string, verbatim here-string, comment,
single-quoted, nested ScriptBlock, malformed, count, aggregate-size, and nesting
cases.

**Green:** move PowerShell substitution/literal collection into the module. The
evaluator's dialect-union adapter still combines POSIX and PowerShell facts,
performs recursion, and maps deadline/allowlist results.

**Refactor:** retain the standalone-literal early allowance before recursive
passes and keep `Unknown` as the same conservative union.

### Behavior W3.5 — matching-view restoration and inert masking

**Given** sanitized PowerShell text, **when** executable-source recursion is
complete, **then** restore conservatively visible here-string substitutions and
mask only proven-inert ScriptBlock.Create source while preserving byte layout.

**Red:** add direct length/newline/range tests, overflow/unbalanced fallbacks,
executed-versus-inert pairs, and a production regression that would become a
false allow or false deny if the transforms are omitted or reversed.

**Green:** move the transforms into `powershell_analyzer.rs` and keep evaluator
call order restoration -> inert masking -> dialect normalization. Update the
second here-string restoration caller in the core-filesystem per-segment path
(`src/evaluator.rs:13876-13883`) to the same pack-owned function.

**Refactor:** preserve `Cow`/same-length fast paths and CR/LF bytes; do not
allocate on unchanged commands merely because the function moved.

### Behavior W3.6 — final delegation and structural closure

**Red:** run the complete public-evaluator PowerShell matrix with and without the
keyword index. Deliberately disconnect each analyzer call in turn and confirm a
representative closure assertion fails before restoring it.

**Green:** route every production caller to the pack-owned implementation and
remove evaluator-local parser definitions only after all reverse callers are
updated.

**Refactor / structural gate:** after rebasing, enumerate exact migrated symbols
with `rg` and require that `src/evaluator.rs` contains adapters/calls only. At
minimum, no local definition may remain for:

- top-level PowerShell statement/dynamic-word helpers;
- visible alias or ScriptBlock state parsers;
- PowerShell lexical/static-source scanners;
- IEX/ScriptBlock sink collectors;
- PowerShell substitution/literal collectors;
- here-string restoration or inert ScriptBlock masking.

Record `wc -l src/evaluator.rs` before W1 and after every PR. A line-count drop is
evidence of movement, not sufficient proof; duplicated implementation fails the
review even if tests pass.

### PR W3 success criteria

- Every W3 operation and reverse caller is recorded in the completed inventory;
  compile/type and per-group red-at-seam closure probes pass.
- PowerShell grammar/state/view ownership is under `src/packs/windows/`.
- Database reverse callers use the same moved lexical helpers.
- Public closure cases preserve decisions, rule identity, reasons, allowlists,
  deadline distinctions, and spans.
- No evaluator-local implementation or compatibility wrapper remains.
- Full verification and performance gates pass.

## Verification Commands

Before W1, record a baseline. After each PR, run the focused tests first and then
the complete required gates:

```bash
cargo test -- --list
cargo test windows_launcher -- --nocapture
cargo test executable_text_sinks_recurse_or_fail_closed_without_treating_construction_as_execution -- --nocapture
cargo test dollar_substitutions_execute_under_powershell_and_unknown_dialects -- --nocapture
cargo test explicit_windows_dialects_close_windows_filesystem_escape_bypasses -- --nocapture
cargo test literal_substitution_and_exported_database_executables_preserve_indirect_flows -- --nocapture
cargo test --test codex_hook_protocol codex_powershell_wrapped -- --nocapture
cargo test --test regression_corpus
cargo test
cargo fmt --check
cargo check --all-targets
cargo clippy --all-targets -- -D warnings
cargo check --target x86_64-pc-windows-gnu --lib
./scripts/e2e_test.sh
pwsh ./scripts/e2e_test.ps1
cargo bench --bench hook_latency
cargo bench --bench heredoc_perf -- full_pipeline
```

Use `cargo test -- --list` to fill the current inventory row, then replace any
stale focused spelling in this command block with the exact rebased test
entrypoint before coding. Relocation may change module qualification. Record
benchmark output in each PR description. Any correctness, Windows, formatting,
lint, or measurable hook-p99 regression blocks the PR.

## Final Acceptance Criteria

- The committed post-rebase inventory has no `UNRESOLVED` field for the PR in
  flight, and its exact port signatures/lifetimes/outcomes, symbol map, span
  semantics, callers, and runnable test entrypoints match the merged tree.
- The implementation reuses the merged Redis `AnalyzeArgs` signature exactly.
- Post-executable PowerShell/cmd/POSIX host classifiers implement that port;
  raw-script PowerShell analysis uses pack-owned functions/facts without a
  competing trait.
- The three analyzer modules own the tool/shell-specific parsing identified by
  the research, while evaluator orchestration remains generic.
- The production pass order, fail-closed precedence, bounds, deadline mapping,
  allowlist behavior, reasons, spans, and matching views are unchanged.
- Model and closure tests prove fact borrow/own lifetimes, source-coordinate
  roots, multibyte/CRLF ranges, operation-specific unverified diagnostics, exact
  LegacyPattern mapping, and every C7 budget propagation/conversion branch.
- Public evaluator closure tests fail if delegation is disconnected and pass
  through the real pack-owned analyzers.
- PowerShell lexical helpers have one implementation shared with final database
  callers.
- No moved implementation or compatibility wrapper remains in
  `src/evaluator.rs`; its line count falls after each PR.
- Phase 2, all database PRs, Snowflake, sed, and W1-W3 integrations were
  serialized with whole-file Agent Mail reservations and documented handoffs.
- No new direct read/write of another domain's storage is introduced.

## Approval Status

- [x] **Ready for Implementation once the dependency and post-rebase inventory
      gates below are satisfied** — all ❌ critical issues and ⚠️ warnings in
      the plan review have been resolved in this plan without guessing the
      provisional Phase 2 interface.
- [ ] **Needs Minor Revision**
- [ ] **Needs Major Revision**

This approval is for the corrected plan, not permission to start W1 today. The
unchecked dependency, inventory, rebase, baseline, and coordination gates below
remain blocking.

## Implementation Start Checklist

- [x] The plan review's critical issues, warnings, recommendations, and suggested
      amendments are incorporated; the plan is approved as dependency-gated.
- [x] Phase 2 Issue #2 has merged; the `OUT4`/`OUT5` inventory row is complete
      from merged code; its compile-time contract, exhaustive outcome handling,
      callback/lookup, deadline, ownership, and span tests pass.
- [x] Database PR A has merged the canonical `AnalyzeArgs`; its exact signature
      is recorded in the `IN3` inventory row and compile-time conformance passes.
- [x] The current W1 PR's `OUT1` row and the verified `OUT7` row
      are filled and committed with exact paths, visibility, signatures,
      lifetimes, ownership, coordinates, callers, structural grep, and focused
      and public closure test entrypoints; no field remains `UNRESOLVED`.
- [ ] The chosen preceding Phase 3 PR has merged; this branch is rebased on its
      SHA.
- [x] Baseline tests and benchmarks are recorded on that rebased SHA.
- [ ] The public closure matrix is green before movement and red when the seam is
      deliberately disconnected.
- [ ] Agent Mail task claim and whole-file `src/evaluator.rs` reservation are
      active; peer owners have been notified.
- [ ] The current PR moves only W1, W2, or W3—not all three at once.
- [ ] No production code is written before all preceding checks pass.

### W1 implementation-start record (2026-07-22)

- Dedicated branch/worktree base: `1737734d8f59937ab134ca6eefa3bbef9793e881`.
- Pre-W1 evaluator size: `23,000` lines.
- `cargo test -- --list` discovered the exact focused entrypoints recorded in the
  inventory; the focused launcher, POSIX-inline, PowerShell sink/substitution,
  database-indirect, and Codex hook baseline commands all passed.
- Full `cargo test` passed before source movement.
- `cargo bench --bench hook_latency` completed. Representative medians were
  safe echo `4.4207 us`, safe git status `73.798 us`, denied rm-rf `69.976 us`,
  and mixed-ten-command throughput `525.78 us`. Criterion's comparisons to
  unrelated older local samples were mixed/noisy and are not treated as a
  branch regression baseline.
- `cargo bench --bench heredoc_perf -- full_pipeline` completed. Medians were
  safe git `124.92 us`, dangerous git `99.122 us`, simple heredoc `147.00 us`,
  inline Python `154.29 us`, and medium heredoc `2.0177 ms`. As above, the
  pre-existing Criterion comparison directory contains unrelated historical
  samples; fixed-SHA medians above are the comparison values for W1-W3.
- The remote compilation helper named by `AGENTS.md` was absent at its documented
  path, so these commands ran with the repository's configured shared Cargo
  target locally.
- The user supplied a dedicated worktree and explicitly authorized the three
  serial local PR slices. No Agent Mail MCP capability is available in this
  session; worktree isolation supplies the requested conflict boundary.

### W2 implementation record (2026-07-22)

- W2 started from the committed inventory at `cfac15e` with a pre-W2 evaluator
  size of `22,419` lines. The completed refactor at `4f36420` leaves
  `src/evaluator.rs` at `21,971` lines, a net movement of 448 lines into
  `src/packs/core/shell_source_analyzer.rs`.
- W2.1 followed separate Red (`650e1b1`), Green (`f74ca32`), and Refactor
  (`7418c75`) commits. W2.2 followed separate Red (`4fcd100`), Green
  (`2313023`), and Refactor (`4f36420`) commits.
- The shared `AnalyzeArgs` contract was reused unchanged. The pure analyzer
  suite, the obfuscated-inline closure, the executable-source closure, and the
  cross-pack POSIX-pipeline closure passed before the migrated evaluator-local
  grammar definitions were removed. The structural W2 grep then found those
  definitions only in the pack-owned analyzer.
- `cargo fmt --check`, `cargo check --all-targets`,
  `cargo clippy --all-targets -- -D warnings`, and the full `cargo test` suite
  passed. The full run covered 3,332 library tests plus every integration and
  doc-test target. `./scripts/e2e_test.sh` passed all 356 cases.
- The documented MinGW driver was absent from this host. The Windows GNU library
  check nevertheless passed without repository changes by using the installed
  Zig compiler as cc-rs's custom wrapper and disabling cc-rs target defaults;
  the literal `x86_64-w64-mingw32-gcc` invocation remains environment-blocked.
  The documented `pwsh` executable is also absent, so the PowerShell E2E harness
  could not be launched locally.
- `cargo bench --bench hook_latency` and
  `cargo bench --bench heredoc_perf -- full_pipeline` both completed. The hook
  medians were safe echo `5.1385 us`, safe git status `95.304 us`, denied rm-rf
  `77.536 us`, and mixed-ten-command throughput `647.69 us`. Heredoc medians
  were safe git `77.408 us`, dangerous git `97.775 us`, simple heredoc
  `141.55 us`, inline Python `148.68 us`, and medium heredoc `3.8397 ms`.
  These samples were collected while another worktree repeatedly compiled and
  linked through the shared Cargo target; host load reached 45 and the medium
  heredoc sample had 17 high-severe outliers. The mixed Criterion deltas are
  therefore recorded as contention-tainted, not as an accepted fixed-SHA
  performance comparison.
- Agent Mail identity `HazyMarsh` held the W2 task claim and whole-file
  reservations during implementation. Peers were notified in thread
  `issue-1-w2`, including the two local toolchain gaps above.

## References

- `docs/planning/PRD_ARCHITECTURE_CONSOLIDATION.md:43-68,169-184`
- `specs/detection-engine.domain.md:145-155,193-200,207-228`
- `thoughts/searchable/shared/research/2026-07-21-10-35-powershell-cmd-launcher-parsing.md`
- `thoughts/searchable/shared/plans/2026-07-21-10-51-issue-1-tdd-database-cli-analyzer-extraction.md`
- `thoughts/searchable/shared/plans/2026-07-21-10-54-issue-1-tdd-snowflake-analyzer-extraction.md`
- `thoughts/searchable/shared/plans/2026-07-21-10-30-issue-2-tdd-pack-check-with-allowlist.md`
- `src/evaluator.rs`
- `src/packs/mod.rs`
- `src/packs/windows/mod.rs`
- `src/packs/core/mod.rs`
- `src/packs/windows/powershell.rs`
- `tests/codex_hook_protocol.rs:450-599`
- `scripts/e2e_test.ps1:565-577`

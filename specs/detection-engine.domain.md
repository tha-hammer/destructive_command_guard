# Detection Engine Domain

> **Responsibility:** Given a raw shell command string, decide ALLOW / WARN / DENY / INDETERMINATE by normalizing shell syntax, extracting embedded scripts (heredocs, launchers, substitutions), running quick-reject + pattern matching against enabled packs within hard time budgets, and optionally scoring match confidence.
> **Confidence:** firm — module boundaries and call graph are directly cited from `src/evaluator.rs`, `ast_matcher.rs`, `normalize.rs`, `confidence.rs`, `context.rs`, `heredoc.rs`.
> **Owns the motivating feature/change:** no — this analysis has no single motivating feature; it is a general DDD-transition map.

<!-- Notation legend: see references/diagram-and-grammar.md. IDs on diagrams (IN*/OUT*/EV*/C*/AG*) must each be defined in the Grammar section below, 1:1. -->

## 1. Ubiquitous language

| Term | Kind | Meaning | Source (path) |
|---|---|---|---|
| Command | value object | Raw command string submitted for evaluation | `src/evaluator.rs` (param throughout) |
| EvaluationResult | aggregate | Terminal decision object; built only via ~15 named smart constructors | `src/evaluator.rs:486-938` |
| EvaluationDecision | value object | Allow / Deny / Warn / Indeterminate | `src/evaluator.rs` |
| PatternMatch (evaluator) | value object | One matched destructive pattern: pack_id, pattern_name, severity, span | `src/evaluator.rs:418-439` |
| DetailedEvaluationResult | value object (wrapper) | `EvaluationResult` + diagnostics (timing, confidence, normalized command) | `src/evaluator.rs:1192-1207` |
| ConfidenceScore | aggregate | Clamped 0.0-1.0 score built by accumulating signals | `src/confidence.rs:107-164` |
| CommandSpans / Span | value object | Byte-range partition of a command into executable vs. data spans | `src/context.rs:91-199` |
| NormalizedCommand | value object | Original + normalized (wrapper-stripped) command | `src/normalize.rs:27-63` |
| ExtractedContent | value object | One heredoc/inline-script extracted for recursive scanning | `src/heredoc.rs:867-890` |
| CompiledPattern / PatternMatch (ast) | value object | AST-grep pattern metadata / match result | `src/ast_matcher.rs:99-192` |
| Deadline / Budget | value object | Time budget enforced at pipeline checkpoints | `src/perf.rs:18-32` |
| MAX_EMBEDDED_SHELL_DEPTH | constant | Recursion cap for nested-command evaluation (8) | `src/evaluator.rs:6012-6016,6523` |

```ebnf
(* 3a — vocabulary *)
Command             = ? raw shell command string ? ;
EvaluationDecision   = "Allow" | "Deny" | "Warn" | "Indeterminate" ;
EvaluationResult     = decision , [ pattern_info ] , allowlist_override , effective_mode ,
                        skipped_due_to_budget , quick_rejected , [ branch_context ] ,
                        [ session_occurrence ] , [ graduated_response ] , [ bypass_method ] ;
ConfidenceScore      = value:Float , { ConfidenceSignal } ;      (* 0.0 <= value <= 1.0 *)
```

## 2. Interface & Contract Boundary Map

```mermaid
flowchart LR
    classDef aggregate fill:#ffe6cc,stroke:#d79b00,color:#000;
    classDef iface     fill:#dae8fc,stroke:#6c8ebf,color:#000;
    classDef contract  fill:#d5e8d4,stroke:#82b366,color:#000,stroke-dasharray:4 3;
    classDef event     fill:#fff2cc,stroke:#d6b656,color:#000;
    classDef external  fill:#f5f5f5,stroke:#999,color:#666;
    classDef gap       fill:#f8cecc,stroke:#b85450,color:#000,stroke-width:2px;

    subgraph DETECTION["Detection Engine (boundary)"]
        AG1["«aggregate» EvaluationResult"]:::aggregate
        AG2["«aggregate» ConfidenceScore"]:::aggregate
        IN1(["«in» IN1 EvaluateCommand"]):::iface
        IN2(["«in» IN2 EvaluateDetailed"]):::iface
        OUT1(["«out» OUT1 LookupPacks"]):::iface
        OUT2(["«out» OUT2 MatchAllowlist"]):::iface
        OUT3(["«out» OUT3 CheckAllowOnce"]):::iface
        OUT4(["«out» OUT4 GetBranchInfo"]):::iface
        OUT5(["«out» OUT5 CountRecentBlocks"]):::iface
        GODMOD["evaluator.rs: pack/tool-specific\nanalyzers (Redis/psql/Snowflake/sed/PS1)"]:::gap
    end

    Caller["External: Agent Integration domain"]:::external
    PACKS["External: Rule Packs domain"]:::external
    ALLOW["External: Allowlist domain"]:::external
    GIT["External: Git State domain"]:::external
    HIST["External: History domain"]:::external

    Caller -->|calls| IN1
    Caller -->|calls| IN2
    IN1 --> AG1
    IN2 --> AG1
    IN2 --> AG2
    AG1 --> OUT1 -->|calls| PACKS
    AG1 --> OUT2 -->|calls| ALLOW
    AG1 --> OUT3 -->|calls| ALLOW
    AG1 --> OUT4 -->|calls| GIT
    AG1 --> OUT5 -->|calls| HIST
    AG1 -.hosts.-> GODMOD

    C1{{"C1 · guards IN1"}}:::contract -.governs.-> IN1
    C2{{"C2 · invariant of AG1"}}:::contract -.governs.-> AG1
    C3{{"C3 · invariant of AG2"}}:::contract -.governs.-> AG2
    C4{{"C4 · guards OUT1"}}:::contract -.governs.-> OUT1
```

## 3. Grammar

```ebnf
(* 3b — interface signatures *)
IN1_EvaluateCommand  = "evaluate_command" , "(" , Command , ")" , "->" , EvaluationResult ;
                       (* deadline defaults to None — see C1 *)
IN2_EvaluateDetailed = "evaluate_detailed_with_allowlists" , "(" , Command , ")" , "->" , DetailedEvaluationResult ;
                       (* only path that also runs confidence scoring, and only when denied *)
OUT1_LookupPacks     = "pack_aware_quick_reject" , "(" , Command , ")" , "->" , CandidatePacks ;
                       (* provided by Rule Packs *)
OUT2_MatchAllowlist  = "match_rule_at_path" , "(" , Command , Path , ")" , "->" , ( AllowEntry | "none" ) ;
                       (* provided by Allowlist & Exception Management *)
OUT3_CheckAllowOnce  = "AllowOnceStore.match_command" , "(" , Command , ")" , "->" , ( AllowOnceEntry | "none" ) ;
                       (* provided by Allowlist & Exception Management *)
OUT4_GetBranchInfo   = "get_branch_info_at_path" , "(" , Path , ")" , "->" , BranchInfo ;
                       (* provided by Git State *)
OUT5_CountRecentBlocks = "count_command_blocks_in_window" , "(" , CommandHash , Window , ")" , "->" , Count ;
                       (* provided by History & Session Audit; fails open to 0 on error *)

(* 3d — contracts *)
C1 = governs IN1_EvaluateCommand
     requires  Command is UTF-8
     ensures   result.decision derived only via named smart constructors
     invariant (* GAP *) deadline defaults to None -> perf budget unenforced unless caller
                          explicitly supplies a Deadline (evaluate_command_with_deadline) ;

C2 = governs AG1_EvaluationResult
     invariant decision == "Deny" implies pattern_info exists OR bypass_method exists
     invariant effective_mode consistent with severity.default_mode() ;

C3 = governs AG2_ConfidenceScore
     invariant 0.0 <= value <= 1.0
     ensures   should_warn() reflects DEFAULT_WARN_THRESHOLD (0.5) ;

C4 = governs OUT1_LookupPacks
     requires  Rule Packs registry initialized (REGISTRY LazyLock)
     ensures   deterministic pack evaluation order (expand_enabled_ordered) ;

(* 3e — aggregate composition *)
AG1_EvaluationResult = decision , { pattern_info } , allowlist_override , effective_mode ,
                        skipped_due_to_budget , quick_rejected , { branch_context } ,
                        { session_occurrence } , { graduated_response } ;   (* root *)
AG2_ConfidenceScore  = value , { ConfidenceSignal } ;                       (* root *)
```

## 4. Aggregates

### AG1 · EvaluationResult
- **Purpose:** the single terminal decision object returned for any evaluated command.
- **Root / boundary:** `EvaluationResult` struct, `src/evaluator.rs:486-513`.
- **Invariants enforced** (→ C2): field co-occurrence is guaranteed only when built through the ~15 named constructors (`allowed()`, `denied_by_pack_pattern_with_span()`, etc., `evaluator.rs:515-938`); all fields are `pub`, so external hand-construction can bypass the invariant.
- **Invariants leaking / unguarded:** the perf-budget invariant (C1) is unenforced by default — `evaluate_command` passes `deadline: None`.
- **Status:** aggregate (via constructor discipline), but not encapsulation-enforced at the type level.

### AG2 · ConfidenceScore
- **Purpose:** clamp and explain a 0.0-1.0 confidence value used to optionally downgrade Deny→Warn.
- **Root / boundary:** `ConfidenceScore`, `src/confidence.rs:107-164`.
- **Invariants enforced** (→ C3): `add_signal` multiplicatively adjusts and clamps `value` (`confidence.rs:145-149`).
- **Invariants leaking / unguarded:** the score is computed only inside `apply_confidence_scoring`, which is not called by the primary `evaluate_command`/`evaluate_command_with_deadline` path — most callers never see a `ConfidenceScore` at all.
- **Status:** aggregate, but architecturally disconnected from the main decision pipeline (see Gap G2).

## 5. Logic placement

| Logic | Current location (path) | Verdict | Target location |
|---|---|---|---|
| Quick-reject → normalize → context-classify → heredoc-extract → pack-match pipeline | `evaluator.rs:5997-6519` | correct | stays |
| Redis/psql/MySQL/MongoDB/SQLite CLI semantic analyzers | `evaluator.rs:7696-9023` | misplaced: tool-specific knowledge co-located with generic orchestration | `packs/database/*` as per-tool analyzer modules |
| Snowflake SQL semantic scanning | `evaluator.rs:12170-12305` | misplaced: same reason | `packs/database/snowflake.rs` |
| sed shell-source extraction | `evaluator.rs:9359-9994` | misplaced: same reason | `packs/system/sed.rs` or similar |
| Full PowerShell/cmd/launcher parsing | `evaluator.rs:2373-4966` | misplaced: large, self-contained parser embedded in the orchestrator | dedicated `windows_shell` submodule |
| Confidence scoring (`apply_confidence_scoring`) | `evaluator.rs:15171-15250`, called from `main.rs:867`, `cli.rs:4010` | misplaced: opt-in side path instead of integrated into the primary decision | fold into `IN2_EvaluateDetailed` as the sole supported evaluation entrypoint |
| `evaluator::PatternMatch` vs `ast_matcher::PatternMatch` | `evaluator.rs:418-439` vs `ast_matcher.rs:99-116` | duplicated: structurally near-identical types bridged manually (`ast_severity_to_pack_severity`, `evaluator.rs:76-83`) | unify into one shared value type |

## 6. Representative flow

```mermaid
sequenceDiagram
    autonumber
    actor Caller as Agent Integration
    participant IN1 as IN1 evaluate_command_with_pack_order_deadline_at_path_in_dialect
    participant AG1 as EvaluationResult pipeline
    participant PACKS as OUT1 Rule Packs
    participant ALLOW as OUT2/OUT3 Allowlist
    participant GIT as OUT4 Git State
    Caller->>IN1: raw command
    IN1->>AG1: normalize, classify, extract heredocs
    AG1->>PACKS: quick-reject + pattern lookup
    AG1->>ALLOW: match_rule_at_path / AllowOnceStore.match_command
    AG1->>GIT: get_branch_info_at_path (apply_branch_strictness)
    AG1-->>IN1: EvaluationResult
    IN1-->>Caller: EvaluationResult
```

- **Coupling points:** `evaluator.rs` directly imports and calls into `packs::REGISTRY`, `allowlist::LayeredAllowlist`, `pending_exceptions::AllowOnceStore`, `git::get_branch_info*`, `history::HistoryDb` — all direct in-process function calls, no message/event indirection.
- **Hidden dependencies:** global/static `packs::REGISTRY`, a LazyLock-wrapped PackRegistry; thread-local git branch cache (30s TTL) in `git.rs`; recursion depth counter (`MAX_EMBEDDED_SHELL_DEPTH`) threaded manually through recursive calls rather than via a bounded-recursion type.

## 7. Integration & ownership

| Talks to | Mechanism | Direction | Notes |
|---|---|---|---|
| Rule Packs | direct call | this→that | `packs::REGISTRY`, `pack_aware_quick_reject*` |
| Allowlist & Exceptions | direct call | this→that | dozens of call sites, e.g. `evaluator.rs:9518,12123,12221,13326,14654` |
| Git State | direct call | this→that | `apply_branch_strictness`, `evaluator.rs:15267-15348` |
| History & Session Audit | direct call | this→that | `apply_graduation_with_history_db`, `evaluator.rs:906-924`, fail-open on error |
| Agent Integration | direct call | that→this | `main.rs`, `cli.rs`, `mcp.rs` all call into this domain |

- **Data this domain OWNS:** none persisted — stateless, in-process computation only.
- **Data it only READS (owned elsewhere):** pack definitions (Rule Packs), allowlist entries (Allowlist), branch state (Git State), block counts (History).

## 8. Gaps & risks

| Gap | Evidence (path) | Severity | Target remedy |
|---|---|---|---|
| Default `evaluate_command` passes `deadline: None` — perf budget unenforced unless caller opts in | `evaluator.rs:1393-1408` | high | make `Deadline` non-optional, defaulting to `HOOK_EVALUATION_BUDGET` |
| Confidence scoring is a separate opt-in path, not part of the primary decision | `evaluator.rs:1348`, `main.rs:867`, `cli.rs:4010` | med | make `IN2_EvaluateDetailed` the one supported entrypoint; deprecate raw `evaluate_command` for accuracy-sensitive callers |
| `evaluator.rs` (~21,700 lines) hosts pack/tool-specific semantic analyzers that duplicate Rule Packs' "per-tool knowledge" responsibility | `evaluator.rs:7696-9023,12170-12305,9359-9994,2373-4966` | high | extract into per-category, per-tool analyzer modules under `packs/` behind a shared analyzer port |
| Two structurally-duplicate `PatternMatch` types bridged manually | `evaluator.rs:76-83,418-439`; `ast_matcher.rs:99-116` | low | unify into one shared value type |
| Backtracking regex engine fails open (silently non-blocking) on execution error | `packs/regex_engine.rs:161-174` | med | emit a log/metric on fail-open events for visibility |

## 9. Target design

*N/A — no motivating feature drove this analysis. This domain is not the owner of the highest-leverage change identified in this audit (see agent-integration.domain.md §9 for the one domain that is).*

## 10. Incremental refactor plan

1. Change `evaluate_command`'s default to thread a `Deadline` (defaulting to `HOOK_EVALUATION_BUDGET`) instead of `None`, closing the budget-bypass gap without changing any external API shape.
2. Extract one tool-specific analyzer module (start with Redis, the smallest cluster) out of `evaluator.rs` into `packs/database/redis_analyzer.rs`, behind a small `AnalyzeArgs(command) -> optional PatternMatch` port, as a template for the rest.
3. Fold `apply_confidence_scoring` into `evaluate_detailed_with_allowlists` unconditionally (already close — currently gated on `is_denied()`), and mark bare `evaluate_command` as legacy/no-confidence in its doc comment.
4. Add a log/metric call on backtracking-regex fail-open so silent non-blocks become observable before changing behavior.
5. Repeat step 2 for the remaining analyzer clusters (psql, MySQL, MongoDB, SQLite, Snowflake, sed, PowerShell/cmd) once the pattern is validated.

## 11. Transition validation

| Principle | Result | Justification |
|---|---|---|
| Reduces coupling | pass | moves tool-specific knowledge out of the orchestrator and into the domain (Rule Packs) that should own it |
| Clarifies ownership | pass | Rule Packs becomes the sole owner of per-tool detection logic; Detection Engine stays a pure orchestrator |
| Reinforces a boundary | pass | introduces an explicit analyzer port instead of inline tool-specific code |
| Avoids spreading legacy | pass | no new shared-table or cross-domain reach-in introduced; extraction is behavior-preserving |

## 12. Required changes

- **Modify:** `src/evaluator.rs` (extract analyzers, change default deadline), `src/main.rs`/`src/cli.rs` (confirm they still supply confidence-aware calls).
- **Introduce:** an `AnalyzeArgs` port trait; per-tool analyzer modules under per-category subdirectories of `src/packs/`.
- **Refactor:** unify `evaluator::PatternMatch` and `ast_matcher::PatternMatch` into one type.
- **Debt consciously accepted:** keep the bare `evaluate_command` API (without confidence scoring) available for backward compatibility rather than removing it — mark deprecated instead of deleting, since external callers may depend on its exact signature.

<!-- Consistency checklist run: every IN/OUT/AG/C node above has a matching grammar rule and vice versa. No application code included. -->

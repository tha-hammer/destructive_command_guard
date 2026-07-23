# Plan Review Report: Issue #1 — Snowflake analyzer extraction behind `AnalyzeArgs`

## Fresh Re-review — `270f276`

**Plan reviewed:** `thoughts/searchable/shared/plans/2026-07-21-10-54-issue-1-tdd-snowflake-analyzer-extraction.md`

**Committed code reviewed:** `270f27660afb359a6a013fa7458720fbced568a1`

**Review type:** independent fresh-context re-review of the amended plan plus the
committed implementation status of prior criticals C1, C2, and I1

**Verdict:** ✅ **Ready for Implementation / revision accepted** — no critical
plan defect remains. This verdict does **not** certify the current branch as
implementation-complete or merge-ready: C1 remains a confirmed critical
code-vs-plan gap and must pass the plan's unchecked rework gate before final
acceptance.

### Re-review Summary

| Category | Plan status | `270f276` implementation status |
|---|---|---|
| Contracts | ✅ Sound | ❌ C1 rework required; C2 satisfied |
| Interfaces / ownership | ✅ Sound | ✅ I1 satisfied |
| Deadline promises | ✅ Sound | ✅ C2 satisfied |
| Data models | ✅ Sound | ✅ Prior ownership/report findings satisfied |
| Hook/API closure | ✅ Required work is explicit | ⚠️ Selected-preview oracle/formatting remains pending |
| CodeCleanup gates | ✅ Sound | ⚠️ Remaining closure work must preserve the specified serial ordering |
| Workflow closure | ✅ Binding gates are explicit | ⚠️ Two seam-disconnect proofs remain to be documented |

### Prior Critical C1 — plan resolved; committed code not compliant

The amended plan now places the 64 KiB promise at the correct boundary:

- C2 contains only post-executable argv facts and no size promise
  (`plan:683-690`).
- C3 requires the raw `Command` length check against
  `MAX_SNOWFLAKE_CLI_BYTES`, followed by
  `UnverifiedSource(OVERSIZED_CLI_REASON)` before `AnalyzeArgs`
  (`plan:692-698`).
- Behavior 1 requires a call-order proof with zero Snowflake `command_tokens`,
  dialect recovery, or `AnalyzeArgs` calls and explicitly rejects an
  output-only denial assertion (`plan:1198-1206`).
- The plan names the actual `270f276` ordering defect, requires the guard to
  dominate **every** Snowflake argv-recovery path without suppressing other
  database-pack flows, and forbids moving the raw bound into `AnalyzeArgs`
  (`plan:1208-1214`).
- The rework remains unchecked in implementation progress and zero recovery is
  repeated in final acceptance (`plan:1526-1528,1591-1595`).

That is a binding, testable rework gate and resolves the former plan-critical
misplacement. The current code does not yet meet it:

- The generic collector accepts commands up to 256 KiB
  (`src/evaluator.rs:6460,6638-6642`).
- Production invokes `collect_indirect_input_flows` before
  `collect_dialect_snowflake_flows` (`src/evaluator.rs:12503-12518`).
- Its command-node path reaches `command_argument_payloads`
  (`src/evaluator.rs:7226-7232`), which calls `command_tokens` and then
  `SnowflakeAnalyzer::analyze_args` without the 64 KiB Snowflake check
  (`src/evaluator.rs:10102-10106`). The code/file slot helpers perform further
  Snowflake analysis (`src/evaluator.rs:10547-10552,10584-10589,10600-10603`).
- Pipeline/redirect recovery is also earlier and unguarded:
  `indirect_flow_for_consumer` tokenizes/analyzes Snowflake consumers
  (`src/evaluator.rs:7113-7129`), and `pipe_consumer_pack` does the same
  (`src/evaluator.rs:7534-7552`).
- Only the later dialect collector applies the required guard
  (`src/evaluator.rs:10281-10296`).
- Existing evaluator and real-hook tests assert the final deny/reason but not
  zero recovery (`src/evaluator.rs:15997-16025`;
  `tests/codex_hook_protocol.rs:1810-1848`).

**Disposition:** C1 remains a critical implementation gap, not a residual plan
defect. It does not block approval of the plan because the plan explicitly
freezes the current implementation, leaves the rework unchecked, specifies the
required ownership/order, and supplies a stronger acceptance oracle. Approval
allows that planned rework to proceed; final acceptance remains blocked until
it is implemented and proven.

### Prior Critical C2 — resolved in plan and code

The plan requires zero scans at entry exhaustion, at most one scan overall and
exactly one only after entry Ready, a post-scan checkpoint before mapping every
scanner variant, a checkpoint before every finding, and `Indeterminate` for
every observed exhaustion (`plan:707-714,739-745`).

Committed code follows that sequence exactly:

- the private scanner/checkpoint seam is injectable and `FnMut`
  (`src/packs/database/snowflake_analyzer.rs:74-86`);
- the entry checkpoint precedes the sole scan
  (`src/packs/database/snowflake_analyzer.rs:88-94`);
- the post-scan checkpoint precedes matching `Safe`, `Unverified`, or `Match`
  (`src/packs/database/snowflake_analyzer.rs:95-112`);
- each finding begins with a checkpoint, and exhaustion carries the already
  owned first allowlist evidence (`src/packs/database/snowflake_analyzer.rs:121-128`);
- deterministic tests prove zero/one scan counts, Safe/Unverified post-scan
  precedence, and mid-fold evidence retention
  (`src/packs/database/snowflake_analyzer.rs:1200-1285`).

**Disposition:** resolved; no residual C2 critical or warning.

### Prior Critical I1 — resolved in plan and code

The plan fixes the exact `pub(crate)` DTOs/signature and makes `'pack` the sole
permitted output lifetime. Callback `AllowlistHit<'_>` values are invocation-
scoped; retained evidence copies the layer and owns the reason; ranges,
previews, summaries, and scanner reasons are owned (`plan:218-282,328-351`).

Committed code satisfies that contract:

- the analyzer and DTOs are `pub(crate)`, and the outcome contains only a
  `&'pack DestructivePattern` plus owned ranges/strings and copied
  `AllowlistLayer` (`src/packs/database/snowflake_analyzer.rs:10-62`);
- the callback result is consumed locally, with `hit.layer` copied and
  `hit.entry.reason.clone()` retained (`src/packs/database/snowflake_analyzer.rs:149-173`);
- the public crate seam returns `SnowflakeAnalysisOutcome<'pack>`, not an
  `'allowlist`-parameterized outcome (`src/packs/database/snowflake_analyzer.rs:54-62`);
- the lifetime regression drops the source `AllowEntry` before reading the
  retained reason (`src/packs/database/snowflake_analyzer.rs:880-899`).

**Disposition:** resolved; no residual I1 critical or warning.

### Remaining Noncritical Implementation Gates

These are not new plan defects; the amended plan already records each as
unchecked work before final acceptance:

1. Add the exact `selected.statement_span` assertion to the equal-severity
   fallback test (`plan:1529-1531,1635`).
2. Thread the selected `matched_text_preview` into one distinct labeled hook
   message segment and make the E2E oracle unable to pass from the raw command
   or summary (`plan:1427-1445,1529-1532,1639`). At `270f276`, the existing
   assertion at `tests/codex_hook_protocol.rs:1883` remains ambiguous and the
   formatter path still drops the selected preview.
3. Re-run and durably document independent red proofs for disconnected
   `AnalyzeArgs` and resolved-payload dispatch (`plan:1531-1533,1596-1598,1640`).

One nonblocking hardening note: C2's scripted checkpoint helper defaults a
missing scripted state to Ready. The production control flow and explicit
scan/lookup assertions already prove the required contract, so an exact
checkpoint-call-count assertion would improve the test but is not required for
approval.

### CodeCleanup Plan-Hygiene Disposition

The amendment passes the cleanup gates. It assigns one named preview bound and
owner, keeps callback/deadline ordering explicit, requires guard dominance
without changing other database-pack behavior, and addresses the evaluator
boundary rather than adding a compatibility shim. No serialized values are
renumbered, and the plan forbids moving the raw budget into decoded argv. The
remaining implementation must preserve the specified short-circuit and error
precedence; this review does not authorize cleanup or source edits.

### Verification Performed

- Read the complete amended plan, the complete prior review, and every required
  CodeCleanup review module; no user customization directory exists.
- Verified `HEAD == 270f27660afb359a6a013fa7458720fbced568a1` and inspected the
  production call paths and DTO/checkpoint code directly.
- `cargo test snowflake --lib`: **31 passed, 0 failed**.
- `cargo test --test codex_hook_protocol raised_outer_limit_cannot_bypass_snowflake_inner_analysis_budget`:
  **1 passed, 0 failed**.
- No implementation source, performance artifact, or `scripts/__pycache__/`
  content was modified.

### Approval Status

- [x] **Ready for Implementation / revision accepted** — no critical plan
  issue remains; execute the explicit C1 and closure gates before final
  acceptance.
- [ ] **Needs Minor Revision** — not selected.
- [ ] **Needs Major Revision** — not selected.

---

<details>
<summary>Historical initial review at 5e6c2eb (superseded by the fresh re-review above)</summary>


**Plan reviewed:** `thoughts/searchable/shared/plans/2026-07-21-10-54-issue-1-tdd-snowflake-analyzer-extraction.md`
**Reviewed at commit:** `5e6c2ebf12151501505a8c10d3885ba3d72ab724` (matches the plan pin)
**Review type:** Pre-implementation architectural review: contracts, interfaces, promises, data models, APIs, CodeCleanup gates, and workflow closure
**Verdict:** ❌ **Needs Major Revision** — three critical contract/interface gaps must be resolved before implementation. The plan is otherwise well-grounded and its extraction boundary is directionally sound.

---

## Review Summary

| Category | Status | Issues Found |
|---|---|---:|
| Contracts | ❌ | 2 critical, 1 warning |
| Interfaces | ❌ | 1 critical, 2 warnings |
| Promises | ⚠️ | 3 warnings |
| Data Models | ⚠️ | 2 warnings |
| APIs | ⚠️ | 1 warning |
| CodeCleanup Gates | ⚠️ | 1 warning; no unsafe control-flow transform prescribed |
| Workflow Closure | ⚠️ | 2 warnings; production evaluator closure is otherwise strong |

## What Is Well-Defined

- ✅ The ownership split is appropriate: shell parsing, source resolution, paths, traversal state, and final `EvaluationResult` construction stay in the evaluator; Snowflake argv/report policy moves to the pack-owned analyzer (`plan:167-218`).
- ✅ The plan correctly rejects the PRD's illustrative `Option<PatternMatch>` as a literal pack API and preserves the `packs -> evaluator` dependency boundary (`plan:118-165`).
- ✅ Deny-wins behavior and the pass-wide first-allowlist-hit set-once rule match the current evaluator (`plan:486-518`; `src/evaluator.rs:12221-12261,13112-13116`).
- ✅ Invalid spans and unregistered semantic rules remain fail-closed through the existing `stdin-unverified` mapping (`plan:476-484,936-952`; `src/evaluator.rs:12198-12219`).
- ✅ The dependency/rebase gate is explicit: implementation cannot invent a Snowflake fork of either the Phase 2 outcome API or Redis `AnalyzeArgs` (`plan:80-111`).
- ✅ The public multi-finding closure fixture is well chosen: Snowflake semantic regexes are unsatisfiable, so a disconnected semantic dispatch cannot pass through a generic regex fallback (`plan:778-827`).
- ✅ The plan improves the actual maintainability root cause: report policy leaves the 22k-line evaluator, compatibility wrappers are forbidden, and the replacement is constrained to small pack-owned helpers.

---

## Contract Review

### ❌ Critical C1 — the 64 KiB bound is assigned to the wrong seam

The plan says `AnalyzeArgs` receives post-executable argv (`plan:398-400,447-454`) and directly tests "oversized/ambiguous argv" (`plan:880-891`). The current 64 KiB promise is not an argv-fact contract: it is a **raw command byte** bound checked before dialect recovery:

- `snowflake_cli_exceeds_analysis_budget(command)` compares `command.len()` with `MAX_SNOWFLAKE_CLI_BYTES` (`src/packs/database/snowflake.rs:23,50-64`).
- `collect_dialect_snowflake_flows` emits the existing unverified flow before recovering argv (`src/evaluator.rs:10346-10355`).
- `analyze_snow_sql_args(&[String])` has no byte/argument bound (`src/packs/database/snowflake.rs:749-755`).

Decoded argv cannot reproduce the raw byte count: quoting, escaping, and dialect decoding have already changed the representation. Following C2 literally therefore requires a new argv-size rule (a detection change); preserving current behavior makes the proposed direct-port oversized test impossible.

**Required amendment:** remove "oversized" from C2 and the direct `AnalyzeArgs` test matrix. Put the exact promise under evaluator-owned pre-argv recovery/C3: when the raw command exceeds `MAX_SNOWFLAKE_CLI_BYTES`, emit `UnverifiedSource(OVERSIZED_CLI_REASON)` before argv recovery. Keep the existing real-hook outer-limit/inner-limit test. If a decoded-argv cap is desired, specify a separate metric and treat it as a deliberate detection change, not this extraction.

### ❌ Critical C2 — deadline precedence is not closed across the scanner

C5 promises exactly one scanner invocation for every resolved payload, while C8 says exhaustion is Indeterminate and never Safe/AllowlistedOnly (`plan:468-496`). The diagrams and current implementation return scanner `Safe` before any analyzer-level deadline check (`plan:572-580,653-680`; `src/evaluator.rs:12174-12190`). The evaluator checks the deadline before each flow (`src/evaluator.rs:11818-11824`), but the bounded scanner itself accepts no deadline and can consume the remaining time before returning. There is no post-scan checkpoint on the Safe path.

This leaves two incompatible interpretations:

1. preserve today's exact checkpoint placement, which can return Safe after time expired during scanning; or
2. enforce the stated fail-closed invariant, which adds pre/post-scan checkpoints and changes the current edge behavior.

That choice is security-relevant and cannot be left to implementation-time judgment.

**Required amendment:** explicitly choose and test the precedence. The recommended fail-closed contract is: entry Exhausted returns Indeterminate with zero scans; otherwise scan at most once; checkpoint again before mapping any scanner variant; then checkpoint before each finding. Change C5 from "exactly one" to "at most one, exactly one after entry Ready." If strict parity is intentionally chosen instead, narrow C8 and file the existing scanner-deadline gap separately before approving implementation.

### ⚠️ C3 — preview and summary parity has no single-owner contract

The analyzer is assigned source-ordered summary facts/formatting and the evaluator is forbidden to retain Snowflake summary formatting (`plan:169-192,216-218,366,956-977,1122-1124`). Yet the exact renderer is private evaluator code: UTF-8-safe truncation at 80 characters (`src/evaluator.rs:85-149`). Current summary and allowlist previews flatten CR/LF, while the selected denial preview does not (`src/evaluator.rs:12227-12253,12290-12302`).

**Recommendation:** name one pure shared owner or explicitly define an analyzer-owned equivalent. Contract-test these distinct outputs:

- summary and first-allowlist previews: 80-character UTF-8-safe truncation, then CR/LF flattened;
- selected denial preview: the same truncation without newline flattening;
- allowlist accumulator `matched_span`: remains `None`.

Do not copy an unnamed magic `80` and a near-duplicate formatter into the new module.

---

## Interface Review

### ❌ Critical I1 — `analyze_resolved_payload` has no ownership-safe Rust signature

The central new interface is only semantic EBNF (`plan:351-378,410-413`). It embeds `AllowlistHit` in findings/outcomes, but the real `AllowlistHit<'a>` is a borrowed view containing `&'a AllowEntry` (`src/allowlist.rs:323-328,881-886`). Selected rule metadata must also remain available from `&Pack`; `DestructivePattern` carries the non-clone regex plus static metadata/suggestions (`src/packs/mod.rs:269-285`). No lifetime, callback bound, visibility, or snapshot rule is specified for `SnowflakeAnalysisOutcome`.

A literal implementation can therefore leak an Allowlist-domain borrow through a Rule-Packs outcome, accidentally tie the outcome to both the pack and allowlist lifetimes, or invent extra cloning/ownership during implementation. This is the main new boundary and must be concrete before code is moved.

**Required amendment:** after Phase 2 lands, add the exact `pub(crate)` Rust DTOs and method signature before Behavior 2. At minimum:

- callback-borrowed `AllowlistHit<'_>` must not escape the analyzer call;
- the outcome must carry an owned snapshot of allowlist `layer` and `reason` (or the exact merged Phase 2 equivalent);
- the outcome may borrow only pack metadata under an explicit `'pack` lifetime, or copy its static metadata intentionally;
- spans, unverified reasons, previews, and rendered summary data must state owned-vs-borrowed representation;
- use `FnMut` if deterministic tests need a scripted lookup/budget probe.

The exact merged Phase 2 vocabulary can replace provisional names, but the post-rebase signature inventory must be a blocking artifact, not an implementation TODO.

### ⚠️ I2 — C2 describes an analyzer lifetime the shared GAT does not express

The trait has `&self` and `args: &'args [String]`, while `where Self: 'args` constrains the type, not the receiver borrow (`plan:118-149`). C2 nevertheless says the result cannot outlive "the borrowed argv or analyzer" (`plan:447-454`). Current facts borrow only argv (`src/packs/database/snowflake.rs:718-735`).

**Recommendation:** resolve this in the Redis contract-setting plan before the shared trait freezes: either document argv-only borrowing and remove the misleading analyzer-lifetime claim, or use `&'args self` deliberately. Snowflake should then import the reviewed trait verbatim.

### ⚠️ I3 — the move omits a production caller inside `snowflake.rs`

Behavior 1 names evaluator call sites and removes the old free function (`plan:893-921`), but `powershell_dynamic_snow_sql_target` in `snowflake.rs` itself calls `analyze_snow_sql_args` (`src/packs/database/snowflake.rs:182-195`), and the module docs name that API (`src/packs/database/snowflake.rs:1-13`). Removing the function without planning this caller breaks compilation or invites the forbidden compatibility wrapper.

**Recommendation:** explicitly rewire the internal caller through `SnowflakeAnalyzer::analyze_args`, update module docs, and decide whether the resulting sibling-module dependency is accepted or whether ownership should be adjusted to keep the dependency one-way. Make the structural `rg` gate repository-wide enough to reject obsolete free-function definitions/wrappers while allowing the trait method.

---

## Promise Review

### Well-Defined

- ✅ The operation remains synchronous and in-process; no async cancellation, retry, or race contract is introduced.
- ✅ Scanner/source bounds and evaluator-owned filesystem cleanup remain intact.
- ✅ Per-finding ordering is explicit: deadline, span validation, metadata resolution, then one path-aware allowlist consultation.

### Missing or Unclear

- ⚠️ **No deterministic mid-iteration deadline seam.** `Deadline` is wall-clock-only. `Duration::ZERO` proves exhaustion before finding 1, but cannot reliably prove "finding 1 allowlisted, finding 2 exhausts, carried first hit survives." Make the private fold accept an injected budget probe (production adapter uses `Deadline::is_exceeded`) and add a scripted false-then-true call-order test.
- ⚠️ **Equal-severity selection lacks an oracle.** "Existing deterministic ties" (`plan:481-484,945-947,967-970`) is insufficient. Current fallback applies `max_by_key` to source-ordered remaining findings and therefore chooses the **last** equal-severity maximum (`src/evaluator.rs:12270-12280`). State that rule and assert the selected rule, span, explanation header, and remediation.
- ⚠️ **The p99 gate is not operational.** `hook_latency` is a Criterion benchmark with functional decision assertions but no p99/threshold (`benches/hook_latency.rs:109-124`); CI does not run it (`.github/workflows/bench.yml:65-73`). The process harness records p99 (`scripts/perf_baseline.py:75-105`), but CI currently gates p50 only (`.github/workflows/ci.yml:1217-1229`). Define a numeric threshold, sample/baseline method, and CI-enforced metric instead of "outside measurement noise" (`plan:1056-1068`).

---

## Data Model Review

### Well-Defined

- ✅ `SnowSqlCliAnalysis` covers the current fields and preserves borrowed query/file values.
- ✅ `SnowflakeSqlMatch` uses stable static rule names and byte ranges; report findings are documented as source-ordered (`src/packs/database/snowflake.rs:1075-1123`).
- ✅ No persistence/serde schema changes are introduced, so database migration and wire-version migration are not applicable.

### Missing or Unclear

- ⚠️ **Report structural invariants are implicit.** `AllowlistedOnly` assumes at least one finding; primary selection assumes `primary` occurs in `findings`. The production scanner guarantees both, but the new fold helper intentionally accepts malformed reports in defensive unit tests. State and validate: Match findings are non-empty, primary is present exactly as required, spans are source-ordered, and equal-position discovery order is stable. Malformed structure must be Unverified, not panic or accidental Safe.
- ⚠️ **AG2 is a projection, not the complete `EvaluationResult`.** The grammar lists five fields (`plan:520-525`), while the real model also has `quick_rejected`, `branch_context`, `session_occurrence`, `graduated_response`, and `bypass_method` (`src/evaluator.rs:484-513`). Mark AG2 explicitly as the Snowflake-relevant projection or require those untouched fields to retain their existing defaults in closure assertions.

---

## API Review

### Well-Defined

- ✅ No external endpoint, authentication, persistence, or versioned wire API is intentionally changed.
- ✅ `PatternMatch` and `EvaluationResult` remain evaluator-owned; the analyzer stays crate-visible at most.

### Missing or Unclear

- ⚠️ **Hook-output parity lacks a destructive semantic E2E.** The named real-hook test covers only the oversized/unverified budget case (`plan:1080-1090`; `tests/codex_hook_protocol.rs:1810+`). Add one destructive multi-finding hook case that asserts the serialized pack/rule, severity, selected preview, summary, and remediation. This catches DTO-to-`EvaluationResult`-to-hook-envelope losses that direct evaluator tests cannot.

---

## CodeCleanup Plan-Hygiene Review

### Well-Defined

- ✅ No side-effecting or mutating control expression is prescribed.
- ✅ The plan preserves source-order short-circuit behavior rather than hoisting lookups/checkpoints unsafely.
- ✅ Guard-style validation helpers and small fold/selection functions are appropriate; the extraction addresses the decayed module boundary rather than layering another evaluator patch.
- ✅ Existing numeric bounds remain named constants; serialized/protocol enum renumbering is not involved.

### Missing or Unclear

- ⚠️ The preview/summary renderer must have one named owner and one named 80-character bound; otherwise the plan bakes duplicate hidden behavior into the new module. This is the same contract issue C3, viewed through Maintainability Recovery and Named Constants gates.

---

## Workflow Closure Review

### Well-Defined

- ✅ SOURCE, TRIGGER, OBSERVABLE, forbidden shortcuts, negative control, all-allowlisted case, primary-only allowlist case, and fails-closed deadline observation are specified.
- ✅ The semantic regex `(?!)` makes the evaluator-level destructive fixture a strong closure proof for the resolved-payload seam.

### Missing or Unclear

- ⚠️ Final acceptance says the closure test proves **both** new analyzer seams, but the explicit disconnect proof only names the resolved-payload dispatch (`plan:817-825,1131-1132`). Add a separate temporary disconnect proof for `AnalyzeArgs` dispatch, or explicitly pair the public test with a structural gate that makes bypassing the trait impossible.
- ⚠️ Add the destructive hook E2E described in the API review so closure includes the external serialized observable, not only the internal `EvaluationResult` and the unrelated budget hook case.

---

## Critical Issues (Must Address Before Implementation)

1. **❌ Resolved-payload ownership/lifetimes are undefined.**
   - **Impact:** the new central seam is not implementable without inventing whether allowlist hits and pack metadata are borrowed or owned; a literal design leaks borrowed allowlist state across the Rule Packs boundary.
   - **Fix:** add exact post-Phase-2 Rust DTOs/signature; snapshot allowlist evidence; define the sole output lifetime/ownership rules.

2. **❌ The raw 64 KiB bound is assigned to `AnalyzeArgs`.**
   - **Impact:** decoded argv cannot reproduce raw-command byte semantics; implementation either changes detection behavior or cannot satisfy the proposed tests.
   - **Fix:** keep the bound in evaluator-owned raw-command recovery/C3 and remove it from direct `AnalyzeArgs` promises.

3. **❌ Scanner/deadline precedence is unresolved.**
   - **Impact:** Safe can bypass an elapsed-during-scan deadline, while fixing it changes today's edge behavior and contradicts "exactly one scan"/strict extraction parity.
   - **Fix:** choose the security contract before coding; preferably precheck, scan at most once, postcheck every scanner variant, then per-finding checks, with deterministic tests.

---

## Suggested Plan Amendments

```diff
@@ C2 / Behavior 1 — argv facts
- unknown arity, missing values, and oversized ambiguity become unverified facts
- ... oversized/ambiguous argv that must fail closed
+ unknown arity and missing values become unverified argv facts
+ raw command > MAX_SNOWFLAKE_CLI_BYTES is handled before argv recovery by C3,
+ preserving OVERSIZED_CLI_REASON and the existing hook closure test

@@ IN4 / SnowflakeAnalysisOutcome
+ Insert the exact post-Phase-2 pub(crate) Rust signature and DTO definitions.
+ Outcome borrows only pack metadata (if anything); callback AllowlistHit never escapes.
+ Snapshot allowlist layer + reason into owned evidence.
+ Define ownership for spans, reasons, previews, and rendered summaries.

@@ C5 / C8 — deadline order
- exactly one scanner invocation per resolved payload
+ zero scans when the entry checkpoint is Exhausted; otherwise at most one scan
+ checkpoint after the scanner before mapping Safe/Unverified/Match
+ checkpoint before every finding; every Exhausted result is Indeterminate

@@ SummaryFact / C9
+ Define the single preview renderer owner and exact 80-char UTF-8/newline behavior.
+ Define fallback tie: last source-ordered unallowlisted maximum-severity finding wins.

@@ Behavior 1 structural closure
+ Rewire snowflake.rs:182-195 and update module docs; no compatibility free function.

@@ Behavior 2 tests
+ Inject deterministic budget probes; test false-then-true mid-fold ordering.
+ Validate nonempty report and primary-in-findings invariants.

@@ Behavior 4 / closure
+ Add a destructive multi-finding codex_hook_protocol E2E.
+ Replace qualitative p99 language with a numeric, CI-enforced metric/baseline.
+ Prove both AnalyzeArgs and resolved-payload dispatches red when disconnected.
```

---

## Verification Performed During Review

- Read the full enriched plan, including every EBNF contract, data-flow diagram, sequence diagram, behavior, and acceptance gate.
- Verified cited symbols and behavior against the pinned HEAD.
- `cargo test snowflake --lib` passed: **22 tests passed**.
- No implementation source was changed.

## Tracking Note

Critical findings require a P1 tracking task under the review skill. The configured `br` executable is unavailable, and the compatible installed `bd create` fallback reported that the worktree's beads database is not initialized (`issue_prefix` missing). No issue or beads state was created; initialize/restore the intended beads database before recording the review task.

## Approval Status

- [ ] **Ready for Implementation** — no critical issues
- [ ] **Needs Minor Revision** — warnings only
- [x] **Needs Major Revision** — resolve critical issues C1, C2, and I1, fold in the warnings, then re-review before any implementation begins

</details>

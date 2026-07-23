## Plan Review Report: PowerShell, cmd, and launcher analyzer extraction

Reviewed plan: `2026-07-21-10-56-issue-1-tdd-powershell-cmd-launcher-analyzer-extraction.md` (read in full, including the system map, Mermaid flows, EBNF interfaces, contracts, and W1–W3 workflow).

### Review Summary

| Category | Status | Issues Found |
|---|---|---:|
| Contracts | ⚠️ | 2 warnings, 1 critical |
| Interfaces | ❌ | 1 critical, 2 warnings |
| Promises | ⚠️ | 2 warnings |
| Data Models | ⚠️ | 2 warnings |
| APIs | ⚠️ | 1 warning |
| CodeCleanup Gates | ✅ | 0 |

### Critical Issues (Must Address Before Implementation)

1. **Phase-2 `Pack.check_with_allowlist` contract is not actually fixed.**
   The plan says W1–W3 adopt the merged signature exactly and reproduces it as `OUT4`, but the prerequisite plan explicitly leaves the proposed shape and names “final names TBD in review.” The plan's grammar additionally invents a concrete parameter list (`PatternFilter`, `SourceMapMode`, `BranchGate`, `Deadline`, `AllowlistLookup`) and a concrete `PackCheckOutcome`, while the dependency may merge a different lifetime, callback, or outcome shape. This is an implementation-blocking interface contradiction: adapters cannot be written or closure-tested against an API that is simultaneously declared authoritative and provisional.
   **Required resolution:** make the Phase-2 plan/API authoritative before implementation (or mark this plan's OUT4 grammar as a symbolic dependency and add a rebase-time contract test that enumerates the exact merged signature, lifetimes, variants, and span semantics). Do not begin W1 until that artifact is resolved.

2. **The EBNF for the upstream hook boundary is semantically inaccurate.**
   `IN0_HandleEvaluationRequest` defines `HookResponse = "silent-allow" | "hookSpecificOutput" , EvaluationResult`, but the actual Agent Integration boundary returns the serialized hook protocol envelope, not an `EvaluationResult`; denial fields, exit behavior, and parse/config error responses are distinct from evaluator decisions. Although the plan says this boundary is unchanged, a grammar that claims to describe it can mislead implementation and contract tests.
   **Required resolution:** either remove IN0 (because it is explicitly out of scope) or model the existing request/response envelope with the established agent-integration schema and state that W1–W3 must not alter it.

### Contract Review

#### Well-Defined

- ✅ Ownership split, recursion responsibility, ordering, deadline mapping, allowlist accumulation, span handling, and same-length matching-view invariants are unusually explicit (C1–C12).
- ✅ Failure classes (`NotApplicable`, `Verified`, `ApplicableButUnverified`, `Indeterminate`) and the deny/allowlisted/no-match precedence are documented.
- ✅ W1/W2/W3 success criteria include disconnected-delegation tests and full evaluator regression coverage.

#### Missing or Unclear

- ⚠️ `ApplicableButUnverified` does not identify a stable rule/error code or required diagnostic payload. The plan says “LegacyPattern denial,” but does not specify how callers distinguish launcher-specific unverified reasons from existing generic failures.
- ⚠️ Deadline behavior is described per flow, but the exact boundary between analyzer bound exhaustion, evaluator deadline exhaustion, and nested `Indeterminate` propagation is not represented in the fact grammar.

### Interface Review

- ✅ `AnalyzeArgs` is reproduced exactly and its applicability/non-applicability is well constrained.
- ✅ Analyzer operations preserve raw-script inputs where argv would be lossy, and ownership direction remains `evaluator -> packs`.
- ❌ OUT4 remains unresolved as described above.
- ⚠️ OUT1/OUT2/OUT3 names are explicitly “logical” and selected after rebase; this is acceptable only if each PR adds a committed symbol map and compile-time/public-closure test before deleting evaluator definitions.
- ⚠️ `OUT7` combines tokenization and decoding but does not define how syntax/control tokens, byte ranges, and decode errors are represented in the concrete Rust type; this is important to prove no token is silently reclassified as argv data.

### Promise Review

- ✅ Synchronous, in-process, no queue/retry/worker boundary is clearly stated; ordering and bounded recursion are explicit.
- ✅ Resource bounds are listed for statements, nesting, aliases, sinks, substitutions, and aggregate source size.
- ⚠️ No explicit allocation/ownership promise is made for returned owned reconstructed sources or fact collections. Add whether returned facts may borrow input, when ownership is required, and who owns/frees reconstructed buffers across recursive evaluation.
- ⚠️ Cancellation is not applicable to async work, but deadline exhaustion needs a single testable promise for every analyzer operation (including lexical helpers called by database analyzers).

### Data Model Review

- ✅ EBNF covers the principal facts, nested-source provenance, matching views, and terminal results.
- ⚠️ `LauncherEnvelope`, `PayloadFact`, `AnalysisFact`, and `PackDestructiveHit` omit concrete Rust ownership/lifetime and source-span coordinate rules (original command vs decoded payload vs reconstructed source). The prose mentions these distinctions, but a model-level contract test is still needed.
- ⚠️ `HookRequest`/`HookResponse` in IN0 are not valid domain models for the existing JSON protocol (see critical issue 2).

### API Review

- ✅ No external network API or persistence schema is introduced; the plan correctly treats this as an internal synchronous port.
- ⚠️ The plan references merged dependency signatures and focused test names that may change after rebase. Add a required “post-rebase API inventory” artifact listing exact symbols, visibility, lifetimes, and test entrypoints before W1 coding.

### CodeCleanup Plan-Hygiene Review

- ✅ The plan preserves load-bearing short-circuit/order semantics instead of proposing broad cleanup, names bounds/constants, and requires guard/order regression tests.
- ✅ No side-effecting or mutating control expressions are prescribed; analyzer modules are explicitly fact-only and evaluator adapters own effects.
- ✅ Maintainability recovery is addressed by separating three ownership units and forbidding compatibility wrappers.

### Suggested Plan Amendments

```diff
@@ Dependency and Cross-Cluster Landing Gate
+ Add a post-Phase-2 API inventory containing the merged Pack.check_with_allowlist
+ signature, lifetimes, outcome variants, callback contract, and span coordinates.
@@ Interface grammar
- OUT4_CheckPackWithAllowlist = ... concrete provisional signature ...
+ OUT4_CheckPackWithAllowlist = the exact merged Phase-2 signature (inserted before W1)
@@ System Map / IN0
- HookResponse = "silent-allow" | "hookSpecificOutput" , EvaluationResult
+ Remove IN0 as out of scope, or replace it with the established serialized
+ Agent Integration request/response envelope and explicitly mark it unchanged.
@@ Fact/model contracts
+ Specify borrow-vs-own rules, source-coordinate spaces, and deadline-exhaustion
+ representation for every analyzer fact and recursive nested source.
```

### Approval Status

- [ ] **Ready for Implementation**
- [ ] **Needs Minor Revision**
- [x] **Needs Major Revision** — resolve the provisional OUT4 dependency and correct/remove IN0 before implementation.

No implementation changes were made.

Tracking note: the skill-recommended `bd create` could not run because this
worktree's beads database is not initialized (`issue_prefix` is missing); no
beads state was changed.

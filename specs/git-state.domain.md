# Git State Domain

> **Responsibility:** Read local `.git` repository state (current branch, rebase-in-progress) and provide it to two independent callers: branch-strictness policy in the Detection Engine, and a post-decision recovery override in Agent Integration.
> **Confidence:** provisional — this could arguably be folded entirely into the Detection Engine as internal infrastructure rather than kept as a standalone domain. It is kept separate here because two independent domains (Detection Engine and Agent Integration) both depend on it directly through two *separate, non-shared* implementations — that duplication is itself evidence of a real, nameable boundary rather than a reason to hide it inside one caller.
> **Owns the motivating feature/change:** no.

## 1. Ubiquitous language

| Term | Kind | Meaning | Source (path) |
|---|---|---|---|
| BranchInfo | value object | `Branch(name) \| DetachedHead(optional name) \| NotGitRepo` | `src/git.rs:37-73` |
| CachedBranch | value object | 30s-TTL thread-local cache entry | `src/git.rs:76-97` |
| RecoveryReason | value object | `RebaseInProgress \| ActivePermit(seconds_remaining)` | `src/rebase_recovery.rs:64-83` |
| RebasePermit | aggregate | Single-use, TTL-bound cookie file authorizing a recovery override | `src/rebase_recovery.rs` |

```ebnf
(* 3a — vocabulary *)
BranchInfo     = ( "Branch" , name ) | ( "DetachedHead" , [ name ] ) | "NotGitRepo" ;
RecoveryReason = "RebaseInProgress" | ( "ActivePermit" , seconds_remaining:Int ) ;
```

## 2. Interface & Contract Boundary Map

```mermaid
flowchart LR
    classDef aggregate fill:#ffe6cc,stroke:#d79b00,color:#000;
    classDef iface     fill:#dae8fc,stroke:#6c8ebf,color:#000;
    classDef contract  fill:#d5e8d4,stroke:#82b366,color:#000,stroke-dasharray:4 3;
    classDef external  fill:#f5f5f5,stroke:#999,color:#666;
    classDef gap       fill:#f8cecc,stroke:#b85450,color:#000,stroke-width:2px;

    subgraph GITSTATE["Git State (boundary)"]
        AG1["«aggregate» BranchInfo cache"]:::aggregate
        AG2["«aggregate» RebasePermit"]:::aggregate
        IN1(["«in» IN1 GetBranchInfo"]):::iface
        IN2(["«in» IN2 ShouldAllowRecovery"]):::iface
        IN3(["«in» IN3 IssueRebasePermit"]):::iface
        DUPRES["two independent .git-root\nresolvers (git.rs vs rebase_recovery.rs)"]:::gap
    end

    DE["External: Detection Engine"]:::external
    AI["External: Agent Integration"]:::external
    Repo[(".git directory (user-owned)")]:::external

    DE -->|calls| IN1
    AI -->|calls| IN2
    AI -->|calls| IN3
    IN1 --> AG1 -->|reads| Repo
    IN2 --> AG2 -->|reads| Repo
    IN1 -.-> DUPRES
    IN2 -.-> DUPRES

    C1{{"C1 · guards IN1/AG1"}}:::contract -.governs.-> AG1
    C2{{"C2 · invariant of AG2"}}:::contract -.governs.-> AG2
    C3{{"C3 · guards IN2"}}:::contract -.governs.-> IN2
```

## 3. Grammar

```ebnf
(* 3b — interface signatures *)
IN1_GetBranchInfo       = "get_branch_info_at_path" , "(" , Path , ")" , "->" , BranchInfo ;
IN2_ShouldAllowRecovery = "should_allow_recovery" , "(" , Cwd , PackId , PatternName , ")" , "->" , Option:RecoveryReason ;
IN3_IssueRebasePermit   = "dcg rebase-recover" , "(" , ")" , "->" , RebasePermit ;

(* 3d — contracts *)
C1 = governs AG1_BranchInfo_cache
     invariant unparseable/unusual .git/HEAD content classifies as DetachedHead(None),
               never NotGitRepo — deliberately fail-closed to avoid relaxing branch strictness
     invariant cache entries expire after CACHE_TTL (30s) ;

C2 = governs AG2_RebasePermit
     invariant permits are single-use, consumed atomically (consume_permit)
     invariant TTL-bound: default 120s, max 600s
     invariant permit path anchored to resolved repo root, shared across nested subdirectories ;

C3 = governs IN2_ShouldAllowRecovery
     requires  invoked only AFTER a Deny decision has already been computed (post-decision override)
     ensures   scoped to a fixed pattern allowlist (RECOVERY_PATTERNS: git checkout --, git restore, core.git) ;

(* 3e — aggregate composition *)
AG1_BranchInfo_cache = BranchInfo , cached_at , ttl ;                      (* root, thread-local *)
AG2_RebasePermit     = issued_at , ttl , consumed:Bool , repo_root ;       (* root *)
```

## 4. Aggregates

### AG1 · BranchInfo cache
- **Purpose:** answer "what branch/state is this repo in" cheaply and repeatedly during a single evaluation.
- **Root / boundary:** thread-local `BRANCH_CACHE`, `src/git.rs:76-97`, `CACHE_TTL = 30s` (`src/git.rs:33`).
- **Invariants enforced** (→ C1): fail-closed classification of unparseable `.git/HEAD` (`git.rs:303-313`, deliberately hardened per code comments and tests at `git.rs:560-580`).
- **Invariants leaking / unguarded:** in a long-lived process (e.g. MCP server mode), the 30s TTL could serve a stale branch across a `git checkout` that happened mid-session.
- **Status:** aggregate, deliberately hardened.

### AG2 · RebasePermit
- **Purpose:** authorize a narrow, time-bound override of a Deny decision during an in-progress rebase recovery.
- **Root / boundary:** `src/rebase_recovery.rs`, permit issuance/consumption (`consume_permit`, `permit_seconds_remaining`).
- **Invariants enforced** (→ C2): single-use, TTL-bound, repo-root-anchored.
- **Status:** aggregate.

## 5. Logic placement

| Logic | Current location (path) | Verdict | Target location |
|---|---|---|---|
| `get_branch_info`/`is_in_git_repo` | `git.rs` | correct: pure git-state reads | stays |
| `should_allow_recovery` wired directly into `main.rs`'s deny-handling branch | `main.rs:893-919` | misplaced: a "was this actually denied correctly" override lives in Agent Integration rather than being expressed as part of the Detection Engine's own decision contract | consider folding into a first-class allowlist-like layer instead of a post-hoc override |
| `resolve_git_dir` (rebase_recovery.rs) duplicating git.rs's own root resolution | `rebase_recovery.rs:137-162` vs `git.rs` | duplicated: two independent implementations of the same concern | share one git-root-resolution function |

## 6. Representative flow

```mermaid
sequenceDiagram
    autonumber
    actor DE as Detection Engine
    participant IN1 as IN1 get_branch_info_at_path
    participant AG1 as BranchInfo cache
    DE->>IN1: path
    IN1->>AG1: check 30s-TTL cache
    alt cache miss
        AG1->>AG1: read .git/HEAD, resolve branch
    end
    AG1-->>IN1: BranchInfo
    IN1-->>DE: BranchInfo (feeds apply_branch_strictness)
```

- **Coupling points:** `should_allow_recovery` is invoked from `main.rs` only *after* the Detection Engine has already produced a Deny — a second, separate module (Agent Integration) reaching into git-adjacent state using its own root-resolution logic.
- **Hidden dependencies:** the branch cache is thread-local; a long-lived MCP server process could observe stale branch state across an external `git checkout`.

## 7. Integration & ownership

| Talks to | Mechanism | Direction | Notes |
|---|---|---|---|
| Detection Engine | direct call | that→this | `apply_branch_strictness`, `evaluator.rs:15267-15348` |
| Agent Integration | direct call | that→this | `main.rs:893-919`, post-decision override |

- **Data this domain OWNS:** nothing persisted except the ephemeral rebase-permit cookie file.
- **Data it only READS:** the actual `.git` directory, owned by the user's git tooling, not by `dcg`.

## 8. Gaps & risks

| Gap | Evidence (path) | Severity | Target remedy |
|---|---|---|---|
| Two independent `.git`-root-resolution implementations | `git.rs` vs `rebase_recovery.rs:137-162` | med | share one git-root-resolution function between both call sites |
| 30s thread-local branch cache could serve stale state in a long-lived process (MCP server mode) across an external `git checkout` | `git.rs:33,76-97` | low | invalidate cache on detected working-directory change, or shorten TTL for long-lived server processes |

## 9. Target design

*N/A — no motivating feature drove this analysis. This domain is not the owner of the highest-leverage change identified in this audit (see agent-integration.domain.md §9 for the one domain that is).*

## 10. Incremental refactor plan

1. Extract `rebase_recovery.rs`'s `resolve_git_dir` and replace it with a call to `git.rs`'s existing root-resolution logic — behavior-preserving, removes one of the two duplicate implementations.
2. Add a cache-invalidation hook (or a shorter TTL) specifically for long-lived process modes (MCP server) to close the stale-branch risk without penalizing the common short-lived hook-mode case.

## 11. Transition validation

| Principle | Result | Justification |
|---|---|---|
| Reduces coupling | pass | one shared root-resolution function replaces two independent ones |
| Clarifies ownership | pass | `git.rs` becomes the unambiguous single owner of `.git`-root resolution |
| Reinforces a boundary | pass | this domain's role (read-only git-state provider) stays clean and single-purpose |
| Avoids spreading legacy | pass | no new duplication introduced |

## 12. Required changes

- **Modify:** `src/rebase_recovery.rs` (delegate root resolution to `git.rs`), `src/git.rs` (mode-aware cache TTL).
- **Introduce:** none major.
- **Refactor:** consolidate the two `.git`-root resolvers.
- **Debt consciously accepted:** keep `should_allow_recovery` as a `main.rs`-level post-decision override rather than folding it into the Detection Engine's own decision tree — reworking the decision contract to natively support "conditional recovery patterns" is a larger change than this audit's scope.

<!-- Consistency checklist run: every IN/AG/C node above has a matching grammar rule and vice versa. No application code included. -->

# Allowlist & Exception Management Domain

> **Responsibility:** Govern which commands are permitted despite matching a destructive pattern — via permanent, layered allowlist entries, single-use "allow-once" short-code exceptions, and history-mined suggestions for new entries.
> **Confidence:** firm — entity shapes and precedence rules are directly cited from `src/allowlist.rs`, `src/pending_exceptions.rs`, `src/suggest.rs`.
> **Owns the motivating feature/change:** no.

## 1. Ubiquitous language

| Term | Kind | Meaning | Source (path) |
|---|---|---|---|
| AllowEntry | entity | A rule: selector, reason, audit fields, expiration, conditions | `src/allowlist.rs:118-155` |
| AllowSelector | value object | `Rule\|ExactCommand\|CommandPrefix\|RegexPattern` | `src/allowlist.rs:94-115` |
| AllowlistLayer | value object | `Agent\|Project\|User\|System` | `src/allowlist.rs:31-48` |
| LayeredAllowlist | aggregate | Root: ordered layers, first-match-wins | `src/allowlist.rs:183-488` |
| RuleId | value object | `pack_id:pattern_name` identity | `src/allowlist.rs:52-84` |
| PendingExceptionRecord | entity | Issued short-code token pending resolution | `src/pending_exceptions.rs:44-59` |
| PendingExceptionStore | aggregate | Root: JSONL-backed CRUD/prune for pending records | `src/pending_exceptions.rs:183-379` |
| AllowOnceEntry | entity | Resolved, scoped grant derived from a pending record | `src/pending_exceptions.rs:63-125` |
| AllowOnceStore | aggregate | Root: single-use grant lifecycle, file-lock atomicity | `src/pending_exceptions.rs:383-670` |
| AllowlistSuggestion | value object | Clustered denied-command suggestion + confidence/risk/score | `src/suggest.rs:246-269` |
| CommandCluster | value object | Similarity-clustered denied commands | `src/suggest.rs:1001-1013` |

```ebnf
(* 3a — vocabulary *)
AllowlistLayer = "Agent" | "Project" | "User" | "System" ;
AllowSelector  = ( "Rule" , RuleId ) | ( "ExactCommand" , Command )
               | ( "CommandPrefix" , Prefix ) | ( "RegexPattern" , Regex ) ;
AllowEntry     = selector:AllowSelector , reason , [ added_by ] , [ added_at ] ,
                 [ expires_at | ttl | session ] , { condition } , { path } , risk_acknowledged ;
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

    subgraph ALLOW["Allowlist & Exception Management (boundary)"]
        AG1["«aggregate» LayeredAllowlist"]:::aggregate
        AG2["«aggregate» AllowOnceStore"]:::aggregate
        AG3["«aggregate» PendingExceptionStore"]:::aggregate
        IN1(["«in» IN1 MatchRule"]):::iface
        IN2(["«in» IN2 CheckAllowOnce"]):::iface
        IN3(["«in» IN3 IssuePendingException"]):::iface
        IN4(["«in» IN4 ManageAllowlist"]):::iface
        IN5(["«in» IN5 GenerateSuggestions"]):::iface
        OUT1(["«out» OUT1 QueryDeniedHistory"]):::iface
        UNSIGNED["User/System allowlist files:\nno integrity check on read"]:::gap
    end

    DE["External: Detection Engine"]:::external
    AI["External: Agent Integration"]:::external
    CLI["External: CLI user"]:::external
    HIST["External: History domain"]:::external

    DE -->|calls| IN1
    DE -->|calls| IN2
    AI -->|calls| IN3
    CLI -->|calls| IN4
    CLI -->|calls| IN5
    IN1 --> AG1
    AG1 -.reads.-> UNSIGNED
    IN2 --> AG2
    IN3 --> AG3
    IN5 --> OUT1 -->|calls| HIST

    C1{{"C1 · invariant of AG1"}}:::contract -.governs.-> AG1
    C2{{"C2 · guards IN3/AG3"}}:::contract -.governs.-> AG3
    C3{{"C3 · guards IN2/AG2"}}:::contract -.governs.-> AG2
    C4{{"C4 · guards IN5"}}:::contract -.governs.-> IN5
```

## 3. Grammar

```ebnf
(* 3b — interface signatures *)
IN1_MatchRule            = "match_rule_at_path" , "(" , Command , Path , ")" , "->" , ( AllowEntry | "none" ) ;
IN2_CheckAllowOnce        = "AllowOnceStore.match_command" , "(" , Command , ")" , "->" , ( AllowOnceEntry | "none" ) ;
IN3_IssuePendingException = "PendingExceptionStore.issue" , "(" , Command , ")" , "->" , PendingExceptionRecord ;
IN4_ManageAllowlist       = ( "dcg allow" | "dcg unallow" ) , "(" , AllowEntry , ")" , "->" , Result ;
IN5_GenerateSuggestions   = "generate_enhanced_suggestions" , "(" , { CommandEntryInfo } , ")" , "->" , { AllowlistSuggestion } ;
OUT1_QueryDeniedHistory    = "HistoryDb.query_commands_for_export" , "(" , Outcome , ")" , "->" , { CommandEntry } ;
                            (* provided by History & Session Audit *)

(* 3d — contracts *)
C1 = governs AG1_LayeredAllowlist
     invariant layers iterated in fixed precedence order: Agent > Project > User > System
     ensures   first match wins ;

C2 = governs AG3_PendingExceptionStore
     invariant expires_at == issued_at + EXPIRY_HOURS(24)
     ensures   single_use entries removed after first match ;

C3 = governs AG2_AllowOnceStore
     requires  file lock held during consume
     ensures   at-most-once consumption of single_use entries ;

C4 = governs IN5_GenerateSuggestions
     ensures   score/confidence derived only from frequency + substring-risk heuristics
     invariant (* GAP *) not validated against actual pack pattern semantics before surfacing ;

(* 3e — aggregate composition *)
AG1_LayeredAllowlist     = { LoadedAllowlistLayer } ;                       (* root, precedence-ordered *)
AG2_AllowOnceStore       = { AllowOnceEntry } ;                             (* root *)
AG3_PendingExceptionStore = { PendingExceptionRecord } ;                    (* root *)
```

## 4. Aggregates

### AG1 · LayeredAllowlist
- **Purpose:** decide whether a command is explicitly allowed, respecting layer precedence.
- **Root / boundary:** `LayeredAllowlist`, `src/allowlist.rs:183-488`.
- **Invariants enforced** (→ C1): Agent > Project > User > System precedence, first-match-wins (`allowlist.rs:336-358,402-487,537-554`); Project layer only loaded if `explicitly_trusts_project_policy`.
- **Invariants leaking / unguarded:** User/System layer files have **no** integrity/tamper check on read.
- **Status:** aggregate.

### AG2 · AllowOnceStore
- **Purpose:** issue and atomically consume single-use, time-bound allow grants.
- **Root / boundary:** `AllowOnceStore`, `src/pending_exceptions.rs:383-670`.
- **Invariants enforced** (→ C3): file-lock-guarded `match_command` (`pending_exceptions.rs:543-598`) consumes single-use entries exactly once.
- **Invariants leaking / unguarded:** HMAC integrity on the JSONL store is opt-in via `DCG_ALLOW_ONCE_SECRET`; unset means plain SHA256 only.
- **Status:** aggregate.

### AG3 · PendingExceptionStore
- **Purpose:** manage the lifecycle of short-code tokens issued when a command is denied.
- **Root / boundary:** `PendingExceptionStore`, `src/pending_exceptions.rs:183-379`.
- **Invariants enforced** (→ C2): `EXPIRY_HOURS = 24` TTL; capped at `MAX_PENDING_LINES = 10_000` / `MAX_PENDING_BYTES = 10MiB` with rotation to `pending.jsonl.1`.
- **Invariants leaking / unguarded:** 6-digit numeric short codes have a documented, non-trivial collision probability.
- **Status:** aggregate.

## 5. Logic placement

| Logic | Current location (path) | Verdict | Target location |
|---|---|---|---|
| `match_rule_at_path` family | `allowlist.rs` | correct | stays |
| `check_suggestion_safety` (substring/normalized-text based) | `suggest.rs:491-559` | misplaced: doesn't reuse the Detection Engine's real pattern matching, so a "safe-looking" suggestion might still be genuinely dangerous under a different pack | dry-run the proposed pattern through the real evaluate path before surfacing |
| Allowlist file loading with no integrity check at User/System layers | `allowlist.rs` (`load_allowlist_file`) | misplaced trust boundary: Project layer is explicitly gated, User/System are implicitly trusted | add audit logging on load/change at minimum |

## 6. Representative flow

```mermaid
sequenceDiagram
    autonumber
    actor CLI as CLI (dcg suggest-allowlist)
    participant IN5 as IN5 GenerateSuggestions
    participant OUT1 as OUT1 History
    participant Cluster as cluster_denied_commands
    CLI->>IN5: request suggestions
    IN5->>OUT1: query_commands_for_export(Deny, Bypass)
    OUT1-->>IN5: { CommandEntry }
    IN5->>Cluster: cluster_denied_commands
    Cluster-->>IN5: { CommandCluster }
    IN5->>IN5: filter_suggestions_for_safety
    IN5-->>CLI: { AllowlistSuggestion }
```

- **Coupling points:** the suggestion pipeline reads History's data directly (`OUT1`) but never calls back into the Detection Engine to validate a suggestion's real-world safety.
- **Hidden dependencies:** `DCG_ALLOW_ONCE_SECRET` env var silently changes the integrity guarantee of the allow-once store from HMAC-SHA256 to plain SHA256 when unset.

## 7. Integration & ownership

| Talks to | Mechanism | Direction | Notes |
|---|---|---|---|
| Detection Engine | direct call | that→this | dozens of call sites into `LayeredAllowlist`/`AllowOnceStore` |
| Agent Integration | direct call | that→this | allow-once code issuance on deny |
| History & Session Audit | direct call | this→that | suggestion pipeline reads denied-command history |

- **Data this domain OWNS:** allowlist TOML files (Project/User/System layers), pending-exception/allow-once JSONL stores.
- **Data it only READS:** History's denied-command records (for suggestions).

## 8. Gaps & risks

| Gap | Evidence (path) | Severity | Target remedy |
|---|---|---|---|
| No integrity/tamper check on allowlist files at User/System layers | `allowlist.rs` (`load_allowlist_file`) | high | audit-log User/System allowlist file changes; consider signing for System layer |
| `AllowEntry.added_by`/`added_at` are free-text, unverified audit fields | `allowlist.rs:124-125` | med | auto-populate `added_by` from OS user/agent identity instead of trusting caller input |
| Suggestion safety filtering is substring/heuristic-based, not validated against real pack patterns | `suggest.rs:491-559` | med | dry-run proposed patterns through the actual Detection Engine evaluate path before surfacing |
| Allow-once HMAC integrity is opt-in (`DCG_ALLOW_ONCE_SECRET`), plain SHA256 otherwise; 6-digit codes have a documented collision tradeoff | `pending_exceptions.rs:1333-1381` | low | default to a random per-install secret instead of leaving HMAC opt-in |

## 9. Target design

*N/A — no motivating feature drove this analysis. This domain is not the owner of the highest-leverage change identified in this audit (see agent-integration.domain.md §9 for the one domain that is).*

## 10. Incremental refactor plan

1. Auto-populate `AllowEntry.added_by` from the detected agent/OS user at write time instead of accepting caller-supplied text.
2. Add an audit-log line whenever a User/System allowlist file is loaded with a changed content hash since last run (cheap, no schema change).
3. Generate a random per-install `DCG_ALLOW_ONCE_SECRET` default at first run instead of leaving HMAC opt-in.
4. Add a dry-run validation step to `generate_enhanced_suggestions` that calls the Detection Engine's evaluate path against the proposed pattern before including a suggestion.

## 11. Transition validation

| Principle | Result | Justification |
|---|---|---|
| Reduces coupling | pass | suggestion validation reuses the Detection Engine's existing evaluate port instead of a parallel heuristic |
| Clarifies ownership | pass | this domain remains sole owner of allowlist/exception state; validation is delegated via a call, not duplicated logic |
| Reinforces a boundary | pass | audit logging and dry-run validation are additive, no new reach-in |
| Avoids spreading legacy | pass | no new shared table or bypass introduced |

## 12. Required changes

- **Modify:** `src/allowlist.rs` (auto-populate `added_by`, audit logging), `src/pending_exceptions.rs` (default HMAC secret), `src/suggest.rs` (dry-run validation call).
- **Introduce:** allowlist file change audit log; suggestion dry-run validation step.
- **Refactor:** none major.
- **Debt consciously accepted:** keep plain-TOML/JSONL storage (no database) for allowlist/exception state — acceptable given the tool's local-trust threat model and the need for human-editable files; not migrating to SQLite even though History already uses it.

<!-- Consistency checklist run: every IN/OUT/AG/C node above has a matching grammar rule and vice versa. No application code included. -->

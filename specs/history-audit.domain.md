# History & Session Audit Domain

> **Responsibility:** Durably record command evaluation outcomes in SQLite, track in-process occurrence counts for graduated-response escalation, and expose the data via aggregated statistics and per-evaluation explain traces.
> **Confidence:** firm for storage/writer mechanics; provisional on the exact writer of the legacy `blocked.log` file consumed by `stats.rs` — not confirmed by the survey and not re-verified here.
> **Owns the motivating feature/change:** no.

## 1. Ubiquitous language

| Term | Kind | Meaning | Source (path) |
|---|---|---|---|
| HistoryDb | aggregate | Root: SQLite connection, schema init/migration, stats queries, prune, backup | `src/history/schema.rs:850` |
| HistoryWriter | value object (facade) | Async batching writer, dedicated worker thread | `src/history/mod.rs:122` |
| CommandEntry | entity | One evaluated-command row | `src/history/schema.rs:319` |
| Outcome | value object | `Allow\|Deny\|Warn\|Bypass` | `src/history/schema.rs:268` |
| HistoryStats / OutcomeStats / PatternStat / ProjectStat / AgentStat / PerformanceStats / StatsTrends | value objects | Read-model DTOs from `compute_stats*` | `src/history/schema.rs:417-512` |
| SessionTracker | aggregate | Root: in-memory, process-local occurrence counts | `src/session.rs:24` |
| OccurrenceSnapshot | value object | `{command_hash, session_count, distinct_commands, total_occurrences}` | `src/session.rs:124` |
| TraceCollector / ExplainTrace | value object | Opt-in per-evaluation instrumentation for `dcg explain` | `src/trace.rs:60,234` |
| AggregatedStats / PackStats / ParsedLogEntry | value object | Legacy flat-log-file read model, disconnected from `HistoryDb` | `src/stats.rs:20,40,74` |

```ebnf
(* 3a — vocabulary *)
Outcome      = "Allow" | "Deny" | "Warn" | "Bypass" ;
CommandEntry = timestamp , agent_type , working_dir , command , outcome:Outcome ,
               [ pack_id ] , [ pattern_name ] , [ rule_id ] , eval_duration_us ,
               session_id , [ exit_code ] , [ allowlist_layer ] , [ bypass_code ] ;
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

    subgraph HIST["History & Session Audit (boundary)"]
        AG1["«aggregate» HistoryDb"]:::aggregate
        AG2["«aggregate» SessionTracker"]:::aggregate
        AG3["AggregatedStats\n(legacy blocked.log reader)"]:::gap
        IN1(["«in» IN1 LogCommand"]):::iface
        IN2(["«in» IN2 ComputeStats"]):::iface
        IN3(["«in» IN3 CountRecentBlocks"]):::iface
        IN4(["«in» IN4 QueryCommandsForExport"]):::iface
        IN5(["«in» IN5 RecordSessionOccurrence"]):::iface
        IN6(["«in» IN6 ParseLegacyLog"]):::iface
        DORMANT["graduation via HistoryDb NOT called\nfrom hook-mode hot path"]:::gap
    end

    AI["External: Agent Integration"]:::external
    DE["External: Detection Engine"]:::external
    ALLOW["External: Allowlist domain"]:::external
    CLI["External: CLI"]:::external

    AI -->|calls| IN1
    CLI -->|calls| IN2
    DE -->|calls| IN3
    DE -.->|"only from dcg test, not hook mode"| DORMANT
    ALLOW -->|calls| IN4
    DE -->|calls| IN5
    CLI -->|calls| IN6
    IN1 --> AG1
    IN2 --> AG1
    IN3 --> AG1
    IN4 --> AG1
    IN5 --> AG2
    IN6 --> AG3

    C1{{"C1 · guards IN1/AG1"}}:::contract -.governs.-> AG1
    C2{{"C2 · invariant of AG2"}}:::contract -.governs.-> AG2
    C3{{"C3 · guards IN3"}}:::contract -.governs.-> IN3
```

## 3. Grammar

```ebnf
(* 3b — interface signatures *)
IN1_LogCommand              = "HistoryWriter.log" , "(" , CommandEntry , ")" , "->" , "()" ;
IN2_ComputeStats            = "HistoryDb.compute_stats_with_trends" , "(" , Window , ")" , "->" , HistoryStats ;
IN3_CountRecentBlocks        = "HistoryDb.count_command_blocks_in_window" , "(" , CommandHash , Window , ")" , "->" , Count ;
IN4_QueryCommandsForExport   = "HistoryDb.query_commands_for_export" , "(" , Outcome , ")" , "->" , { CommandEntry } ;
IN5_RecordSessionOccurrence  = "session::record_and_snapshot" , "(" , Command , ")" , "->" , OccurrenceSnapshot ;
IN6_ParseLegacyLog           = "stats::parse_log_file" , "(" , Path , ")" , "->" , AggregatedStats ;

(* 3d — contracts *)
C1 = governs AG1_HistoryDb
     ensures   schema_version == CURRENT_SCHEMA_VERSION (6) after migrations
     ensures   WAL journal mode + busy_timeout=5000 for concurrent readers ;

C2 = governs AG2_SessionTracker
     invariant state is process-local only, never persisted, reset per process ;

C3 = governs IN3_CountRecentBlocks
     requires  window duration supplied by config
     ensures   fails open (returns as if 0 recent blocks) on query error rather than blocking evaluation ;

(* 3e — aggregate composition *)
AG1_HistoryDb      = { CommandEntry } , schema_version , stats_cache ;      (* root *)
AG2_SessionTracker = { command_hash -> count } ;                           (* root, in-memory only *)
(* missing/legacy *) AG3_AggregatedStats = "(* reads a separate flat log file, not HistoryDb *)" ;
```

## 4. Aggregates

### AG1 · HistoryDb
- **Purpose:** the durable, queryable record of every evaluated command.
- **Root / boundary:** `HistoryDb`, `src/history/schema.rs:850`; SQLite via the `fsqlite` crate.
- **Invariants enforced** (→ C1): schema migrations `migrate_v1_to_v2`…`migrate_v5_to_v6` (`schema.rs:1543-1571`) sequentially bring the DB to `CURRENT_SCHEMA_VERSION = 6`; failure yields `HistoryError::SchemaMismatch`.
- **Invariants leaking / unguarded:** `HistoryDb`/`fsqlite::Connection` is not `Send`; concurrency across processes relies entirely on SQLite's own WAL mode, not an in-process lock.
- **Status:** aggregate.

### AG2 · SessionTracker
- **Purpose:** track same-process command repetition to feed graduated-response escalation.
- **Root / boundary:** `SessionTracker`, `src/session.rs:24`, guarded by a static `Mutex`.
- **Invariants enforced** (→ C2): purely in-memory, reset per process — deliberately distinct lifecycle from `HistoryDb`.
- **Status:** aggregate, correctly isolated, but see Gap G1 — its cross-process counterpart is dormant in production.

### AG3 · (legacy) AggregatedStats reader
- **Purpose:** parse a legacy flat-text/JSONL `blocked.log` file into stats DTOs, independent of `HistoryDb`.
- **Status:** anemic / disconnected — drawn as a `gap` node because it duplicates the conceptual role of `HistoryDb.compute_stats*` without sharing a data source (see Gap G2). Its writer was not confirmed by this analysis — **provisional**.

## 5. Logic placement

| Logic | Current location (path) | Verdict | Target location |
|---|---|---|---|
| Session-local occurrence tracking | `session.rs` | correct: deliberately in-memory only | stays |
| Cross-session escalation via `HistoryDb` count | `evaluator.rs:906-924` (`apply_graduation_with_history_db`) | correct in isolation | stays |
| Graduated-response wiring | called only from `cli.rs:4154` (`dcg test`), **not** from `main.rs` hook handler | **misplaced/dormant**: a shipped feature is inert in the actual hook hot path (confirmed by comment at `evaluator.rs:1019-1028` acknowledging `session_count` is always 1 in hook mode) | wire into `main.rs` hook handler, budget-permitting |
| `stats.rs` flat-log parsing vs `HistoryDb.compute_stats*` | `stats.rs` vs `schema.rs:1102-1150` | duplicated: two independent, non-converging stats systems reachable via `dcg stats` vs `dcg history stats` | deprecate the legacy path once parity is confirmed, or clearly document as separate features |

## 6. Representative flow

```mermaid
sequenceDiagram
    autonumber
    actor Caller as Agent Integration (main.rs)
    participant IN1 as IN1 HistoryWriter.log
    participant Worker as dedicated writer thread
    participant AG1 as HistoryDb (SQLite)
    Caller->>IN1: CommandEntry (built via build_history_entry)
    IN1->>IN1: redact per config.redaction_mode, assign session_id
    IN1->>Worker: mpsc Entry message
    Worker->>AG1: log_command / log_commands_batch
    AG1-->>Worker: commands table + FTS trigger updated
```

- **Coupling points:** all writes flow through one `mpsc` channel to a single dedicated worker thread, since `fsqlite::Connection` isn't `Send`.
- **Hidden dependencies:** the worker detects `io_uring ... panicked|lock poisoned` as a fatal condition (`mod.rs:542-545`) and attempts `recover_history_db`; if recovery also fails, writes are **permanently disabled for the process**.

## 7. Integration & ownership

| Talks to | Mechanism | Direction | Notes |
|---|---|---|---|
| Agent Integration | direct call | that→this | only `main.rs` calls `HistoryWriter.log` |
| Detection Engine | direct call | that→this | `count_command_blocks_in_window` (fails open), `record_and_snapshot` |
| Allowlist & Exceptions | direct call | this→that | suggestion pipeline reads via `query_commands_for_export` |
| CLI | direct call | that→this | `dcg history stats`, `dcg stats` (legacy) |

- **Data this domain OWNS:** `history.db` (SQLite: `commands`, `commands_fts`, `stats_cache`, `suggestion_audit`, `interactive_allowlist_audit`).
- **Data it only READS:** the legacy `blocked.log` flat file — **provisional**: its writer was not confirmed in this analysis.

## 8. Gaps & risks

| Gap | Evidence (path) | Severity | Target remedy |
|---|---|---|---|
| Graduated-response history escalation not wired into the production hook-mode hot path — only `dcg test` calls it | `evaluator.rs:1019-1028` comment; `cli.rs:4154`; absent in `main.rs` | high | wire `HistoryDb`-based graduation into `main.rs`'s hook handler, with a budget-respecting (cached/fast) lookup |
| Two independent, non-converging stats systems (`dcg stats` vs `dcg history stats`) | `cli.rs:7533` vs `cli.rs:8648` | med | deprecate the legacy log-file path once parity is confirmed, or document them as clearly separate features |
| FTS5 delete-trigger unsupported by `fsqlite`; prune rebuilds the entire FTS index rather than deleting incrementally | `schema.rs:1459-1462` | med | track upstream `fsqlite` FTS5 delete-trigger support, or schedule full rebuilds rather than rebuilding on every prune |
| `HistoryDb`/`fsqlite::Connection` not `Send`, requiring a dedicated-worker-thread workaround | `mod.rs:131-135` | low | deliberate, working design — document as an architectural constraint, not an active defect |

## 9. Target design

*N/A — no motivating feature drove this analysis. This domain is not the owner of the highest-leverage change identified in this audit (see agent-integration.domain.md §9 for the one domain that is).*

## 10. Incremental refactor plan

1. Add a budget-respecting (cached, e.g. per-session TTL) `count_command_blocks_in_window` lookup callable from `main.rs`'s hook handler without risking the 200ms deadline.
2. Wire `apply_graduation_with_history_db` into `main.rs`'s hook-mode deny path, gated by that cached lookup — closes the dormant-feature gap (G1).
3. Confirm the actual writer of `blocked.log`; if none exists or it's obsolete, deprecate `stats.rs`'s read path and `dcg stats` in favor of `dcg history stats`.
4. Schedule full FTS index rebuilds on a cadence instead of on every `prune_older_than_days` call, once `fsqlite` delete-trigger support is confirmed unavailable.

## 11. Transition validation

| Principle | Result | Justification |
|---|---|---|
| Reduces coupling | pass | closes the gap between the two disconnected stats systems rather than adding a third |
| Clarifies ownership | pass | `HistoryDb` becomes the confirmed single source for both stats and graduation, once legacy path is resolved |
| Reinforces a boundary | pass | graduation wiring reuses the existing `apply_graduation_with_history_db` port rather than inventing a new path |
| Avoids spreading legacy | pass | no new shared table introduced; the plan resolves, not extends, existing duplication |

## 12. Required changes

- **Modify:** `src/main.rs` (wire graduation into hook handler), `src/history/mod.rs` (cached/fast lookup variant), `src/stats.rs` / `src/cli.rs` (deprecate or document legacy path).
- **Introduce:** a budget-safe cached `count_command_blocks_in_window` variant.
- **Refactor:** none major beyond the above.
- **Debt consciously accepted:** keep the dual-store design (SQLite `history.db` + legacy `blocked.log`) for one more cycle to avoid breaking existing `dcg stats` consumers — a full migration/deprecation path should be planned separately, not folded into this pass.

<!-- Consistency checklist run: every IN/OUT/AG/C node above has a matching grammar rule and vice versa. No application code included. -->

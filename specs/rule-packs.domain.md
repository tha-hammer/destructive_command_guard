# Rule Packs Domain

> **Responsibility:** Define, catalog, lazily compile, and validate named collections ("packs") of destructive/safe command patterns — both built-in (Rust source, 27 categories, 92 `PackEntry`s) and external (user-authored YAML) — and expose them for lookup by the Detection Engine.
> **Confidence:** firm — module structure and registry mechanics are directly cited from `src/packs/mod.rs` and `src/packs/external.rs`.
> **Owns the motivating feature/change:** no.

## 1. Ubiquitous language

| Term | Kind | Meaning | Source (path) |
|---|---|---|---|
| Pack | aggregate (partial) | One category's pattern collection + its own matching methods | `src/packs/mod.rs:384-419,456-699` |
| PackId | value object | `type PackId = String`, namespaced `category.subpack` | `src/packs/mod.rs:60` |
| PackEntry | value object | Static metadata + an OnceLock-wrapped Pack for lazy construction | `src/packs/mod.rs:784-883` |
| PackRegistry | aggregate | Root: `entries`, `categories`, `index`, built from static `PACK_ENTRIES` | `src/packs/mod.rs:886-895,1717-2112` |
| PatternSuggestion | value object | Safer-alternative hint attached to a destructive pattern | `src/packs/mod.rs:209-249` |
| Platform | value object | `All\|Linux\|MacOS\|Windows\|Bsd` scoping for suggestions | `src/packs/mod.rs:155-199` |
| ExternalPack | value object | YAML-deserializable pack shape | `src/packs/external.rs:57-89` |
| ExternalPackStore | aggregate | Deduped collection of loaded, validated external packs | `src/packs/mod.rs:2306-2357` |

```ebnf
(* 3a — vocabulary *)
PackId              = category , "." , subpack ;
Pack                = PackId , name , description , { keyword } ,
                      { SafePattern } , { DestructivePattern } ;
DestructivePattern  = name , regex , severity , reason , { PatternSuggestion } ;
Platform            = "All" | "Linux" | "MacOS" | "Windows" | "Bsd" ;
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

    subgraph PACKS["Rule Packs (boundary)"]
        AG1["«aggregate» PackRegistry"]:::aggregate
        AG2["«aggregate» ExternalPackStore"]:::aggregate
        IN1(["«in» IN1 GetPack"]):::iface
        IN2(["«in» IN2 ListPacks"]):::iface
        IN3(["«in» IN3 LoadExternalPacks"]):::iface
        IN4(["«in» IN4 CheckCommand (Pack.check)"]):::iface
        BYPASS["evaluator.rs bypasses Pack.check,\nreads pattern.regex directly"]:::gap
    end

    DetectionEngine["External: Detection Engine domain"]:::external
    ConfigCli["External: CLI / Config (cross-cutting)"]:::external

    DetectionEngine -->|calls| IN1
    DetectionEngine -.->|"VIOLATION: bypasses IN4"| BYPASS
    ConfigCli -->|calls| IN2
    ConfigCli -->|calls| IN3
    DetectionEngine -->|calls| IN4
    IN1 --> AG1
    IN2 --> AG1
    IN3 --> AG2

    C1{{"C1 · guards IN1"}}:::contract -.governs.-> IN1
    C2{{"C2 · invariant of AG1"}}:::contract -.governs.-> AG1
    C3{{"C3 · guards IN3"}}:::contract -.governs.-> IN3
    C4{{"C4 · invariant of AG2"}}:::contract -.governs.-> AG2
```

## 3. Grammar

```ebnf
(* 3b — interface signatures *)
IN1_GetPack             = "REGISTRY.get" , "(" , PackId , ")" , "->" , ( Pack | "none" ) ;
IN2_ListPacks           = "REGISTRY.list_packs" , "(" , ")" , "->" , { PackId } ;
IN3_LoadExternalPacks   = "load_external_packs" , "(" , { Path } , ")" , "->" , ( ExternalPackStore | ValidationError ) ;
IN4_CheckCommand        = "Pack.check" , "(" , Command , ")" , "->" , { DestructivePatternMatch } ;

(* 3d — contracts *)
C1 = governs IN1_GetPack
     requires  PackId exists in static PACK_ENTRIES
     ensures   Pack constructed at most once (OnceLock) ;

C2 = governs AG1_PackRegistry
     invariant (* GAP, currently unenforced at runtime *) no two PackEntries share a PackId
     ensures   lookup/category/tier ordering is deterministic ;

C3 = governs IN3_LoadExternalPacks
     requires  schema_version <= CURRENT_SCHEMA_VERSION
     requires  PackId matches "^[a-z][a-z0-9_]*\.[a-z][a-z0-9_]*$"
     requires  every pattern compiles via fancy_regex::Regex::new
     requires  no duplicate pattern names within the pack
     ensures   no collision with a built-in PackId (check_builtin_collision) ;

C4 = governs AG2_ExternalPackStore
     invariant deduped by PackId (load_all_deduped) ;

(* 3e — aggregate composition *)
AG1_PackRegistry     = { PackEntry } , categories:Map , index:Map ;         (* root *)
AG2_ExternalPackStore = { ExternalPack } ;                                  (* root *)
```

## 4. Aggregates

### AG1 · PackRegistry
- **Purpose:** the single source of truth for which built-in packs exist and how they're ordered/categorized.
- **Root / boundary:** `PackRegistry`, `src/packs/mod.rs:886-895`, global singleton `pub static REGISTRY`, a LazyLock-wrapped PackRegistry (`mod.rs:2132`).
- **Invariants enforced** (→ C2): lookup/ordering (`get`, `expand_enabled_ordered`, `pack_tier`, `mod.rs:1777-1973`).
- **Invariants leaking / unguarded:** ID uniqueness among built-ins is a **human convention**, not runtime-checked — no duplicate-detection logic exists over `PACK_ENTRIES` (`mod.rs:1007`).
- **Status:** partial aggregate — enforces lookup invariants but not uniqueness.

### AG2 · ExternalPackStore
- **Purpose:** hold the process's loaded, validated external/custom packs.
- **Root / boundary:** built via `ExternalPackLoader::load_all_deduped`, `src/packs/external.rs:751-822`, stored in a global OnceLock-wrapped ExternalPackStore (`mod.rs:2306`).
- **Invariants enforced** (→ C4): dedup by `PackId`; validation (schema/regex/collision) happens before an `ExternalPack` is admitted.
- **Invariants leaking / unguarded:** no validation of regex *complexity* (ReDoS risk) beyond the shared `BACKTRACK_LIMIT` in `regex_engine.rs`.
- **Status:** aggregate.

## 5. Logic placement

| Logic | Current location (path) | Verdict | Target location |
|---|---|---|---|
| `Pack::check`/`might_match`/`matches_destructive` | `mod.rs:456-699` | correct, but duplicated — see below | stays, becomes the *only* entrypoint |
| `evaluator::evaluate_pack_destructive_patterns` reads `pattern.regex.is_match(payload)` directly | `evaluator.rs:14063` | **misplaced/duplicated**: bypasses `Pack.check`, reimplementing pack-internal matching in the Detection Engine | route through `IN4_CheckCommand` |
| `check_builtin_collision` calling back into `REGISTRY.get` | `external.rs:430` | correct | stays |
| `docs/pack.schema.yaml` vs `ExternalPack` struct | `pack.schema.yaml` vs `external.rs:60-61` | misplaced: schema is documentation-only, has drifted (missing `suggestions` field; `schema_version` required-vs-optional mismatch) | generate schema from struct, or add a drift test like `tests/config_schema_drift.rs` |

## 6. Representative flow

```mermaid
sequenceDiagram
    autonumber
    actor Caller as Detection Engine
    participant IN4 as IN4 Pack.check
    participant AG1 as PackRegistry / PackEntry
    Caller->>IN4: command, pack_id
    IN4->>AG1: PackEntry.instance (OnceLock lazy-build)
    AG1-->>IN4: Pack (compiled patterns)
    IN4->>IN4: iterate safe_patterns then destructive_patterns
    IN4-->>Caller: { DestructivePatternMatch }
```

- **Coupling points:** the Detection Engine's `evaluate_pack_destructive_patterns` (`evaluator.rs:14063`) does not call `IN4_CheckCommand` — it reaches directly into a pattern's `CompiledRegex`, duplicating the matching loop.
- **Hidden dependencies:** `regex_engine.rs` (`CompiledRegex`/`LazyCompiledRegex`) is used both by `Pack::check` (this domain) and directly by `evaluator.rs` (Detection Engine) — a shared kernel with no single owner.

## 7. Integration & ownership

| Talks to | Mechanism | Direction | Notes |
|---|---|---|---|
| Detection Engine | direct call (2 paths: `IN4` and a bypass) | that→this | see Gap G1 |
| Config (cross-cutting) | direct call, read-only | that→this | `config.rs:692-716` reads `REGISTRY.all_pack_ids()`/`all_categories()` to sanitize repo-supplied `[packs]` config |
| CLI | direct call | that→this | `cli.rs:2734,2845,3007,3180-3390` for `dcg packs` subcommands |

- **Data this domain OWNS:** built-in pack definitions (Rust source), loaded external pack definitions (in-memory `ExternalPackStore`).
- **Data it only READS:** none — `Config` owns *which* packs/paths are enabled/trusted (`PacksConfig.custom_paths`, `config.rs:1867`), this domain only supplies the ID/category universe. Ownership of "what exists" (this domain) vs. "what's enabled" (Config) is intentionally split — worth stating explicitly rather than assuming one owner.

## 8. Gaps & risks

| Gap | Evidence (path) | Severity | Target remedy |
|---|---|---|---|
| Pack matching reimplemented in two places: `Pack.check` and `evaluator.rs`'s direct `pattern.regex.is_match` access, bypassing `Pack.check` | `evaluator.rs:14063`; `mod.rs:456-699` | high | route the Detection Engine exclusively through `IN4_CheckCommand`, or move the allowlist-consultation logic evaluator needs per-match into `Pack.check` via a callback |
| `PackRegistry` does not enforce unique `PackId`s among built-ins at runtime | `mod.rs:1007` | med | add a startup uniqueness check (panic/log on duplicate) in `PackRegistry::new` |
| `docs/pack.schema.yaml` drifted from the `ExternalPack` Rust struct | `external.rs:60-61` vs `pack.schema.yaml` | low | generate schema from struct, or add a drift test |
| `docs/design-lazy-pack-registry.md` describes per-pattern `OnceLock` laziness not yet implemented (current laziness is per-pack only) | `docs/design-lazy-pack-registry.md` vs `mod.rs` | med | implement per-pattern laziness, or update the doc to match reality |
| `regex_engine.rs` used by both this domain and Detection Engine with no single owner | `mod.rs` (`Pack.check`) and `evaluator.rs:14063` | med | this domain should own `CompiledRegex` as part of its pattern value object; Detection Engine should only call `Pack.check` (ties to G1) |

## 9. Target design

*N/A — no motivating feature drove this analysis. This domain is not the owner of the highest-leverage change identified in this audit (see agent-integration.domain.md §9 for the one domain that is).*

## 10. Incremental refactor plan

1. Add a debug-time uniqueness assertion over `PACK_ENTRIES` in `PackRegistry::new` — cheap, immediately closes G2 without behavior change.
2. Introduce a `Pack.check_with_allowlist(command, allowlist_lookup: impl Fn(...))` variant that folds in the allowlist consultation `evaluator.rs:14063` currently does inline, so the Detection Engine can call one function instead of reaching into `pattern.regex`.
3. Migrate `evaluator::evaluate_pack_destructive_patterns` to call the new `Pack.check_with_allowlist` instead of iterating `pack.destructive_patterns` directly.
4. Regenerate or drift-test `docs/pack.schema.yaml` against the `ExternalPack` struct, following the existing `tests/config_schema_drift.rs` pattern already used elsewhere in the repo.

## 11. Transition validation

| Principle | Result | Justification |
|---|---|---|
| Reduces coupling | pass | Detection Engine stops reaching into `packs::regex_engine` internals directly |
| Clarifies ownership | pass | `Pack.check` becomes the single, unambiguous matching entrypoint |
| Reinforces a boundary | pass | a proper port (`check_with_allowlist`) replaces a direct-field-access bypass |
| Avoids spreading legacy | pass | no new shared table or direct-call bypass is introduced |

## 12. Required changes

- **Modify:** `src/packs/mod.rs` (uniqueness check, `check_with_allowlist`), `src/evaluator.rs` (route through the new port).
- **Introduce:** `Pack.check_with_allowlist` port; a `pack.schema.yaml` drift test.
- **Refactor:** consolidate the two independent pack-matching code paths into one.
- **Debt consciously accepted:** keep `Box::leak` for external pack strings in `external.rs` (`into_pack`, `external.rs:499-581`) — a small, bounded per-pack leak acceptable given the process's lifetime; not fixing now.

<!-- Consistency checklist run: every IN/OUT/AG/C node above has a matching grammar rule and vice versa. No application code included. -->

# Update & Distribution Domain

> **Responsibility:** Govern how the `dcg` binary itself gets onto a machine, stays current, and is removed — self-update version checking against GitHub Releases, backup/rollback, installer scripts, and the GitHub Action wrapper.
> **Confidence:** firm — this is the most decoupled domain in the system: no shared types or calls with any other domain were found (confirmed by the survey agent).
> **Owns the motivating feature/change:** no.

<!-- Note: src/git.rs and src/rebase_recovery.rs were deliberately excluded from this domain and placed in the separate git-state.domain.md — they are consumed at evaluation time by the Detection Engine and Agent Integration domains, and have no code coupling to update.rs or the installers. Grouping them here purely because both involve "git/GitHub" would be a technical-layer/coincidental grouping, not a real boundary. -->

## 1. Ubiquitous language

| Term | Kind | Meaning | Source (path) |
|---|---|---|---|
| VersionCheckResult | value object | Current/latest version, update_available, release URL/notes | `src/update.rs:26-39` |
| VersionCheckError | value object | Network/Parse/Cache/CurrentVersion/Update/Backup/NoUpdateAvailable | `src/update.rs:52-67` |
| BackupEntry / BackupSet | aggregate | Pre-update binary snapshots, retention-bounded | `src/update.rs:94-104` |

```ebnf
(* 3a — vocabulary *)
VersionCheckResult = current_version , latest_version , update_available:Bool ,
                      [ release_url ] , [ release_notes ] , checked_at:Timestamp ;
BackupEntry         = version , path , created_at ;
```

## 2. Interface & Contract Boundary Map

```mermaid
flowchart LR
    classDef aggregate fill:#ffe6cc,stroke:#d79b00,color:#000;
    classDef iface     fill:#dae8fc,stroke:#6c8ebf,color:#000;
    classDef contract  fill:#d5e8d4,stroke:#82b366,color:#000,stroke-dasharray:4 3;
    classDef external  fill:#f5f5f5,stroke:#999,color:#666;
    classDef gap       fill:#f8cecc,stroke:#b85450,color:#000,stroke-width:2px;

    subgraph UPDATE["Update & Distribution (boundary)"]
        AG1["«aggregate» BackupSet"]:::aggregate
        IN1(["«in» IN1 CheckForUpdate"]):::iface
        IN2(["«in» IN2 PerformUpdate"]):::iface
        IN3(["«in» IN3 Rollback"]):::iface
        IN4(["«in» IN4 Install"]):::iface
        IN5(["«in» IN5 RunGitHubAction"]):::iface
        OUT1(["«out» OUT1 FetchGitHubReleases"]):::iface
        OUT2(["«out» OUT2 DownloadReleaseArchive"]):::iface
        OUT3(["«out» OUT3 VerifyChecksumSignature"]):::iface
        BYPASS["--no-verify / cargo-install fallback\nskip checksum verification"]:::gap
    end

    Human["External: CLI user / CI"]:::external
    GitHub["External: GitHub Releases API"]:::external
    Sig["External: minisign / cosign"]:::external

    Human -->|calls| IN1
    Human -->|calls| IN2
    Human -->|calls| IN3
    Human -->|calls| IN4
    Human -->|calls| IN5
    IN1 --> OUT1 -->|HTTPS| GitHub
    IN2 --> AG1
    IN2 --> OUT2 -->|HTTPS| GitHub
    IN4 --> OUT3 -->|verify| Sig
    IN4 -.->|"escape hatch"| BYPASS
    IN5 -.->|"fallback path"| BYPASS

    C1{{"C1 · guards IN1"}}:::contract -.governs.-> IN1
    C2{{"C2 · invariant of AG1"}}:::contract -.governs.-> AG1
    C3{{"C3 · guards IN4/OUT3"}}:::contract -.governs.-> IN4
    C4{{"C4 · guards IN5/OUT2"}}:::contract -.governs.-> IN5
```

## 3. Grammar

```ebnf
(* 3b — interface signatures *)
IN1_CheckForUpdate  = "check_for_update" , "(" , force_refresh:Bool , ")" , "->" , VersionCheckResult ;
IN2_PerformUpdate   = "dcg update" , "(" , ")" , "->" , ( "Updated" | VersionCheckError ) ;
IN3_Rollback        = "dcg update --rollback" , "(" , ")" , "->" , ( "Restored" | VersionCheckError ) ;
IN4_Install         = "install.sh | install.ps1" , "(" , flags , ")" , "->" , InstallResult ;
IN5_RunGitHubAction = "action/action.yml" , "(" , inputs , ")" , "->" , ScanReport ;
OUT1_FetchGitHubReleases  = "self_update::ReleaseList" , "(" , "Dicklesworthstone/destructive_command_guard" , ")" , "->" , { Release } ;
OUT2_DownloadReleaseArchive = "download release asset" , "(" , Url , ")" , "->" , Bytes ;
OUT3_VerifyChecksumSignature = "verify sha256 + minisign/cosign" , "(" , Bytes , ")" , "->" , ( "Ok" | "Fail" ) ;

(* 3d — contracts *)
C1 = governs IN1_CheckForUpdate
     ensures   at most one network call per CACHE_DURATION (24h) window (spawn_update_check_if_needed)
     ensures   respects DCG_NO_UPDATE_CHECK env var ;

C2 = governs AG1_BackupSet
     invariant count(backups) <= MAX_BACKUPS (3)
     invariant the version selected for restoration is never pruned, even if outside retention window ;

C3 = governs IN4_Install
     requires  checksum verification succeeds before install
     invariant (* GAP *) UNLESS --no-verify is passed (documented "testing only" escape hatch) ;

C4 = governs IN5_RunGitHubAction
     ensures   checksum verification of downloaded archive is mandatory on the primary path
     invariant (* GAP *) the cargo-install fallback path bypasses checksum verification entirely ;

(* 3e — aggregate composition *)
AG1_BackupSet = { BackupEntry } , retained_version ;                       (* root *)
```

## 4. Aggregates

### AG1 · BackupSet
- **Purpose:** enable `dcg update --rollback` by retaining recent pre-update binary snapshots.
- **Root / boundary:** backup subsystem, `src/update.rs:94-104`, `backup_names_to_prune` at `src/update.rs:265-289`.
- **Invariants enforced** (→ C2): `MAX_BACKUPS = 3` (`src/update.rs:90`); the version selected for restoration is specially protected from pruning even outside the retention window.
- **Status:** aggregate.

## 5. Logic placement

| Logic | Current location (path) | Verdict | Target location |
|---|---|---|---|
| Version-check caching/gating | `update.rs` | correct | stays |
| Checksum/signature verification at download time | `install.sh` | correct | stays |
| `cargo install` fallback bypassing checksum verification | `action/action.yml:135-139` | misplaced/gap: an escape hatch without trust controls equivalent to the primary path | see Gap G1 |

## 6. Representative flow

```mermaid
sequenceDiagram
    autonumber
    actor User as CLI user
    participant IN2 as IN2 dcg update
    participant OUT1 as OUT1 GitHub Releases
    participant AG1 as BackupSet
    participant OUT3 as OUT3 Verify
    User->>IN2: dcg update
    IN2->>OUT1: fetch_latest_version
    OUT1-->>IN2: Release list
    IN2->>IN2: select_latest_release, compare semver
    IN2->>OUT3: download + verify checksum
    IN2->>AG1: create_backup
    IN2-->>User: binary replaced
```

- **Coupling points:** none with any other domain in this repo — confirmed decoupled.
- **Hidden dependencies:** `DCG_NO_UPDATE_CHECK` env var silently disables all update checking; `install.sh --no-verify` silently disables checksum/signature verification.

## 7. Integration & ownership

| Talks to | Mechanism | Direction | Notes |
|---|---|---|---|
| GitHub Releases API | HTTPS (external) | this→external | via `self_update` crate |
| minisign / cosign | verification (external) | this→external | `install.sh:45-47` |

- **Data this domain OWNS:** version-check cache (`~/.cache/dcg/version_check.json`), backup directory.
- **Data it only READS:** nothing from other in-repo domains.

## 8. Gaps & risks

| Gap | Evidence (path) | Severity | Target remedy |
|---|---|---|---|
| `install.sh --no-verify` and the GH Action's `cargo install` fallback both bypass checksum/signature verification | `install.sh:21`; `action/action.yml:135-139` | high | require a loud, explicit warning for `--no-verify`; for the Action fallback, verify the resulting binary's reported version and emit a CI job-summary warning |
| No explicit integrity check on the version-check cache or backup directory contents | `update.rs:514-535` | low | validate cache schema on read, fall back to network fetch on corruption |

## 9. Target design

*N/A — no motivating feature drove this analysis. This domain is not the owner of the highest-leverage change identified in this audit (see agent-integration.domain.md §9 for the one domain that is).*

## 10. Incremental refactor plan

1. Make `install.sh --no-verify` print a loud, unmissable warning (not just skip silently) — no behavior change, pure visibility.
2. In `action/action.yml`'s `cargo install` fallback branch, add a CI job-summary annotation stating verification was skipped, and confirm the installed binary's version matches the requested one.
3. Add a schema-version check to the cache file read path, discarding and re-fetching on mismatch/corruption instead of trusting it blindly.

## 11. Transition validation

| Principle | Result | Justification |
|---|---|---|
| Reduces coupling | pass | no coupling exists or is introduced; this domain stays fully decoupled |
| Clarifies ownership | pass | this domain remains sole owner of the verification/trust decision |
| Reinforces a boundary | pass | visibility improvements don't change the boundary, but make its one weak point observable |
| Avoids spreading legacy | pass | no new bypass introduced; existing bypass is made loud rather than removed (removal would break legitimate offline/air-gapped use) |

## 12. Required changes

- **Modify:** `install.sh` (loud `--no-verify` warning), `action/action.yml` (fallback-path CI annotation), `update.rs` (cache schema validation).
- **Introduce:** none major.
- **Refactor:** none major.
- **Debt consciously accepted:** keep the `--no-verify` escape hatch itself — needed for offline/air-gapped testing — only its silence is the problem, not its existence.

<!-- Consistency checklist run: every IN/OUT/AG/C node above has a matching grammar rule and vice versa. No application code included. -->

# Output & Reporting Domain

> **Responsibility:** Format already-computed evaluation/scan results into human-facing terminal output (denial boxes, escalation messages, test-result boxes, tables, progress) and machine-facing SARIF; it never decides whether a command is dangerous.
> **Confidence:** firm — this is a pure downstream presentation layer, confirmed by one-directional imports (evaluator/scan types flow in, nothing flows back out).
> **Owns the motivating feature/change:** no.

## 1. Ubiquitous language

| Term | Kind | Meaning | Source (path) |
|---|---|---|---|
| DenialBox | value object | Blocked-command render target: command, span, pattern id, severity, alternatives | `src/output/denial.rs:28-49` |
| EscalationContext | value object | Borrowed view for formatting a graduated-response message | `src/output/escalation.rs:11-23` |
| Theme / ThemePalette | value object | Border style + severity colors; palette selects a concrete theme | `src/output/theme.rs:20-29,81-244` |
| Severity (output) | value object | This domain's own 4-level severity, distinct from `evaluator`'s and `packs`' | `src/output/theme.rs:247-271` |
| BorderStyle | value object | `Unicode\|Ascii\|None` | `src/output/theme.rs:8-18` |
| SarifReport | value object | SARIF 2.1.0-shaped export of a `ScanReport` | `src/sarif.rs` |

```ebnf
(* 3a — vocabulary *)
Severity    = "Low" | "Medium" | "High" | "Critical" ;
BorderStyle = "Unicode" | "Ascii" | "None" ;
DenialBox   = command , span:HighlightSpan , pattern_id , regex , severity:Severity ,
              explanation , { alternative } , [ allow_once_code ] , [ branch_context ] ;
```

## 2. Interface & Contract Boundary Map

> **No real aggregate is owned here.** This domain owns no persisted state and enforces no business invariant — it is, by design, a pure transform layer (confirmed: `evaluator`/`packs`/`scan` never import from `output/`). AG1 below is drawn and defined anyway, marked `(* missing *)`, to make that absence explicit on the map rather than silent, per the notation's rule that even a deliberately-missing aggregate must be a visible node with a grammar rule.

```mermaid
flowchart LR
    classDef aggregate fill:#ffe6cc,stroke:#d79b00,color:#000;
    classDef iface     fill:#dae8fc,stroke:#6c8ebf,color:#000;
    classDef contract  fill:#d5e8d4,stroke:#82b366,color:#000,stroke-dasharray:4 3;
    classDef external  fill:#f5f5f5,stroke:#999,color:#666;
    classDef gap       fill:#f8cecc,stroke:#b85450,color:#000,stroke-width:2px;

    subgraph OUTPUT["Output & Reporting (boundary)"]
        AG1["(* missing, by design *)\nno owned aggregate"]:::aggregate
        IN1(["«in» IN1 RenderDenial"]):::iface
        IN2(["«in» IN2 RenderTestResult"]):::iface
        IN3(["«in» IN3 FormatEscalation"]):::iface
        IN4(["«in» IN4 RenderScanTable"]):::iface
        IN5(["«in» IN5 ExportSarif"]):::iface
        DUP["ANSI-strip + box-drawing\nduplicated verbatim x3"]:::gap
        DEAD["IN3 has zero production callers\n(tests only)"]:::gap
    end

    AI["External: Agent Integration"]:::external
    CLI["External: CLI"]:::external
    Scan["External: scan.rs (Agent Integration)"]:::external

    AI -->|calls| IN1
    CLI -->|calls| IN2
    CLI -.->|"not called in prod"| IN3
    CLI -->|calls| IN4
    CLI -->|calls| IN5
    IN1 -.-> DUP
    IN2 -.-> DUP
    IN4 -.-> DUP
    IN3 -.-> DEAD

    C1{{"C1 · guards IN1"}}:::contract -.governs.-> IN1
    C2{{"C2 · guards IN5"}}:::contract -.governs.-> IN5
```

## 3. Grammar

```ebnf
(* 3b — interface signatures *)
IN1_RenderDenial     = "DenialBox.render" , "(" , Theme , ")" , "->" , FormattedText ;
IN2_RenderTestResult = "TestResultBox.from_evaluation" , "(" , EvaluationResult , ")" , "->" , FormattedText ;
IN3_FormatEscalation = "format_escalation_message" , "(" , GraduatedResponse , EscalationContext , ")" , "->" , Text ;
IN4_RenderScanTable  = "ScanResultRow.from_scan_finding" , "(" , ScanFinding , ")" , "->" , TableRow ;
IN5_ExportSarif      = "SarifReport.from_scan_report" , "(" , ScanReport , ")" , "->" , SarifReport ;

(* 3d — contracts *)
C1 = governs IN1_RenderDenial
     ensures   output is one of { rich, unicode, ascii, minimal } per Theme.border_style
     ensures   no unbounded-width overflow (padding_for) ;

C2 = governs IN5_ExportSarif
     ensures   only findings with decision != Allow are included (sarif.rs:423)
     schema    { dollar-schema, version: "2.1.0", runs: list-of-run } ;

(* 3e — aggregate composition *)
(* missing, by design *) AG1_NoAggregate = "(* this domain owns no persisted state and enforces
                                             no invariant of its own — see governing note below *)" ;
```

## 4. Aggregates

### AG1 · (missing, by design) — no owned aggregate
- **Purpose:** N/A — there is no consistency boundary for this domain to enforce.
- **Root / boundary:** none. Confirmed by import direction: `evaluator`/`packs`/`scan` never import from `output/`, so no other domain treats this one as a source of truth for anything.
- **Invariants enforced:** none — this domain enforces no business invariant; its only "contracts" (C1, C2) govern rendering-output shape, not domain state.
- **Invariants leaking / unguarded:** N/A — there is nothing here to leak.
- **Status:** missing — and correctly so. This is a legitimate architectural role (pure presentation/transform layer), not a gap to remedy. It is recorded explicitly, per the skill's honesty rules, rather than silently omitted.

## 5. Logic placement

| Logic | Current location (path) | Verdict | Target location |
|---|---|---|---|
| Severity→color/label mapping | `theme.rs:224-243`, `rich_theme.rs:59-72`, `tables.rs:298-317`, `test.rs:759-766` | duplicated: 4 separate tables for the same 4-level concept | one shared `SeverityStyle` lookup |
| ANSI-strip state machine | `denial.rs:798-859` and `test.rs:783-836` | duplicated verbatim | one shared `terminal_render` module |
| `ansi_color_code` (Color→ANSI SGR) | `denial.rs:746-768` and `test.rs:734-756` | duplicated verbatim | same shared module |
| Box-drawing rendering (Unicode/ASCII/minimal) | `denial.rs:336-741`, `test.rs:397-729`, `tables.rs:894-968` | duplicated: 3 independent hand-rolled implementations | same shared module |
| SARIF severity mapping vs table severity mapping | `sarif.rs:464-468` vs `tables.rs:96-121` | duplicated: independently re-derived from the same `ScanSeverity` enum | one shared `ScanSeverity -> CanonicalSeverity` function |

## 6. Representative flow

```mermaid
sequenceDiagram
    autonumber
    actor Caller as Agent Integration (hook.rs)
    participant IN1 as IN1 DenialBox.render
    Caller->>IN1: EvaluationResult-derived DenialBox, Theme
    IN1->>IN1: dispatch by BorderStyle (rich/unicode/ascii/minimal)
    IN1-->>Caller: ANSI-formatted string
    Caller->>Caller: print to stderr
```

- **Coupling points:** none reaching back across the boundary — confirmed one-directional (data flows in, text flows out, nothing is called on `evaluator`/`packs`/`scan`).
- **Hidden dependencies:** feature flags select which of `render_rich`/`render_unicode`/`render_ascii`/`render_minimal` compiles in, coupling build configuration to output behavior.

## 7. Integration & ownership

| Talks to | Mechanism | Direction | Notes |
|---|---|---|---|
| Agent Integration | direct call | that→this | `hook.rs:1026` builds/renders `DenialBox` |
| CLI | direct call | that→this | test-result boxes, scan tables, SARIF export |

- **Data this domain OWNS:** nothing persisted.
- **Data it only READS:** `EvaluationResult`/`GraduatedResponse` (Detection Engine), `ScanFinding`/`ScanReport` (Agent Integration's `scan.rs`).

## 8. Gaps & risks

| Gap | Evidence (path) | Severity | Target remedy |
|---|---|---|---|
| ANSI-strip and box-drawing logic duplicated verbatim across 3 files | `denial.rs:798-859,336-741`; `test.rs:783-836,397-729`; `tables.rs:894-968` | med | extract one shared `terminal_render` module |
| Severity→color/label logic implemented 4 separate times | `theme.rs`, `rich_theme.rs`, `tables.rs`, `test.rs` | low | one shared `SeverityStyle` table |
| `format_escalation_message`/`EscalationContext` have zero production call sites — only exercised by `tests/graduated_response.rs` | no matches in `hook.rs` | low | wire into the real hook path once History domain's graduated-response dormancy (its Gap G1) is fixed |
| SARIF and table severity mappings independently re-derived from the same enum | `sarif.rs:464-468` vs `tables.rs:96-121` | low | one shared mapping function |

## 9. Target design

*N/A — no motivating feature drove this analysis. This domain is not the owner of the highest-leverage change identified in this audit (see agent-integration.domain.md §9 for the one domain that is).*

## 10. Incremental refactor plan

1. Extract the identical `strip_ansi_codes` and `ansi_color_code` functions from `denial.rs`/`test.rs` into one shared module — zero behavior change, pure dedup.
2. Extract a shared `SeverityStyle` table consumed by `theme.rs`, `rich_theme.rs`, `tables.rs`, `test.rs`.
3. Extract shared box-drawing primitives (border chars, padding calculation) into the same shared module, letting each of `denial.rs`/`test.rs`/`tables.rs` keep their distinct content layout on top.
4. Once History's Gap G1 (graduated response dormant in hook mode) is fixed, wire `format_escalation_message` into `hook.rs`'s deny-path rendering.
5. Unify the SARIF and table severity mappings behind one `ScanSeverity -> CanonicalSeverity` function.

## 11. Transition validation

| Principle | Result | Justification |
|---|---|---|
| Reduces coupling | pass | consolidating duplicated primitives reduces the number of places behavior can drift |
| Clarifies ownership | pass | one shared rendering module becomes the unambiguous owner of terminal-formatting primitives |
| Reinforces a boundary | pass | this domain's role (pure presentation) is unchanged and reinforced, not blurred |
| Avoids spreading legacy | pass | no new duplication introduced; existing duplication is removed |

## 12. Required changes

- **Modify:** `src/output/denial.rs`, `src/output/test.rs`, `src/output/tables.rs`, `src/output/theme.rs`, `src/output/rich_theme.rs`, `src/sarif.rs`.
- **Introduce:** shared `terminal_render` module (ANSI strip, color code, box-drawing primitives); shared `SeverityStyle` table; shared `ScanSeverity -> CanonicalSeverity` mapping.
- **Refactor:** consolidate 3 box-drawing implementations onto shared primitives while keeping distinct content layouts.
- **Debt consciously accepted:** keep the 3 separate render call sites (`denial.rs`, `test.rs`, `tables.rs`) as structurally distinct — each has different content layout needs; only shared primitives are consolidated, not a full UI redesign.

<!-- Consistency checklist run: every IN/C/AG node above has a matching grammar rule and vice versa, including the deliberately-missing AG1. No application code included. -->

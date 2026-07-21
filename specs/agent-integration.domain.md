# Agent Integration Domain

> **Responsibility:** Receive command-execution requests from external AI coding tools (Claude Code, Codex, Gemini, Copilot, Hermes, Grok, Antigravity) and the human CLI, across 6 distinct entrypoints (default hook, batch hook, MCP server, interactive test, scan, simulate), translate them into Detection Engine calls, and render the verdict back into whichever wire format the caller expects.
> **Confidence:** firm for the entrypoint inventory and duplication findings; provisional on whether `scan`/`simulate` truly belong in this domain vs. a separate "Static Analysis" domain — they are batch/file-oriented rather than live-hook, but share the same protocol-adapter role, so kept here.
> **Owns the motivating feature/change:** yes — see §9. This analysis had no externally-supplied feature request, so the "motivating change" taken forward into Target Design is this audit's own highest-leverage finding (Gap G1 below and INDEX.md §4's transition summary): unifying the three independently-reimplemented hook-handling code paths.

## 1. Ubiquitous language

| Term | Kind | Meaning | Source (path) |
|---|---|---|---|
| HookInput | value object | Deserialized stdin payload, superset of all supported protocol shapes | `src/hook.rs:22-75` |
| HookOutput / HookSpecificOutput | value object | Claude/Augment-compatible deny envelope | `src/hook.rs:100-151` |
| HookResult | value object | `Allow\|Deny\|Skip\|ParseError` — defined but **not used** by the production flow | `src/hook.rs:426-447` |
| Agent | value object | Enum of known coding agents | `src/agent.rs:59-94` |
| DetectionMethod | value object | `Environment\|Explicit\|Process\|None` | `src/agent.rs:240-249` |
| DetectionResult | aggregate (small) | `{agent, method, matched_value}` | `src/agent.rs:207-214` |
| BatchHookOutput | value object | JSONL output shape for `dcg hook --batch` | `src/cli.rs:685-699` |

```ebnf
(* 3a — vocabulary *)
Protocol   = "Claude" | "Codex" | "Gemini" | "Copilot" | "Hermes" | "Grok" | "Antigravity" ;
Agent      = "ClaudeCode" | "CodexCli" | "GeminiCli" | "CopilotCli" | "CursorIde"
           | "Hermes" | "Grok" | "Antigravity" | "Pi" | "Custom" | "Unknown" ;
DetectionResult = agent:Agent , method:DetectionMethod , [ matched_value ] ;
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

    subgraph AGENTINT["Agent Integration (boundary)"]
        AG1["«aggregate» DetectionResult"]:::aggregate
        AG2["(* missing *) unified HookHandler service"]:::gap
        IN1(["«in» IN1 HandleHookRequest"]):::iface
        IN2(["«in» IN2 HandleBatchHook"]):::iface
        IN3(["«in» IN3 McpCheckCommand"]):::iface
        IN4(["«in» IN4 CliTestCommand"]):::iface
        IN5(["«in» IN5 ScanCommand"]):::iface
        IN6(["«in» IN6 SimulateCommand"]):::iface
        OUT1(["«out» OUT1 EvaluateCommand"]):::iface
        OUT2(["«out» OUT2 MatchAllowOnce"]):::iface
        OUT3(["«out» OUT3 WriteHistory"]):::iface
        OUT4(["«out» OUT4 RenderDenial"]):::iface
    end

    Agents["External: Claude Code / Codex / Gemini / Copilot / Hermes / Grok"]:::external
    Human["External: Human CLI user / CI"]:::external
    DE["External: Detection Engine"]:::external
    ALLOW["External: Allowlist domain"]:::external
    HIST["External: History domain"]:::external
    OUTD["External: Output & Reporting domain"]:::external

    Agents -->|stdin JSON| IN1
    Agents -->|batch JSONL| IN2
    Agents -->|MCP tool call| IN3
    Human --> IN4
    Human --> IN5
    Human --> IN6
    IN1 -.duplicates.-> AG2
    IN2 -.duplicates.-> AG2
    IN3 -.duplicates.-> AG2
    IN1 --> OUT1 -->|calls| DE
    IN1 --> OUT2 -->|calls| ALLOW
    IN1 --> OUT3 -->|calls| HIST
    IN1 --> OUT4 -->|calls| OUTD

    C1{{"C1 · guards IN1"}}:::contract -.governs.-> IN1
    C2{{"C2 · guards IN3"}}:::contract -.governs.-> IN3
    C3{{"C3 · invariant of AG1"}}:::contract -.governs.-> AG1
    C4{{"C4 · (missing) governs AG2"}}:::contract -.governs.-> AG2
```

## 3. Grammar

```ebnf
(* 3b — interface signatures *)
IN1_HandleHookRequest = "main()" , "(" , stdin:HookInput , ")" , "->" , ( HookOutput | ExitCode ) ;
IN2_HandleBatchHook   = "dcg hook --batch" , "(" , { HookInput } , ")" , "->" , { BatchHookOutput } ;
IN3_McpCheckCommand   = "mcp check_command" , "(" , Command , ")" , "->" , CheckCommandResponse ;
IN4_CliTestCommand    = "dcg test" , "(" , Command , ")" , "->" , TestResultBox ;
IN5_ScanCommand       = "dcg scan" , "(" , { Path } , ")" , "->" , ScanReport ;
IN6_SimulateCommand   = "dcg simulate" , "(" , TranscriptFile , ")" , "->" , SimulateReport ;

OUT1_EvaluateCommand  = "evaluate_command_with_pack_order_deadline_at_path_in_dialect" , "(" , Command , ")"
                        , "->" , EvaluationResult ;                 (* provided by Detection Engine *)
OUT2_MatchAllowOnce   = "AllowOnceStore.match_command" , "(" , Command , ")" , "->" , ( AllowOnceEntry | "none" ) ;
OUT3_WriteHistory     = "HistoryWriter.log" , "(" , CommandEntry , ")" , "->" , "()" ;
OUT4_RenderDenial     = "DenialBox.render" , "(" , Theme , ")" , "->" , FormattedText ;

(* 3d — contracts *)
C1 = governs IN1_HandleHookRequest
     requires  stdin is valid JSON matching one of the supported protocol shapes
     ensures   HookOutput schema matches the detected protocol
     ensures   exit code in { EXIT_SUCCESS, EXIT_DENIED, EXIT_PARSE_ERROR } ;

C2 = governs IN3_McpCheckCommand
     requires  MCP tool-call schema
     ensures   response shape matches mcp_decision_contract
     invariant (* GAP *) does not reuse HookOutput/HookResult — its own independent contract ;

C3 = governs AG1_DetectionResult
     invariant method != "None" implies matched_value exists ;

C4 = governs AG2   (* missing — target *)
     ensures   (* TARGET *) IN1/IN2/IN3 all delegate to one shared evaluation-request handler
     ensures   (* TARGET *) feature parity across entrypoints (deadline, allow-once, history, confidence) ;

(* 3e — aggregate composition *)
AG1_DetectionResult = agent , method , { matched_value } ;                 (* root *)
AG2_HookHandler     = "(* not implemented today *)" ;                     (* missing — see C4 *)
```

## 4. Aggregates

### AG1 · DetectionResult
- **Purpose:** identify which coding agent/protocol is calling, and how confidently.
- **Root / boundary:** `agent::detect_agent_with_details` → `perform_detection`, `src/agent.rs:312-343`.
- **Invariants enforced** (→ C3): method/matched_value co-occurrence.
- **Invariants leaking / unguarded:** agent→protocol mapping logic is defined **twice**, in different directions (`main.rs:135-160` vs `main.rs:230-240`), risking silent divergence.
- **Status:** small aggregate, correct in isolation, duplicated at its call sites.

### AG2 · (missing) unified HookHandler service
- **Purpose:** *(target)* a single application service that `IN1`, `IN2`, and `IN3` all delegate to, so feature coverage (deadline enforcement, allow-once, rebase-recovery, confidence scoring, history writing) is identical across every entrypoint.
- **Status:** missing today — each entrypoint (`main.rs`, `cli.rs::evaluate_batch_line`, `mcp.rs::check_command`) independently reimplements the hook pipeline with **different** feature coverage. Drawn as a `gap` node per the notation's requirement to show missing boundaries explicitly.

## 5. Logic placement

| Logic | Current location (path) | Verdict | Target location |
|---|---|---|---|
| `HookInput` parsing + `extract_command_with_context` + evaluate call | `main.rs` (default hook) | correct in isolation | shared handler (AG2) |
| Same pipeline, reimplemented | `cli.rs::evaluate_batch_line`, `cli.rs:2609-2716` | duplicated: skips deadline handling, allow-once recording, rebase-recovery, confidence scoring, history writing | delegate to AG2 |
| Same pipeline, reimplemented a third time | `mcp.rs::check_command`, `mcp.rs:196-197` | duplicated: calls `evaluator::evaluate_command` directly, builds its own response contract, bypasses `hook.rs` entirely | delegate to AG2 |
| 5 near-identical per-protocol output structs | `hook.rs:100-289` | duplicated: same field set (`allow_once_code/full_hash/rule_id/pack_id/severity/confidence/remediation`), different wire naming | one internal envelope + per-protocol serializer |
| Agent→protocol mapping | `main.rs:135-160` and `main.rs:230-240` | duplicated, two directions | single bidirectional lookup table |
| `HookResult` enum | `hook.rs:426-447` | misplaced: defined but unused by the production flow | wire it in as the real decision type, or remove it |

## 6. Representative flow

```mermaid
sequenceDiagram
    autonumber
    actor Agent as Claude Code / Codex (stdin)
    participant IN1 as IN1 main()
    participant DE as OUT1 Detection Engine
    participant ALLOW as OUT2 Allowlist
    participant HIST as OUT3 History
    participant OUTD as OUT4 Output
    Agent->>IN1: HookInput JSON on stdin
    IN1->>IN1: read_hook_input, extract_command_with_context (detect_protocol)
    IN1->>DE: evaluate_command_with_pack_order_deadline_at_path_in_dialect
    DE-->>IN1: EvaluationResult
    IN1->>ALLOW: allow-once code check/record
    IN1->>HIST: HistoryWriter.log(CommandEntry)
    IN1->>OUTD: DenialBox.render (if denied)
    IN1-->>Agent: protocol-specific HookOutput JSON (stdout) + exit code
```

- **Coupling points:** three independent reimplementations of the same conceptual flow (`main.rs`, `cli.rs::evaluate_batch_line`, `mcp.rs::check_command`) with different feature coverage.
- **Hidden dependencies:** `effective_agent_for_hook_protocol`/`history_agent_type_for_protocol` (`main.rs:135,147`) implicitly determine which allowlist/history behavior applies per agent — easy to drift out of sync with `hook_protocol_for_agent` (`main.rs:230`).

## 7. Integration & ownership

| Talks to | Mechanism | Direction | Notes |
|---|---|---|---|
| Detection Engine | direct call | this→that | 3 separate call sites (main.rs, cli.rs, mcp.rs) |
| Allowlist & Exceptions | direct call | this→that | allow-once code issuance/consumption |
| History & Session Audit | direct call | this→that | `HistoryWriter.log`, only from `main.rs` |
| Output & Reporting | direct call | this→that | `DenialBox` rendering via `hook.rs:1026` |

- **Data this domain OWNS:** none persisted — pure protocol adapter.
- **Data it only READS:** nothing of its own; it's the entry boundary for everything else.

## 8. Gaps & risks

| Gap | Evidence (path) | Severity | Target remedy |
|---|---|---|---|
| Hook logic reimplemented independently across 3 entrypoints with divergent feature coverage | `main.rs`; `cli.rs:2609-2716`; `mcp.rs:196-197` | high | extract one shared evaluation-request handler (AG2) that all three call |
| 5 near-identical per-protocol output structs duplicating the same field set | `hook.rs:100-289` | med | one internal `DecisionEnvelope` + per-protocol serializer |
| Agent→protocol mapping duplicated/inverted | `main.rs:135-160,230-240` | low | single bidirectional lookup table |
| ADR-002's unified `OutputFormat` (status "Proposed") not implemented; CLI has 6 separate per-command format enums instead | `docs/adr-002-robot-mode-api.md` vs `cli.rs` | med | implement ADR-002 or formally supersede it |
| `HookResult` enum defined but unused by the production flow | `hook.rs:426-447` | low | wire it in, or remove it |

## 9. Target design

- **Placement decision:** extend this domain internally — this is not a new domain boundary, it's introducing the missing internal application service (AG2) that already belongs here, so the three existing entrypoints stop each partially reimplementing it.
- **Target interfaces:** `(* TARGET *)` `IN0_HandleEvaluationRequest(input: ProtocolRequest, output_adapter: OutputAdapter) -> ProtocolResponse` — the one shared entrypoint that `IN1_HandleHookRequest`, `IN2_HandleBatchHook`, and `IN3_McpCheckCommand` all become thin wrappers around, each supplying only their protocol-specific parse/serialize adapter. `IN0` internally calls the same `OUT1`-`OUT4` ports every one of `IN1`/`IN2`/`IN3` already calls today, so no downstream contract changes.
- **Aggregates / services involved:** the target introduces `AG2_HookHandler` (currently drawn as `(* missing *)` in §2/§3) as a real application service — not a data aggregate — that owns the sequencing of deadline enforcement, allow-once lookup, rebase-recovery override, confidence scoring, and history writing, so every caller gets identical feature coverage instead of the three divergent subsets found in §5 (Logic placement) and Gap G1.
- **Events to emit / consume:** `(* TARGET *)` `EV1_EvaluationHandled{command_hash, decision, protocol, duration_us}` — currently no event exists (everything is a synchronous return value); introducing it is optional polish, not required for the primary fix, but would let History's stats/graduation subsystems subscribe instead of being called inline from three different places, further reducing the direct-call fan-out visible in the INDEX.md context map.

```mermaid
flowchart LR
    classDef aggregate fill:#ffe6cc,stroke:#d79b00,color:#000;
    classDef iface     fill:#dae8fc,stroke:#6c8ebf,color:#000;
    classDef external  fill:#f5f5f5,stroke:#999,color:#666;

    subgraph TARGET["Agent Integration — target boundary"]
        AG2T["«aggregate/service, TARGET» AG2_HookHandler"]:::aggregate
        IN0T(["«in, TARGET» IN0 HandleEvaluationRequest"]):::iface
        IN1T(["«in» IN1 HandleHookRequest (thin adapter)"]):::iface
        IN2T(["«in» IN2 HandleBatchHook (thin adapter)"]):::iface
        IN3T(["«in» IN3 McpCheckCommand (thin adapter)"]):::iface
    end
    Caller["External: Claude Code / Codex / MCP client"]:::external
    Caller --> IN1T --> IN0T --> AG2T
    Caller --> IN2T --> IN0T
    Caller --> IN3T --> IN0T
```

## 10. Incremental refactor plan

1. Extract a `handle_evaluation_request(input, output_adapter)` function out of `main.rs`'s current inline logic — behavior-preserving, `main.rs` becomes its first (and initially only) caller.
2. Migrate `cli.rs::evaluate_batch_line` to call the extracted handler instead of its own reimplementation, immediately gaining deadline/allow-once/history/confidence parity it currently lacks.
3. Migrate `mcp.rs::check_command` to call the same handler with an MCP-specific output adapter, replacing its independent `CheckCommandResponse` construction.
4. Once all three call one handler, collapse the 5 per-protocol output structs into one internal envelope with per-protocol serialization functions.
5. Resolve the `main.rs:135-160` vs `230-240` duplication into one bidirectional agent↔protocol table as part of the same pass.

## 11. Transition validation

| Principle | Result | Justification |
|---|---|---|
| Reduces coupling | pass | 3 independent reimplementations collapse to 1 shared handler |
| Clarifies ownership | pass | this domain becomes the sole owner of "how a hook request is handled," instead of 3 partial owners |
| Reinforces a boundary | pass | introduces the missing AG2 service explicitly instead of leaving it implicit/duplicated |
| Avoids spreading legacy | pass | no new duplication introduced; existing duplication is removed incrementally |

## 12. Required changes

- **Modify:** `src/main.rs` (extract handler), `src/cli.rs` (delegate batch path), `src/mcp.rs` (delegate MCP path), `src/hook.rs` (collapse output structs).
- **Introduce:** `handle_evaluation_request` shared service; one `DecisionEnvelope` type; one bidirectional agent↔protocol table.
- **Refactor:** remove or wire in `HookResult`.
- **Debt consciously accepted:** keep the 6 distinct CLI subcommands (`test`/`scan`/`simulate`/`hook`/`mcp-server`/default) as separate user-facing entrypoints — only their *internal* duplication is targeted, not the command surface itself.

<!-- Consistency checklist run: every IN/OUT/AG/C node above has a matching grammar rule and vice versa. No application code included. -->

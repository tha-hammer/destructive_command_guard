---
date: 2026-07-21T10:35:34-04:00
researcher: maceo (agent CyanReef · gpt-5-codex)
git_commit: 5e6c2ebf12151501505a8c10d3885ba3d72ab724
branch: architecture-consolidation
repository: architecture-consolidation
topic: "How the PowerShell/cmd/launcher parsing in evaluator.rs works today, what it takes as input, what it returns, and how the main evaluation pipeline invokes it"
tags: [research, codebase, detection-engine, rule-packs, powershell, cmd, launchers, architecture-consolidation, phase-3, issue-1]
status: complete
last_updated: 2026-07-21
last_updated_by: maceo (agent CyanReef)
---

# Research: PowerShell, cmd, and launcher parsing in the evaluator

**Date**: 2026-07-21T10:35:34-04:00
**Researcher**: maceo (agent CyanReef · gpt-5-codex)
**Git Commit**: 5e6c2ebf12151501505a8c10d3885ba3d72ab724
**Branch**: architecture-consolidation
**Repository**: architecture-consolidation

## Research Question

How does the PowerShell/cmd/launcher parsing identified in
`src/evaluator.rs:2373-4966` work today: what does it take as input, what does it
return, and how is it invoked from the main evaluation pipeline? This is Phase 3,
Issue #1 of `docs/planning/PRD_ARCHITECTURE_CONSOLIDATION.md`, grounded in
`specs/detection-engine.domain.md` §8/§10.

## Summary

The cited `2373-4966` range is the center of the implementation, but the complete
current behavior is wider. PowerShell visible-alias and assigned-ScriptBlock
flows begin at `src/evaluator.rs:1426`; the exact cited range begins with the
Windows launcher envelope types at `:2373`, ends at the start of inert
ScriptBlock-source masking at `:4966`, and depends on masking, sink evaluation,
substitution evaluation, and pipeline call sites through `:6225`. The main
evaluation pipeline invokes these passes before heredoc extraction, keyword quick
rejection, and ordinary pack regex matching (`src/evaluator.rs:6106-6225`).

The behavior is a synchronous, recursive value transform:

1. A caller supplies a raw command, a caller-proven or unknown shell dialect,
   enabled-pack state, allowlists, heredoc/body limits, optional deadline and
   project path (`src/evaluator.rs:5965-5977`).
2. Parser helpers either identify no applicable flow, reconstruct a statically
   knowable inner command with an inner dialect, or report that the command cannot
   be verified (`src/evaluator.rs:2373-2393`, `:3949-3960`).
3. Evaluator adapters recursively call the same inner evaluator at a higher depth
   and return `Option<EvaluationResult>`: `None` means the outer pipeline should
   continue; `Some(...)` is a terminal allow/deny/indeterminate result
   (`src/evaluator.rs:3125-3257`, `:5110-5183`, `:5205-5392`).
4. Reconstructed-source denials retain the nested pack/rule identity and reason,
   add execution context, and clear spans/previews because decoded bytes do not
   map to the outer command (`src/evaluator.rs:3217-3228`, `:5157-5166`,
   `:5368-5378`).

Natural current sub-clusters are: PowerShell statement/state tracking, Windows
launcher envelopes, obfuscated POSIX inline launchers, PowerShell lexical and
substitution scanning, executable-text sinks, and post-recursion matching-view
masking. They share the same recursion bounds, evaluator context, and nested
allowlist propagation.

No `AnalyzeArgs` type or analyzer module exists at this commit. Repository-wide
search finds `AnalyzeArgs` only in the PRD/domain prose. No Redis Phase 3
research/plan artifact had landed in `thoughts/` at research completion.

## Detailed Findings

### 1. Production entry and invocation order

Hook extraction produces an `ExtractedHookCommand` containing the command,
protocol, and shell dialect. Explicit Bash tool names map to `Posix`,
PowerShell/pwsh to `PowerShell`, cmd/cmd.exe to `Cmd`, and unsupported/ambiguous
sources remain `Unknown` (`src/hook.rs:382-397`, `:723-740`, `:812-857`). Hook
mode passes the extracted command and dialect, the precomputed pack context,
allowlists, working-directory path, and a deadline to
`evaluate_command_with_pack_order_deadline_at_path_in_dialect`
(`src/main.rs:636-669`, `:760-774`). Batch hook mode calls the same public
function without a deadline (`src/cli.rs:2651-2676`); simulation is another
production caller (`src/simulate.rs:881-897`).

The public evaluator input contract is:

| Input | Current role |
|---|---|
| `command: &str` | Raw outer command or recursively reconstructed inner source. |
| `enabled_keywords`, `ordered_packs`, `keyword_index` | Precomputed Rule Pack selection and quick-reject context. |
| `compiled_overrides`, `allowlists` | Config block/allow overrides and layered command/rule allowlists. |
| `heredoc_settings` | Enables nested extraction and supplies configured body-size limits. |
| `allow_once_audit`, `project_path` | Exception-consumption audit context and path-aware allowlist scope. |
| `deadline` | Optional absolute evaluation budget. |
| `shell_dialect` | `Posix`, `PowerShell`, `Cmd`, or conservative `Unknown` parsing provenance. |

The public function calls
`evaluate_command_with_pack_order_deadline_at_path_inner` with
`nested_command_depth = 0` and `inherited_automated_stdin = false`
(`src/evaluator.rs:5965-5992`). The inner evaluator returns the public
`EvaluationResult` and denies recursion beyond `MAX_EMBEDDED_SHELL_DEPTH`; an
already-expired deadline returns `Indeterminate` (`src/evaluator.rs:5997-6020`,
constant at `:6523`).

Relevant inner-pipeline ordering is fixed:

1. Config overrides, self-inspection exemption, and standalone PowerShell
   literal allowance (`src/evaluator.rs:6022-6075`).
2. Exact outer-command allow-once/full-command authorization before nested
   execution (`src/evaluator.rs:6089-6104`; broad trigger predicate at
   `:5682-5717`).
3. Visible PowerShell alias and assigned-ScriptBlock flow (`:6106-6144`).
4. Windows launcher envelopes (`:6147-6168`).
5. Obfuscated POSIX inline launchers (`:6170-6187`).
6. Executable-text sinks (`:6189-6206`).
7. Command substitutions (`:6208-6225`).
8. Only after those recursive passes: heredocs, quick rejection, sanitization,
   matching-view masks, and ordinary pack matching (`:6227-6518`).

All edges are direct in-process function calls. There is no event, queue,
scheduler, persisted parser state, or retry loop.

### 2. PowerShell statement and visible-state parsing

`split_top_level_powershell_statements(&str) -> Result<Vec<&str>, ()>` scans the
original script and returns trimmed borrowed top-level statement slices
(`src/evaluator.rs:1451-1626`). It splits top-level semicolons, physical
newlines, pipelines, `&&`, and non-call-operator `&`, while preserving strings,
here-strings, comments, escapes, and nested `()[]{}`. Malformed quotes/escapes,
ambiguous comment syntax, unmatched nesting, more than 64 nesting levels, or
more than 256 visible statements returns `Err(())` (`src/evaluator.rs:1423-1440`,
`:1458-1625`).

`decoded_powershell_segment_words` tokenizes a statement as PowerShell, decodes
word tokens, marks dynamic raw words, and retains their byte ranges. It takes one
word past the 256-word cap so callers can detect overflow
(`src/evaluator.rs:1641-1691`).

These primitives feed two same-script state machines:

- `evaluate_visible_powershell_alias_invocations(...) ->
  Option<EvaluationResult>` tracks case-insensitive `Set-Alias`/`New-Alias`
  (`sal`/`nal`) definitions and `Remove-Alias`/`ral` removals, resolves later
  first-word invocations through at most 16 aliases, appends the invocation's
  original argument tail, and recursively evaluates the expanded PowerShell
  command (`src/evaluator.rs:1693-1988`). A dynamic/cyclic/malformed/oversized
  relevant alias flow returns a legacy denial; no applicable or all-safe flow
  returns `None`.
- `evaluate_visible_powershell_scriptblock_invocations(...) ->
  Option<EvaluationResult>` tracks variables assigned exactly from
  `[ScriptBlock]::Create(static-expression)`, recognizes later execution through
  `&`, dot-sourcing, `.Invoke*`, and named/positional ScriptBlock consumers, and
  recursively evaluates static source (`src/evaluator.rs:1992-2350`). Dynamic
  invoked source, too many tracked variables, excessive depth/body size, or
  unsegmentable relevant syntax returns a legacy denial.

Both maps are capped at 64 entries. Nested ScriptBlock-source denials prefix the
flow context and clear reconstructed-source spans/previews
(`src/evaluator.rs:2257-2318`). Executable control-flow block bodies are found
with syntax-aware brace matching and recursively traversed; nested blocks inside
an inert ScriptBlock literal remain inert (`src/evaluator.rs:4806-4868`).

The statement splitter and dynamic-word predicate are also used by the database
indirect-input cluster: `powershell_indirect_input_view` calls the splitter at
`src/evaluator.rs:6972-6975`, `has_powershell_database_executable_alias` calls it
at `:7035-7038`, and the database target classifier calls
`powershell_alias_word_is_dynamic` at `:6924-6937`.

### 3. Windows launcher envelope contract and token decoding

The core value types are:

- `WindowsLauncherEnvelope { command, dialect, launcher }`: decoded inner
  command, proven inner dialect, and a human-readable execution label.
- `WindowsLauncherParse`: `NotLauncher`, `Envelope(...)`, or
  `Unverified(String)` (`src/evaluator.rs:2373-2393`).

`shell_word_value` uses the dialect-aware `ShellTokenDecoder` in syntax role.
Executable recognition decodes the word, takes the `/` or `\` basename,
lowercases it, strips `.exe`, and recognizes `powershell`, `pwsh`, and `cmd`
(`src/evaluator.rs:2395-2400`, `:2519-2533`).

PowerShell host-option parsing is case-insensitive and implements unique-prefix
binding. `Command`/`EncodedCommand` are recognized first; no-value and
value-taking switches are classified separately; ambiguous or unknown prefixes
return `Unknown`. Under an outer PowerShell dialect, invalid bare mid-token
backticks are not decoded as host-option escapes (`src/evaluator.rs:2402-2517`).

### 4. PowerShell launcher payloads

`parse_powershell_launcher(words, outer_dialect, max_payload_bytes) ->
WindowsLauncherParse` starts after argv[0], skips known no-value switches, and
consumes operands for known value switches (`src/evaluator.rs:2840-2927`).

- `-Command` consumes and shell-decodes the remaining argv. `-Command -` is
  unverified because source comes dynamically from stdin. An actual unquoted
  outer-PowerShell `{ ... }` argument is reduced to its body; quoted POSIX/cmd
  forms remain ScriptBlock values and are handled by the nested evaluator's
  standalone-expression gate (`src/evaluator.rs:2621-2730`, `:2848-2885`,
  `:6065-6075`).
- `-EncodedCommand` requires standard base64, an even UTF-16LE byte count, valid
  UTF-16, no NUL, and all encoded/decoded size bounds before the decoded source
  is validated (`src/evaluator.rs:2801-2838`, `:2886-2905`).
- Empty, oversized, or runtime-expanded PowerShell payloads return
  `Unverified`; a validated payload returns an `Envelope` with inner dialect
  `PowerShell` (`src/evaluator.rs:2732-2799`).
- Missing values/payloads and unknown or ambiguous host switches also return
  `Unverified`; an argv sequence with no executable payload option returns
  `NotLauncher` (`src/evaluator.rs:2906-2927`).

The absolute static payload cap is 256 KiB; encoded token and UTF-16 byte caps
are derived from it (`src/evaluator.rs:2368-2370`). The recursive adapter further
caps payloads by `heredoc_settings.limits.max_body_bytes`
(`src/evaluator.rs:3181-3186`).

### 5. cmd launcher payloads and outer-dialect discovery

`parse_cmd_launcher(words, outer_dialect, max_payload_bytes) ->
WindowsLauncherParse` decodes and lowercases switches. `/c` and `/k` consume the
remaining decoded argv as an inner Cmd command. Recognized non-executing switches
are `/d`, `/q`, `/a`, `/u`, `/s`, `/?`, plus `/e:`, `/f:`, and `/v:` forms;
unknown `/...` switches return `Unverified` (`src/evaluator.rs:2929-2976`). Cmd
payload validation rejects active `%...%` or `!...!` expansion while respecting
caret escapes (`src/evaluator.rs:2753-2799`).

`parse_windows_launcher_segment` also:

- strips a leading PowerShell call operator `& `;
- treats leading cmd `@` as an echo-suppressed Cmd envelope;
- strips supported POSIX wrappers;
- applies the bounded POSIX substitution view and fails closed when a possibly
  assembled Windows launcher cannot be verified;
- rejects segments that still contain shell separator tokens;
- treats `call` as a recursive Cmd envelope only under Cmd provenance
  (`src/evaluator.rs:2978-3074`).

`windows_launcher_envelopes(command, outer_dialect, max_payload_bytes)` segments
the command using the caller's dialect. Under `Unknown`, every segment is parsed
under Posix, PowerShell, and Cmd, envelopes are deduplicated, and any
`Unverified` interpretation wins even if another dialect produced a valid
envelope. It returns `(Vec<WindowsLauncherEnvelope>,
all_segments_are_envelopes)` (`src/evaluator.rs:3076-3122`).

### 6. Recursive Windows launcher evaluation

`evaluate_windows_launcher_envelopes(...) -> Option<EvaluationResult>` takes the
raw command, outer dialect, current depth, all evaluator pack/config/allowlist
context, optional deadline/path/audit data, inherited stdin state, and a mutable
first-allowlist slot (`src/evaluator.rs:3125-3140`).

For Posix/Unknown input it masks quoted data-sink heredocs before launcher
discovery. A cheap launcher/escape/cmd-envelope presence check returns `None`
when no candidate exists (`src/evaluator.rs:3141-3180`). Otherwise:

- parser `Unverified` becomes an immediate legacy denial;
- each envelope re-enters the inner evaluator with its inner dialect and depth
  `+ 1`;
- nested budget exhaustion becomes a launcher-specific legacy denial;
- a nested denial has the launcher prepended to its reason and decoded-source
  span/preview cleared;
- the first nested rule-allowlist hit is propagated with its decoded span/preview
  cleared (`src/evaluator.rs:3181-3241`).

If every executable segment was an envelope, the function returns a clean or
allowlisted result because every segment was already evaluated in its actual
inner dialect. If any outer segment was not an envelope it returns `None`, so the
remaining outer command continues through the pipeline (`src/evaluator.rs:3243-3257`).

### 7. Obfuscated POSIX inline launchers

The adjacent launcher sub-cluster recognizes statically obfuscated inline
interpreters after POSIX wrapper/substitution decoding. Supported shell names
are bash/sh/zsh/fish/ksh/dash; recognized non-shell interpreters include common
Python, Ruby, Perl, Node, PHP, and Lua names (`src/evaluator.rs:3261-3351`).

`parse_obfuscated_posix_inline_launcher_segment` returns `NotLauncher`, a
decoded `PosixInlineLauncherEnvelope`, or `Unverified`. Statically recovered
POSIX shell `-c`/`--command` source becomes an envelope. Dynamic executable/flag/
payload syntax and obfuscated non-shell source return `Unverified`, because this
sub-cluster does not perform language-aware non-shell extraction
(`src/evaluator.rs:3353-3452`).

`evaluate_obfuscated_posix_inline_launchers(...) -> Option<EvaluationResult>` is
active only for `Posix`/`Unknown`. It recursively evaluates the source as Posix,
propagates inherited or pipeline-derived automated-stdin provenance, converts
uncertainty/deadline exhaustion to legacy denial, prefixes nested denial context,
clears reconstructed-source spans, and propagates a nested allowlist hit
(`src/evaluator.rs:3454-3539`).

### 8. PowerShell lexical, substitution, and literal handling

PowerShell syntax primitives in `src/evaluator.rs:3541-3947` recognize:

- here-strings with `@'`/`@"`, horizontal Unicode whitespace before the physical
  newline, and terminators at line start (`:3541-3581`);
- nested block comments and doubled single-quote escapes (`:3584-3620`);
- balanced subexpressions that skip escapes, comments, strings, nested `$()`,
  and here-strings, returning `Err(())` for ambiguous `#` or unclosed syntax
  (`:3622-3683`; hash roles at `:2648-2671`).

`collect_powershell_substitution_bodies` returns bodies from unquoted,
double-quoted, and expandable-here-string `$()` while ignoring ordinary
single-quoted strings/comments. A body consisting of a ScriptBlock expression
is reduced to the block interior before recursive evaluation
(`src/evaluator.rs:3685-3792`). A separate collector retains command-shaped
`$()` text from single-quoted/verbatim here-string values so it remains visible
without a proof of inert downstream data flow (`:3794-3857`). A standalone
static string/here-string expression is inert only when it occupies the full
command and contains no executable substitution (`:3902-3947`, early allow at
`:6065-6075`).

`evaluate_command_substitutions(...) -> Option<EvaluationResult>` has the same
evaluator-context inputs as the other recursive adapters. PowerShell combines
executable and conservative verbatim-value bodies; `Unknown` combines POSIX and
PowerShell bodies; Cmd yields no substitutions (`src/evaluator.rs:5205-5314`).
Empty input returns `None`. Parse ambiguity, excessive nesting, more than 32
substitutions, aggregate source over 256 KiB, or nested deadline exhaustion
becomes a legacy denial (`src/evaluator.rs:5237-5337`, `:5364-5367`). Each body
is recursively evaluated; a nested denial receives execution context and loses
decoded spans, while a nested allowlist hit is propagated (`:5339-5392`).

### 9. Executable-text sinks

`ExecutableTextSink` is either `Payload { source, dialect, context }` or
`Unverified(reason)` (`src/evaluator.rs:3949-3960`). The PowerShell static-source
parser accepts bounded single/double-quoted and parenthesized `+` concatenation,
supports doubled single quotes and PowerShell backtick escapes, and rejects
dynamic/interpolated forms. Limits are 256 KiB, 128 terms, and recursive parsing
depth 8 (`src/evaluator.rs:3962-4105`).

PowerShell sink discovery covers:

- `Invoke-Expression`/`iex` at command boundaries, including module-qualified
  names, pipeline input, and an optional unambiguous `-Command` prefix
  (`src/evaluator.rs:4391-4545`);
- executed `[ScriptBlock]::Create(...)` through call/dot operators, recognized
  consumer cmdlets/parameters, and `.Invoke`, `.InvokeReturnAsIs`, or
  `.InvokeWithContext` suffixes (`src/evaluator.rs:4547-4964`). Data parameters,
  `Where-Object -Property`, `ForEach-Object -MemberName`, and non-invoked
  construction do not create a sink.

`collect_executable_text_sinks` activates the PowerShell collectors for
`PowerShell` and `Unknown` and also activates adjacent POSIX eval/pipeline-shell
collectors for `Posix` and `Unknown` (`src/evaluator.rs:5096-5106`).
`evaluate_executable_text_sinks(...) -> Option<EvaluationResult>` converts an
unverified/bounds/deadline condition to a legacy denial, recursively evaluates
static payloads, prefixes nested denial context and clears decoded spans, and
propagates the first nested allowlist hit. It returns `None` when all collected
sinks are safe (`src/evaluator.rs:5110-5183`).

### 10. Post-recursion matching views

After executable sources have been recursively checked, matching-view helpers
prevent ordinary pack regexes from reinterpreting inert construction or hiding
conservatively retained text:

- `mask_inert_powershell_scriptblock_sources` blanks non-newline bytes in
  non-executed static `ScriptBlock.Create` arguments while preserving byte layout.
  It applies only to proven PowerShell and same-length original/sanitized input;
  when proof or bounds fail it returns the input unchanged
  (`src/evaluator.rs:4966-5017`).
- `restore_powershell_here_string_substitution_text` copies here-string body
  ranges containing `$(` back from the original into a same-length sanitized
  PowerShell view (`src/evaluator.rs:5019-5094`).

The main pipeline applies restoration and inert-source masking before dialect
normalization and ordinary pack matching (`src/evaluator.rs:6351-6380`). The
core-filesystem per-segment path applies the restoration helper again after
segment sanitization (`src/evaluator.rs:13876-13883`).

## Return and failure semantics

| Layer | Return | Meaning |
|---|---|---|
| Lexical/parser helpers | `Option`, `Result<..., ()/String>`, or parse enum | No applicable construct; statically reconstructed construct; or unverifiable syntax. |
| Collector helpers | `Vec<String>` / `Vec<ExecutableTextSink>` | Zero or more derived executable sources, with uncertainty represented explicitly by `Unverified`. |
| Recursive analyzer adapters | `Option<EvaluationResult>` | `None`: keep evaluating the outer command. `Some(result)`: terminal result for the outer pipeline. |
| Public pipeline | `EvaluationResult` | Allow, Deny, or Indeterminate plus optional pattern, allowlist, mode, budget and other metadata. |

The cluster is intentionally bounded:

- visible statements 256; syntax nesting 64 (`src/evaluator.rs:1423-1424`);
- visible aliases/ScriptBlock variables 64, alias-chain depth 16, decoded words
  256 (`src/evaluator.rs:1689-1691`);
- executable-text sinks and substitutions 32, static-source terms 128
  (`src/evaluator.rs:3949-3950`, `:5319-5337`);
- launcher/static aggregate payload 256 KiB (`src/evaluator.rs:2368-2370`,
  `:3986-3989`, `:5330-5337`);
- embedded evaluator recursion depth 8 (`src/evaluator.rs:6523`).

Relevant parsing uncertainty normally becomes `EvaluationResult::denied_by_legacy`
once a construct is applicable. The notable deadline distinction is that visible
alias/assigned-ScriptBlock recursive results can propagate a skipped/indeterminate
result, while Windows launcher, executable-text, and substitution adapters convert
nested deadline exhaustion to contextual legacy denial (`src/evaluator.rs:1984-1988`,
`:2316-2319`, `:3211-3216`, `:5147-5155`, `:5364-5367`).

## Tests that exercise the current operation chain

Most coverage is inline and drives the production dialect-aware evaluator with
and without the keyword index:

- `executable_text_sinks_recurse_or_fail_closed_without_treating_construction_as_execution`
  (`src/evaluator.rs:19666-19947`) covers POSIX eval/pipeline shells,
  PowerShell IEX, direct and later-variable ScriptBlock execution, consumer
  binding, dynamic fail-closed cases, and inert/data cases.
- `explicit_windows_dialects_close_windows_filesystem_escape_bypasses`
  (`src/evaluator.rs:20422-20663`) covers cmd caret syntax, PowerShell backticks,
  aliases, call operators, visible ScriptBlock variables, and safe data forms.
- `dollar_substitutions_execute_under_powershell_and_unknown_dialects`
  (`src/evaluator.rs:20820-21106`) covers PowerShell/Unknown nested, quoted,
  here-string, comment, conservative verbatim-value, and standalone-literal cases.
- `full_command_allowlists_authorize_outer_envelopes_before_nested_evaluation`
  (`src/evaluator.rs:21109-21213`) exercises outer exact/prefix/regex
  authorization before PowerShell substitution and launcher recursion.
- `obfuscated_posix_inline_launchers_are_decoded_or_fail_closed`
  (`src/evaluator.rs:21218-21343`) covers static, dynamic, safe, shell, and
  non-shell obfuscated inline launchers.
- Windows launcher token/options (`src/evaluator.rs:21346-21395`), destructive
  nested dialects/wrappers/call/`@` (`:21399-21537`), safe and nested-allowlist
  cases (`:21540-21646`), and malformed/dynamic/oversized/deep fail-closed cases
  (`:21649-21759`) are separate focused tests.

External-path coverage includes Codex hook tests for wrapped destructive/safe
PowerShell commands and explicit PowerShell/cmd dialect escapes
(`tests/codex_hook_protocol.rs:450-599`) and Windows E2E launcher forms
(`scripts/e2e_test.ps1:565-577`). No Rust fixture currently contains
`Remove-Alias`/`ral`, and no test directly calls the private statement-splitter,
alias resolver, or executable-block helpers.

## Architecture Documentation

At this commit, every parser, state machine, collector, matching-view helper, and
recursive adapter described above is private to `src/evaluator.rs`. The only
public boundary is the surrounding command evaluator, which receives Rule Pack
state and returns `EvaluationResult`. The Windows PowerShell pattern pack itself
is separate: `src/packs/windows/powershell.rs` defines pack metadata, keywords,
safe regexes, and destructive regexes, while `src/packs/windows/mod.rs` only
exports the four Windows pattern modules.

The current parser nevertheless imports Rule Pack-owned helpers directly, such
as command segmentation (`crate::packs::split_command_segments_in_dialect`), the
core.git bounded POSIX substitution view, and core.filesystem automated-stdin
classification. Conversely, later database indirect-input logic in the same
evaluator file calls the PowerShell statement/dynamic-word helpers. Those are the
current cross-cluster call edges; no separate analyzer port mediates them.

## Workflow Closure Map

Behavior: **Given a raw shell command and evaluation context, dcg statically
reconstructs applicable PowerShell/cmd/launcher executable source, recursively
evaluates it in its proven dialect, and returns the outer `EvaluationResult`.**

Production lineage:

```text
hook/batch/simulation command extraction ->
evaluate_command_with_pack_order_deadline_at_path_in_dialect ->
evaluate_command_with_pack_order_deadline_at_path_inner ->
visible state / launcher / sink / substitution recursive passes ->
nested evaluate_command_with_pack_order_deadline_at_path_inner ->
returned EvaluationResult
```

Load-bearing functions are all `production-called`:

- `evaluate_command_with_pack_order_deadline_at_path_in_dialect` is called by
  hook, batch, and simulation production adapters (`src/main.rs:760`,
  `src/cli.rs:2664`, `src/simulate.rs:881`). Depth 0; entrypoint; its internal
  analyzer call wiring is the node changed by the contemplated extraction.
- `evaluate_command_with_pack_order_deadline_at_path_inner` is called by that
  public entrypoint and by all recursive adapters (`src/evaluator.rs:5978`,
  `:3196`, `:1970`, `:2291`, `:3501`, `:5145`, `:5350`). Depth 1.
- The five recursive passes at `src/evaluator.rs:6113-6225` are
  `production-called` from the inner evaluator. Depth 2.
- Parser/collector helpers are `production-called` from those passes. Depth 3.

Runtime context passed through the chain is the shell dialect, recursion depth,
enabled packs/keywords/index, compiled overrides, layered allowlists,
heredoc/body limits, allow-once audit context, project path, optional deadline,
and inherited automated-stdin state. Error behavior is synchronous and bounded:
parsing uncertainty becomes a legacy denial once the relevant execution shape is
recognized; deadline results follow the distinctions documented above. Tests
exercise the production public evaluator and external hook boundary rather than
seeding a downstream result.

This is a pure in-process value transform with no source-of-truth store, async
edge, side-effecting consumer, or separate read model. The structured map
therefore collapses the call chain to one value-level observable node; the
individual calls above are internal depth, not a seedable production seam.

`highest_new_connector`: `powershell_cmd_launcher_evaluation` (the one
added/changed value-transform node).

### ClosureMap (structured — derive() input)

```json
{
  "behavior": "Given a raw shell command and evaluation context, dcg statically reconstructs applicable PowerShell/cmd/launcher executable source, recursively evaluates it in its proven dialect, and returns the outer EvaluationResult.",
  "git_commit": "5e6c2ebf12151501505a8c10d3885ba3d72ab724",
  "repo": "/home/maceo/ntm_Dev/architecture-consolidation",
  "nodes": [
    { "id": "powershell_cmd_launcher_evaluation", "module": "evaluator", "is_entrypoint": true, "adds_or_changes": true, "read_path": "evaluate_command_with_pack_order_deadline_at_path_in_dialect", "seedable_store": null }
  ],
  "edges": []
}
```

> No closure adapter — value-level map, no trigger→observe seam.

The deterministic `ResearchSemgrep` citation/closure scripts named by the
research workflow are not present in this checkout or the installed skill
directories. Structural verification therefore used `rg` reverse-caller searches
and numbered targeted reads; every citation above was checked against HEAD.

## Code References

- `src/evaluator.rs:1423-2350` — PowerShell statement, alias, and visible
  ScriptBlock state flows.
- `src/evaluator.rs:2368-3257` — Windows launcher envelope parsing and recursive
  evaluation.
- `src/evaluator.rs:3261-3539` — obfuscated POSIX inline launchers.
- `src/evaluator.rs:3541-4105` — PowerShell lexical scanners and static-source
  parser.
- `src/evaluator.rs:4391-5183` — PowerShell executable-text collectors,
  matching-view masking, and recursive sink evaluator.
- `src/evaluator.rs:5205-5392` — dialect-aware command-substitution recursion.
- `src/evaluator.rs:5682-5755` — early whole-envelope authorization predicate
  and matching.
- `src/evaluator.rs:5965-6225` — public/inner evaluation entry and invocation
  ordering.
- `src/evaluator.rs:6351-6380` — post-recursion sanitized matching view.
- `src/evaluator.rs:6924-7040` — database indirect-input reuse of PowerShell
  parser helpers.
- `src/packs/windows/mod.rs:1-40` / `src/packs/windows/powershell.rs:1-313` —
  current Windows pack module and PowerShell regex pack.
- `tests/codex_hook_protocol.rs:450-599` / `scripts/e2e_test.ps1:565-577` —
  external hook/E2E launcher coverage.

## Historical Context (from thoughts/)

- `thoughts/searchable/shared/research/2026-07-21-10-25-pack-check-with-allowlist-port.md`
  documents the Phase 2 pack-matching consolidation that the PRD sequences
  before this extraction. It records that the evaluator currently owns the
  pass-wide first-allowlist accumulator and `EvaluationResult` construction.
- `thoughts/searchable/shared/plans/2026-07-21-10-30-issue-2-tdd-pack-check-with-allowlist.md`
  plans the preceding `Pack::check_with_allowlist` boundary while keeping
  evaluator-owned offsets, previews, accumulator state, and result construction.
- `thoughts/searchable/shared/research/2026-07-21-10-23-hook-entrypoint-divergence-graduated-response.md`
  documents the external hook/batch/MCP callers around the shared evaluator.

`bd list --status=open` reported no tracked Beads issue for this slice. The
referenced Issue #1 is the PRD's internal issue number, not an existing Beads ID.

## Related Research

- Phase 2 pack port research:
  `thoughts/searchable/shared/research/2026-07-21-10-25-pack-check-with-allowlist-port.md`
- Phase 1 hook pipeline research:
  `thoughts/searchable/shared/research/2026-07-21-10-23-hook-entrypoint-divergence-graduated-response.md`

## Open Questions

- No shared `AnalyzeArgs` contract is implemented or documented in a landed
  Phase 3 artifact at this commit. Its exact signature is therefore not part of
  the current-state code map.
- The present PowerShell statement splitter and dynamic-word classifier have
  callers in the database indirect-input cluster. Their eventual shared Rule
  Packs location is a cross-slice planning question; the current call edges are
  documented above.


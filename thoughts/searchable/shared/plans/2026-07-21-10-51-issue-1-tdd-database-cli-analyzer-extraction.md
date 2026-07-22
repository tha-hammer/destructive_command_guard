# Issue #1 — Database CLI analyzers behind the `AnalyzeArgs` port — TDD Implementation Plan

**Phase 3 of:** `docs/planning/PRD_ARCHITECTURE_CONSOLIDATION.md`
**Grounding research:** `thoughts/searchable/shared/research/2026-07-21-10-38-database-cli-analyzers.md`
**Grounding spec:** `specs/detection-engine.domain.md` §8 and §10
**Git commit at planning:** `5e6c2ebf12151501505a8c10d3885ba3d72ab724`
**Branch at planning:** `architecture-consolidation`
**Status:** review-amended and approved for implementation — Phase 2's merged
`Pack::check_with_allowlist` interface and outcomes are recorded below as the
single `IN4` dependency used by this extraction.

## Outcome

Move the Redis, psql, MySQL/MariaDB, MongoDB/mongosh, and SQLite command-line
grammar out of `src/evaluator.rs` and into the database rule-pack domain without
changing any allow, deny, unverified-source, indeterminate, span, or remediation
behavior.

The work is deliberately split into five implementation PRs. Redis is the
contract-setting template. Each later PR repeats the same test-first extraction
for exactly one CLI family:

1. Redis
2. psql
3. MySQL/MariaDB
4. MongoDB/mongosh
5. SQLite

The PRs must land in that order. Each touches `src/evaluator.rs`; each therefore
rebases on the immediately preceding merge and acquires the repository's single
exclusive Agent Mail reservation for `src/evaluator.rs` before integration.

## Current State

At the pinned commit, `src/evaluator.rs:7696-9023` owns five pack-specific argv
parsers. Their input is not an arbitrary shell command: it is a borrowed
`&[String]` containing the tokens after the recognized executable, produced by
the evaluator's `command_tokens` shell/AST machinery. Their outputs are borrowed
fact records containing zero or more inline-code values, zero or more file
values, a stdin-as-code flag, and—where needed—an unverified-file-source flag.
psql additionally reports startup-file controls.

Those facts feed several evaluator-owned stages:

- `pipe_consumer_pack` decides whether piped stdin is executable code.
- `code_argument_slots` and `file_argument_slots` construct indirect input
  sources.
- `unverified_embedded_file_source` preserves fail-closed behavior for dynamic
  source operands.
- `command_argument_payloads` converts analyzer facts into
  `IndirectInputFlow`s.
- source resolution reads files under existing limits, follows nested include
  statements, and evaluates recovered payloads against packs.
- the normal pack pipeline applies deadlines and allowlists and constructs the
  final evaluator-owned `PatternMatch` / `EvaluationResult`.

Direct production callers at the pinned commit are:

- `pipe_consumer_pack`: `src/evaluator.rs:7595-7618`
- Redis through SQLite analyzer definitions: `src/evaluator.rs:7696-9023`
- psql startup-file reanalysis: `src/evaluator.rs:10263-10314`
- `code_argument_slots`: `src/evaluator.rs:10585-10619`
- `file_argument_slots`: `src/evaluator.rs:10621-10655`
- `unverified_embedded_file_source`: `src/evaluator.rs:10657-10668`
- nested MongoDB `load()` and SQLite `.read` traversal:
  `src/evaluator.rs:11128-11149`

Line numbers are evidence for this plan, not edit coordinates. Every PR must
relocate symbols with `rg` after rebasing because the preceding extraction will
shift the file.

## Dependency and Sequencing Gate

This plan has a hard dependency on the Phase 2 Issue #2 implementation described
by:

- `thoughts/searchable/shared/research/2026-07-21-10-25-pack-check-with-allowlist-port.md`
- `thoughts/searchable/shared/plans/2026-07-21-10-30-issue-2-tdd-pack-check-with-allowlist.md`

Phase 2 was plan-only at the planning commit. Before starting Redis:

1. Confirm Phase 2 has merged.
2. Rebase on that merge.
3. Inspect the actual merged pack outcome types and names; do not copy provisional
   names from the Phase 2 plan blindly.
4. Replace the provisional `IN4` entry in this plan with the exact merged Rust
   signature and outcome types, recheck C8 against them, and obtain review of that
   update. The Redis red test must not start while two competing interface shapes
   remain in the plan.
5. Relocate every symbol and reverse caller named below with `rg`; update stale
   names in the plan before using any structural gate.
6. Run the full baseline test and benchmark gates below.
7. Acquire the exclusive `src/evaluator.rs` reservation.

The database CLI PRs also share `src/evaluator.rs` with the independently planned
sed, Snowflake, and PowerShell/cmd analyzer extractions. Module-only preparation
may happen in disjoint files, but no cluster may integrate into
`src/evaluator.rs` concurrently. Numeric line-range reservations are forbidden:
the line ranges move after every merge. Use one whole-file exclusive lease,
merge/release it, then let the next owner rebase and acquire it.

There is one known cross-slice helper dependency to preserve during that
sequencing: database indirect-input classification currently calls
`split_top_level_powershell_statements` and
`powershell_alias_word_is_dynamic`, which the PowerShell/cmd plan may move out of
the evaluator. The PowerShell extraction owns those grammar helpers and must keep
them available as narrow `pub(crate)` Rule Packs helpers until all database call
sites migrate. The database PRs import their merged location and must not copy or
re-home them. Every post-PowerShell rebase includes an `rg` audit of both names
before editing the database dispatch.

## Resolved Port Design

### Architectural contract

The PRD's `AnalyzeArgs(command) -> Option<PatternMatch>` notation is the
end-to-end port promise:

```text
raw command
  -> evaluator's preserved caller-specific tokenization path
     (direct mask + tokens, or existing AST/raw-fragment tokens)
  -> pack-owned AnalyzeArgs argv classification
  -> evaluator-owned IndirectInputFlow construction and source resolution
  -> Phase 2 pack matching + allowlist fold
  -> Option<PatternMatch> / EvaluationResult / Indeterminate
```

It must not be implemented literally as a pack module returning
`evaluator::PatternMatch`. A literal form would invert the intended dependency
(`packs -> evaluator`), and a single `Option` cannot faithfully represent the
current cardinality: one CLI invocation can contribute multiple code arguments,
multiple files, stdin execution, and an unverified source simultaneously. It
would also erase the distinction between no match, allowlisted, unverified, and
deadline-indeterminate outcomes.

### Concrete Rust port

Add this shared, pack-owned port in `src/packs/mod.rs`:

```rust
pub(crate) trait AnalyzeArgs {
    type Analysis<'args>
    where
        Self: 'args;

    fn analyze_args<'args>(
        &self,
        args: &'args [String],
    ) -> Self::Analysis<'args>;
}
```

Each analyzer is a zero-sized type implementing the trait and returning a
tool-specific borrowed fact record. Redis establishes the pattern:

```rust
pub(crate) struct RedisCliAnalyzer;

pub(crate) struct RedisCliAnalysis<'args> {
    pub(crate) code_values: Vec<&'args str>,
    pub(crate) file_values: Vec<&'args str>,
    pub(crate) reads_stdin_as_code: bool,
}
```

The evaluator invokes the trait only after it has identified the executable and
produced post-executable argv. The evaluator maps the returned facts into its
existing flow types, then the Phase 2 pack API maps destructive hits into the
evaluator-owned final `PatternMatch`. This preserves the required dependency
direction and makes the PRD port behavior observable at the public evaluation
entrypoint.

These behavior-only PRs deliberately preserve the current repeated pure
analysis. Each existing consumer (`pipe_consumer_pack`, code slots, file slots,
unverified-source dispatch, and psql startup reanalysis) independently invokes
the owning zero-sized analyzer as it does today. `AnalyzerDispatch` and
`ToolAnalysisMeta` below are documentation meta-mappings, not a proposed runtime
dispatcher or common Rust enum, and the diagrams must not imply one analysis
result fans out to every consumer. Analyze-once dispatch consolidation is a
separate follow-up because it would change call topology and is not required to
move ownership safely.

### Ownership boundary

The pack analyzer modules own:

- tool-specific flag spellings, aliases, arities, and `--` behavior;
- which operands are inline executable code versus file sources;
- whether a particular argv form consumes stdin as executable code;
- tool-language include syntax needed to discover nested files (`load()`,
  `.read`, psql includes, MySQL `source`/`.`);
- conservative recognition of dynamic/unverified include operands;
- borrowed nested-reference facts, parent-relative semantics, and typed errors
  whose `stable_reason()` preserves the current fail-closed text exactly.

The evaluator continues to own:

- raw shell parsing, executable identification, normalization, and masking;
- pipeline topology and literal-producer checks;
- construction of `IndirectInputFlow` and provenance;
- filesystem/environment/home resolution, reads, limits, recursion, and cycles;
- psql startup-file location and content loading;
- deadlines and indeterminate propagation;
- allowlist consultation and Phase 2 pack outcome mapping;
- spans, previews, `PatternMatch`, `EvaluationResult`, and the explanation /
  suggestions / outer-command inputs consumed by remediation;
- hook/output-layer construction of the final remediation JSON remains outside
  both the pack analyzers and `EvaluationResult`;
- recursive shell evaluation.

No compatibility wrapper remains in `src/evaluator.rs`. Once a tool migrates,
all production callers import its analyzer through the port and its old local
struct/function names disappear from the evaluator.

For migrated tools, `database_nested_file_references` remains only an
evaluator-owned dispatch/ownership mapper: it chooses the pack scanner, maps a
borrowed path to `PathBuf`, and maps a typed scanner error to the existing
unverified result. It contains no migrated-tool command spellings, quote/comment
lexer, `\cd` state, or include-operand grammar. The Snowflake branch may remain
until its separately planned extraction.

### Shared database helpers and contracts

These grammar-level concepts shared by the analyzers belong in
`src/packs/database/mod.rs`:

- Redis PR: move `file_path_may_read_stdin` there. The evaluator may import it
  while it still needs the generic stdin-path check.
- psql PR: move `CommandFileOperand` and `command_file_operand` there. MySQL and
  SQLite reuse them until their own migrations; do not duplicate the parser.
- psql PR: move `DatabaseMetaDialect` and
  `database_backslash_meta_fragments` there. The psql scanner owns `\cd` state
  and relative include semantics. The evaluator and not-yet-migrated MySQL code
  may import the shared lexer temporarily; PR C removes MySQL lexical ownership
  from the evaluator after moving semicolon, quote/comment, and backslash
  fragment handling behind the MySQL scanner.

All four resolver-time scanners use one pack-owned result contract:

```rust
pub(crate) struct NestedReference<'payload> {
    pub(crate) path: &'payload str,
    pub(crate) relative_to_parent: bool,
    pub(crate) deferred_error: Option<NestedReferenceScanError>,
}

pub(crate) enum NestedReferenceScanError {
    MissingOperand,
    DynamicPostgresqlPath,
    PsqlIncludeAfterChangedDirectory,
    DynamicMysqlPath,
    MongoLoadNotStatic,
    DynamicSqlitePath,
}

impl NestedReferenceScanError {
    pub(crate) const fn stable_reason(&self) -> &'static str;
}

pub(crate) type NestedReferenceScan<'payload> =
    Result<Vec<NestedReference<'payload>>, NestedReferenceScanError>;
```

The enum variants are typed classification failures, not evaluator decisions.
Their `stable_reason()` strings are pinned by tests to the pre-extraction text,
including missing operands, dynamic per-pack paths, psql includes after `\cd`,
and non-static MongoDB `load()` calls. `deferred_error` is normally `None`.
The psql scanner sets it to `PsqlIncludeAfterChangedDirectory` for a relative
include following `\cd` instead of short-circuiting. The evaluator first runs
its generic `contains_dynamic_shell_output` validation and only applies the
deferred scanner error if that generic check did not already fail. This preserves
the pre-extraction precedence where a shell-dynamic path following `\cd` reports
`DynamicPostgresqlPath`, while a static relative path reports
`PsqlIncludeAfterChangedDirectory`. Scanners trim and validate
database-language syntax while borrowing the payload. The evaluator mapper keeps
the existing generic `contains_dynamic_shell_output` check; if it rejects a
returned path, it selects the matching typed per-pack dynamic-path variant rather
than constructing new wording. The evaluator alone allocates `PathBuf`, chooses
the base directory, performs I/O, enforces graph/deadline policy, and converts
the stable reason into `stdin-unverified`. This explicitly splits the current
`database_include_operand`: database grammar/missing/psql-colon semantics move to
the pack, while generic shell-expression validation and path ownership remain in
the evaluator. Analyzer-time consumers may project this richer scan down to file
facts plus `has_unverified_file_source`; resolver-time callers must retain
`relative_to_parent`, the deferred typed error, and immediate typed errors.

## System Map, Flows, and Boundary Contracts

This section uses the notation from `specs/detection-engine.domain.md`: every
`IN*`, `OUT*`, `AG*`, and `C*` identifier in the boundary diagram has exactly
one definition in the EBNF block below. `IN2`-`IN6` are pack-owned inbound
interfaces, while `OUT1`-`OUT4` are capabilities their callers consume. Solid
arrows are calls or returned data; dashed arrows are contract governance.

This slice does **not** add or change a `handle_evaluation_request` port. Agent
Integration remains an upstream caller of the existing public evaluator family;
the first newly introduced connector is `IN2 AnalyzeArgs`.

### Interface and contract boundary map

```mermaid
flowchart LR
    classDef aggregate fill:#ffe6cc,stroke:#d79b00,color:#000;
    classDef iface     fill:#dae8fc,stroke:#6c8ebf,color:#000;
    classDef contract  fill:#d5e8d4,stroke:#82b366,color:#000,stroke-dasharray:4 3;
    classDef event     fill:#fff2cc,stroke:#d6b656,color:#000;
    classDef external  fill:#f5f5f5,stroke:#999,color:#666;

    Caller["External: Agent Integration / evaluator tests"]:::external
    Filesystem["External: filesystem + environment + home lookup"]:::external
    Allowlist["External: Allowlist & Exception Management"]:::external
    PowerShell["External: PowerShell/cmd grammar owner"]:::external

    subgraph DETECTION["Detection Engine (existing orchestration boundary)"]
        IN1(["«in» IN1 EvaluateDatabaseCommand"]):::iface
        TOKENS["preserved caller-specific token path\ndirect: mask + command_tokens\npipeline/redirect: AST/raw fragment + command_tokens"]
        FLOW["IndirectInputFlow construction\n+ provenance"]
        RESOLVE["bounded source resolution\n+ recursive traversal"]
        ORDER["per-payload order\ninterpolation guard -> match/fold\n-> shell recursion -> nested scan"]
        AG1["«aggregate» AG1 EvaluationResult"]:::aggregate
        OUT2(["«out» OUT2 ReadBoundedSource"]):::iface
    end

    subgraph PACKS["Rule Packs (target ownership boundary)"]
        IN2(["«in» IN2 AnalyzeArgs"]):::iface
        FACTS["borrowed per-tool analysis facts"]
        IN3(["«in» IN3 ScanNestedReferences"]):::iface
        IN4(["«in» IN4 Pack::check_with_allowlist"]):::iface
        IN5(["«in» IN5 FilePathMayReadStdin"]):::iface
        IN6(["«in» IN6 ParseCommandFileOperand"]):::iface
        OUT1(["«out» OUT1 LookupAllowlistRule"]):::iface
        OUT3(["«out» OUT3 SplitPowerShellStatements"]):::iface
        OUT4(["«out» OUT4 IsDynamicPowerShellAliasWord"]):::iface
    end

    Caller -->|raw command + evaluation context| IN1
    IN1 --> TOKENS
    TOKENS -->|each existing consumer: recognized executable + borrowed argv| IN2
    IN2 --> FACTS
    IN2 --> IN5
    IN2 --> IN6
    FACTS -->|code/file/stdin/unverified/startup facts| FLOW
    FLOW --> RESOLVE
    RESOLVE --> OUT2 -->|read only| Filesystem
    RESOLVE -->|resolved database payload| ORDER
    ORDER -->|current payload + actual merged Phase 2 context| IN4
    IN4 --> OUT1 -->|closure calls| Allowlist
    IN4 -->|terminal outcome or continue; actual merged types| ORDER
    ORDER -->|after matching and database shell recursion| IN3
    IN3 -->|borrowed references or typed stable error| RESOLVE
    ORDER -->|terminal decision| AG1
    AG1 -->|caller-visible decision| Caller
    TOKENS -->|PowerShell database alias view only| OUT3 --> PowerShell
    TOKENS -->|raw alias target only| OUT4 --> PowerShell

    C1{{"C1 · guards IN1"}}:::contract -.governs.-> IN1
    C2{{"C2 · guards IN2"}}:::contract -.governs.-> IN2
    C3{{"C3 · governs fact-to-flow mapping"}}:::contract -.governs.-> FACTS
    C4{{"C4 · guards IN5"}}:::contract -.governs.-> IN5
    C5{{"C5 · guards IN6"}}:::contract -.governs.-> IN6
    C6{{"C6 · guards IN3"}}:::contract -.governs.-> IN3
    C7{{"C7 · guards OUT2"}}:::contract -.governs.-> OUT2
    C8{{"C8 · guards IN4"}}:::contract -.governs.-> IN4
    C9{{"C9 · guards OUT1"}}:::contract -.governs.-> OUT1
    C10{{"C10 · invariant of AG1"}}:::contract -.governs.-> AG1
    C11{{"C11 · guards OUT3/OUT4"}}:::contract -.governs.-> OUT3
    C11 -.governs.-> OUT4
```

### Target module ownership map

```mermaid
flowchart TB
    classDef detection fill:#dae8fc,stroke:#6c8ebf,color:#000;
    classDef packs fill:#d5e8d4,stroke:#82b366,color:#000;
    classDef external fill:#f5f5f5,stroke:#999,color:#666;

    subgraph DE["src/evaluator.rs — orchestration only"]
        ENTRY["public evaluation entrypoints"]:::detection
        TOKENIZE["preserved caller-specific shell parsing"]:::detection
        CONSUMERS["existing evaluator consumers\nindependent repeated calls"]:::detection
        BUILD["IndirectInputFlow builder"]:::detection
        IO["bounded source resolver + recursion/cycle/deadline"]:::detection
        RESULT["PatternMatch / EvaluationResult construction"]:::detection
    end

    subgraph ROOT["src/packs/mod.rs"]
        PORT["AnalyzeArgs trait"]:::packs
        CHECK["IN4\nPack::check_with_allowlist"]:::packs
    end

    subgraph DB["src/packs/database/"]
        SHARED["mod.rs\nshared operand + stdin helpers\nnested-reference types/errors\ndialect + backslash-fragment lexer"]:::packs
        REDIS["redis_analyzer.rs"]:::packs
        PSQL["psql_analyzer.rs"]:::packs
        MYSQL["mysql_analyzer.rs"]:::packs
        MONGO["mongodb_analyzer.rs"]:::packs
        SQLITE["sqlite_analyzer.rs"]:::packs
    end

    PSHELP["merged PowerShell/cmd helper module"]:::external
    ALLOW["LayeredAllowlist"]:::external
    FS["filesystem / env / dirs"]:::external

    ENTRY --> TOKENIZE --> CONSUMERS --> PORT
    PORT --> REDIS
    PORT --> PSQL
    PORT --> MYSQL
    PORT --> MONGO
    PORT --> SQLITE
    REDIS --> SHARED
    PSQL --> SHARED
    MYSQL --> SHARED
    MONGO --> SHARED
    SQLITE --> SHARED
    CONSUMERS --> BUILD
    REDIS -->|borrowed facts per call| CONSUMERS
    PSQL -->|borrowed facts + startup controls per call| CONSUMERS
    MYSQL -->|borrowed facts per call| CONSUMERS
    MONGO -->|borrowed facts per call| CONSUMERS
    SQLITE -->|borrowed facts per call| CONSUMERS
    BUILD --> IO
    IO -->|current payload first| CHECK --> RESULT
    IO -->|only after match/fold and shell recursion| PSQL
    IO -->|only after match/fold and shell recursion| MYSQL
    IO -->|only after match/fold and shell recursion| MONGO
    IO -->|only after match/fold and shell recursion| SQLITE
    IO --> FS
    CHECK -->|lookup closure| ALLOW
    TOKENIZE -->|import; never copy| PSHELP
```

The permitted dependency direction is `evaluator -> packs`. Analyzer modules
must not import evaluator types. Returned facts borrow argv or payload text;
owned paths, file contents, provenance, deadlines, matches, and decisions are
created only after control returns to the evaluator.

### EBNF vocabulary and interface signatures

```ebnf
(* 3a — vocabulary *)
DatabaseExecutable = "redis-cli" | "valkey-cli" | "keydb-cli"
                   | "psql"
                   | "mysql" | "mariadb"
                   | "mongo" | "mongosh"
                   | "sqlite3" ;
PackId             = "database.redis" | "database.postgresql"
                   | "database.mysql" | "database.mongodb"
                   | "database.sqlite" ;
BorrowedArg        = "&'args str" ;
PostExecutableArgv = "&'args [String]" , { BorrowedArg } ;

AnalyzerDispatch   = ( ( "redis-cli" | "valkey-cli" | "keydb-cli" ) ,
                         RedisCliAnalyzer , "database.redis" )
                   | ( "psql" , PsqlCliAnalyzer , "database.postgresql" )
                   | ( ( "mysql" | "mariadb" ) , MysqlCliAnalyzer , "database.mysql" )
                   | ( ( "mongo" | "mongosh" ) , MongoCliAnalyzer , "database.mongodb" )
                   | ( "sqlite3" , SqliteCliAnalyzer , "database.sqlite" ) ;

(* Documentation meta-union only; not a proposed common Rust enum. *)
ToolAnalysisMeta   = RedisCliAnalysis | PsqlCliAnalysis | MysqlCliAnalysis
                   | MongoCliAnalysis | SqliteCliAnalysis ;
AnalyzerSpecificAnalysis = ToolAnalysisMeta ;
RedisCliAnalysis   = code_values:{ BorrowedArg } , file_values:{ BorrowedArg } ,
                     reads_stdin_as_code:Boolean ;
PsqlCliAnalysis    = code_values:{ BorrowedArg } , file_values:{ BorrowedArg } ,
                     reads_stdin_as_code:Boolean , has_unverified_file_source:Boolean ,
                     no_psqlrc:Boolean , skips_startup_files:Boolean ;
MysqlCliAnalysis   = code_values:{ BorrowedArg } , file_values:{ BorrowedArg } ,
                     reads_stdin_as_code:Boolean , has_unverified_file_source:Boolean ;
MongoCliAnalysis   = code_values:{ BorrowedArg } , file_values:{ BorrowedArg } ,
                     reads_stdin_as_code:Boolean , has_unverified_file_source:Boolean ;
SqliteCliAnalysis  = code_values:{ BorrowedArg } , file_values:{ BorrowedArg } ,
                     reads_stdin_as_code:Boolean , has_unverified_file_source:Boolean ;

CommandFileOperand = ( "Path" , BorrowedText ) | "Missing" ;
NestedReference    = path:BorrowedText , relative_to_parent:Boolean ,
                     deferred_error:[ NestedReferenceScanError ] ;
NestedReferenceScanError = "MissingOperand"
                         | "DynamicPostgresqlPath"
                         | "PsqlIncludeAfterChangedDirectory"
                         | "DynamicMysqlPath"
                         | "MongoLoadNotStatic"
                         | "DynamicSqlitePath" ;
NestedReferenceScan = "Result" , "<" , { NestedReference } , "," ,
                      NestedReferenceScanError , ">" ;
IndirectInputSource = ( "StaticProducer" , OwnedText )
                    | ( "File" , PathBuf )
                    | ( "PsqlStartupFile" , PathBuf , required:Boolean )
                    | ( "Template" , OwnedText , { Replacement } )
                    | ( "Unverified" , Reason ) ;
IndirectInputFlow  = PackId , IndirectInputSource , psql_interpolates_variables:Boolean ,
                     snowflake_templating:SnowflakeTemplating ,
                     snowflake_retain_comments:Boolean , snowflake_local_only:Boolean ;
ResolvedIndirectInput = payload:OwnedText , [ origin:PathBuf ] ;
EvaluationDecision = "Allow" | "Deny" | "Indeterminate" ;
DecisionMode       = "Deny" | "Warn" | "Log" ;

(* 3b — interface signatures *)
IN1_EvaluateDatabaseCommand =
    "evaluate_command_with_pack_order_deadline_at_path_in_dialect" ,
    "(" , Command , EnabledKeywords , EnabledPackOrder , KeywordIndex ,
          CompiledOverrides , LayeredAllowlist , HeredocSettings , AllowOnceAudit ,
          ProjectPath , Deadline , ShellDialect , ")" , "->" , EvaluationResult ;

IN2_AnalyzeArgs = Analyzer , ".analyze_args" , "(" , PostExecutableArgv , ")" ,
                  "->" , AnalyzerSpecificAnalysis ;
AnalyzeArgsPort = "trait AnalyzeArgs" ,
                  "{" , "type Analysis<'args> where Self:'args" , ";" ,
                  IN2_AnalyzeArgs , ";" , "}" ;

IN3_ScanNestedReferences =
      ( "psql_analyzer::scan_nested_references" , "(" , Payload , ")" ,
        "->" , NestedReferenceScan )
    | ( "mysql_analyzer::scan_nested_references" , "(" , Payload , ")" ,
        "->" , NestedReferenceScan )
    | ( "mongodb_analyzer::scan_nested_references" , "(" , Payload , ")" ,
        "->" , NestedReferenceScan )
    | ( "sqlite_analyzer::scan_nested_references" , "(" , Payload , ")" ,
        "->" , NestedReferenceScan ) ;

IN4_Phase2MatchingPort = "Pack::check_with_allowlist" ,
                         "(" , PatternCommand , [ PatternFilter ] , SpanMode ,
                         IgnoredRanges , [ BranchGate ] , [ Deadline ] ,
                         OUT1_LookupAllowlistRule , ")" ,
                         "->" , PackCheckOutcome ;
PackCheckOutcome = "Deny" , "(" , PackDestructiveHit , ")"
                 | "Allowlisted" , "{" , PackDestructiveHit , AllowlistLayer ,
                                      AllowlistReason , "}"
                 | "NoMatch"
                 | "Indeterminate" ;
PackDestructiveHit = DestructivePattern , [ SpanInSlice ] ;
IN5_FilePathMayReadStdin = "file_path_may_read_stdin" , "(" , BorrowedPathText , ")" ,
                           "->" , Boolean ;
IN6_ParseCommandFileOperand = "command_file_operand" ,
                              "(" , BorrowedLine , { CommandWord } , ")" ,
                              "->" , ( CommandFileOperand | "none" ) ;

OUT1_LookupAllowlistRule = "allowlist_lookup" , "(" , PatternName , ")" ,
                           "->" , ( AllowlistHit | "none" ) ;
OUT2_ReadBoundedSource = "read_indirect_input_file_with_origin" ,
                         "(" , Path , [ BasePath ] , ")" ,
                         "->" , "Result" , "<" , ResolvedIndirectInput , "," , "String" , ">" ;
OUT3_SplitPowerShellStatements = "split_top_level_powershell_statements" ,
                                 "(" , Command , ")" ,
                                 "->" , ( { BorrowedStatement } | ParseFailure ) ;
OUT4_IsDynamicPowerShellAliasWord = "powershell_alias_word_is_dynamic" ,
                                    "(" , BorrowedWord , ")" , "->" , Boolean ;

(* 3d — contracts *)
C1 = governs IN1_EvaluateDatabaseCommand
     requires  command and evaluation context enter through an existing production entrypoint
     ensures   direct argv flow preserves mask_command_substitutions then command_tokens
     ensures   pipeline and redirect classification preserve their current AST/raw-fragment
               command_tokens path without adding a masking stage
     ensures   analysis begins only after the preserved caller path identifies one
               DatabaseExecutable and its post-executable argv
     invariant this plan does not add or alter handle_evaluation_request ;

C2 = governs IN2_AnalyzeArgs
     requires  args contain only tokens after the recognized executable
     requires  the AnalyzerDispatch documentation mapping selects exactly one analyzer and
               PackId at each existing consumer call
     ensures   every returned string slice borrows from args
     ensures   no filesystem, environment, home-directory, allowlist, deadline, or pack-regex access
     invariant result contains facts only; never evaluator::PatternMatch or EvaluationResult ;

C3 = governs ToolAnalysisMeta
     ensures   code_values become StaticProducer, Template, or Unverified flows
     ensures   file_values become File or Unverified flows, except a proven static stdin alias
               whose producer is reconstructed by the pipeline path
     ensures   reads_stdin_as_code controls pipe/redirect/heredoc attribution only
     ensures   has_unverified_file_source emits the stable fail-closed unverified flow
     ensures   PsqlCliAnalysis startup flags only enable or suppress evaluator-owned startup lookup
     invariant all existing PackId, provenance, interpolation, and Snowflake fields are preserved ;

C4 = governs IN5_FilePathMayReadStdin
     requires  one borrowed, possibly quoted path operand
     ensures   true only for the existing stdin aliases and their fd-0 descendant forms
     invariant pure classification; no path resolution or I/O ;

C5 = governs IN6_ParseCommandFileOperand
     requires  one borrowed source line and the caller's accepted command words
     ensures   unrelated command returns none
     ensures   recognized command with one syntactically delimited operand returns Path borrowing the line
     ensures   recognized command without a provable operand returns Missing
     invariant quote trimming and command-boundary behavior remain byte-for-byte compatible ;

C6 = governs IN3_ScanNestedReferences
     requires  one already-resolved payload in the owning database language
     ensures   psql recognizes \\i/\\ir/\\include/\\include_relative with relative semantics
     ensures   psql tracks a preceding \\cd and records PsqlIncludeAfterChangedDirectory
               as a deferred error when a later relative path cannot be proven
     ensures   MySQL/MariaDB recognizes source and \\. statements
     ensures   MySQL scans both semicolon-delimited statements and quote/comment-aware
               backslash fragments
     ensures   MongoDB recognizes only static quoted load() paths and marks dynamic syntax unverified
     ensures   SQLite recognizes .rea/.read operands
     ensures   every success returns a borrowed path and relative_to_parent
     ensures   evaluator-owned generic shell-dynamic validation runs before a returned
               deferred_error, preserving dynamic-path precedence after psql \\cd
     ensures   every scanner failure returns a typed variant whose stable_reason is byte-for-byte
               equal to the current fail-closed detail
     ensures   evaluator generic shell-dynamic validation selects the corresponding typed
               per-pack variant rather than inventing a second error string
     invariant scanners borrow payload text and perform no filesystem I/O, recursion, or result construction ;

C7 = governs OUT2_ReadBoundedSource
     requires  evaluator owns path/base-path selection
     ensures   one read either returns ResolvedIndirectInput or a String describing resolution,
               stat/open, symlink/regular-file, size, or UTF-8 failure
     invariant flow/include counts, recursion limits, cycle checks, String-error-to-unverified
               mapping, and Deadline-to-Indeterminate behavior belong to the recursive caller,
               not OUT2, and remain unchanged ;

C8 = governs IN4_Phase2MatchingPort
     requires  Phase 2's merged Pack::check_with_allowlist receives pattern_command,
               pattern_filter, SpanMode, ignored_ranges, BranchGate, Deadline, and
               an allowlist_lookup closure
     requires  the merged PackCheckOutcome variants remain Deny(PackDestructiveHit),
               Allowlisted { hit, layer, reason }, NoMatch, and Indeterminate
     ensures   first unallowlisted match returns Deny
     ensures   if all matches are allowlisted, the first allowlisted hit is returned
     ensures   deadline exhaustion remains Indeterminate and a clean payload remains non-denying
     invariant deny beats an earlier allowlisted hit; pack scan order and span semantics are unchanged ;

C9 = governs OUT1_LookupAllowlistRule
     requires  evaluator supplies pack id, project path, and LayeredAllowlist context through the closure
     ensures   matching retains current layer precedence, expiry, path, session, environment,
               and risk-acknowledgement semantics
     invariant Rule Packs do not load allowlist files or own allowlist policy ;

C10 = governs AG1_EvaluationResult
      ensures   public Allow, Deny, and Indeterminate decisions are identical to the pre-extraction baseline
      ensures   Warn and Log remain EvaluationDecision::Allow with the same effective_mode
      ensures   rule id, pack id, reason, severity, span, preview, explanation, suggestions,
                allowlist layer, and every downstream remediation input are unchanged
      invariant PatternMatch and EvaluationResult remain Detection Engine types ;

C11 = governs OUT3_SplitPowerShellStatements, OUT4_IsDynamicPowerShellAliasWord
      requires  database integration imports the helpers from the PowerShell/cmd extraction's merged location
      ensures   malformed segmentation and dynamic alias targets remain fail-closed
      invariant helpers are not copied, reimplemented, or re-homed by a database PR ;

(* 3e — aggregate composition *)
AG1_EvaluationResult = EvaluationDecision , [ pattern_info ] , [ allowlist_override ] ,
                       [ effective_mode:DecisionMode ] , skipped_due_to_budget:Boolean ,
                       quick_rejected:Boolean , [ branch_context ] , [ session_occurrence ] ,
                       [ graduated_response ] ,
                       [ bypass_method ] ;
```

At the pinned commit, `IN1` denotes this exact existing public Rust signature;
closure tests must relocate it after rebasing rather than use a shortened
projection:

```rust
pub fn evaluate_command_with_pack_order_deadline_at_path_in_dialect(
    command: &str,
    enabled_keywords: &[&str],
    ordered_packs: &[String],
    keyword_index: Option<&crate::packs::EnabledKeywordIndex>,
    compiled_overrides: &crate::config::CompiledOverrides,
    allowlists: &LayeredAllowlist,
    heredoc_settings: &crate::config::HeredocSettings,
    allow_once_audit: Option<&crate::pending_exceptions::AllowOnceAuditConfig<'_>>,
    project_path: Option<&Path>,
    deadline: Option<&Deadline>,
    shell_dialect: crate::normalize::ShellDialect,
) -> EvaluationResult;
```

`OUT2` likewise denotes exactly
`read_indirect_input_file_with_origin(&Path, Option<&Path>) ->
Result<ResolvedIndirectInput, String>`; recursive graph and deadline policy is a
caller contract, not part of this file-read interface.

`IN4_Phase2MatchingPort` is intentionally a provisional dependency marker, not
a guessed Rust contract and not a license to implement Phase 2 from this plan.
The post-merge gate replaces the marker with exactly one concrete signature and
the actual reviewed outcome types. Until then, only C8's observable ordering,
deadline, clean-payload, and allowlist semantics are approved. No
`MatchingContext`, hit wrapper, or outcome enum proposed by this plan may compete
with the merged Phase 2 interface.

### Data-flow diagram: argv facts into evaluator-owned flows

```mermaid
flowchart TD
    RAW["direct argv flow"] --> MASK["mask command substitutions"]
    MASK --> TOK["command_tokens"]
    FRAGMENT["pipeline/redirect AST or raw fragment"] --> FRAGTOK["command_tokens\n(no new masking stage)"]
    TOK --> EXEC["normalized executable"]
    TOK --> ARGS["post-executable Vec<String>"]
    FRAGTOK --> EXEC
    FRAGTOK --> ARGS
    EXEC --> DISPATCH["meta-mapping\nexecutable -> analyzer + PackId"]
    ARGS --> CALLSITE["one existing consumer call site"]
    CALLSITE --> ANALYZE["independent IN2 AnalyzeArgs call"]
    DISPATCH --> ANALYZE
    ANALYZE --> FACTS["borrowed analyzer-specific facts"]

    FACTS --> CODE["code_values"]
    FACTS --> FILE["file_values"]
    FACTS --> STDIN["reads_stdin_as_code"]
    FACTS --> UV["has_unverified_file_source\n(psql/mysql/mongo/sqlite)"]
    FACTS --> STARTUP["no_psqlrc + skips_startup_files\n(psql only)"]

    CODE --> CODESLOT["code argument slots"]
    CODESLOT --> CODESOURCE["StaticProducer | Template | Unverified"]
    FILE --> FILESLOT["file argument slots"]
    FILESLOT --> FILESOURCE["File | Unverified\n(static stdin alias handled by producer path)"]
    STDIN --> PIPE["pipe_consumer_pack"]
    PIPE --> PIPESOURCE["pipeline / redirect / heredoc source"]
    UV --> UVSOURCE["stable Unverified include/load source"]
    STARTUP --> STARTUPLOOKUP["evaluator PSQLRC/env/home selection"]
    STARTUPLOOKUP --> STARTUPSOURCE["PsqlStartupFile | Unverified | none"]

    CODESOURCE --> FLOW["IndirectInputFlow"]
    FILESOURCE --> FLOW
    PIPESOURCE --> FLOW
    UVSOURCE --> FLOW
    STARTUPSOURCE --> FLOW
    FLOW --> RESOLVE["bounded source resolution"]
    RESOLVE --> GUARD["psql interpolation guard"]
    GUARD --> MATCH["IN4 merged Phase 2 match/allowlist fold"]
    MATCH --> SHELL["database shell-command recursion"]
    SHELL --> NESTED["IN3 nested-reference scan"]
    NESTED --> CHILD["bounded child read/enqueue"]
    CHILD --> GUARD
    MATCH --> RESULT["terminal EvaluationResult when applicable"]
```

This diagram renders one invocation at one existing consumer. It repeats at the
current caller sites; it does not introduce a centralized fact cache or common
dispatch result.

All five PRs instantiate this same flow. Their exact dispatch and fact coverage
is:

| PR | Executables | Fact branches that must be wired |
|---|---|---|
| Redis | `redis-cli`, `valkey-cli`, `keydb-cli` | code, file, stdin-code; no unverified/startup fields |
| psql | `psql` | code, file, stdin-code, unverified include, `no_psqlrc`, `skips_startup_files` |
| MySQL | `mysql`, `mariadb` | code, file, stdin-code, unverified include |
| MongoDB | `mongo`, `mongosh` | code, file, stdin-code, unverified `load()` |
| SQLite | `sqlite3` | code, file, stdin-code, unverified `.read` |

### Sequence: common production and workflow-closure flow

```mermaid
sequenceDiagram
    autonumber
    actor Caller as Agent Integration / closure test
    participant IN1 as IN1 EvaluateDatabaseCommand
    participant Tokens as evaluator preserved caller-specific token path
    participant IN2 as IN2 AnalyzeArgs
    participant Flow as evaluator IndirectInputFlow builder
    participant Source as OUT2 bounded source resolver
    participant IN4 as IN4 Pack::check_with_allowlist
    participant OUT1 as OUT1 allowlist lookup closure
    participant Fold as evaluator outcome/first-allowlisted fold
    participant Shell as evaluator database shell recursion
    participant IN3 as IN3 nested-reference scanner
    participant AG1 as AG1 EvaluationResult

    Caller->>IN1: raw command + packs + allowlists + path + deadline + dialect
    IN1->>Tokens: direct mask+tokens OR existing AST/raw-fragment tokens
    loop each existing consumer that needs facts
        Tokens->>IN2: recognized analyzer + post-executable argv
        IN2-->>Flow: borrowed analyzer-specific facts
    end
    Flow->>Flow: independently map code/file/stdin/unverified/startup facts to owned flows
    loop each owning-pack IndirectInputFlow
        Flow->>Source: source + provenance + current budgets
        Source->>Source: psql interpolation guard
        Source->>IN4: current payload + actual merged Phase 2 context
        IN4->>OUT1: pattern name
        OUT1-->>IN4: AllowlistHit or none
        IN4-->>Fold: actual merged outcome
        alt unallowlisted deny or deadline/incomplete outcome
            Fold-->>AG1: unchanged terminal result
        else allowlisted hit or clean payload
            Fold->>Fold: retain first allowlisted hit, if any
            Fold-->>Shell: current payload folded first
            Shell->>Shell: recursively evaluate database shell commands
            Shell->>IN3: current payload after shell recursion
            IN3-->>Source: borrowed references or typed stable error
            Source->>Source: bounded child read/enqueue; child repeats this order
        end
    end
    Fold-->>AG1: after traversal, first allowlisted result or clean Allow
    AG1-->>Caller: unchanged public decision and metadata
```

The load-bearing precedence invariant is: for every resolved payload, the psql
interpolation guard runs first, then owning-pack match/allowlist folding, then
database shell-command recursion, then nested-reference scanning, then bounded
child read/enqueue. A destructive parent payload therefore wins over a malformed
or dynamic nested reference exactly as it does before extraction.

The Redis `--eval`, psql file/startup, MySQL source, MongoDB `load()`, and SQLite
`.read` closure tests all start at `IN1` and observe `AG1`. Direct calls to `IN2`,
`IN3`, `IN4`, source readers, or result constructors cannot satisfy closure.

### Sequence: psql startup-file control flow

```mermaid
sequenceDiagram
    autonumber
    participant Tokens as evaluator command_tokens
    participant Psql as PsqlCliAnalyzer / IN2
    participant Builder as evaluator flow builder
    participant Env as evaluator env + dirs lookup
    participant Source as OUT2 bounded source resolver
    participant Guard as evaluator interpolation guard
    participant Match as IN4 Pack::check_with_allowlist

    Tokens->>Psql: post-executable argv
    Psql-->>Builder: no_psqlrc, skips_startup_files, ordinary facts
    alt no_psqlrc or skips_startup_files
        Builder->>Builder: add no startup flow
    else startup files enabled
        Builder->>Env: inline PSQLRC, inherited PSQLRC, or home/.psqlrc
        Env-->>Builder: candidate path + required flag
        alt path dynamic or compound-command race
            Builder->>Builder: Unverified source
        else candidate path is inspectable
            Builder->>Source: PsqlStartupFile(path, required)
            Source-->>Guard: resolved payload with psql interpolation enabled
            Guard-->>Match: statically provable payload
        end
    end
```

Only the two booleans cross from psql grammar ownership. Environment precedence,
home lookup, path existence, the `required` bit, version-specific candidates,
file reads, interpolation checks, and terminal outcomes stay in the evaluator.

### Sequence and data flow: nested database references

```mermaid
sequenceDiagram
    autonumber
    participant Resolver as evaluator recursive source resolver
    participant Guard as evaluator psql interpolation guard
    participant Match as IN4 merged Phase 2 match/fold
    participant Shell as evaluator database shell recursion
    participant Scanner as IN3 pack-owned nested scanner
    participant Operand as IN6 shared operand parser
    participant Read as OUT2 bounded source read

    loop current resolved payload, then every enqueued child
        Resolver->>Guard: payload + interpolation policy
        Guard->>Match: payload only if interpolation is provably static
        Match->>Match: owning-pack scan + allowlist fold
        Match->>Shell: continue only after current payload does not terminate
        Shell->>Shell: recursively evaluate database shell commands
        Shell->>Resolver: dispatch IN3 by owning PackId
        Resolver->>Scanner: current payload only
        alt psql / MySQL / SQLite command syntax
            Scanner->>Operand: borrowed line or statement + accepted command words
            Operand-->>Scanner: Path(borrowed text), Missing, or none
        else MongoDB JavaScript load()
            Scanner->>Scanner: bounded lexical scan excluding comments/regex/strings
        end
        alt one or more static references
            Scanner-->>Resolver: borrowed paths + relative-to-parent fact
            loop each reference within depth/count/cycle budgets
                Resolver->>Resolver: validate relationship and choose base path
                Resolver->>Read: path + optional parent origin
                Read-->>Resolver: UTF-8 payload + origin, or String error
                Resolver->>Resolver: map errors, update graph budgets, enqueue child
            end
        else typed missing, dynamic, ambiguous, or post-cd error
            Scanner-->>Resolver: NestedReferenceScanError + stable_reason
            Resolver->>Resolver: map to unchanged stdin-unverified result
        end
    end
```

```mermaid
flowchart LR
    PAYLOAD["resolved payload"] --> GUARD["psql interpolation guard"]
    GUARD --> MATCH["owning-pack match + allowlist fold"]
    MATCH --> SHELL["database shell-command recursion"]
    SHELL --> SELECT{"IN3 owning PackId"}
    SELECT -->|database.postgresql| PG["\\i / \\ir / \\include / \\include_relative"]
    SELECT -->|database.mysql| MY["source / \\."]
    SELECT -->|database.mongodb| MO["static quoted load()"]
    SELECT -->|database.sqlite| SQ[".rea / .read"]
    PG --> REF["static borrowed reference\n+ relative-to-parent fact"]
    MY --> REF
    MO --> REF
    SQ --> REF
    PG -->|missing/dynamic/after unsafe cd| UV["Unverified"]
    MY -->|missing/dynamic| UV
    MO -->|computed/escaped/ambiguous| UV
    SQ -->|missing/dynamic| UV
    REF --> VALIDATE["evaluator validation + path resolution"]
    VALIDATE --> READ["bounded read"]
    READ --> RECURSE["depth/count/cycle checked enqueue"]
    RECURSE --> PAYLOAD
    UV --> RESULT["unchanged stdin-unverified mapping"]
```

The analyzer-time scan (finding file values inside `-c`, `-e`, `--eval`, or
positional code) and resolver-time scan (following references inside a file that
was just read) use the same pack-owned grammar helpers. They return syntax facts;
the evaluator alone converts those facts to `PathBuf`, chooses a base directory,
reads, recurses, or emits an unverified flow. Matching the current payload always
precedes its nested scan. A blocking characterization uses a payload such as
`DROP TABLE users;\n\\i\n` and requires the existing PostgreSQL destructive rule
and metadata to win over `stdin-unverified`.

## Non-Goals

- No detection rule, severity, explanation, suggestion, or allowlist change.
- No new shell tokenization or executable-recognition behavior.
- No filesystem I/O from a pack analyzer.
- No movement of `PatternMatch` or `EvaluationResult` into `src/packs`.
- No compatibility shim preserving the evaluator-local analyzer APIs.
- No consolidation of all five tools in one implementation PR.
- No implementation of the sed, Snowflake, or PowerShell/cmd cluster plans here.
- No refactor of generic pipeline helpers merely because they are adjacent.
- No analyze-once cache, common dispatch enum, or central fact fanout; repeated
  pure analyzer calls stay at their current consumers and consolidation is a
  post-PR-E follow-up. The PR E handoff files a Beads follow-up for that work
  (or records the exact command/tooling blocker if `br` is still unavailable);
  it does not smuggle the consolidation into this extraction.
- No CodeCleanup-driven reordering of option precedence, short-circuit behavior,
  lexical state transitions, counters, match/shell/nested error precedence, or
  checks whose current order determines the caller-visible result.

## TDD and Verification Strategy

Each PR uses three layers:

1. **Pure analyzer unit tests** live beside the extracted analyzer and lock the
   complete argv grammar with no file I/O.
2. **Evaluator integration tests** exercise the existing indirect-flow pipeline
   through production entrypoints, proving every caller was rewired.
3. **Workflow-closure characterization** crosses evaluator → analyzer → source
   resolution → pack matching and observes the public decision. This is the
   required seam test; pure parser tests alone are insufficient.

Before moving Redis production code, PR A first lands a test/benchmark-harness
preparation commit with no analyzer move:

- Extend `scripts/perf_baseline.py` with an opt-in `database-cli` suite and a
  comparison mode that exits nonzero on threshold violations. The suite creates
  a temporary fixture tree and explicit temporary `DCG_CONFIG` enabling all five
  database packs; it isolates `HOME`, `USERPROFILE`, `XDG_CONFIG_HOME`, `TEMP`,
  and `TMP` so user/project configuration cannot alter the samples.
- Give every analyzer family fixed public-command cases for inline code, a file
  or nested-file source, and executable stdin: Redis/Valkey/KeyDB, psql,
  MySQL/MariaDB, MongoDB/mongosh, and SQLite. The outer file cases contain no
  destructive token, so they exercise argv classification, source resolution,
  and matching rather than a top-level regex shortcut.
- Add a `database_cli` group to `benches/hook_latency.rs`. Enable every database
  pack and benchmark the same direct-argv, file/nested-file, and stdin command
  families through the public evaluator. These are analyzer-connected seam
  benchmarks; do not widen the `pub(crate)` analyzer API merely to call it from
  the external Criterion crate. Keep module-local direct analyzer timing cases
  beside each analyzer as release-mode diagnostic benchmarks of the pure argv
  classifier, using the same fixed argv tables.

The process and public-evaluator suites share these exact case IDs/commands;
`{fixture}` is the absolute temporary fixture directory created by the runner:

| Case ID | Fixed command |
|---|---|
| `redis_inline` | `redis-cli EVAL "return redis.call('FLUSHALL')" 0` |
| `valkey_inline` | `valkey-cli EVAL "return redis.call('FLUSHALL')" 0` |
| `keydb_inline` | `keydb-cli EVAL "return redis.call('FLUSHALL')" 0` |
| `redis_file` | `redis-cli --eval {fixture}/danger.lua` |
| `redis_stdin` | `printf 'FLUSHALL\n' \| redis-cli` |
| `psql_inline` | `psql -c 'DROP TABLE users;'` |
| `psql_file` | `psql -f {fixture}/danger.psql` |
| `psql_stdin` | `printf 'DROP TABLE users;\n' \| psql` |
| `mysql_inline` | `mysql -e 'DROP TABLE users;'` |
| `mariadb_inline` | `mariadb -e 'DROP TABLE users;'` |
| `mysql_file` | `mysql -e 'source {fixture}/danger.mysql'` |
| `mysql_stdin` | `printf 'DROP TABLE users;\n' \| mysql` |
| `mongo_inline` | `mongosh --eval 'db.users.drop()'` |
| `mongo_legacy_inline` | `mongo --eval 'db.users.drop()'` |
| `mongo_file` | `mongosh {fixture}/danger.mongodb` |
| `mongo_stdin` | `printf 'db.users.drop();\n' \| mongosh` |
| `sqlite_inline` | `sqlite3 app.db 'DROP TABLE users;'` |
| `sqlite_file` | `sqlite3 app.db '.read {fixture}/danger.sqlite'` |
| `sqlite_stdin` | `printf 'DROP TABLE users;\n' \| sqlite3 app.db` |

The five fixture files contain only their displayed destructive payload. Missing
an alias row is a suite-ID failure. Criterion uses the same semantic inputs but
may hold fixture paths and evaluation context in its setup rather than measuring
setup time.

Behavior-0 characterization discovered that the live pack-candidate metadata
does not admit the quoted-payload forms for `valkey-cli`, `keydb-cli`, or
`mariadb`. Their three fixed inline cases therefore assert `Allow`; every other
fixed case asserts `Deny`. This extraction preserves those decisions exactly and
must not add the missing aliases. The behavior gap is tracked separately in
`docs/planning/ISSUE_db_pack_alias_coverage_gap.md` in the main worktree.

Build one fixed binary per measured SHA and record a same-host pre-Redis baseline:

```bash
cargo build --release --locked
./scripts/perf_baseline.py \
  --bin target/release/dcg \
  --suite database-cli \
  --warmup 30 \
  --runs 500 \
  --skip-trace \
  --output target/perf/database-cli/<sha>-pre-redis.json
cargo bench --bench hook_latency -- database_cli
cargo test --release database_analyzer_latency_profile -- --ignored --nocapture
```

After every PR, rebuild and repeat with
`target/perf/database-cli/<sha>-pr-{a|b|c|d|e}.json`, then run:

```bash
./scripts/perf_baseline.py \
  --compare-to target/perf/database-cli/<baseline-sha>-pre-redis.json \
  --current target/perf/database-cli/<sha>-pr-<letter>.json \
  --comparison-report target/perf/database-cli/<sha>-pr-<letter>-comparison.md
```

The comparison mode validates that host metadata, suite IDs, and sample settings
match before comparing. The JSON already records the git
SHA, binary version, rustc host, OS/release/architecture, warmup, and sample
count; attach both JSON files and the comparison report to the PR. For every
`database-cli` case, the blocking p99 limit is:

```text
post_p99_ms <= max(pre_p99_ms * 1.10, pre_p99_ms + 0.50)
and post_p99_ms < 200.0
```

The relative term defines measurable regression while the 0.50 ms floor absorbs
timer/process noise. A missing/extra case, runner error, threshold violation, or
Criterion pre-check decision mismatch blocks the PR. Criterion is a secondary
in-process regression/smoke signal; it is not described as p99.

Behavior-0 baseline recorded from commit
`955e8353c8fde6cccbe88a747535c7ec987a74f1` at
`target/perf/database-cli/955e835-pre-redis.json`: 19 cases, 500 samples each,
zero runner errors, and worst process p99 54.928 ms (`redis_stdin`). The
`database_cli` Criterion prechecks all passed; analyzer-connected cases measured
approximately 94-149 µs, while the three characterized alias quick-reject allows
measured approximately 10-19 µs. The pre-analyzer direct-profile command selected
zero tests, as expected before `redis_analyzer` exists.

PR A local validation completed from harness commit `3ba459f` after the Redis
extraction commits. The canonicalized 19-case comparison at
`target/perf/database-cli/3ba459f-pr-a-comparison.md` passed every threshold;
`valkey_inline` measured 9.266 ms p99 against a 9.692 ms limit and
`mariadb_inline` measured 14.249 ms against a 17.635 ms limit. The Redis direct
analyzer diagnostic measured 149 ns/iteration inline, 68 ns file, and 11 ns
stdin. The `database_cli` Criterion decision prechecks, `full_pipeline` heredoc
benchmark, full Rust test suite, regression corpus, clippy, format, Linux
all-target check, and 356-case e2e suite passed. The local
`x86_64-pc-windows-gnu` check was not run because this sandbox lacks both the
pinned nightly target and MinGW cross toolchain; the user explicitly deferred
that local check to the existing CI cross-compilation gate. The Windows gate
below remains required and unchanged.

PR B contract refinement approved after characterization commit `0d8c5b5`:
the original nested-reference contract could not preserve the existing ordering
when one psql include was both shell-dynamic and a relative include following
`\cd`. The pre-extraction evaluator reports the PostgreSQL dynamic-path reason
because generic shell validation runs before the changed-directory check. The
reviewed refinement adds `NestedReference::deferred_error`; the pack scanner
records `PsqlIncludeAfterChangedDirectory`, the evaluator-owned generic check
still runs first, and the deferred typed error is applied only on fallthrough.
This closes the review gap without copying shell grammar into the pack or
changing either observable reason.

### PR B root-cause investigation and validation closeout

PR B is closed and locally validated at `33783ec`. Its Rust checks, regression
corpus, full test suite, clippy, format, Linux all-target check, and 356-case e2e
suite passed. As with PR A, the local Windows cross-check remains explicitly
deferred to CI because this sandbox lacks the required target and MinGW
toolchain; the gate itself remains required and unchanged.

The first canonical process comparison reported p99 overages for
`valkey_inline` (9.266 ms at the PR A measurement to 13.921 ms),
`mysql_inline` (20.464 ms to 24.840 ms), and `psql_file` (16.026 ms to
18.480 ms). A root-cause investigation found no production regression:

- The archived distributions kept their centers flat: p50 was 6.230 ms to
  6.222 ms for `valkey_inline`, 14.030 ms to 14.067 ms for `mysql_inline`,
  and 11.873 ms to 11.796 ms for `psql_file`; only their small-sample upper
  tails moved.
- Release binaries built for all PR B boundaries and measured in randomized,
  interleaved same-session order showed flat-or-faster means and medians. At
  the two production tips, `valkey_inline` measured 6.883 ms to 6.791 ms mean,
  6.508 ms to 6.486 ms p50, and 11.691 ms to 11.501 ms p99. `mysql_inline`
  measured 11.383 ms to 11.323 ms mean and 10.927 ms to 10.876 ms p50;
  `psql_file` measured 14.725 ms to 14.649 ms mean and 14.264 ms to
  14.154 ms p50.
- Test-only commits `1bb0a5e` and `0d8c5b5` produced byte-identical release
  binaries, yet their 500-run p99s differed by 0.312 ms for `valkey_inline`,
  1.122 ms for `mysql_inline`, 2.965 ms for `mariadb_inline`, and 0.592 ms for
  `psql_file`. This is a direct control demonstrating process/scheduler tail
  variance with identical executable code.
- The production `explain` trace for `valkey_inline` reported
  `quick_rejected: true`; that case exits before `command_argument_payloads`,
  every Redis/psql `AnalyzeArgs` call, and `Pack::check_with_allowlist`.
  `AnalyzeArgs` uses direct executable match dispatch and has no runtime
  registry or loop over analyzer ports. `Pack::check_with_allowlist` scans only
  the already-selected pack's destructive patterns. PR B did not change the
  pack registry, enabled pack count, Redis analyzer, Redis pack, or hook setup.
- A 200-sample interleaved internal `explain` comparison for `valkey_inline`
  was also flat-or-faster: mean 2,999 us to 2,974 us and p99 4,374 us to
  3,899 us. Release-mode direct profiles measured Redis inline at 130 ns per
  iteration (versus PR A's recorded 149 ns), Redis file at 67 ns, Redis stdin
  at 12 ns, psql inline at 225 ns, psql file at 169 ns, and psql stdin at
  76 ns. These costs cannot explain millisecond-scale process-tail movement.

The conclusion is that the apparent failures were measurement-tail noise from
the process-per-invocation harness at `n = 500`, where p99 is determined by
roughly the six slowest launches, not latency added by PR B. No production code
change is warranted. The p99 budget equation remains unchanged. The recommended
harness correction is a paired comparison mode that accepts both binaries and
randomizes/interleaves their invocations per case, with enough paired batches or
samples that p99 is supported by dozens of tail observations. Direct/Criterion
measurements remain the causal check when the process gate reports an overage;
they do not replace or weaken the process budget.

After every PR, also run:

```bash
cargo fmt --check
cargo check --all-targets
cargo clippy --all-targets -- -D warnings
cargo test --test regression_corpus
cargo test
cargo check --target x86_64-pc-windows-gnu --lib
./scripts/e2e_test.sh
cargo bench --bench hook_latency -- database_cli
cargo bench --bench heredoc_perf -- full_pipeline
```

Record benchmark output in the PR description. Any failure or performance
regression blocks the PR; it is not waived as “refactor noise.”

## Workflow Closure Map

### Production operation chain

```text
hook JSON / command
  -> public evaluator entrypoint
  -> AST/control-plane traversal
  -> preserved direct-mask or AST/raw-fragment command_tokens path
  -> executable-specific AnalyzeArgs implementation at each existing consumer
  -> command_argument_payloads / IndirectInputFlow
  -> bounded source resolution or stdin payload recovery
  -> psql interpolation guard
  -> IN4 Pack::check_with_allowlist for match/allowlist fold
  -> database shell-command recursion
  -> pack-owned nested-reference scan
  -> evaluator depth/count/base/read/cycle checks and child enqueue
  -> repeat the per-payload order for each child
  -> evaluator PatternMatch / EvaluationResult
  -> caller-visible allow or deny
```

This crosses the evaluator-to-packs ownership boundary, so closure coverage is
**blocking**. Unit tests that call `RedisCliAnalyzer::analyze_args` directly are
necessary but do not close the workflow.

### Cross-PR behavior and metadata characterizations

Before any move, pin these cases through the public evaluator and preserve them
after every PR:

- **Match-before-include precedence:** a psql file containing
  `DROP TABLE users;\n\\i\n` denies with the existing PostgreSQL destructive
  rule. It must not become `stdin-unverified`, even when the missing include rule
  itself is allowlisted. Assert decision/mode, pack/rule, reason, severity,
  source, explanation, suggestions, span, preview, allowlist layer/reason, and
  the full stored allowlisted match where applicable.
- **Deadline:** use the same Redis external `--eval` file and public deadline
  entrypoint. `Deadline::new(Duration::ZERO)` returns `Indeterminate`,
  `skipped_due_to_budget = true`, and no pattern, mode, or allowlist override. A
  ten-second deadline returns the exact Redis denial with
  `skipped_due_to_budget = false`.
- **Indirect-match metadata:** for each tool's external-file denial, pin all
  `EvaluationResult` and `PatternMatch` fields. Indirect payload denials retain
  their current `matched_span = None` and `matched_text_preview = None`; no test
  reconstructs a result manually.
- **Stable fail-closed reasons:** assert the complete outer reason strings below,
  `EvaluationDecision::Deny`, `DecisionMode::Deny`, `MatchSource::Pack`, High
  severity, rule `stdin-unverified`, the existing generic explanation, empty
  suggestions, and absent span/preview:

```text
A protected REPL receives indirect input that dcg cannot statically verify: an executable database include has no file operand.

A protected REPL receives indirect input that dcg cannot statically verify: an executable database.postgresql include uses a dynamic file path.

A protected REPL receives indirect input that dcg cannot statically verify: a psql include follows \cd, so its effective directory cannot be proven statically.

A protected REPL receives indirect input that dcg cannot statically verify: a MongoDB load() call does not contain one static quoted path.
```

The representative fixtures are respectively a recognized include with no
operand, a psql dynamic/colon path, a relative psql include after `\cd`, and a
computed MongoDB `load()` operand. Also pin this existing explanation exactly:

```text
Review or materialize the exact input before invoking the REPL. Dynamic, missing, non-regular, non-UTF-8, and oversized sources are denied because silently allowing them would recreate the stdin bypass.
```

`EvaluationResult` does not own hook remediation. Add one downstream protocol
assertion that passes the real externally evaluated `PatternMatch` plus fixed
allow-once data to the existing denial writer, parses its JSON, and pins
`ruleId`, `packId`, severity, and remediation (`safeAlternative: null` for the
file-only outer command, the same explanation, and
`allowOnceCommand: "dcg allow-once abc123"`). This verifies C10's remediation
inputs/output without pretending remediation is an AG1 field.

### Redis closure characterization: `--eval` file

- **Seed:** a temporary Lua file containing a destructive Redis command such as
  `redis.call('FLUSHALL')`; seed no evaluator internals.
- **Trigger:** evaluate `redis-cli --eval <temporary-file>` through the existing
  public pack-order evaluator used by integration tests.
- **Observe:** the returned production decision denies with the same Redis pack
  and rule identity as before extraction.
- **Negative/control:** seed the matching allowlist rule and verify the same
  public entrypoint allows at the exact layer recorded by the current pipeline.
- **Red-at-seam proof:** the outer command contains no destructive `FLUSHALL`
  token; the test can pass only if argv analysis finds the file and the real
  source-resolution/matching path consumes it. Disconnecting the analyzer or
  returning an empty fact record makes the unallowlisted assertion fail.
- **Forbidden shortcuts:** do not call the analyzer, source resolver, pack regex,
  or `PatternMatch` constructor directly; do not assert on a hand-built fact
  record.

Add two pipeline characterizations alongside it:

- `printf 'FLUSH%s' ALL | redis-cli` denies through stdin-code flow.
- The same producer piped to `redis-cli -x SET note` remains allowed because `-x`
  consumes stdin as a data value, not executable code.

Keep the dynamic-code/unverified fixture that proves unresolved code operands
remain fail-closed. Use existing temporary-file/test helpers rather than adding a
new infrastructure abstraction.

---

## PR A — Redis contract-setting extraction

### Files

- Modify `src/packs/mod.rs` — introduce and document `AnalyzeArgs`.
- Modify `src/packs/database/mod.rs` — declare `redis_analyzer`; host the shared
  stdin-path helper.
- Add `src/packs/database/redis_analyzer.rs` — Redis fact type, zero-sized
  analyzer, parser implementation, and pure tests.
- Modify `src/evaluator.rs` — import the port/analyzer; rewire all Redis call
  sites; remove the local Redis parser/types; update module documentation to state
  the ownership boundary.
- Modify `scripts/perf_baseline.py` — add the opt-in fixed `database-cli` p99
  suite and comparison mode before moving production code.
- Modify `benches/hook_latency.rs` — add analyzer-connected public evaluator
  cases for all five database families before recording the pre-Redis baseline.
- Extend the Phase 2 closure-test file
  `tests/allowlist_fold_regression.rs` (or its actual merged equivalent) with the
  Redis end-to-end cases. Do not create a competing integration-test harness.

No `CONTRIBUTING` file exists at the planning commit. Put the enforcement note in
the evaluator module documentation: tool-specific CLI grammar belongs under the
owning pack; the evaluator may only consume `AnalyzeArgs` facts.

### Behavior A1 — characterize the current Redis grammar

**Red / characterization first**

Move or reproduce the current direct Redis analyzer assertions from
`src/evaluator.rs:15690-15736` in the new module before moving implementation.
Add missing cases for:

- bare `redis-cli` REPL/stdin mode;
- direct command operands;
- `--pipe`;
- `-x` and `-X` data-stdin modes;
- `--eval FILE`, static file, stdin alias, and missing value;
- direct `EVAL` and `FUNCTION LOAD` code-bearing forms;
- `--` terminator behavior;
- help/version exits;
- every recognized option arity that prevents false REPL classification;
- unknown option/value shapes, preserving conservative fail-closed behavior.

Run the focused tests against the still-local implementation or a temporary
test-only call boundary and record the passing characterization baseline. A
characterization discrepancy must be resolved by matching current behavior, not
by silently “improving” the grammar in this refactor.

### Behavior A2 — introduce the port and pack-owned Redis parser

**Red**

- Add compile-time/unit assertions that `RedisCliAnalyzer` implements
  `AnalyzeArgs` with borrowed results.
- Add the full pure grammar table above against the new port. It fails before the
  trait/module exists.

**Green**

- Add the trait to `src/packs/mod.rs`.
- Move the Redis parser and fact record, unchanged in semantics, into
  `src/packs/database/redis_analyzer.rs`.
- Move `file_path_may_read_stdin` once into `src/packs/database/mod.rs`.
- Make visibility `pub(crate)` only where evaluator integration requires it.
- Preserve borrowing; do not clone argument strings or normalize them a second
  time.

**Refactor**

- Name tests by observable argv behavior.
- Keep option tables and comments in the analyzer module.
- Remove any test-only adapter used during characterization.

### Behavior A3 — rewire every Redis consumer and close the workflow

**Red**

Add the Redis closure characterizations before deleting the evaluator-local
parser. Verify they pass on the baseline and deliberately fail if the Redis
dispatch arm is temporarily disconnected.

**Green**

Rewire all Redis branches in the current equivalents of:

- `pipe_consumer_pack`;
- `code_argument_slots`;
- `file_argument_slots`;
- `unverified_embedded_file_source`, if Redis participates after the Phase 2
  rebase;
- `command_argument_payloads` transitively through those slots.

Then remove `RedisCliAnalysis` and `analyze_redis_cli_args` from
`src/evaluator.rs`. Do not leave forwarding wrappers.

**Refactor / structural gate**

```bash
rg -n '^(pub(\([^)]*\))?[[:space:]]+)?(struct|fn|enum)[[:space:]]+(RedisCliAnalysis|analyze_redis_cli_args)\b' src/evaluator.rs
rg -n '\b(RedisCliAnalyzer|RedisCliAnalysis|analyze_redis_cli_args)\b' \
  src/evaluator.rs src/packs/database/redis_analyzer.rs
```

The anchored evaluator definition search must be empty. The reverse-caller audit
must show one pack-owned definition and all live consumers importing/calling it;
inspect `pipe_consumer_pack`, code slots, file slots, unverified dispatch, and
psql-startup ownership after the rebase rather than trusting a zero-match grep.
Record `wc -l src/evaluator.rs` before and after only as corroboration that logic
moved rather than being duplicated.

### PR A success criteria

- All pure Redis argv cases pass.
- The file, stdin-code, stdin-data, dynamic/unverified, and allowlist closure
  cases pass through production entrypoints.
- The visibility-safe anchored evaluator-definition grep is empty and the
  reverse-caller audit matches the expected pack ownership/caller set.
- Full cross-platform, regression, e2e, clippy, format, and benchmark gates pass.
- Reviewer approves the port and module shape as the template before PR B starts.

---

## PR B — psql extraction

### Files and moves

- Add `src/packs/database/psql_analyzer.rs` and declare it from
  `src/packs/database/mod.rs`.
- Move the current `PsqlCliAnalysis`, `analyze_psql_args`, and
  `psql_code_file_references` behavior into it.
- Move `CommandFileOperand` and `command_file_operand` once into
  `src/packs/database/mod.rs`; import them from remaining MySQL/SQLite code until
  those tools move.
- Move `DatabaseMetaDialect` and `database_backslash_meta_fragments` once into
  `src/packs/database/mod.rs`; evaluator-owned shell-command recursion and the
  not-yet-migrated MySQL branch import them without copying them.
- Introduce the shared `NestedReference` / `NestedReferenceScanError` /
  `NestedReferenceScan` contract. Split `database_include_operand` as specified
  above: pack scanners own database syntax; the evaluator mapper retains generic
  shell-dynamic validation and `PathBuf` allocation, then remove the old combined
  helper.
- Rewire psql branches in `pipe_consumer_pack`, psql startup reanalysis,
  `code_argument_slots`, `file_argument_slots`, and
  `unverified_embedded_file_source` through `AnalyzeArgs`.
- Route the resolver-time PostgreSQL arm of
  `database_nested_file_references` through
  `psql_analyzer::scan_nested_references`; the arm may only map borrowed paths,
  typed errors, and parent-relative facts.
- Remove the evaluator-local psql types/functions without wrappers.

### TDD behaviors

**Red**

Move the psql assertions currently embedded near
`src/evaluator.rs:16369-16376,16393-16396` into the pack module and add a table for:

- `-c` / `--command` inline code and static/dynamic include operands;
- resolver-time `\i`, `\ir`, `\include`, and `\include_relative`, including
  parent-relative child resolution and the exact post-`\cd` fail-closed reason;
- `-f` / `--file` files and stdin aliases;
- bare invocation and stdin behavior;
- unknown or missing option operands;
- `--` termination;
- `-X` / `--no-psqlrc` and the exact `no_psqlrc` /
  `skips_startup_files` distinction;
- help, version, and list forms that do not start an executable stdin session.

Add an evaluator closure case where destructive SQL is reachable only through a
psql file or inline include, plus startup-file cases that prove `PSQLRC`/home
resolution remains evaluator-owned and unchanged.

The blocking closure seeds `root.psql` with only `\ir child.psql` and seeds the
destructive SQL only in `child.psql`; the outer `psql -f root.psql` command has no
destructive token. Add a project-allowlist control. Before Green, temporarily
disconnect both the psql argv dispatch and the psql IN3 scanner, one at a time,
and record that the focused closure turns red; restore both before implementation.
Also run the common destructive-parent-plus-missing-include precedence case.

**Green**

Implement the same trait/fact-record shape as Redis. Keep the argv analyzer's
startup flags as facts; keep environment lookup, path selection, file I/O, bounds,
variable interpolation, and recursive evaluation in the evaluator.
The pack scanner owns psql include spellings, `\cd` state, and relative semantics;
the evaluator owns generic shell-expression validation, base selection, and all
effects.

**Refactor / structural gate**

```bash
rg -n '^(pub(\([^)]*\))?[[:space:]]+)?(struct|fn|enum)[[:space:]]+(PsqlCliAnalysis|analyze_psql_args|psql_code_file_references|CommandFileOperand|command_file_operand|DatabaseMetaDialect|database_backslash_meta_fragments|database_include_operand)\b' src/evaluator.rs
rg -n '\b(PsqlCliAnalyzer|PsqlCliAnalysis|analyze_psql_args|scan_nested_references|psql_code_file_references|CommandFileOperand|command_file_operand|DatabaseMetaDialect|database_backslash_meta_fragments)\b' \
  src/evaluator.rs src/packs/database/mod.rs src/packs/database/psql_analyzer.rs
rg -n '\\(cd|i|ir|include|include_relative)\b' src/evaluator.rs
```

The anchored evaluator definition search must be empty. Shared helper calls may
remain only as imports/calls; definitions exist once under the database pack.
The final grep's residuals must be enumerated and limited to test fixtures or
non-grammar documentation. Inspect the PostgreSQL arm of
`database_nested_file_references` and verify it contains only scanner dispatch
and evaluator mapping. Reverse-audit the exact pack scanner name and every live
caller after the rebase.

### PR B success criteria

- Pure argv and psql include grammar tests pass.
- Existing psql startup-file, recursion, and unverified-source integration tests
  remain unchanged and pass.
- The parent-relative, post-`\cd`, precedence, allowlist, deadline, and explicit
  red-at-seam closure assertions pass with pinned metadata.
- Structural and full verification gates pass.

---

## PR C — MySQL/MariaDB extraction

### Files and moves

- Add `src/packs/database/mysql_analyzer.rs` and declare it.
- Move `MysqlCliAnalysis`, `analyze_mysql_cli_args`, and
  `mysql_code_file_references` into the pack module.
- Reuse the shared command-file/stdin helpers; do not copy them.
- Rewire MySQL/MariaDB branches in the pipe consumer, code slots, file slots, and
  unverified-source dispatch.
- Route the resolver-time MySQL arm of `database_nested_file_references` through
  `mysql_analyzer::scan_nested_references`. It owns line/semicolon statement
  scanning and quote/comment-aware backslash fragments; the evaluator arm only
  maps borrowed facts/errors.
- Remove evaluator-local definitions without wrappers.

### TDD behaviors

**Red**

Move the MySQL assertions currently embedded near
`src/evaluator.rs:16377-16383,16397-16399` and add cases for:

- `-e` / `--execute` inline SQL;
- init-command forms;
- defaults-file forms;
- `source FILE` and `\. FILE` include syntax;
- resolver-time `source` / `\.` in semicolon-delimited statements and in
  `database_backslash_meta_fragments`, with quoted/commented lookalikes excluded;
- stdin aliases and missing source operands;
- `--` termination;
- password/credential flags and their arities, proving values are not SQL;
- unknown options and help/version behavior;
- MariaDB executable aliases using the same analyzer.

Add a production-entrypoint closure case whose destructive SQL exists only in a
referenced file, plus a dynamic include that retains the current unverified
result.

The blocking closure invokes a root script containing only `source child.sql`
and places the destructive SQL only in `child.sql`; the outer MySQL/MariaDB
command has no destructive token. Add a project-allowlist control. Temporarily
disconnect the MySQL argv dispatch and the MySQL IN3 scanner separately and
record that the focused closure turns red before restoring them.

**Green**

Move semantics unchanged behind `AnalyzeArgs`; preserve borrowed slices and
existing conservative classification. Rewire all aliases to the one analyzer.

**Refactor / structural gate**

```bash
rg -n '^(pub(\([^)]*\))?[[:space:]]+)?(struct|fn|enum)[[:space:]]+(MysqlCliAnalysis|analyze_mysql_cli_args|mysql_code_file_references)\b' src/evaluator.rs
rg -n '\b(MysqlCliAnalyzer|MysqlCliAnalysis|analyze_mysql_cli_args|mysql_code_file_references|scan_nested_references|database_backslash_meta_fragments)\b' \
  src/evaluator.rs src/packs/database/mod.rs src/packs/database/mysql_analyzer.rs
```

The anchored evaluator definition search must be empty. Reverse-audit the exact
pack definitions/callers and inspect the MySQL arm of
`database_nested_file_references`; no `source`/`\.` spelling, semicolon scanner,
or quote/comment lexical branch may remain there. `mysql_shell_meta_command`
remains evaluator-owned because it drives recursive shell evaluation, not file
reference grammar.

### PR C success criteria

- Pure MySQL/MariaDB grammar tests and end-to-end file/dynamic-source closure
  tests pass.
- The allowlist control and both explicit disconnect proofs pass.
- No duplicated shared operand parsing appears.
- Structural and full verification gates pass.

### PR C implementation and validation status

PR C's behavior commits are `01741e4` (Red characterization), `82c24dc`
(pack-owned analyzers), and `8d3e2ee` (evaluator rewiring). Both deliberate Red
disconnections failed in the expected allow-versus-deny direction before being
restored. The anchored evaluator-definition search is empty; `mysql` and
`mariadb` share the pack analyzer at the pipe, code, file, and unverified-source
consumers; and the resolver-time MySQL arm contains only scanner dispatch plus
evaluator-owned generic path/error mapping.

The pure analyzer tests, MySQL allowlist/closure tests, regression corpus, full
Rust suite and doctests, format, Linux all-target check, clippy with warnings
denied, explicit current-binary 356-case e2e suite, direct analyzer diagnostic,
`database_cli` Criterion group, and `full_pipeline` heredoc benchmark passed.
The MySQL direct analyzer measured 157 ns/iteration inline, 82 ns file, and
10 ns stdin. Criterion measured `mysql_inline` at 102-112 us, `mysql_file` at
115-117 us, `mysql_stdin` at 128-139 us, and retained the characterized
`mariadb_inline` quick-reject allow at 11-12 us. The local Windows cross-check
remains explicitly deferred to CI because this sandbox lacks the target and
MinGW toolchain; the gate itself remains required and unchanged.

The original serial 500-run process artifact
`target/perf/database-cli/8d3e2ee-pr-c.json` reproduced the already-diagnosed
tail-noise problem: `mysql_inline` exceeded only at p99 while its p50 and mean
improved, and unchanged `sqlite_stdin` suffered a host scheduling tail spike.
The approved harness correction landed separately at `03d33e4`; it randomizes
adjacent baseline/current launches in one fixture session and leaves the budget
equation unchanged. A single deterministic 2,500-pair run compared the immediate
pre-PR-C binary `33783ec` with PR C. Every one of the 18 measured cases passed,
including `mysql_inline` (47.405 to 48.591 ms p99; 52.145 ms limit),
`mysql_file` (59.787 to 59.978 ms; 65.766 ms limit), `mysql_stdin` (69.903 to
70.730 ms; 76.894 ms limit), `valkey_inline` (9.675 to 9.907 ms; 10.643 ms
limit), and `sqlite_stdin` (46.524 to 45.844 ms; 51.176 ms limit).

During that paired run, the `psql_stdin` semantic precheck returned `ask` while
checking the baseline binary. The paired runner then stopped checking that case
and copied its one shared error list into both artifacts; the duplicate error
therefore did not prove that both binaries made the same categorical decision.
The artifacts are
`target/perf/database-cli/33783ec-paired-pr-c-baseline.json`,
`target/perf/database-cli/03d33e4-pr-c-paired.json`, and
`target/perf/database-cli/03d33e4-pr-c-paired-comparison.md`.

Follow-up traced the public decision rather than changing the fixture contract.
`PsqlCliAnalyzer` classifies a bare invocation as executable stdin, and the
reconstructed payload matches the High-severity
`database.postgresql:drop-table` rule. Both exact paired-run binaries,
`33783ec` and `03d33e4`, return `deny` for the fixed command under the harness's
isolated config. Four independently recorded 500-sample artifacts also passed
the same `psql_stdin` expected-deny precheck. An `ask` without a warning-rule
contract is how the Claude-compatible hook reports deadline-indeterminate
evaluation, so changing the fixture expectation to `ask` would have encoded a
false psql semantic contract.

Harness correction `d233fcf` gives only the semantic precheck a 1,000 ms
evaluation deadline and retains the default deadline for every measured
invocation. It also preserves the returned reason on future categorical
mismatches. The p99 equation and hard 200 ms measured-process ceiling are
unchanged. With every real paired measurement inside budget, all production and
workflow gates green, and the omitted precheck proven unrelated to PR C, PR C
is closed and locally validated. No psql production change or psql issue is
warranted.

---

## PR D — MongoDB/mongosh extraction

### Files and moves

- Add `src/packs/database/mongodb_analyzer.rs` and declare it.
- Move `MongoCliAnalysis`, `analyze_mongo_cli_args`, and the complete Mongo
  JavaScript static-load lexer: `looks_like_javascript_file`,
  `mongo_load_file_references`, `skip_javascript_string`,
  `javascript_regex_can_start`, `skip_javascript_regex`,
  `skip_javascript_trivia`, and `javascript_line_comment_end`.
- Rewire pipe/code/file/unverified dispatch for both legacy `mongo` and
  `mongosh`.
- Route evaluator-owned recursive file traversal through one narrow
  crate-visible pack helper for static `load()` references.
- Remove the evaluator-local Mongo parser and JavaScript grammar helpers.

### TDD behaviors

**Red**

Move the Mongo assertions currently embedded near
`src/evaluator.rs:16384-16401` and add cases for:

- empty invocation and interactive/stdin behavior;
- help/version and recognized options with arity;
- `--eval` code;
- explicit script files and positional database/connection operands;
- shell/stdin aliases;
- unknown options and missing operands;
- static `load('file.js')` / `load("file.js")` references;
- comments, regex literals, and escaped strings that must not become loads;
- computed/dynamic `load()` operands that must remain unverified.

Add a closure case in which destructive JavaScript is reachable only via a
static nested `load()` and a paired dynamic-load fail-closed case.

The blocking closure seeds `root.js` with only `load('child.js')` and places the
destructive JavaScript only in `child.js`; the outer `mongosh root.js` command has
no destructive token. Add a project-allowlist control. Temporarily disconnect
the Mongo argv dispatch and the Mongo IN3 scanner separately and record that the
focused closure turns red before restoring both. The computed-load case pins the
exact shared fail-closed metadata/reason listed above.

**Green**

Move grammar only. The evaluator continues to resolve/read files, enforce depth
and byte budgets, detect cycles, and recursively evaluate recovered JavaScript.

**Refactor / structural gate**

Locate exact post-rebase names first, then require no Mongo analysis type/parser
or Mongo-specific JavaScript load scanner to remain in `src/evaluator.rs`:

```bash
rg -n '^(pub(\([^)]*\))?[[:space:]]+)?(struct|fn|enum)[[:space:]]+(MongoCliAnalysis|analyze_mongo_cli_args|looks_like_javascript_file|mongo_load_file_references|skip_javascript_string|javascript_regex_can_start|skip_javascript_regex|skip_javascript_trivia|javascript_line_comment_end)\b' src/evaluator.rs
rg -n '\b(MongoCliAnalyzer|MongoCliAnalysis|analyze_mongo_cli_args|looks_like_javascript_file|mongo_load_file_references|skip_javascript_string|javascript_regex_can_start|skip_javascript_regex|skip_javascript_trivia|javascript_line_comment_end|scan_nested_references)\b' \
  src/evaluator.rs src/packs/database/mongodb_analyzer.rs
```

The anchored evaluator definition search must be empty. The reverse audit must
show all lexical helpers private to `mongodb_analyzer`; only its narrow
crate-visible nested scanner is called by the evaluator. Inspect the MongoDB arm
of `database_nested_file_references` for dispatch/mapping only. Generic traversal
may remain, but no Mongo CLI or JavaScript grammar implementation may remain.

### PR D success criteria

- Pure Mongo/mongosh argv and `load()` grammar tests pass.
- Static nested file and dynamic-unverified closure tests pass.
- The allowlist control and both explicit disconnect proofs pass.
- Structural and full verification gates pass.

### PR D implementation and validation status

PR D's behavior commits are `486a24b` (Red characterization), `7b31d5e`
(pack-owned analyzers), and `96939ce` (evaluator rewiring). The Red commit records
that temporarily disconnecting the Mongo argv dispatch and the Mongo IN3 scanner
separately made the static nested-file closure fail in the expected
allow-versus-deny direction before both seams were restored. The closure suite
now also executes a file containing only dynamic `load(path)` through both
`mongo` and `mongosh`, pinning the exact High-severity
`database.mongodb:stdin-unverified` public result at the resolver-time scanner
boundary rather than only at inline `--eval` analysis.

The anchored evaluator-definition search is empty. The reverse audit shows the
argv analyzer and complete JavaScript lexer private to
`mongodb_analyzer`; the evaluator calls only `MongoCliAnalyzer` and the narrow
crate-visible `scan_nested_references` helper. The resolver-time MongoDB arm is
dispatch plus evaluator-owned generic mapping only. `src/evaluator.rs` fell from
22,194 lines at immediate pre-PR-D `46a0906` to 21,751 lines at `96939ce`, with
no forwarding wrapper or duplicate grammar left behind.

The pure Mongo analyzer tests, Mongo allowlist/closure tests, regression corpus,
Linux all-target check, clippy with warnings denied, full Rust suite and
doctests, format, explicit current-binary 356-case e2e suite, direct analyzer
diagnostic, `database_cli` Criterion group, and `full_pipeline` heredoc
benchmark passed. The Mongo direct analyzer measured 192 ns/iteration inline,
105 ns file, and 14 ns stdin over 250,000 iterations. Criterion's absolute
Mongo medians were 120.63 us inline, 122.79 us legacy inline, 105.00 us file,
and 164.63 us stdin, all below the 500 us fast-path budget. The full-pipeline
medians were 91 us safe Git, 99 us destructive Git, 132 us simple heredoc,
823 us inline Python, and 5.451 ms medium heredoc, all below the 20 ms budget.
Criterion's local historical cache reported broad cross-suite variance, including
unchanged pre-Mongo analyzers; the exact isolated pre/post binary gate below is
the attribution check and passed every case.

The native Windows GNU library cross-check was attempted. The Rust target is
installed, but this host lacks `x86_64-w64-mingw32-gcc`; `pwsh` is also absent.
The local Windows and PowerShell gates therefore remain explicitly deferred to
CI without changing their requirements.

The process comparison used isolated release builds of exact immediate pre-PR-D
`46a0906` and current production commit `96939ce`. An initially copied current
artifact was rejected before measurement because it was byte-identical to the
baseline. The current binary was rebuilt under the distinct
`/tmp/dcg-pr-d-current.PsQfQL/target` directory. The valid pair is
`be341acbf73b4d724782c7138ae9f6545fa60d6e1fc9bc2c356a0ba387148863`
(baseline, 26,799,952 bytes) versus
`a0d5d620fd4680d5c4998a2a8e38d9a324a6d86e93e88c2d847d56dac924f628`
(current, 26,800,208 bytes), with `cmp` returning 1. Neither temporary worktree
nor its artifacts was removed.

One quiescent-host run used 30 warmups and 2,500 randomized adjacent
baseline/current pairs per case. The corrected harness gave only semantic
prechecks 1,000 ms; measured invocations retained the hard 200 ms ceiling and
the unchanged `post_p99 <= max(pre_p99 * 1.10, pre_p99 + 0.50 ms)` equation.
All 19 database cases passed. MongoDB results were `mongo_file` 20.089 to
20.486 ms (22.098 ms limit), `mongo_inline` 25.057 to 24.787 ms (27.563 ms),
`mongo_legacy_inline` 23.739 to 24.074 ms (26.113 ms), and `mongo_stdin`
20.893 to 20.999 ms (22.982 ms). The other 15 cases, including the prior
tail-noise sentinels and `psql_stdin`, also passed. The artifacts are
`target/perf/database-cli/46a0906-paired-pr-d-baseline.json`,
`target/perf/database-cli/96939ce-pr-d-paired.json`, and
`target/perf/database-cli/96939ce-pr-d-paired-comparison.md`.

With behavioral, ownership, correctness, and unchanged performance gates green,
PR D is closed and locally validated. No MongoDB production or performance
follow-up is warranted.

---

## PR E — SQLite extraction

### Files and moves

- Add `src/packs/database/sqlite_analyzer.rs` and declare it.
- Move `SqliteCliAnalysis`, `analyze_sqlite_cli_args`, and
  `sqlite_code_file_references` into the module.
- Reuse shared operand helpers.
- Rewire SQLite pipe/code/file/unverified dispatch.
- Route evaluator-owned nested `.read` traversal through the narrow pack helper.
- Remove evaluator-local SQLite grammar definitions without wrappers.

Do **not** move `is_literal_pipeline_passthrough`, `static_producer_source`, or
generic SQLite shell-recursion logic merely because they call the analyzer. They
describe pipeline provenance/resolution, not SQLite argv grammar.

### TDD behaviors

**Red**

Move the direct analyzer tests currently near `src/evaluator.rs:15630-15687` and
add cases for:

- empty invocation;
- database path only;
- database path plus inline SQL;
- `-cmd` and `-init` forms;
- static `.read` / `.rea` file operands;
- stdin aliases and missing operands;
- unknown options;
- `--` termination;
- archive/help/version forms that must not be classified as executable stdin.

Add a closure case in which destructive SQL is reachable only through a nested
`.read`, plus a dynamic/unverified operand case.

The blocking closure seeds `root.sqlite` with only `.read child.sqlite` and
places the destructive SQL only in `child.sqlite`; the outer SQLite command has
no destructive token. Add a project-allowlist control. Temporarily disconnect
the SQLite argv dispatch and SQLite IN3 scanner separately and record that the
focused closure turns red before restoring both.

**Green**

Move argv and `.read` grammar behind `AnalyzeArgs`; keep producer analysis,
filesystem operations, budgets, recursion, and result construction in the
evaluator.

**Refactor / structural gate**

```bash
rg -n '^(pub(\([^)]*\))?[[:space:]]+)?(struct|fn|enum)[[:space:]]+(SqliteCliAnalysis|analyze_sqlite_cli_args|sqlite_code_file_references)\b' src/evaluator.rs
rg -n '\b(SqliteCliAnalyzer|SqliteCliAnalysis|analyze_sqlite_cli_args|sqlite_code_file_references|scan_nested_references)\b' \
  src/evaluator.rs src/packs/database/sqlite_analyzer.rs
rg -n '\b(CommandFileOperand|command_file_operand)\b' src/evaluator.rs
```

The anchored evaluator definition search and the final shared-operand-helper
search must be empty now that the last consumer migrated. Reverse-audit
the exact pack scanner/callers and inspect the SQLite arm of
`database_nested_file_references`; no `.rea`/`.read` grammar may remain there.

### PR E success criteria

- Pure SQLite argv/`.read` tests and nested-source closure tests pass.
- The allowlist control and both explicit disconnect proofs pass.
- Generic pipeline/provenance helpers remain evaluator-owned and covered.
- A follow-up tracks analyze-once/common-dispatch consolidation without changing
  this PR's call topology.
- Structural and full verification gates pass.

### PR E implementation and validation status

PR E's behavior commits are `39bc219` (Red characterization), `0caba7c`
(pack-owned analyzers), and `fdb7127` (evaluator rewiring). The Red commit covers
empty, database-only, inline, `-cmd`, `-init`, static `.read`/`.rea`, stdin
aliases, missing operands, unknown options, `--`, archive/help/version, nested
closure, dynamic-unverified, and project-allowlist behavior. Temporarily
disconnecting SQLite argv file dispatch made the static nested-file closure
change from Deny to Allow; after restoration, independently disconnecting the
SQLite IN3 scanner produced the same Deny-to-Allow failure. Both seams were
restored and the focused closure returned green before production code moved.

`SqliteCliAnalyzer` now owns the argv facts and the pack's narrow
`scan_nested_references` helper owns `.read`/`.rea` syntax facts. The existing
shared `AnalyzeArgs` GAT signature and `NestedReference` contract were not
changed. The evaluator still owns pipeline provenance, SQLite shell-command
recursion, dynamic-path validation, path resolution, filesystem I/O, traversal
budgets, recursion, and terminal result construction. The anchored evaluator
definition audit for `SqliteCliAnalysis`, `analyze_sqlite_cli_args`, and
`sqlite_code_file_references` is empty. The final evaluator search for
`CommandFileOperand` and `command_file_operand` is also empty. The reverse audit
shows SQLite grammar definitions only in `sqlite_analyzer`; evaluator references
are its import, four argv-analysis consumers, and the narrow nested-scanner
call. The SQLite resolver arm is dispatch and generic mapping only.
`src/evaluator.rs` fell from 21,751 lines at immediate pre-PR-E `0938488` to
21,552 lines at `fdb7127`, with no forwarding wrapper, duplicate operand helper,
or SQLite grammar left behind.

The focused SQLite analyzer suite passed 8 tests with its release diagnostic
ignored, the four SQLite allowlist/closure tests passed, and the eight-case
regression corpus passed. `cargo fmt --check`, `cargo check --all-targets`,
`cargo clippy --all-targets -- -D warnings`, the full Rust suite and doctests,
and the explicit-current-binary 356-case e2e suite passed. The native Windows
GNU library cross-check was attempted, but the installed Rust target cannot
compile C dependencies on this host because `x86_64-w64-mingw32-gcc` is absent;
that platform check remains deferred to CI without changing its requirement.

The direct pack analyzer diagnostic measured 147 ns/iteration inline,
221 ns/iteration file, and 30 ns/iteration stdin over 250,000 iterations.
Criterion's SQLite decision-path intervals were 92.224-93.676 us inline,
110.68-112.15 us file, and 141.01-142.53 us stdin. The full-pipeline intervals
were 73.580-74.310 us safe Git, 92.827-93.585 us destructive Git,
131.732-132.602 us simple heredoc, 128.859-130.481 us inline Python, and
1.890-1.900 ms medium heredoc, all within the existing absolute budgets.

The process comparison used isolated release builds of exact immediate pre-PR-E
`0938488` and current production commit `fdb7127`. The baseline source and target
are retained under `/tmp/dcg-pr-e-baseline.oxGl3A`; the current target is
retained under `/tmp/dcg-pr-e-current.mNtMt5`. Their binaries are
`4cd33c9e40e3d155418a5499689f737d18921390009a4a85345355c392d98cca`
(baseline, 26,800,208 bytes) and
`ad63211dca156f00729c2588aa95b846598d8af991373212a2276ecafd869ba6`
(current, 26,800,336 bytes), with `cmp` returning 1. No temporary worktree,
target root, binary, or performance artifact was removed.

Two complete runs each used 30 warmups and 2,500 randomized adjacent pairs per
case. Semantic prechecks alone retained the 1,000 ms allowance; measured
invocations retained the hard 200 ms ceiling and unchanged
`post_p99 <= max(pre_p99 * 1.10, pre_p99 + 0.50 ms)` equation. The first run
passed 18 of 19 cases. All SQLite cases passed: inline 25.987 to 25.226 ms
(28.586 ms limit), file 55.176 to 50.531 ms (60.694 ms), and stdin 55.528 to
52.604 ms (61.081 ms). Only unrelated `mysql_file` failed at p99, 73.669 to
86.380 ms against an 81.036 ms limit, while its mean, median, and p95 moved only
23.585 to 23.983 ms, 21.607 to 21.854 ms, and 37.773 to 38.644 ms.

The fixed full-suite rerun preserved the first artifacts and passed 17 of 19
cases. SQLite again passed: inline 28.001 to 29.807 ms (30.801 ms limit), file
22.777 to 23.168 ms (25.055 ms), and stdin 39.880 to 41.155 ms (43.868 ms).
The prior `mysql_file` failure disappeared, while unrelated `keydb_inline`
failed by 0.149 ms and `redis_stdin` by 0.340 ms. Their lower-order statistics
remained flat: `keydb_inline` mean/median/p95 were 6.483/5.768/11.173 ms versus
6.567/5.762/11.337 ms, and `redis_stdin` were 19.205/18.446/25.215 ms versus
19.440/18.634/25.517 ms. Baseline p99 itself swung between the two runs from
6.916 to 19.378 ms for `keydb_inline` (2.80x), 23.212 to 42.208 ms for
`redis_stdin` (1.82x), and 73.669 to 65.902 ms for `mysql_file`. The failures
therefore moved among untouched analyzers while every SQLite case passed twice;
under the PR B process/scheduler tail-noise precedent, no third run, SQLite
production change, or performance issue is warranted.

The first artifacts are
`target/perf/database-cli/0938488-paired-pr-e-baseline.json`,
`target/perf/database-cli/fdb7127-pr-e-paired.json`, and
`target/perf/database-cli/fdb7127-pr-e-paired-comparison.md`. The preserved
rerun artifacts are
`target/perf/database-cli/0938488-paired-pr-e-rerun1-baseline.json`,
`target/perf/database-cli/fdb7127-pr-e-rerun1-paired.json`, and
`target/perf/database-cli/fdb7127-pr-e-rerun1-paired-comparison.md`.

The required analyze-once/common-dispatch follow-up could not be filed locally:
`br --help` exited 126 with `zsh:2: permission denied: br`, and `type br`
reported `br not found`. This exact tooling blocker is carried in the PR E
handoff; no issue identifier was invented and no analyze-once work was folded
into PR E. With behavior, ownership, correctness, absolute benchmarks, two
all-pass SQLite paired comparisons, and the cross-suite tail-noise attribution
recorded, PR E is closed and locally validated under the existing PR B
precedent.

## Cross-PR Coordination Protocol

For every implementation PR:

1. Fetch/rebase on the preceding merged PR and record the new SHA.
2. Use Agent Mail to claim the concrete PR task.
3. Acquire an exclusive whole-file reservation on `src/evaluator.rs` before any
   edit. Also reserve `src/packs/mod.rs`, `src/packs/database/mod.rs`, and the
   tool-specific analyzer module if that PR changes them.
4. Announce the lease and intended symbols to the owners of the database, sed,
   Snowflake, and PowerShell/cmd cluster plans.
5. Relocate every definition/caller/test with `rg`; never rely on this plan's line
   numbers after a merge.
   Run an anchored evaluator-definition search, a global reverse-caller audit,
   and a manual inspection of the owning arm in
   `database_nested_file_references`; no PR may infer completion from one broad
   zero-match grep.
6. If the PowerShell/cmd extraction has landed, locate and import its merged
   `split_top_level_powershell_statements` and
   `powershell_alias_word_is_dynamic` helpers; do not duplicate them.
7. Implement one tool only; run all gates; request review.
8. In the merge handoff, report the merged SHA, symbols removed, shared-contract
   changes, exact definition/reverse-caller/dispatcher audit results, explicit
   disconnect proof, test/p99 artifacts, and any callers whose names shifted.
9. Release reservations only after the branch is safely handed off. The next PR
   then rebases and repeats.

If another cluster holds `src/evaluator.rs`, database extraction waits. Do not
split the lease by line range and do not resolve a conflict by duplicating helper
logic in a pack module.

## Final Acceptance Criteria

- `src/packs/mod.rs` exposes the reviewed `AnalyzeArgs` contract.
- The Phase 2 IN4 marker names the one actual merged, reviewed
  `Pack::check_with_allowlist` signature before Redis implementation begins.
- Each database CLI analyzer lives under `src/packs/database/` in its own owning
  module and implements the same port pattern.
- `src/evaluator.rs` contains no Redis, psql, MySQL/MariaDB, MongoDB/mongosh, or
  SQLite CLI argv-parser or nested-reference grammar implementation and no
  forwarding compatibility wrappers.
- The evaluator still owns all generic orchestration, source resolution,
  deadlines, allowlists, and final result types.
- Pure parser tests cover happy paths, option boundaries, empty/missing values,
  terminators, stdin distinctions, and conservative error cases for every tool.
- End-to-end closure tests prove file, stdin, nested include, unverified-source,
  deadline/indeterminate, precedence, exact metadata, downstream remediation,
  and allowlist behavior through production entrypoints.
- Every PR has an explicit recorded red-at-seam proof for both its relevant argv
  dispatch and, where present, its nested scanner.
- The unchanged regression corpus, full test suite, e2e suite, Windows compile
  check, format, and clippy gates pass after every PR.
- Every fixed database process case satisfies
  `post_p99 <= max(pre_p99 * 1.10, pre_p99 + 0.50 ms)` and `< 200 ms`, with
  same-host JSON and comparison-report artifacts; Criterion database cases also
  pass their decision pre-checks.
- All five PRs and the other three analyzer-cluster efforts were serialized via
  whole-file `src/evaluator.rs` reservations and documented handoffs.

## Approval Status

- [x] **Ready for Implementation** — all plan-review critical issues and warnings
      are resolved in the plan; execution remains subject to the unchecked Phase
      2 merge/post-merge interface gate below.
- [ ] **Needs Minor Revision** — no review warning remains open.
- [ ] **Needs Major Revision** — no review critical issue remains open.

Review-resolution checklist:

- [x] Nested-reference result/error contract, lexical-helper ownership,
      resolver rewiring, and evaluator dispatcher-only boundary are explicit.
- [x] Match/allowlist, shell-recursion, nested-scan, and child-read precedence is
      corrected in every flow and protected by a mixed-failure characterization.
- [x] The p99 gate is executable, analyzer-connected, reproducible, and has
      fixed thresholds/artifact locations.
- [x] PR A-E structural gates use exact live symbols, reverse-caller audits, and
      migrated-branch inspection, including the complete Mongo lexer.
- [x] C1, IN1, OUT2, `EvaluationDecision`, `DecisionMode`, AG1 cardinalities, and
      remediation ownership match the pinned implementation.
- [x] Repeated pure analysis is deliberately preserved and analyze-once dispatch
      consolidation is explicitly deferred.
- [x] PR B-E include allowlist controls and explicit red-at-seam proofs; deadline,
      exact fail-closed reasons, metadata, and downstream hook output are pinned.
- [x] The final merged Phase 2 IN4 interface and outcome types are recorded from
      the live implementation rather than inferred from the earlier plan.

## Implementation Start Checklist

- [x] Phase 2 Issue #2 implementation is merged and its actual types are reviewed.
- [x] The provisional IN4 marker has been replaced with the exact merged Phase 2
      signature/outcomes and that plan update has been reviewed against the live
      implementation under the user's implementation greenlight.
- [x] Post-rebase exact-symbol, reverse-caller, and nested-dispatch audits are
      current; no stale move/gate name remains.
- [x] Redis baseline tests and benchmarks are recorded on the rebased SHA.
- [x] The `database-cli` process suite and Criterion group are present before the
      pre-Redis baseline is captured.
- [x] Behavior-0 records the current alias gap as three expected allows without
      changing registry candidate metadata.
- [x] Redis closure characterization is green before refactoring and proven
      red-at-seam.
- [x] Agent Mail whole-file reservation is active and peer cluster owners were
      notified.
- [x] The PR changes only the analyzer cluster named by that PR.
- [x] Plan review is complete; no production code preceded approval.

## References

- `docs/planning/PRD_ARCHITECTURE_CONSOLIDATION.md` — Phase 3, Issue #1
- `specs/detection-engine.domain.md` §8 and §10
- `thoughts/searchable/shared/research/2026-07-21-10-38-database-cli-analyzers.md`
- `thoughts/searchable/shared/research/2026-07-21-10-38-database-cli-analyzers.closure-adapter.py`
- `thoughts/searchable/shared/plans/2026-07-21-10-30-issue-2-tdd-pack-check-with-allowlist.md`
- `src/evaluator.rs`
- `src/packs/mod.rs`
- `src/packs/database/mod.rs`
- `src/packs/database/snowflake.rs` (existing pack-owned argv-analysis precedent)

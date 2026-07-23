# Issue: Database pack registry missing drop-in-compatible tool aliases

> **Author:** RoseEagle (agent), filed via Claude
> **Date:** 2026-07-21
> **Status:** Resolved — fixed in `ceb43c5` (`fix(packs): close mariadb/valkey-cli/keydb-cli alias-coverage gap`). Filed as a plain doc because `bd`/beads is not initialized for this repo (no `issue-prefix` configured locally, and `--global` shared-server mode is not enabled).
> **Type:** Bug (security coverage gap)
> **Priority:** Medium — real protection gap, but pre-existing (not a regression from current work) and narrow in scope.
> **Discovered during:** Phase 3 Issue #1 DB-CLI analyzer extraction (`thoughts/searchable/shared/plans/2026-07-21-10-51-issue-1-tdd-database-cli-analyzer-extraction.md`), while establishing the Behavior-0 pre-extraction baseline.

## Summary

The database rule-pack registry's keyword lists cover canonical CLI tool names (`redis-cli`, `mysql`) but not their drop-in-compatible forks/aliases (`valkey-cli`, `keydb-cli` for Redis; `mariadb` for MySQL). After quoted-payload masking, the owning pack is never selected for the alias commands, so they bypass protection their canonical counterparts receive.

## Evidence

Observed directly against the current tree (commit `d38ec51`, branch `architecture-consolidation`):

- `redis-cli <destructive args>` → **denies**
- `valkey-cli <equivalent args>` → **allows** (should deny — same semantics as `redis-cli`)
- `keydb-cli <equivalent args>` → **allows** (should deny — same semantics as `redis-cli`)
- `mysql <destructive args>` → **denies**
- `mariadb <equivalent args>` → **allows** (should deny — same semantics as `mysql`)

Root cause: the registry candidate keyword lists that gate pack selection (in `src/packs/database/`) omit `valkey-cli`, `keydb-cli`, and `mariadb`, so the owning destructive-pattern pack never activates for those binary names.

## Why this wasn't fixed in place

The Phase 3 analyzer-extraction plan that surfaced this is explicitly **behavior-preserving** (zero observable difference is the entire point of that refactor — it's how the whole `docs/planning/PRD_ARCHITECTURE_CONSOLIDATION.md` effort stays reviewable and safe). Fixing this alias gap changes real behavior (allow → deny) for real commands, which is a deliberate security-behavior change requiring its own review — bundling it into a refactor would undermine the exact zero-diff guarantee the refactor depends on. The extraction's Behavior-0 baseline test characterizes today's behavior *as-is* (bug included) so the refactor stays honestly behavior-preserving; this doc tracks the actual fix as separate, deliberate work.

## Suggested fix

Add `valkey-cli`, `keydb-cli`, `mariadb` (and audit for other drop-in-compatible forks worth covering — e.g. Percona/`mysqlsh` for the MySQL family, other Redis-protocol-compatible CLIs) to the relevant database pack(s) keyword lists in `src/packs/database/`. Verify via the existing regression corpus (`tests/regression_corpus.rs`, `tests/corpus/`) plus new test cases for each alias, confirming they now match their canonical counterpart's decision.

## Resolution

Fixed in `ceb43c5`: `mariadb` added to `database.mysql`'s registry
candidate-keyword list, `valkey-cli`/`keydb-cli` added to
`database.redis`'s (`src/packs/mod.rs` `PACK_ENTRIES`) — the actual
root cause, not the packs' own already-alias-aware `Pack.keywords`
fields in `src/packs/database/{mysql,redis}.rs`, which already listed
these aliases.

Confirmed via live repro: `mariadb -e 'DROP DATABASE foo'` now denies
(previously allowed; `mysql -e '...'` already denied). `valkey-cli`/
`keydb-cli` weren't independently reproducible as a live bypass in
testing — `FLUSHALL`/`FLUSHDB` aren't typically quoted the way mysql's
`-e` payload is — but were added anyway per the suggested fix, for
defense in depth against the same quoted-payload-masking mechanism.
Percona/`mysqlsh` and other Redis-protocol-compatible CLIs were not
audited; still open if anyone wants to extend coverage further.

Regression test: `evaluator::tests::drop_in_compatible_cli_aliases_are_denied_like_their_canonical_binary`,
verified to fail without the fix and pass with it.

## References

- Discovered by: RoseEagle (agent), Phase 3 DB-CLI analyzer extraction, worktree `phase3-db-cli-analyzers`
- Domain: `specs/rule-packs.domain.md` (Rule Packs domain — this is exactly the kind of pack-definition gap that domain owns)
- Related plan: `thoughts/searchable/shared/plans/2026-07-21-10-51-issue-1-tdd-database-cli-analyzer-extraction.md`

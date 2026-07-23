#!/usr/bin/env python3
"""Generate a perf baseline JSON artifact for dcg.

This script measures process-per-invocation latency for representative commands
and records p50/p95/p99/mean/throughput with basic build metadata.

Usage:
  ./scripts/perf_baseline.py --bin ./target/release/dcg --output perf/baselines/latest.json

Paired database comparison:
  ./scripts/perf_baseline.py --suite database-cli \
    --paired-baseline-bin ./dcg-before --bin ./dcg-after \
    --paired-baseline-output perf/before.json --output perf/after.json \
    --comparison-report perf/comparison.md

Database CLI comparisons canonicalize only the runner-created fixture root:

>>> canonical_database_cli_command(
...     "redis_file",
...     "redis-cli --eval /tmp/dcg-database-cli-first/fixture/danger.lua",
... )
'redis-cli --eval {fixture}/danger.lua'
>>> canonical_database_cli_command(
...     "redis_file",
...     "redis-cli --eval /tmp/dcg-database-cli-second/fixture/danger.lua",
... )
'redis-cli --eval {fixture}/danger.lua'
>>> canonical_database_cli_command(
...     "redis_file",
...     "redis-cli --eval /tmp/not-the-runner-layout/danger.lua",
... )
'redis-cli --eval /tmp/not-the-runner-layout/danger.lua'
>>> [
...     canonical_database_cli_command(case_id, command)
...     for case_id, command in [
...         ("psql_file", "psql -f /tmp/run/fixture/danger.psql"),
...         ("mysql_file", "mysql -e 'source /tmp/run/fixture/danger.mysql'"),
...         ("mongo_file", "mongosh /tmp/run/fixture/danger.mongodb"),
...         ("sqlite_file", "sqlite3 app.db '.read /tmp/run/fixture/danger.sqlite'"),
...     ]
... ]
['psql -f {fixture}/danger.psql', "mysql -e 'source {fixture}/danger.mysql'", 'mongosh {fixture}/danger.mongodb', "sqlite3 app.db '.read {fixture}/danger.sqlite'"]
>>> base_env = {"DCG_HOOK_TIMEOUT_MS": "200", "HOME": "/tmp/isolated-home"}
>>> precheck_env = semantic_precheck_env(base_env)
>>> precheck_env["DCG_HOOK_TIMEOUT_MS"]
'1000'
>>> base_env["DCG_HOOK_TIMEOUT_MS"]
'200'
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import random
from pathlib import Path
import statistics
import subprocess
import sys
import tempfile
import time
from typing import Any, Dict, List, Optional, Tuple


SEMANTIC_PRECHECK_TIMEOUT_MS = "1000"


def semantic_precheck_env(env: Dict[str, str]) -> Dict[str, str]:
    """Give semantic checks headroom without changing measured invocations."""
    prepared = env.copy()
    prepared["DCG_HOOK_TIMEOUT_MS"] = SEMANTIC_PRECHECK_TIMEOUT_MS
    return prepared


def run_one(
    bin_path: str,
    command: str,
    env: Optional[Dict[str, str]] = None,
    cwd: Optional[str] = None,
) -> float:
    payload = json.dumps({"tool_name": "Bash", "tool_input": {"command": command}}).encode()
    start = time.perf_counter_ns()
    subprocess.run(
        [bin_path],
        input=payload,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
        env=env,
        cwd=cwd,
    )
    end = time.perf_counter_ns()
    return (end - start) / 1_000_000.0


def verify_decision(
    bin_path: str,
    command: str,
    env: Dict[str, str],
    cwd: Optional[str],
    expected: str,
) -> None:
    payload = json.dumps({"tool_name": "Bash", "tool_input": {"command": command}}).encode()
    precheck_env = semantic_precheck_env(env)
    result = subprocess.run(
        [bin_path],
        input=payload,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        check=False,
        env=precheck_env,
        cwd=cwd,
    )
    reason = None
    if not result.stdout.strip():
        decision = "allow"
    else:
        try:
            response = json.loads(result.stdout)
            hook_output = response["hookSpecificOutput"]
            decision = hook_output["permissionDecision"]
            reason = hook_output.get("permissionDecisionReason")
        except (json.JSONDecodeError, KeyError, TypeError) as exc:
            raise RuntimeError("pre-check emitted an invalid hook response") from exc
    if decision != expected:
        detail = f": {reason}" if reason else ""
        raise RuntimeError(f"pre-check returned unexpected decision {decision!r}{detail}")


def measure_max_rss_kb(
    bin_path: str,
    command: str,
    env: Optional[Dict[str, str]] = None,
    cwd: Optional[str] = None,
) -> Optional[int]:
    """Measure max RSS in KB using /usr/bin/time -v."""
    payload = json.dumps({"tool_name": "Bash", "tool_input": {"command": command}}).encode()
    # Merge custom env with current environment if provided
    run_env = None
    if env is not None:
        run_env = os.environ.copy()
        run_env.update(env)
    try:
        result = subprocess.run(
            ["/usr/bin/time", "-v", bin_path],
            input=payload,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            check=False,
            env=run_env,
            cwd=cwd,
        )
        # Parse "Maximum resident set size (kbytes): NNNN" from stderr
        for line in result.stderr.decode(errors="replace").splitlines():
            if "Maximum resident set size" in line:
                parts = line.split(":")
                if len(parts) >= 2:
                    return int(parts[1].strip())
        return None
    except Exception:
        return None


def percentile(sorted_values: List[float], pct: float) -> float:
    if not sorted_values:
        return 0.0
    idx = int(round((pct / 100.0) * (len(sorted_values) - 1)))
    idx = max(0, min(idx, len(sorted_values) - 1))
    return sorted_values[idx]


def summarize_timings(
    timings: List[float],
    max_rss_kb: Optional[int],
) -> Dict[str, Any]:
    timings_sorted = sorted(timings)
    mean_ms = sum(timings_sorted) / len(timings_sorted)
    throughput = 1000.0 / mean_ms if mean_ms > 0 else 0.0
    return {
        "p50_ms": statistics.median(timings_sorted),
        "p95_ms": percentile(timings_sorted, 95),
        "p99_ms": percentile(timings_sorted, 99),
        "mean_ms": mean_ms,
        "throughput_per_s": throughput,
        "sample_count": len(timings_sorted),
        "max_rss_kb": max_rss_kb,
    }


def run_case(
    bin_path: str,
    command: str,
    env: Optional[Dict[str, str]],
    warmup: int,
    runs: int,
    cwd: Optional[str] = None,
    measure_rss: bool = True,
) -> Dict[str, Any]:
    for _ in range(warmup):
        run_one(bin_path, command, env, cwd)

    timings = [run_one(bin_path, command, env, cwd) for _ in range(runs)]
    # Measure max RSS (single measurement after warmup)
    max_rss_kb = None
    if measure_rss:
        max_rss_kb = measure_max_rss_kb(bin_path, command, env, cwd)

    return summarize_timings(timings, max_rss_kb)


def run_paired_case(
    baseline_bin: str,
    current_bin: str,
    command: str,
    env: Optional[Dict[str, str]],
    warmup: int,
    runs: int,
    rng: random.Random,
    cwd: Optional[str] = None,
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Measure two binaries in randomized, adjacent invocation pairs."""
    for _ in range(warmup):
        order = [baseline_bin, current_bin]
        if rng.getrandbits(1):
            order.reverse()
        for bin_path in order:
            run_one(bin_path, command, env, cwd)

    baseline_timings: List[float] = []
    current_timings: List[float] = []
    for _ in range(runs):
        order = [
            (baseline_bin, baseline_timings),
            (current_bin, current_timings),
        ]
        if rng.getrandbits(1):
            order.reverse()
        for bin_path, samples in order:
            samples.append(run_one(bin_path, command, env, cwd))

    baseline_rss = measure_max_rss_kb(baseline_bin, command, env, cwd)
    current_rss = measure_max_rss_kb(current_bin, command, env, cwd)
    return (
        summarize_timings(baseline_timings, baseline_rss),
        summarize_timings(current_timings, current_rss),
    )


def capture_version_output(bin_path: str) -> str:
    try:
        result = subprocess.run(
            [bin_path, "--version"],
            capture_output=True,
            text=True,
            check=False,
        )
        output = (result.stdout + result.stderr).strip()
        return output
    except Exception as exc:  # noqa: BLE001
        return f"error: {exc}"


def capture_binary_sha256(bin_path: str) -> Optional[str]:
    try:
        digest = hashlib.sha256()
        with open(bin_path, "rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()
    except Exception:
        return None


def capture_rustc_version() -> Tuple[str, Optional[str]]:
    try:
        result = subprocess.run(
            ["rustc", "-vV"],
            capture_output=True,
            text=True,
            check=False,
        )
        output = result.stdout.strip()
        host = None
        for line in output.splitlines():
            if line.startswith("host:"):
                host = line.split(":", 1)[1].strip()
        return output, host
    except Exception as exc:  # noqa: BLE001
        return f"error: {exc}", None


def capture_git_sha() -> Optional[str]:
    try:
        result = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            check=False,
        )
        sha = result.stdout.strip()
        return sha if sha else None
    except Exception:
        return None


def capture_trace(
    bin_path: str,
    command: str,
    base_env: Optional[Dict[str, str]] = None,
    cwd: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    """Run command with trace logging and capture the output."""
    env = (base_env or os.environ).copy()
    env["DCG_TRACE"] = "1"
    
    try:
        result = subprocess.run(
            [bin_path, "explain", command, "--format", "json"],
            capture_output=True,
            text=True,
            check=False,
            env=env,
            cwd=cwd,
        )
        if result.returncode != 0:
            return None
            
        try:
            payload = json.loads(result.stdout)
            return payload.get("trace")
        except json.JSONDecodeError:
            return None
            
    except Exception:
        return None


def build_cases() -> List[Dict[str, Any]]:
    return [
        {
            "id": "quick_reject",
            "description": "No pack keywords (fast allow)",
            "command": "ls -la",
            "env": {},
        },
        {
            "id": "safe_keyword",
            "description": "Keyword present, safe path",
            "command": "git status",
            "env": {},
        },
        {
            "id": "destructive_keyword",
            "description": "Keyword present, destructive match",
            "command": "git reset --hard",
            "env": {},
        },
        {
            "id": "heredoc_inline",
            "description": "Inline script trigger",
            "command": "python -c \"import os; os.system('rm -rf /')\"",
            "env": {},
        },
        {
            "id": "bypass",
            "description": "Bypass hook via DCG_BYPASS",
            "command": "git reset --hard",
            "env": {"DCG_BYPASS": "1"},
        },
        {
            "id": "snowflake_safe",
            "description": "Snowflake semantic scan, safe multi-statement SQL",
            "command": "snow sql -q 'SELECT 1; SHOW TABLES'",
            "env": {"DCG_PACKS": "database.snowflake"},
        },
        {
            "id": "snowflake_destructive",
            "description": "Snowflake semantic scan, destructive multi-statement SQL",
            "command": "snow sql -q 'DROP TABLE prod.users; DELETE FROM prod.audit'",
            "env": {"DCG_PACKS": "database.snowflake"},
        },
        {
            "id": "snowflake_unverified",
            "description": "Snowflake semantic scan, fail-closed templated SQL",
            "command": "snow sql -q 'SELECT {{ runtime_sql }}'",
            "env": {"DCG_PACKS": "database.snowflake"},
        },
    ]


def build_database_cli_cases(fixture: Path) -> List[Dict[str, Any]]:
    """Build the fixed analyzer-connected database CLI suite."""
    fixture_text = str(fixture)
    commands = [
        ("redis_inline", "redis-cli EVAL \"return redis.call('FLUSHALL')\" 0"),
        ("valkey_inline", "valkey-cli EVAL \"return redis.call('FLUSHALL')\" 0"),
        ("keydb_inline", "keydb-cli EVAL \"return redis.call('FLUSHALL')\" 0"),
        ("redis_file", f"redis-cli --eval {fixture_text}/danger.lua"),
        ("redis_stdin", "printf 'FLUSHALL\\n' | redis-cli"),
        ("psql_inline", "psql -c 'DROP TABLE users;'"),
        ("psql_file", f"psql -f {fixture_text}/danger.psql"),
        ("psql_stdin", "printf 'DROP TABLE users;\\n' | psql"),
        ("mysql_inline", "mysql -e 'DROP TABLE users;'"),
        ("mariadb_inline", "mariadb -e 'DROP TABLE users;'"),
        ("mysql_file", f"mysql -e 'source {fixture_text}/danger.mysql'"),
        ("mysql_stdin", "printf 'DROP TABLE users;\\n' | mysql"),
        ("mongo_inline", "mongosh --eval 'db.users.drop()'"),
        ("mongo_legacy_inline", "mongo --eval 'db.users.drop()'"),
        ("mongo_file", f"mongosh {fixture_text}/danger.mongodb"),
        ("mongo_stdin", "printf 'db.users.drop();\\n' | mongosh"),
        ("sqlite_inline", "sqlite3 app.db 'DROP TABLE users;'"),
        ("sqlite_file", f"sqlite3 app.db '.read {fixture_text}/danger.sqlite'"),
        ("sqlite_stdin", "printf 'DROP TABLE users;\\n' | sqlite3 app.db"),
    ]
    expected_allows = {"valkey_inline", "keydb_inline", "mariadb_inline"}
    return [
        {
            "id": case_id,
            "description": "Database CLI analyzer public-path decision",
            "command": command,
            "env": {},
            "expected_decision": "allow" if case_id in expected_allows else "deny",
        }
        for case_id, command in commands
    ]


def prepare_database_cli_fixture(root: Path) -> Dict[str, str]:
    fixture = root / "fixture"
    fixture.mkdir()
    payloads = {
        "danger.lua": "redis.call('FLUSHALL')\n",
        "danger.psql": "DROP TABLE users;\n",
        "danger.mysql": "DROP TABLE users;\n",
        "danger.mongodb": "db.users.drop()\n",
        "danger.sqlite": "DROP TABLE users;\n",
    }
    for name, payload in payloads.items():
        (fixture / name).write_text(payload, encoding="utf-8")

    config = root / "config.toml"
    config.write_text(
        "[packs]\n"
        "enabled = [\n"
        '  "database.redis",\n'
        '  "database.postgresql",\n'
        '  "database.mysql",\n'
        '  "database.mongodb",\n'
        '  "database.sqlite",\n'
        "]\n",
        encoding="utf-8",
    )
    isolated_home = root / "home"
    isolated_xdg = root / "xdg"
    isolated_tmp = root / "tmp"
    for path in [isolated_home, isolated_xdg, isolated_tmp]:
        path.mkdir()
    return {
        "DCG_CONFIG": str(config),
        "HOME": str(isolated_home),
        "USERPROFILE": str(isolated_home),
        "XDG_CONFIG_HOME": str(isolated_xdg),
        "TEMP": str(isolated_tmp),
        "TMP": str(isolated_tmp),
    }


def load_baseline(path: str) -> Dict[str, Any]:
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


_DATABASE_CLI_FILE_COMMAND_PARTS = {
    "redis_file": ("redis-cli --eval ", "", "danger.lua"),
    "psql_file": ("psql -f ", "", "danger.psql"),
    "mysql_file": ("mysql -e 'source ", "'", "danger.mysql"),
    "mongo_file": ("mongosh ", "", "danger.mongodb"),
    "sqlite_file": ("sqlite3 app.db '.read ", "'", "danger.sqlite"),
}


def canonical_database_cli_command(case_id: str, command: str) -> str:
    """Replace only a fixed database case's runner-created fixture root."""
    parts = _DATABASE_CLI_FILE_COMMAND_PARTS.get(case_id)
    if parts is None:
        return command
    prefix, suffix, filename = parts
    if not command.startswith(prefix) or not command.endswith(suffix):
        return command
    end = len(command) - len(suffix) if suffix else len(command)
    operand = command[len(prefix):end]
    normalized_operand = operand.replace("\\", "/")
    if not normalized_operand.endswith(f"/fixture/{filename}"):
        return command
    return f"{prefix}{{fixture}}/{filename}{suffix}"


def compare_database_cli_baselines(
    baseline_path: str,
    current_path: str,
    report_path: str,
) -> int:
    baseline = load_baseline(baseline_path)
    current = load_baseline(current_path)
    errors: List[str] = []

    if baseline.get("host") != current.get("host"):
        errors.append("host metadata differs")
    if baseline.get("rustc", {}).get("host") != current.get("rustc", {}).get("host"):
        errors.append("rustc host differs")
    for field in ["suite", "warmup", "runs"]:
        if baseline.get("method", {}).get(field) != current.get("method", {}).get(field):
            errors.append(f"method.{field} differs")
    if baseline.get("method", {}).get("suite") != "database-cli":
        errors.append("baseline is not a database-cli suite")
    if baseline.get("errors") or current.get("errors"):
        errors.append("one or both inputs record runner errors")

    baseline_cases = {case["id"]: case for case in baseline.get("cases", [])}
    current_cases = {case["id"]: case for case in current.get("cases", [])}
    if set(baseline_cases) != set(current_cases):
        missing = sorted(set(baseline_cases) - set(current_cases))
        extra = sorted(set(current_cases) - set(baseline_cases))
        errors.append(f"suite IDs differ (missing={missing}, extra={extra})")

    rows = []
    for case_id in sorted(set(baseline_cases) & set(current_cases)):
        baseline_command = canonical_database_cli_command(
            case_id,
            baseline_cases[case_id].get("command", ""),
        )
        current_command = canonical_database_cli_command(
            case_id,
            current_cases[case_id].get("command", ""),
        )
        if baseline_command != current_command:
            errors.append(f"{case_id}: command differs")
        if baseline_cases[case_id].get("expected_decision") != current_cases[case_id].get(
            "expected_decision"
        ):
            errors.append(f"{case_id}: expected_decision differs")
        before = float(baseline_cases[case_id]["metrics"]["p99_ms"])
        after = float(current_cases[case_id]["metrics"]["p99_ms"])
        limit = max(before * 1.10, before + 0.50)
        passed = after <= limit and after < 200.0
        if not passed:
            errors.append(
                f"{case_id}: p99 {after:.3f} ms exceeds limit {limit:.3f} ms or 200 ms ceiling"
            )
        rows.append((case_id, before, after, limit, passed))

    report = [
        "# Database CLI performance comparison",
        "",
        f"- Baseline: `{baseline_path}`",
        f"- Current: `{current_path}`",
        "",
        "| Case | Pre p99 (ms) | Post p99 (ms) | Limit (ms) | Result |",
        "|---|---:|---:|---:|---|",
    ]
    report.extend(
        f"| `{case_id}` | {before:.3f} | {after:.3f} | {limit:.3f} | {'PASS' if passed else 'FAIL'} |"
        for case_id, before, after, limit, passed in rows
    )
    if errors:
        report.extend(["", "## Blocking errors", ""])
        report.extend(f"- {error}" for error in errors)
    else:
        report.extend(["", "All database CLI p99 thresholds passed."])
    destination = Path(report_path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text("\n".join(report) + "\n", encoding="utf-8")
    return 1 if errors else 0


def build_perf_payload(
    bin_path: str,
    version_output: str,
    git_sha: Optional[str],
    paired_with: str,
    rustc_output: str,
    rustc_host: Optional[str],
    warmup: int,
    runs: int,
    pair_seed: int,
    results: List[Dict[str, Any]],
    errors: List[str],
) -> Dict[str, Any]:
    return {
        "schema_version": 1,
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "binary": {
            "path": bin_path,
            "version_output": version_output,
            "git_sha": git_sha,
            "paired_with": paired_with,
        },
        "rustc": {
            "version_output": rustc_output,
            "host": rustc_host,
        },
        "host": {
            "os": platform.system(),
            "release": platform.release(),
            "arch": platform.machine(),
        },
        "method": {
            "mode": "paired-process",
            "suite": "database-cli",
            "warmup": warmup,
            "runs": runs,
            "timer": "perf_counter_ns",
            "rss_method": "/usr/bin/time -v",
            "pair_seed": pair_seed,
            "notes": (
                "Randomized adjacent baseline/current invocation pairs in one fixture session. "
                "max_rss_kb measured separately via /usr/bin/time -v."
            ),
        },
        "cases": results,
        "errors": errors,
    }


def write_json_payload(path: str, payload: Dict[str, Any]) -> None:
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(
        json.dumps(payload, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )


def run_paired_database_cli(args: argparse.Namespace) -> int:
    baseline_bin = os.path.abspath(args.paired_baseline_bin)
    current_bin = os.path.abspath(args.bin)
    for label, bin_path in [("baseline", baseline_bin), ("current", current_bin)]:
        if not os.path.isfile(bin_path):
            print(f"error: {label} binary not found: {bin_path}", file=sys.stderr)
            return 1

    rustc_output, rustc_host = capture_rustc_version()
    baseline_results: List[Dict[str, Any]] = []
    current_results: List[Dict[str, Any]] = []
    errors: List[str] = []
    rng = random.Random(args.pair_seed)
    base_env = dict(os.environ)

    with tempfile.TemporaryDirectory(prefix="dcg-database-cli-paired-") as temp_root:
        root = Path(temp_root)
        suite_env = prepare_database_cli_fixture(root)
        cases = build_database_cli_cases(root / "fixture")
        for case in cases:
            env = base_env.copy()
            env.update(suite_env)
            env.update(case.get("env", {}))
            try:
                for bin_path in [baseline_bin, current_bin]:
                    verify_decision(
                        bin_path,
                        case["command"],
                        env,
                        temp_root,
                        case["expected_decision"],
                    )
                baseline_metrics, current_metrics = run_paired_case(
                    baseline_bin,
                    current_bin,
                    case["command"],
                    env,
                    args.warmup,
                    args.runs,
                    rng,
                    temp_root,
                )
                baseline_trace = None
                current_trace = None
                if not args.skip_trace:
                    baseline_trace = capture_trace(
                        baseline_bin,
                        case["command"],
                        env,
                        temp_root,
                    )
                    current_trace = capture_trace(
                        current_bin,
                        case["command"],
                        env,
                        temp_root,
                    )
                common = {
                    "id": case["id"],
                    "description": case["description"],
                    "command": case["command"],
                    "env": case.get("env", {}),
                    "expected_decision": case["expected_decision"],
                }
                baseline_results.append(
                    {**common, "metrics": baseline_metrics, "trace": baseline_trace}
                )
                current_results.append(
                    {**common, "metrics": current_metrics, "trace": current_trace}
                )
            except Exception as exc:  # noqa: BLE001
                errors.append(f"{case['id']}: {exc}")

    baseline_payload = build_perf_payload(
        baseline_bin,
        capture_version_output(baseline_bin),
        args.paired_baseline_label,
        current_bin,
        rustc_output,
        rustc_host,
        args.warmup,
        args.runs,
        args.pair_seed,
        baseline_results,
        errors,
    )
    current_payload = build_perf_payload(
        current_bin,
        capture_version_output(current_bin),
        capture_git_sha(),
        baseline_bin,
        rustc_output,
        rustc_host,
        args.warmup,
        args.runs,
        args.pair_seed,
        current_results,
        errors,
    )
    write_json_payload(args.paired_baseline_output, baseline_payload)
    write_json_payload(args.output, current_payload)
    return compare_database_cli_baselines(
        args.paired_baseline_output,
        args.output,
        args.comparison_report,
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate dcg perf baseline JSON")
    parser.add_argument("--bin", default="./target/release/dcg", help="Path to dcg binary")
    parser.add_argument("--output", help="Write JSON output to this file")
    parser.add_argument(
        "--suite",
        choices=["default", "database-cli"],
        default="default",
        help="Fixed command suite to measure",
    )
    parser.add_argument("--warmup", type=int, default=30, help="Warmup iterations per case")
    parser.add_argument("--runs", type=int, default=300, help="Measured iterations per case")
    parser.add_argument("--skip-trace", action="store_true", help="Skip explain trace capture")
    parser.add_argument("--compare-to", help="Pre-change database-cli baseline JSON")
    parser.add_argument("--current", help="Post-change database-cli baseline JSON")
    parser.add_argument("--comparison-report", help="Write comparison Markdown here")
    parser.add_argument(
        "--paired-baseline-bin",
        help="Measure this baseline binary adjacent to --bin in randomized pairs",
    )
    parser.add_argument(
        "--paired-baseline-output",
        help="Write the paired baseline JSON artifact here",
    )
    parser.add_argument(
        "--paired-baseline-label",
        help="Source revision label stored in the paired baseline artifact",
    )
    parser.add_argument(
        "--pair-seed",
        type=int,
        default=20260722,
        help="Deterministic randomized pair-order seed",
    )
    args = parser.parse_args()

    if args.paired_baseline_bin:
        if args.compare_to or args.current:
            parser.error("paired mode cannot be combined with --compare-to or --current")
        if args.suite != "database-cli":
            parser.error("paired mode requires --suite database-cli")
        if not args.output or not args.paired_baseline_output or not args.comparison_report:
            parser.error(
                "paired mode requires --output, --paired-baseline-output, and --comparison-report"
            )
        return run_paired_database_cli(args)

    comparison_args = [args.compare_to, args.current]
    if any(comparison_args) or args.comparison_report:
        if not all(comparison_args) or not args.comparison_report:
            parser.error("--compare-to, --current, and --comparison-report are required together")
        return compare_database_cli_baselines(
            args.compare_to,
            args.current,
            args.comparison_report,
        )

    if not os.path.isfile(args.bin):
        print(f"error: binary not found: {args.bin}", file=sys.stderr)
        return 1

    version_output = capture_version_output(args.bin)
    binary_sha256 = capture_binary_sha256(args.bin)
    rustc_output, rustc_host = capture_rustc_version()
    git_sha = capture_git_sha()

    args.bin = os.path.abspath(args.bin)
    base_env = dict(os.environ)
    results: List[Dict[str, Any]] = []
    errors: List[str] = []

    with tempfile.TemporaryDirectory(prefix="dcg-database-cli-") as temp_root:
        root = Path(temp_root)
        suite_env: Dict[str, str] = {}
        cwd = None
        cases = build_cases()
        if args.suite == "database-cli":
            suite_env = prepare_database_cli_fixture(root)
            cwd = temp_root
            cases = build_database_cli_cases(root / "fixture")

        for case in cases:
            env = base_env.copy()
            env.update(suite_env)
            env.update(case.get("env", {}))
            try:
                if args.suite == "database-cli":
                    verify_decision(
                        args.bin,
                        case["command"],
                        env,
                        cwd,
                        case["expected_decision"],
                    )
                metrics = run_case(
                    args.bin,
                    case["command"],
                    env,
                    args.warmup,
                    args.runs,
                    cwd,
                )
                trace = None
                if not args.skip_trace:
                    trace = capture_trace(args.bin, case["command"], env, cwd)
                results.append(
                    {
                        "id": case["id"],
                        "description": case["description"],
                        "command": case["command"],
                        "env": case.get("env", {}),
                        "expected_decision": case.get("expected_decision"),
                        "metrics": metrics,
                        "trace": trace,
                    }
                )
            except Exception as exc:  # noqa: BLE001
                errors.append(f"{case['id']}: {exc}")

    payload = {
        "schema_version": 1,
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "binary": {
            "path": args.bin,
            "version_output": version_output,
            "git_sha": git_sha,
            "sha256": binary_sha256,
        },
        "rustc": {
            "version_output": rustc_output,
            "host": rustc_host,
        },
        "host": {
            "os": platform.system(),
            "release": platform.release(),
            "arch": platform.machine(),
        },
        "method": {
            "mode": "process",
            "suite": args.suite,
            "warmup": args.warmup,
            "runs": args.runs,
            "timer": "perf_counter_ns",
            "rss_method": "/usr/bin/time -v",
            "notes": "Process-per-invocation timing. max_rss_kb measured via /usr/bin/time -v.",
        },
        "cases": results,
        "errors": errors,
    }

    output_json = json.dumps(payload, indent=2, sort_keys=True)
    if args.output:
        destination = Path(args.output)
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(output_json + "\n", encoding="utf-8")
    else:
        print(output_json)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Generate a perf baseline JSON artifact for dcg.

This script measures process-per-invocation latency for representative commands
and records p50/p95/p99/mean/throughput with basic build metadata.

Usage:
  ./scripts/perf_baseline.py --bin ./target/release/dcg --output perf/baselines/latest.json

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
"""

from __future__ import annotations

import argparse
import json
import os
import platform
from pathlib import Path
import statistics
import subprocess
import sys
import tempfile
import time
from typing import Any, Dict, List, Optional, Tuple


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
    result = subprocess.run(
        [bin_path],
        input=payload,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        check=False,
        env=env,
        cwd=cwd,
    )
    if not result.stdout.strip():
        decision = "allow"
    else:
        try:
            response = json.loads(result.stdout)
            decision = response["hookSpecificOutput"]["permissionDecision"]
        except (json.JSONDecodeError, KeyError, TypeError) as exc:
            raise RuntimeError("pre-check emitted an invalid hook response") from exc
    if decision != expected:
        raise RuntimeError(f"pre-check returned unexpected decision {decision!r}")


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
    timings_sorted = sorted(timings)

    mean_ms = sum(timings_sorted) / len(timings_sorted)
    throughput = 1000.0 / mean_ms if mean_ms > 0 else 0.0

    # Measure max RSS (single measurement after warmup)
    max_rss_kb = None
    if measure_rss:
        max_rss_kb = measure_max_rss_kb(bin_path, command, env, cwd)

    return {
        "p50_ms": statistics.median(timings_sorted),
        "p95_ms": percentile(timings_sorted, 95),
        "p99_ms": percentile(timings_sorted, 99),
        "mean_ms": mean_ms,
        "throughput_per_s": throughput,
        "sample_count": len(timings_sorted),
        "max_rss_kb": max_rss_kb,
    }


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
    args = parser.parse_args()

    comparison_args = [args.compare_to, args.current, args.comparison_report]
    if any(comparison_args):
        if not all(comparison_args):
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

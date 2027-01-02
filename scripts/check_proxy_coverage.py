#!/usr/bin/env python3
"""Per-module statement and branch coverage regression gate for proxies & helpers (#229).

Unmeasured child-process paths (intentionally NOT instrumented because helper
scripts always execute under ``python3 -I`` isolated mode per #217):
  - ``if __name__ == "__main__":`` entrypoints in ``dns_proxy_script.py``,
    ``control_server.py``, ``port_forwarder.py``, and ``detach_holder.py``.
    Their observable behavior (ready-file, SIGHUP reload/ack, SIGTERM exit,
    listener teardown, socket unlink, FD closure) is verified externally in
    the split ``tests/test_*_lifecycle.py`` suites.
  - Post-``pty.fork()`` child branch in ``process_runner._run_with_pty()``
    (execvp / stray-FD closing). Verified externally by checking ``EBADF`` on
    an unwhitelisted pipe FD and non-zero/127 exit codes in the child.
  - External C binaries (``xdg-dbus-proxy``, ``dbus-daemon``, ``bwrap``,
    ``pasta``, ``iptables``). Verified end-to-end by ``scripts/run_live_tests.py``.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]

# Floors are (min_statement_pct, min_branch_pct) calibrated after #229 improvements
# (baseline before #229: dbus_proxy 68%, control_server 75%, dns_proxy_script 75%,
# port_forwarder 40%, process_runner 45%, detach_holder 47%; total 61%).
COVERAGE_FLOORS: dict[str, tuple[float, float]] = {
    "src/bui/core/desktop/dbus_proxy.py": (85.0, 80.0),
    "src/bui/core/net/control_server.py": (80.0, 75.0),
    "src/bui/core/net/dns_proxy_script.py": (80.0, 75.0),
    "src/bui/core/net/pasta_bootstrap.py": (80.0, 75.0),
    "src/bui/core/net/port_forwarder.py": (78.0, 74.0),
    "src/bui/core/net/port_forward_client.py": (85.0, 82.0),
    "src/bui/core/process_runner.py": (70.0, 70.0),
    "src/bui/core/runtime/detach_holder.py": (72.0, 75.0),
    "src/bui/core/runtime/detach_launcher.py": (71.0, 70.0),
    "src/bui/core/runtime/launch_log.py": (78.0, 74.0),
}

UNMEASURED_NOTES: tuple[str, ...] = (
    "python3 -I child entrypoints (__main__) verified externally by subprocess lifecycle tests",
    "post-pty.fork() child exec/close path verified externally via EBADF probe & exit codes",
    "external C binaries (xdg-dbus-proxy, dbus-daemon, bwrap, pasta) verified via run_live_tests.py",
)

STANDALONE_TEST_FILES: tuple[str, ...] = (
    "tests/test_dns_proxy_lifecycle.py",
    "tests/test_dbus_proxy_lifecycle.py",
    "tests/test_port_forwarder_lifecycle.py",
    "tests/test_process_runner_lifecycle.py",
    "tests/test_port_forwarder.py",
    "tests/test_dns_proxy.py",
    "tests/test_net_control.py",
    "tests/test_dbus_proxy.py",
    "tests/test_command_execution.py",
    "tests/test_gui_launch_and_logs.py",
    "tests/test_runtime.py",
    "tests/test_batch5_security.py",
    "tests/test_batch6_security.py",
    "tests/test_final_audit_cleanup.py",
    "tests/test_audit.py",
    "tests/test_desktop.py",
    "tests/test_alpha5_batch3.py",
    "tests/test_alpha5_batch4.py",
    "tests/test_alpha5_batch5.py",
    "tests/test_alpha5_qa_batch1.py",
    "tests/test_alpha5_qa_batch3.py",
    "tests/test_alpha5_qa_batch4.py",
    "tests/test_pasta_bootstrap.py",
)


def _normalize_path(raw: str) -> str:
    return raw.replace("\\", "/")


def _find_file_entry(files: dict[str, dict], rel_path: str) -> dict | None:
    if rel_path in files:
        return files[rel_path]
    suffix = "/" + rel_path
    for key, val in files.items():
        if _normalize_path(key).endswith(suffix):
            return val
    return None


def _pct(covered: int, total: int) -> float:
    if total <= 0:
        return 100.0
    return (100.0 * covered) / total


def check_json_report(json_path: Path, *, show_gaps: bool = False) -> int:
    data = json.loads(json_path.read_text(encoding="utf-8"))
    files = data.get("files", {})
    failures: list[str] = []

    print(f"{'Module':<42} {'Stmt%':>7} {'Floor':>6} {'Br%':>7} {'Floor':>6} {'Comb%':>7}")
    print("-" * 80)

    total_stmts = total_cov_stmts = total_branches = total_cov_branches = 0
    for rel_path, (min_stmt, min_br) in COVERAGE_FLOORS.items():
        entry = _find_file_entry(files, rel_path)
        if entry is None:
            failures.append(f"Missing coverage data for {rel_path}")
            print(f"{rel_path:<42} {'MISSING':>7}")
            continue
        summary = entry.get("summary", {})
        stmts = int(summary.get("num_statements", 0))
        cov_stmts = int(summary.get("covered_lines", 0))
        branches = int(summary.get("num_branches", 0))
        cov_branches = int(summary.get("covered_branches", 0))
        comb = float(summary.get("percent_covered", _pct(cov_stmts + cov_branches, stmts + branches)))

        stmt_pct = _pct(cov_stmts, stmts)
        br_pct = _pct(cov_branches, branches)
        total_stmts += stmts
        total_cov_stmts += cov_stmts
        total_branches += branches
        total_cov_branches += cov_branches

        status = ""
        if stmt_pct < min_stmt:
            failures.append(f"{rel_path}: stmt {stmt_pct:.1f}% < floor {min_stmt:.1f}%")
            status = " [FAIL]"
        if br_pct < min_br:
            failures.append(f"{rel_path}: branch {br_pct:.1f}% < floor {min_br:.1f}%")
            status = " [FAIL]"
        print(
            f"{rel_path:<42} {stmt_pct:>6.1f}% {min_stmt:>5.1f}% "
            f"{br_pct:>6.1f}% {min_br:>5.1f}% {comb:>6.1f}%{status}"
        )
        if show_gaps:
            miss = entry.get("missing_lines", [])
            if miss:
                print(f"    missing lines: {miss[:25]}{' ...' if len(miss) > 25 else ''}")

    print("-" * 80)
    print(
        f"{'TOTAL':<42} {_pct(total_cov_stmts, total_stmts):>6.1f}% {'':>6} "
        f"{_pct(total_cov_branches, total_branches):>6.1f}% {'':>6} "
        f"{_pct(total_cov_stmts + total_cov_branches, total_stmts + total_branches):>6.1f}%"
    )
    print("\nDocumented unmeasured child-process paths (preserved -I isolation):")
    for note in UNMEASURED_NOTES:
        print(f"  - {note}")

    if failures:
        print("\nCoverage floor violations:", file=sys.stderr)
        for msg in failures:
            print(f"  ERROR: {msg}", file=sys.stderr)
        return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Enforce #229 proxy & helper coverage floors")
    parser.add_argument("--from-json", type=Path, default=None, help="Existing pytest-cov JSON report")
    parser.add_argument("--show-gaps", action="store_true", help="Print sample missing lines per module")
    args = parser.parse_args(argv)

    if args.from_json is not None:
        return check_json_report(args.from_json, show_gaps=args.show_gaps)

    with tempfile.TemporaryDirectory(prefix="bui-proxy-cov-") as tmp:
        report_path = Path(tmp) / "coverage.json"
        cov_args = [
            f"--cov={Path(p).with_suffix('').as_posix().removeprefix('src/').replace('/', '.')}"
            for p in COVERAGE_FLOORS
        ]
        cmd = [
            sys.executable,
            "-m",
            "pytest",
            *STANDALONE_TEST_FILES,
            *cov_args,
            "--cov-branch",
            f"--cov-report=json:{report_path}",
            "-q",
        ]
        rc = subprocess.run(cmd, cwd=str(REPO_ROOT)).returncode
        if rc != 0:
            return rc
        return check_json_report(report_path, show_gaps=args.show_gaps)


if __name__ == "__main__":
    raise SystemExit(main())

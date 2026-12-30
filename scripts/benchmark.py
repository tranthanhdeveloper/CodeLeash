#!/usr/bin/env python3
"""Reproducible performance & accuracy benchmark suite for CodeLeash (v4.0.0).

Usage:
    PYTHONPATH=src python3 scripts/benchmark.py
    PYTHONPATH=src python3 scripts/benchmark.py --repos /path/to/CodeLeash /path/to/MyProject
    PYTHONPATH=src python3 scripts/benchmark.py --json
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sqlite3
import statistics
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Callable

# Allow direct execution without PYTHONPATH
ROOT_DIR = Path(__file__).resolve().parents[1]
SRC_DIR = ROOT_DIR / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from codeleash import __version__
from codeleash.config import ServerConfig, load_config
from codeleash.failure_parser import parse_test_failures
from codeleash.indexer import CodeIndexer
from codeleash.policy import evaluate_file_compliance, load_policy
from codeleash.post_edit_pipeline import (
    VerifyRetryBudgetStore,
    audit_policy_freshness,
    compute_rule_precision_report,
    run_post_edit_hooks,
    summarize_session_trace,
)
from codeleash.quality_gate import QualityGateStore, compute_workspace_fingerprint
from codeleash.reloader import reload_code_modules
from codeleash.runner import CommandRunner
from codeleash.workflow import WorkflowStore


def _time_ms(fn: Callable[[], Any], iterations: int = 5) -> dict[str, Any]:
    samples: list[float] = []
    last_result: Any = None
    for _ in range(max(1, iterations)):
        t0 = time.perf_counter()
        last_result = fn()
        samples.append((time.perf_counter() - t0) * 1000.0)
    samples.sort()
    p95_idx = min(len(samples) - 1, int(round(0.95 * (len(samples) - 1))))
    return {
        "median_ms": round(statistics.median(samples), 2),
        "min_ms": round(samples[0], 2),
        "p95_ms": round(samples[p95_idx], 2),
        "iterations": len(samples),
        "last_result": last_result,
    }


def _pick_sample_file_and_symbol(repo_dir: Path, indexer: CodeIndexer) -> tuple[str | None, str | None]:
    conn = indexer._connect(str(repo_dir))
    try:
        file_row = conn.execute(
            "SELECT rel_path FROM files WHERE language IN ('python', 'typescript', 'javascript', 'swift') ORDER BY size DESC LIMIT 1"
        ).fetchone()
        sym_row = conn.execute(
            """
            SELECT symbol_name, COUNT(*) AS cnt
            FROM import_symbols
            GROUP BY symbol_name
            ORDER BY cnt DESC
            LIMIT 1
            """
        ).fetchone()
        if sym_row is None:
            sym_row = conn.execute(
                "SELECT name AS symbol_name FROM symbols WHERE kind IN ('function', 'class', 'method') LIMIT 1"
            ).fetchone()
        return (
            file_row["rel_path"] if file_row else None,
            sym_row["symbol_name"] if sym_row else None,
        )
    finally:
        conn.close()


def benchmark_repo(repo_path: Path, iterations: int = 5) -> dict[str, Any]:
    with tempfile.TemporaryDirectory() as tmp:
        state_dir = Path(tmp) / "indexes"
        indexer = CodeIndexer(state_dir=state_dir)

        # 1. Cold full index build
        t0 = time.perf_counter()
        cold = indexer.sync_project(str(repo_path))
        cold_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        # 2. Warm incremental sync (no-op)
        warm = _time_ms(lambda: indexer.sync_project(str(repo_path)), iterations=iterations)

        sample_file, sample_symbol = _pick_sample_file_and_symbol(repo_path, indexer)
        if repo_path.resolve() == ROOT_DIR.resolve():
            sample_file = "src/codeleash/tools/editor.py"
            sample_symbol = "load_policy"

        # 3. FTS5 find_reusable
        reusable = _time_ms(
            lambda: indexer.find_reusable(str(repo_path), query="config guard policy", limit=10),
            iterations=iterations,
        )

        # 4. Inverted-shingle find_duplicates
        dup_code = ""
        if sample_file and (repo_path / sample_file).is_file():
            dup_code = (repo_path / sample_file).read_text(encoding="utf-8", errors="replace")[:4000]
        duplicates = _time_ms(
            lambda: indexer.find_duplicates(
                str(repo_path),
                sample_file or "_probe.py",
                dup_code or "def helper(a, b):\n    return a + b\n",
                similarity_threshold=0.5,
                skip_sync=True,
            ),
            iterations=iterations,
        )

        # 5. Named get_symbol_impact
        impact = _time_ms(
            lambda: indexer.get_symbol_impact(str(repo_path), sample_symbol or "main"),
            iterations=iterations,
        )
        impact_res = impact["last_result"] or {}

        # 6. Single-pass evaluate_file_compliance
        compliance_ms: dict[str, Any] | None = None
        if sample_file and (repo_path / sample_file).is_file():
            src = (repo_path / sample_file).read_text(encoding="utf-8", errors="replace")
            pol = load_policy(str(repo_path), rel_path=sample_file)
            compliance_ms = _time_ms(
                lambda: evaluate_file_compliance(
                    str(repo_path),
                    sample_file,
                    src,
                    policy=pol,
                    indexer=indexer,
                    run_duplicate_check=True,
                    skip_sync=True,
                ),
                iterations=iterations,
            )

        return {
            "repo": repo_path.name,
            "path": str(repo_path),
            "files_indexed": cold.get("indexed_files", 0),
            "symbols_indexed": cold.get("indexed_symbols", 0),
            "cold_index_ms": cold_ms,
            "warm_sync_ms": warm["median_ms"],
            "warm_sync_p95_ms": warm["p95_ms"],
            "find_reusable_ms": reusable["median_ms"],
            "find_reusable_hits": len((reusable["last_result"] or {}).get("matches", [])),
            "find_duplicates_ms": duplicates["median_ms"],
            "symbol_impact_target": sample_symbol,
            "symbol_impact_ms": impact["median_ms"],
            "symbol_impact_imported_by": len(impact_res.get("imported_by", [])),
            "compliance_file": sample_file,
            "compliance_ms": compliance_ms["median_ms"] if compliance_ms else None,
        }


def benchmark_engine_primitives(iterations: int = 5) -> dict[str, Any]:
    with tempfile.TemporaryDirectory() as tmp:
        state_dir = Path(tmp) / "state"
        state_dir.mkdir()

        # 1. Hot reload latency
        reload_bench = _time_ms(lambda: reload_code_modules(), iterations=max(3, iterations))
        reloaded_mods, new_reg = reload_bench["last_result"]

        # 2. Workflow engine throughput (1 start + 6 advance steps = 7 SQLite WAL transactions)
        wf_store = WorkflowStore(state_dir=state_dir)

        def _full_workflow_cycle() -> dict[str, Any]:
            st = wf_store.start(project_dir=str(ROOT_DIR), goal="Benchmark cycle", template="implement")
            wf_id = st["workflow"]["workflow_id"]
            res = st
            for _ in range(6):
                res = wf_store.advance(workflow_id=wf_id, outcome="done", note="ok")
            return res

        wf_bench = _time_ms(_full_workflow_cycle, iterations=iterations)

        # 3. Structured failure parser on a 3,000-line mixed test log (v3.9.0)
        noisy_log = "\n".join(
            [
                "FAILED tests/test_core.py::test_alpha - AssertionError: expected 1 got 2",
                "src/service.py:42:5: F401 `os` imported but unused",
                "src/service.py:88: error: Incompatible types  [assignment]",
                "src/ui.ts(19,3): error TS2345: Type 'string' is not assignable.",
                "/App/View.swift:55:10: error: cannot find 'bar' in scope",
                *[f"[INFO] test_case_{i:04d} PASSED (0.002s)" for i in range(2995)],
            ]
        )
        fp_bench = _time_ms(lambda: parse_test_failures(noisy_log), iterations=iterations)

        # 4. Stateful Quality Gate fingerprint + SQLite check (v3.9.0)
        cfg = ServerConfig(allowed_roots=[str(ROOT_DIR)], audit_log_path=state_dir / "audit.jsonl")
        runner = CommandRunner(cfg)
        gate = QualityGateStore(state_dir=state_dir)
        gate_bench = _time_ms(
            lambda: gate.check(str(ROOT_DIR), compute_workspace_fingerprint(str(ROOT_DIR), runner)["fingerprint"]),
            iterations=iterations,
        )

        return {
            "version": __version__,
            "python": sys.version.split()[0],
            "hot_reload_ms": reload_bench["median_ms"],
            "hot_reload_p95_ms": reload_bench["p95_ms"],
            "hot_reload_modules": len(reloaded_mods),
            "hot_reload_tools": len(new_reg.list_tools()),
            "workflow_full_6step_cycle_ms": wf_bench["median_ms"],
            "workflow_per_tx_ms": round(wf_bench["median_ms"] / 7.0, 2),
            "failure_parser_3k_lines_ms": fp_bench["median_ms"],
            "failure_parser_hits": (fp_bench["last_result"] or {}).get("total_failures", 0),
            "quality_gate_fp_check_ms": gate_bench["median_ms"],
        }


def benchmark_harness_p1_p4(iterations: int = 5) -> dict[str, Any]:
    """Benchmark P1-P4 Harness Engineering primitives (hooks, retry budget, trace auditor, freshness, precision)."""
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        repo = root / "repo"
        repo.mkdir()
        state_dir = root / "state"
        state_dir.mkdir()

        # P1: Post-edit hook (local Python formatter script, shell=False)
        fmt_script = repo / "fmt_noop.py"
        fmt_script.write_text(
            "import pathlib, sys\n"
            "for p in sys.argv[1:]:\n"
            "    fp = pathlib.Path(p)\n"
            "    fp.write_text(fp.read_text().rstrip() + '\\n')\n",
            encoding="utf-8",
        )
        sample_py = repo / "sample.py"
        sample_py.write_text("x = 1\n", encoding="utf-8")
        cfg = ServerConfig(allowed_roots=[str(repo)], audit_log_path=state_dir / "audit.log")
        runner = CommandRunner(cfg, allow_agent_delegate=False)
        hook_policy = {
            "post_edit_hooks": [
                {"name": "fmt-noop", "cmd": ["python3", "fmt_noop.py", "{files}"], "globs": ["*.py"]},
            ]
        }
        hook_bench = _time_ms(
            lambda: run_post_edit_hooks(str(repo), ["sample.py"], hook_policy, runner),
            iterations=iterations,
        )

        # P2: VerifyRetryBudgetStore (fail + dedupe + pass = 3 BEGIN IMMEDIATE SQLite WAL tx)
        retry_store = VerifyRetryBudgetStore(state_dir)

        def _retry_cycle() -> dict[str, Any]:
            retry_store.record_failure(str(repo), "pipeline:fast", failure_signature="sig_a", job_id="job_1", max_retries=2)
            retry_store.record_failure(str(repo), "pipeline:fast", failure_signature="sig_a", job_id="job_1", max_retries=2)
            return retry_store.record_pass(str(repo), "pipeline:fast")

        retry_bench = _time_ms(_retry_cycle, iterations=iterations)

        # P3a: Execution trace auditor on 500 JSONL audit events
        audit_log = state_dir / "audit.log"
        lines = [
            json.dumps({"event": "apply_patch", "cwd": str(repo), "file": f"mod_{i % 20}.py", "duration_sec": 0.012})
            for i in range(495)
        ] + [
            json.dumps({"event": "rollback_checkpoint", "cwd": str(repo), "file": "mod_1.py"}),
            json.dumps({"event": "apply_patch", "cwd": str(repo), "file": ".mcp-policy.json", "allow_violations": True}),
            json.dumps({"event": "run_verify", "cwd": str(repo), "cmd": ["python3", "-m", "unittest"], "duration_sec": 0.8}),
        ]
        audit_log.write_text("\n".join(lines) + "\n", encoding="utf-8")
        trace_bench = _time_ms(lambda: summarize_session_trace(audit_log, str(repo)), iterations=iterations)

        # P3b: Rule precision report across 200 feedback rows
        fb_rows = [
            {
                "tool_name": "check_compliance" if i % 2 == 0 else "apply_patch",
                "category": "false_positive_rule" if i % 10 == 0 else "ergonomics",
                "status": "open" if i % 3 == 0 else "resolved",
                "summary": f"Sample report #{i}",
            }
            for i in range(200)
        ]
        precision_bench = _time_ms(lambda: compute_rule_precision_report(fb_rows), iterations=iterations)

        # P4: Policy & context freshness audit on live CodeLeash repo
        pol = load_policy(str(ROOT_DIR))
        freshness_bench = _time_ms(lambda: audit_policy_freshness(str(ROOT_DIR), pol), iterations=iterations)

        return {
            "post_edit_hook_ms": hook_bench["median_ms"],
            "post_edit_hook_p95_ms": hook_bench["p95_ms"],
            "retry_budget_3tx_ms": retry_bench["median_ms"],
            "retry_budget_per_tx_ms": round(retry_bench["median_ms"] / 3.0, 2),
            "trace_auditor_500events_ms": trace_bench["median_ms"],
            "trace_auditor_anomalies": len((trace_bench["last_result"] or {}).get("anomalies") or []),
            "rule_precision_200rows_ms": precision_bench["median_ms"],
            "policy_freshness_ms": freshness_bench["median_ms"],
            "policy_freshness_ok": bool((freshness_bench["last_result"] or {}).get("ok")),
        }


def _summarize_samples(samples_ms: list[float]) -> dict[str, Any]:
    ordered = sorted(samples_ms)
    p95_idx = min(len(ordered) - 1, int(round(0.95 * (len(ordered) - 1))))
    return {
        "count": len(ordered),
        "p50_ms": round(statistics.median(ordered), 2),
        "p95_ms": round(ordered[p95_idx], 2),
        "max_ms": round(ordered[-1], 2),
    }


def audit_live_logs(state_dir: Path | None = None, limit: int = 1000) -> dict[str, Any]:
    """Read real ~/.local/state/codeleash logs, jobs & telemetry to compare live timings vs benchmarks."""
    cfg = load_config()
    audit_log = (state_dir / "audit.jsonl") if state_dir is not None else cfg.audit_log_path
    base = state_dir or audit_log.parent
    report: dict[str, Any] = {
        "state_dir": str(base),
        "audit_log_path": str(audit_log),
        "audit_log_exists": audit_log.is_file(),
        "hot_reloads": {},
        "mcp_tools_by_name": {},
        "audit_event_counts": {},
        "audit_events_by_type": {},
        "jobs_summary": {},
        "jobs_by_name": {},
        "conversation_telemetry": {},
    }

    # 1. server.log hot-reload timings
    server_log = base / "server.log"
    reload_ms: list[float] = []
    if server_log.is_file():
        try:
            for line in server_log.read_text(encoding="utf-8", errors="replace").splitlines()[-limit:]:
                m = re.search(r"Hot reload OK \(([0-9.]+)ms\)", line)
                if m:
                    reload_ms.append(float(m.group(1)))
        except OSError:
            pass
    if reload_ms:
        report["hot_reloads"] = _summarize_samples(reload_ms)

    # 2. audit.jsonl command / event / MCP tool durations
    by_event: dict[str, list[float]] = {}
    by_tool: dict[str, list[float]] = {}
    event_counts: dict[str, int] = {}
    if audit_log.is_file():
        try:
            for raw in audit_log.read_text(encoding="utf-8", errors="replace").splitlines()[-limit:]:
                raw = raw.strip()
                if not raw:
                    continue
                try:
                    ev = json.loads(raw)
                except json.JSONDecodeError:
                    continue
                if not isinstance(ev, dict):
                    continue
                dur_s = ev.get("duration_sec")
                dur_ms = ev.get("duration_ms") or ev.get("elapsed_ms")
                sample_ms: float | None = None
                if isinstance(dur_ms, (int, float)) and not isinstance(dur_ms, bool):
                    sample_ms = float(dur_ms)
                elif isinstance(dur_s, (int, float)) and not isinstance(dur_s, bool):
                    sample_ms = float(dur_s) * 1000.0

                if ev.get("event") == "tool_call" and ev.get("tool"):
                    tname = str(ev["tool"])
                    event_counts[f"tool:{tname}"] = event_counts.get(f"tool:{tname}", 0) + 1
                    if sample_ms is not None:
                        by_tool.setdefault(tname, []).append(sample_ms)
                    continue

                raw_cmd = ev.get("cmd")
                if ev.get("event") or ev.get("tool"):
                    name = str(ev.get("event") or ev.get("tool"))
                elif isinstance(raw_cmd, list) and raw_cmd:
                    name = " ".join(str(x) for x in raw_cmd[:2])
                else:
                    name = "command"
                event_counts[name] = event_counts.get(name, 0) + 1
                if sample_ms is not None:
                    by_event.setdefault(name, []).append(sample_ms)
        except OSError:
            pass
    report["mcp_tools_by_name"] = {
        k: _summarize_samples(v) for k, v in sorted(by_tool.items(), key=lambda kv: -len(kv[1]))[:20]
    }
    report["audit_event_counts"] = dict(sorted(event_counts.items(), key=lambda kv: -kv[1])[:15])
    report["audit_events_by_type"] = {
        k: _summarize_samples(v) for k, v in sorted(by_event.items(), key=lambda kv: -len(kv[1]))[:12]
    }

    # 3. jobs/*.json completed background job durations
    jobs_dir = base / "jobs"
    jobs_by_name: dict[str, list[float]] = {}
    total_jobs = 0
    passed_jobs = 0
    failed_jobs = 0
    if jobs_dir.is_dir():
        for jf in sorted(jobs_dir.glob("*.json"))[-limit:]:
            try:
                data = json.loads(jf.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            if not isinstance(data, dict) or data.get("status") == "running":
                continue
            total_jobs += 1
            if data.get("exit_code") == 0:
                passed_jobs += 1
            elif data.get("exit_code") is not None:
                failed_jobs += 1
            started = data.get("started_at")
            ended = data.get("ended_at") or data.get("finished_at")
            dur = data.get("duration_sec")
            if dur is None and isinstance(started, (int, float)) and isinstance(ended, (int, float)):
                dur = max(0.0, ended - started)
            if isinstance(dur, (int, float)) and not isinstance(dur, bool):
                jname = str(data.get("name") or (data.get("command") or ["job"])[0])[:48]
                jobs_by_name.setdefault(jname, []).append(float(dur) * 1000.0)
    report["jobs_summary"] = {"total": total_jobs, "passed": passed_jobs, "failed": failed_jobs}
    report["jobs_by_name"] = {
        k: _summarize_samples(v) for k, v in sorted(jobs_by_name.items(), key=lambda kv: -len(kv[1]))[:12]
    }

    # 4. workflows/workflows.db conversation_metrics summary
    wf_db = base / "workflows" / "workflows.db"
    if wf_db.is_file():
        try:
            conn = sqlite3.connect(str(wf_db), timeout=2.0)
            conn.row_factory = sqlite3.Row
            tables = {r["name"] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
            if "conversation_metrics" in tables:
                row = conn.execute(
                    """
                    SELECT
                        COUNT(*) AS conversations,
                        COALESCE(SUM(total_patches), 0) AS total_patches,
                        COALESCE(SUM(compliance_rollbacks), 0) AS compliance_rollbacks,
                        COALESCE(SUM(checkpoint_rollbacks), 0) AS checkpoint_rollbacks,
                        COALESCE(SUM(passed_test_runs), 0) AS passed_test_runs,
                        COALESCE(SUM(failed_test_runs), 0) AS failed_test_runs,
                        COALESCE(SUM(test_fix_loops), 0) AS test_fix_loops
                    FROM conversation_metrics
                    """
                ).fetchone()
                if row:
                    report["conversation_telemetry"] = dict(row)
            conn.close()
        except sqlite3.Error:
            pass

    return report


def _is_accessible_dir(p: Path) -> bool:
    try:
        return p.is_dir() and os.access(p, os.R_OK | os.X_OK)
    except OSError:
        return False


def benchmark_synthetic_scale(num_files: int = 500, iterations: int = 5) -> dict[str, Any]:
    """Generate a realistic multi-language monorepo (Python + TypeScript + Swift) to stress-test scale."""
    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp) / f"synthetic-{num_files}f"
        (repo / "backend").mkdir(parents=True)
        (repo / "frontend").mkdir(parents=True)
        (repo / "ios").mkdir(parents=True)

        (repo / "backend" / "core_policy.py").write_text(
            "def load_policy(path: str) -> dict:\n    return {'path': path}\n"
            "def validate_guard(root: str) -> bool:\n    return bool(root)\n",
            encoding="utf-8",
        )

        for i in range(num_files):
            mod = i % 3
            if mod == 0:
                (repo / "backend" / f"service_{i:04d}.py").write_text(
                    "from backend.core_policy import load_policy, validate_guard\n\n"
                    f"class ServiceHandler{i}:\n"
                    f"    def compute_metric_{i}(self, items: list[int]) -> int:\n"
                    f"        cfg = load_policy('svc_{i}')\n"
                    f"        total = sum(x * {(i % 7) + 1} for x in items)\n"
                    f"        return total if validate_guard(cfg['path']) else 0\n\n"
                    f"def helper_transform_{i}(value: str) -> str:\n"
                    f"    return value.strip().lower() + '_{i}'\n",
                    encoding="utf-8",
                )
            elif mod == 1:
                (repo / "frontend" / f"widget_{i:04d}.ts").write_text(
                    f"import {{ load_policy }} from '../backend/core_policy';\n"
                    f"export interface WidgetProps{i} {{ id: string; count: number; }}\n"
                    f"export function renderWidget{i}(props: WidgetProps{i}): string {{\n"
                    f"  const p = load_policy(props.id);\n"
                    f"  return `${{props.id}}-${{props.count}}-${{String(p)}}`;\n"
                    f"}}\n",
                    encoding="utf-8",
                )
            else:
                (repo / "ios" / f"ViewModel_{i:04d}.swift").write_text(
                    "import Foundation\n\n"
                    f"final class FeatureViewModel{i} {{\n"
                    f"    func formatTitle{i}(_ raw: String) -> String {{\n"
                    f"        return raw.trimmingCharacters(in: .whitespacesAndNewlines) + \"_{i}\"\n"
                    f"    }}\n"
                    f"}}\n",
                    encoding="utf-8",
                )

        res = benchmark_repo(repo, iterations=iterations)
        res["repo"] = f"synthetic-{num_files}f"
        return res


def main() -> int:
    parser = argparse.ArgumentParser(description="Benchmark CodeLeash performance and accuracy.")
    parser.add_argument("--repos", nargs="*", help="List of repo directories to benchmark.")
    parser.add_argument("--scale-files", type=int, default=500, help="Synthetic monorepo file count (0 to skip, default: 500).")
    parser.add_argument("--iterations", type=int, default=5, help="Iterations per metric (default: 5).")
    parser.add_argument("--compare-logs", action="store_true", help="Include live ~/.local/state/codeleash log timings.")
    parser.add_argument("--json", action="store_true", help="Output raw JSON report.")
    args = parser.parse_args()

    if args.repos:
        repo_paths = [Path(p).expanduser().resolve() for p in args.repos if _is_accessible_dir(Path(p).expanduser())]
    else:
        candidates = [ROOT_DIR]
        repo_paths = [p.resolve() for p in candidates if _is_accessible_dir(p)]

    engine = benchmark_engine_primitives(iterations=args.iterations)
    harness_p1_p4 = benchmark_harness_p1_p4(iterations=args.iterations)
    repos = [benchmark_repo(p, iterations=args.iterations) for p in repo_paths]
    if args.scale_files > 0:
        repos.append(benchmark_synthetic_scale(num_files=args.scale_files, iterations=args.iterations))

    report: dict[str, Any] = {"engine": engine, "harness_p1_p4": harness_p1_p4, "repos": repos}
    if args.compare_logs:
        report["live_logs"] = audit_live_logs()
    if args.json:
        print(json.dumps(report, indent=2))
        return 0

    print(f"=== CodeLeash v{engine['version']} Benchmark (Python {engine['python']}) ===")
    print(
        f"Hot Reload: {engine['hot_reload_ms']} ms (p95: {engine['hot_reload_p95_ms']} ms) "
        f"[{engine['hot_reload_modules']} modules, {engine['hot_reload_tools']} tools]"
    )
    print(
        f"Workflow 6-step cycle (7 SQLite WAL tx): {engine['workflow_full_6step_cycle_ms']} ms "
        f"({engine['workflow_per_tx_ms']} ms/tx)"
    )
    print(
        f"Failure Parser (3,000-line log): {engine['failure_parser_3k_lines_ms']} ms "
        f"(extracted {engine['failure_parser_hits']} structured failures)"
    )
    print(
        f"Stateful Quality Gate (git fingerprint + SQLite check): {engine['quality_gate_fp_check_ms']} ms"
    )
    print(
        f"Harness P1-P4: post_edit_hook={harness_p1_p4['post_edit_hook_ms']} ms | "
        f"retry_budget_3tx={harness_p1_p4['retry_budget_3tx_ms']} ms ({harness_p1_p4['retry_budget_per_tx_ms']} ms/tx) | "
        f"trace_auditor_500={harness_p1_p4['trace_auditor_500events_ms']} ms | "
        f"rule_precision_200={harness_p1_p4['rule_precision_200rows_ms']} ms | "
        f"policy_freshness={harness_p1_p4['policy_freshness_ms']} ms"
    )
    print()
    header = (
        f"{'Repo':<18} {'Files':>6} {'Syms':>7} {'Cold(ms)':>9} {'Warm(ms)':>9} "
        f"{'Reuse(ms)':>10} {'Dup(ms)':>8} {'Impact(ms)':>11} {'Comply(ms)':>11}"
    )
    print(header)
    print("-" * len(header))
    for r in repos:
        comp = f"{r['compliance_ms']:.2f}" if r["compliance_ms"] is not None else "n/a"
        print(
            f"{r['repo']:<18} {r['files_indexed']:>6} {r['symbols_indexed']:>7} "
            f"{r['cold_index_ms']:>9.2f} {r['warm_sync_ms']:>9.2f} "
            f"{r['find_reusable_ms']:>10.2f} {r['find_duplicates_ms']:>8.2f} "
            f"{r['symbol_impact_ms']:>11.2f} {comp:>11}"
        )
        print(
            f"   -> impact('{r['symbol_impact_target']}'): imported_by={r['symbol_impact_imported_by']}, "
            f"reusable_hits={r['find_reusable_hits']}, compliance_file={r['compliance_file']}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

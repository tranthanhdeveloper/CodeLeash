#!/usr/bin/env python3
"""Reproducible performance & accuracy benchmark suite for CodeLeash (v4.0.0).

Usage:
    PYTHONPATH=src python3 scripts/benchmark.py
    PYTHONPATH=src python3 scripts/benchmark.py --repos /Users/thanhtran/devs/CodeLeash /Users/thanhtran/devs/LumaWake
    PYTHONPATH=src python3 scripts/benchmark.py --json
"""

from __future__ import annotations

import argparse
import json
import os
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

from local_dev_mcp import __version__
from local_dev_mcp.config import ServerConfig
from local_dev_mcp.failure_parser import parse_test_failures
from local_dev_mcp.indexer import CodeIndexer
from local_dev_mcp.policy import evaluate_file_compliance, load_policy
from local_dev_mcp.quality_gate import QualityGateStore, compute_workspace_fingerprint
from local_dev_mcp.reloader import reload_code_modules
from local_dev_mcp.runner import CommandRunner
from local_dev_mcp.workflow import WorkflowStore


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
            sample_file = "src/local_dev_mcp/tools/editor.py"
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
    parser.add_argument("--json", action="store_true", help="Output raw JSON report.")
    args = parser.parse_args()

    if args.repos:
        repo_paths = [Path(p).expanduser().resolve() for p in args.repos if _is_accessible_dir(Path(p).expanduser())]
    else:
        candidates = [
            ROOT_DIR,
            Path("/Users/thanhtran/devs/LumaWake"),
            Path("/Users/thanhtran/devs/StockAnalyzer"),
        ]
        repo_paths = [p.resolve() for p in candidates if _is_accessible_dir(p)]

    engine = benchmark_engine_primitives(iterations=args.iterations)
    repos = [benchmark_repo(p, iterations=args.iterations) for p in repo_paths]
    if args.scale_files > 0:
        repos.append(benchmark_synthetic_scale(num_files=args.scale_files, iterations=args.iterations))

    report = {"engine": engine, "repos": repos}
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

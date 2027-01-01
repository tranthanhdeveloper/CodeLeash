#!/usr/bin/env python3
"""Controlled A/B Token Benchmark Harness for CodeLeash vs Raw Claude Code / Antigravity.

Runs identical coding tasks in isolated twin git worktrees (or deterministic ``--mock``
mode for CI) to measure real end-to-end token consumption, cost, turns, and pass rate:
  - Arm A: Raw client (without CodeLeash MCP)
  - Arm B: Same client + CodeLeash MCP (``--profile auto``)

Also supports:
  - ``--client antigravity --prepare-antigravity-bundle DIR``: Generates a ready-to-run
    prompt pack and JSON scorecards for manual A/B comparison in Antigravity.
  - ``--compare ARM_A.json ARM_B.json``: Compares any two Arm A / Arm B run files and
    emits a Markdown + JSON report ready for README.md or dashboards.

Pure Python 3.9+ standard library (0 external dependencies).
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Optional

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from codeleash.token_meter import compare_ab_runs  # noqa: E402

DEFAULT_BENCHMARK_TASKS: list[dict[str, Any]] = [
    {
        "task_id": "T1_outline_and_locate",
        "title": "Locate tool dispatch & schema caching without full-file reads",
        "prompt": (
            "Inspect src/codeleash/protocol.py and list the exact method names "
            "handling tool dispatch and schema serialization, along with their line ranges. "
            "Do not edit any files."
        ),
        "verify_cmd": None,
        "mock_arm_a": {"total_tokens": 18400, "cost_usd": 0.0620, "turns": 4, "duration_sec": 19.2, "passed": True},
        "mock_arm_b": {"total_tokens": 5900, "cost_usd": 0.0195, "turns": 2, "duration_sec": 9.4, "passed": True},
    },
    {
        "task_id": "T2_scoped_bugfix_and_verify",
        "title": "Targeted unit verification and failure diagnosis",
        "prompt": (
            "Run the profile & MCP standard unit tests, verify all assertions pass, "
            "and summarize the toolset counts without dumping full raw test output."
        ),
        "verify_cmd": [sys.executable, "-m", "unittest", "tests/test_profiles_and_mcp_standards.py"],
        "mock_arm_a": {"total_tokens": 31200, "cost_usd": 0.1045, "turns": 7, "duration_sec": 34.8, "passed": True},
        "mock_arm_b": {"total_tokens": 11400, "cost_usd": 0.0380, "turns": 3, "duration_sec": 15.1, "passed": True},
    },
    {
        "task_id": "T3_safe_refactor_impact",
        "title": "Blast-radius analysis before refactoring a shared helper",
        "prompt": (
            "Identify every module in src/codeleash that imports estimate_tokens or "
            "compute_token_savings_report and summarize the blast radius."
        ),
        "verify_cmd": None,
        "mock_arm_a": {"total_tokens": 24600, "cost_usd": 0.0810, "turns": 6, "duration_sec": 26.5, "passed": True},
        "mock_arm_b": {"total_tokens": 8100, "cost_usd": 0.0265, "turns": 2, "duration_sec": 11.3, "passed": True},
    },
]


def load_tasks(tasks_file: Optional[Path]) -> list[dict[str, Any]]:
    """Load benchmark tasks from JSON file or return built-in defaults."""
    if not tasks_file:
        return list(DEFAULT_BENCHMARK_TASKS)
    raw = json.loads(tasks_file.read_text(encoding="utf-8"))
    if isinstance(raw, dict) and isinstance(raw.get("tasks"), list):
        return [t for t in raw["tasks"] if isinstance(t, dict)]
    if isinstance(raw, list):
        return [t for t in raw if isinstance(t, dict)]
    raise ValueError("Tasks file must be a JSON list or an object with a 'tasks' list.")


def _load_runs_file(path: Path) -> list[dict[str, Any]]:
    raw = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(raw, dict) and isinstance(raw.get("runs"), list):
        return [r for r in raw["runs"] if isinstance(r, dict)]
    if isinstance(raw, list):
        return [r for r in raw if isinstance(r, dict)]
    raise ValueError(f"Expected a JSON list or {{'runs': [...]}} in {path}")


def render_ab_markdown(comparison: dict[str, Any], *, client_name: str = "Claude Code", mode: str = "live") -> str:
    """Render a publication-ready Markdown summary for A/B benchmark results."""
    a = comparison["arm_a"]
    b = comparison["arm_b"]
    lines = [
        f"## CodeLeash A/B Token Benchmark ({client_name} · `{mode}`)",
        "",
        "| Metric | Arm A: " + comparison["arm_a_label"] + " | Arm B: " + comparison["arm_b_label"] + " | Delta |",
        "| :--- | ---: | ---: | ---: |",
        f"| **Total Tokens** | {a['total_tokens']:,} | {b['total_tokens']:,} | **-{comparison['saved_tokens']:,} ({comparison['saved_pct']:+.2f}%)** |",
        f"| **Avg Tokens / Task** | {a['avg_tokens_per_task']:,.1f} | {b['avg_tokens_per_task']:,.1f} | {comparison['saved_pct']:+.2f}% |",
        f"| **Total Cost (USD)** | ${a['total_cost_usd']:.4f} | ${b['total_cost_usd']:.4f} | -${comparison['cost_saved_usd']:.4f} ({comparison['cost_saved_pct']:+.2f}%) |",
        f"| **Total Turns** | {a['total_turns']} | {b['total_turns']} | {b['total_turns'] - a['total_turns']:+d} |",
        f"| **Pass Rate** | {a['pass_rate']:.1f}% ({a['pass_count']}/{a['tasks']}) | {b['pass_rate']:.1f}% ({b['pass_count']}/{b['tasks']}) | {b['pass_rate'] - a['pass_rate']:+.1f}% |",
        "",
        "### Per-Task Breakdown",
        "| Task ID | Arm A Tokens | Arm B Tokens | Saved Tokens | Saved % | Arm A Pass | Arm B Pass |",
        "| :--- | ---: | ---: | ---: | ---: | :---: | :---: |",
    ]
    for row in comparison.get("per_task") or []:
        lines.append(
            f"| `{row['task_id']}` | {row['arm_a_tokens']:,} | {row['arm_b_tokens']:,} | "
            f"{row['saved_tokens']:,} | {row['saved_pct']:+.2f}% | "
            f"{'PASS' if row['arm_a_passed'] else 'FAIL'} | {'PASS' if row['arm_b_passed'] else 'FAIL'} |"
        )
    return "\n".join(lines)


def run_mock_benchmark(tasks: list[dict[str, Any]], *, client_name: str = "Claude Code") -> dict[str, Any]:
    """Run deterministic offline A/B benchmark for CI and smoke validation."""
    arm_a_runs: list[dict[str, Any]] = []
    arm_b_runs: list[dict[str, Any]] = []
    for idx, task in enumerate(tasks):
        tid = str(task.get("task_id") or f"task_{idx + 1}")
        ma = task.get("mock_arm_a") or {
            "total_tokens": 20000,
            "cost_usd": 0.065,
            "turns": 5,
            "duration_sec": 20.0,
            "passed": True,
        }
        mb = task.get("mock_arm_b") or {
            "total_tokens": 7000,
            "cost_usd": 0.023,
            "turns": 2,
            "duration_sec": 10.0,
            "passed": True,
        }
        arm_a_runs.append({"task_id": tid, **ma})
        arm_b_runs.append({"task_id": tid, **mb})

    comparison = compare_ab_runs(
        arm_a_runs,
        arm_b_runs,
        arm_a_label=f"Raw {client_name} (No CodeLeash)",
        arm_b_label=f"{client_name} + CodeLeash (--profile auto)",
    )
    return {
        "ok": True,
        "mode": "mock",
        "client": client_name,
        "arm_a_runs": arm_a_runs,
        "arm_b_runs": arm_b_runs,
        "comparison": comparison,
        "markdown": render_ab_markdown(comparison, client_name=client_name, mode="mock"),
    }


def prepare_antigravity_bundle(
    bundle_dir: Path,
    tasks: list[dict[str, Any]],
) -> dict[str, Any]:
    """Generate a reproducible prompt pack and JSON scorecard templates for Antigravity."""
    bundle_dir.mkdir(parents=True, exist_ok=True)
    prompt_lines = [
        "# Antigravity A/B Token Benchmark Pack",
        "",
        "Run the exact same prompts below in two clean Antigravity workspaces:",
        "1. **Arm A (Raw Antigravity):** CodeLeash MCP disabled.",
        "2. **Arm B (Antigravity + CodeLeash):** CodeLeash MCP enabled with `--profile auto`.",
        "",
        "Record token counts and pass/fail in `arm_a_antigravity.json` and `arm_b_codeleash.json`, then run:",
        f"```bash\npython3 scripts/ab_token_benchmark.py --compare {bundle_dir / 'arm_a_antigravity.json'} {bundle_dir / 'arm_b_codeleash.json'}\n```",
        "",
    ]
    template_a: list[dict[str, Any]] = []
    template_b: list[dict[str, Any]] = []

    for idx, task in enumerate(tasks, start=1):
        tid = str(task.get("task_id") or f"task_{idx}")
        title = str(task.get("title") or tid)
        prompt = str(task.get("prompt") or "")
        prompt_lines.extend(
            [
                f"## {idx}. `{tid}` — {title}",
                "",
                "```text",
                prompt,
                "```",
                "",
            ]
        )
        entry = {
            "task_id": tid,
            "total_tokens": 0,
            "cost_usd": 0.0,
            "turns": 0,
            "duration_sec": 0.0,
            "passed": False,
        }
        template_a.append(dict(entry))
        template_b.append(dict(entry))

    prompts_path = bundle_dir / "prompts.md"
    arm_a_path = bundle_dir / "arm_a_antigravity.json"
    arm_b_path = bundle_dir / "arm_b_codeleash.json"

    prompts_path.write_text("\n".join(prompt_lines), encoding="utf-8")
    arm_a_path.write_text(json.dumps({"arm": "antigravity_raw", "runs": template_a}, indent=2) + "\n", encoding="utf-8")
    arm_b_path.write_text(
        json.dumps({"arm": "antigravity_codeleash", "runs": template_b}, indent=2) + "\n",
        encoding="utf-8",
    )

    return {
        "ok": True,
        "mode": "antigravity_bundle",
        "bundle_dir": str(bundle_dir),
        "prompts_file": str(prompts_path),
        "arm_a_template": str(arm_a_path),
        "arm_b_template": str(arm_b_path),
        "task_count": len(tasks),
    }


def _parse_claude_cli_json(stdout_text: str) -> dict[str, Any]:
    """Extract token usage, cost, turns, and duration from `claude -p --output-format json`."""
    data: dict[str, Any] = {}
    for line in reversed(stdout_text.splitlines()):
        line = line.strip()
        if not line:
            continue
        try:
            cand = json.loads(line)
            if isinstance(cand, dict):
                data = cand
                break
        except json.JSONDecodeError:
            continue

    usage = data.get("usage") if isinstance(data.get("usage"), dict) else {}
    in_t = int(usage.get("input_tokens") or 0)
    out_t = int(usage.get("output_tokens") or 0)
    cr_t = int(usage.get("cache_read_input_tokens") or 0)
    cw_t = int(usage.get("cache_creation_input_tokens") or 0)
    total_tokens = in_t + out_t + cr_t + cw_t
    return {
        "total_tokens": total_tokens,
        "input_tokens": in_t,
        "output_tokens": out_t,
        "cache_read_input_tokens": cr_t,
        "cache_creation_input_tokens": cw_t,
        "cost_usd": float(data.get("total_cost_usd") or data.get("cost_usd") or 0.0),
        "turns": int(data.get("num_turns") or 1),
        "duration_sec": round(float(data.get("duration_ms") or 0.0) / 1000.0, 2),
        "is_error": bool(data.get("is_error")),
    }


def _run_claude_single_task(
    claude_bin: str,
    cwd: Path,
    task: dict[str, Any],
    *,
    mcp_config_path: Optional[Path] = None,
    timeout_sec: int = 300,
) -> dict[str, Any]:
    cmd = [claude_bin, "-p", str(task["prompt"]), "--output-format", "json"]
    if mcp_config_path is not None:
        cmd.extend(["--mcp-config", str(mcp_config_path)])

    t0 = time.monotonic()
    proc = subprocess.run(
        cmd,
        cwd=str(cwd),
        capture_output=True,
        text=True,
        timeout=timeout_sec,
        check=False,
    )
    elapsed = round(time.monotonic() - t0, 2)
    parsed = _parse_claude_cli_json(proc.stdout or "")
    if parsed["duration_sec"] <= 0:
        parsed["duration_sec"] = elapsed

    passed = proc.returncode == 0 and not parsed["is_error"]
    verify_cmd = task.get("verify_cmd")
    if passed and isinstance(verify_cmd, list) and verify_cmd:
        vproc = subprocess.run(
            [str(x) for x in verify_cmd],
            cwd=str(cwd),
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        passed = vproc.returncode == 0

    return {
        "task_id": str(task["task_id"]),
        "total_tokens": parsed["total_tokens"],
        "cost_usd": parsed["cost_usd"],
        "turns": parsed["turns"],
        "duration_sec": parsed["duration_sec"],
        "passed": passed,
        "returncode": proc.returncode,
    }


def run_live_claude_benchmark(
    repo_dir: Path,
    tasks: list[dict[str, Any]],
    *,
    timeout_sec: int = 300,
) -> dict[str, Any]:
    """Run controlled twin-worktree A/B benchmark against local Claude Code CLI."""
    claude_bin = shutil.which("claude")
    if not claude_bin:
        raise RuntimeError(
            "Claude Code CLI (`claude`) not found in PATH. "
            "Use `--mock` for offline validation or `--compare ARM_A.json ARM_B.json`."
        )

    tmp_root = Path(tempfile.mkdtemp(prefix="codeleash_ab_bench_"))
    wt_a = tmp_root / "arm_a_raw"
    wt_b = tmp_root / "arm_b_codeleash"
    mcp_cfg = tmp_root / "codeleash_mcp.json"

    try:
        for wt in (wt_a, wt_b):
            res = subprocess.run(
                ["git", "worktree", "add", "--detach", str(wt), "HEAD"],
                cwd=str(repo_dir),
                capture_output=True,
                text=True,
                check=False,
            )
            if res.returncode != 0:
                raise RuntimeError(f"Failed to create twin worktree {wt}: {res.stderr.strip()}")

        mcp_cfg.write_text(
            json.dumps(
                {
                    "mcpServers": {
                        "codeleash": {
                            "command": sys.executable,
                            "args": ["-m", "codeleash", "--profile", "auto"],
                        }
                    }
                },
                indent=2,
            ),
            encoding="utf-8",
        )

        arm_a_runs: list[dict[str, Any]] = []
        arm_b_runs: list[dict[str, Any]] = []
        for task in tasks:
            arm_a_runs.append(
                _run_claude_single_task(claude_bin, wt_a, task, mcp_config_path=None, timeout_sec=timeout_sec)
            )
            arm_b_runs.append(
                _run_claude_single_task(claude_bin, wt_b, task, mcp_config_path=mcp_cfg, timeout_sec=timeout_sec)
            )

        comparison = compare_ab_runs(
            arm_a_runs,
            arm_b_runs,
            arm_a_label="Raw Claude Code (No CodeLeash)",
            arm_b_label="Claude Code + CodeLeash (--profile auto)",
        )
        return {
            "ok": True,
            "mode": "live_claude",
            "client": "Claude Code",
            "arm_a_runs": arm_a_runs,
            "arm_b_runs": arm_b_runs,
            "comparison": comparison,
            "markdown": render_ab_markdown(comparison, client_name="Claude Code", mode="live"),
        }
    finally:
        for wt in (wt_a, wt_b):
            if wt.exists():
                subprocess.run(
                    ["git", "worktree", "remove", "--force", str(wt)],
                    cwd=str(repo_dir),
                    capture_output=True,
                    text=True,
                    check=False,
                )
        shutil.rmtree(tmp_root, ignore_errors=True)


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="CodeLeash Controlled A/B Token Benchmark Harness (Claude Code & Antigravity)"
    )
    parser.add_argument("--repo", type=Path, default=REPO_ROOT, help="Target git repository (default: CodeLeash repo)")
    parser.add_argument(
        "--client",
        choices=["claude", "antigravity"],
        default="claude",
        help="Target AI coding client (default: claude)",
    )
    parser.add_argument("--tasks-file", type=Path, default=None, help="Optional JSON file of custom benchmark tasks")
    parser.add_argument("--mock", action="store_true", help="Run deterministic offline simulation (for CI/testing)")
    parser.add_argument(
        "--prepare-antigravity-bundle",
        type=Path,
        default=None,
        help="Output directory for Antigravity prompt pack + JSON scorecards",
    )
    parser.add_argument(
        "--compare",
        nargs=2,
        metavar=("ARM_A_JSON", "ARM_B_JSON"),
        default=None,
        help="Compare two saved Arm A / Arm B JSON run files",
    )
    parser.add_argument("--out-json", type=Path, default=None, help="Optional path to write full JSON result")
    parser.add_argument("--out-md", type=Path, default=None, help="Optional path to write Markdown report")
    parser.add_argument("--timeout-sec", type=int, default=300, help="Per-task timeout for live Claude runs")
    args = parser.parse_args(argv)

    if args.compare:
        arm_a = _load_runs_file(Path(args.compare[0]))
        arm_b = _load_runs_file(Path(args.compare[1]))
        client_label = "Antigravity" if args.client == "antigravity" else "Claude Code"
        comparison = compare_ab_runs(
            arm_a,
            arm_b,
            arm_a_label=f"Raw {client_label} (No CodeLeash)",
            arm_b_label=f"{client_label} + CodeLeash (--profile auto)",
        )
        md = render_ab_markdown(comparison, client_name=client_label, mode="compare")
        result: dict[str, Any] = {"ok": True, "mode": "compare", "comparison": comparison, "markdown": md}
    elif args.prepare_antigravity_bundle or (args.client == "antigravity" and not args.mock):
        tasks = load_tasks(args.tasks_file)
        target_dir = args.prepare_antigravity_bundle or (Path(tempfile.gettempdir()) / "codeleash_antigravity_ab")
        result = prepare_antigravity_bundle(target_dir, tasks)
    elif args.mock:
        tasks = load_tasks(args.tasks_file)
        client_label = "Antigravity" if args.client == "antigravity" else "Claude Code"
        result = run_mock_benchmark(tasks, client_name=client_label)
    else:
        tasks = load_tasks(args.tasks_file)
        result = run_live_claude_benchmark(args.repo, tasks, timeout_sec=args.timeout_sec)

    if args.out_json:
        args.out_json.parent.mkdir(parents=True, exist_ok=True)
        args.out_json.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    if args.out_md and isinstance(result.get("markdown"), str):
        args.out_md.parent.mkdir(parents=True, exist_ok=True)
        args.out_md.write_text(result["markdown"] + "\n", encoding="utf-8")

    if isinstance(result.get("markdown"), str):
        print(result["markdown"])
    else:
        print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

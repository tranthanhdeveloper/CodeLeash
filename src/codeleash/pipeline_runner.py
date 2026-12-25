"""Zero-dependency sequential multi-stage pipeline runner invoked by verify_pipeline."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any


def _run_stage(stage: dict[str, Any], default_cwd: str) -> dict[str, Any]:
    name = str(stage.get("name") or "stage")
    cmd = list(stage.get("cmd") or [])
    cwd = str(stage.get("cwd") or default_cwd)
    timeout_sec = int(stage.get("timeout_sec") or 600)
    extra_env = stage.get("env") if isinstance(stage.get("env"), dict) else None
    env = None
    if extra_env:
        env = os.environ.copy()
        for k, v in extra_env.items():
            if isinstance(k, str) and isinstance(v, str):
                env[k] = v
    started = time.monotonic()
    print(f"\n=== [PIPELINE STAGE: {name}] {' '.join(cmd)} ===", flush=True)
    try:
        proc = subprocess.run(
            cmd,
            cwd=cwd,
            env=env,
            shell=False,
            timeout=timeout_sec,
            check=False,
        )
        rc = int(proc.returncode)
        timed_out = False
    except subprocess.TimeoutExpired:
        rc = -1
        timed_out = True
        print(f"[PIPELINE STAGE: {name}] TIMED OUT after {timeout_sec}s", flush=True)
    except OSError as exc:
        rc = -1
        timed_out = False
        print(f"[PIPELINE STAGE: {name}] FAILED TO START: {exc}", flush=True)

    duration = round(time.monotonic() - started, 2)
    status = "timed_out" if timed_out else ("passed" if rc == 0 else "failed")
    print(f"=== [PIPELINE STAGE: {name}] {status.upper()} (exit={rc}, {duration}s) ===", flush=True)
    return {
        "name": name,
        "command": cmd,
        "cwd": cwd,
        "ok": rc == 0 and not timed_out,
        "status": status,
        "exit_code": rc,
        "duration_sec": duration,
    }


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print("Usage: pipeline_runner.py <spec.json>", file=sys.stderr)
        return 2
    spec_path = Path(argv[1])
    spec = json.loads(spec_path.read_text(encoding="utf-8"))
    project_dir = str(spec.get("project_dir") or ".")
    pipeline_name = str(spec.get("pipeline") or "custom")
    stages = list(spec.get("stages") or [])
    finally_stages = list(spec.get("finally") or [])
    result_path = Path(str(spec.get("result_path") or f"{spec_path}.result.json"))

    stage_results: list[dict[str, Any]] = []
    finally_results: list[dict[str, Any]] = []
    overall_ok = True
    failed_stage: str | None = None
    started_all = time.monotonic()

    try:
        for st in stages:
            res = _run_stage(st, project_dir)
            stage_results.append(res)
            if not res["ok"]:
                overall_ok = False
                failed_stage = res["name"]
                break
    finally:
        for fst in finally_stages:
            fres = _run_stage(fst, project_dir)
            finally_results.append(fres)

    summary = {
        "pipeline": pipeline_name,
        "ok": overall_ok,
        "failed_stage": failed_stage,
        "total_duration_sec": round(time.monotonic() - started_all, 2),
        "stages": stage_results,
        "finally": finally_results,
    }
    try:
        result_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    except OSError:
        pass

    print(
        f"\n[PIPELINE SUMMARY: {pipeline_name}] ok={overall_ok} "
        f"stages={len(stage_results)}/{len(stages)} duration={summary['total_duration_sec']}s",
        flush=True,
    )
    return 0 if overall_ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))

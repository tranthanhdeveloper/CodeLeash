"""Async long-running job tools (job_start, job_status, job_cancel, job_list) for Docker builds & large test suites."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from ..failure_parser import parse_test_failures
from .. import jobs as _jobs_mod
from ..jobs import JobManager, MAX_JOB_TIMEOUT_SEC, MAX_POLL_WAIT_SEC

DEFAULT_POLL_WAIT_SEC = int(getattr(_jobs_mod, "DEFAULT_POLL_WAIT_SEC", 12))
from ..lessons import LessonStore
from ..quality_gate import QualityGateStore, compute_workspace_fingerprint
from ..registry import Registry, ToolContext
from ..workflow import build_next_action


def _jobs_for(ctx: ToolContext) -> JobManager:
    if ctx.jobs is None:
        raise RuntimeError("JobManager is not initialized in ToolContext.")
    return ctx.jobs

ALLOWED_JOB_BINARIES: dict[str, list[str] | None] = {
    "docker": ["build", "compose"],
    "pytest": None,
    "mypy": None,
    "ruff": ["check", "format"],
    "python3": None,  # Validated strictly below: -m <allowed_mod> OR a repo-local .py script
    "xcodebuild": None,
    "swift": ["test", "build", "package"],
    "npm": ["test", "run", "ci", "install"],
    "pnpm": ["test", "run", "install"],
    "yarn": ["test", "run", "install"],
    "bun": ["test", "run", "install"],
    "npx": ["vitest", "jest", "tsc", "eslint", "biome", "playwright", "next", "vite"],
    "go": ["test", "vet", "build"],
    "cargo": ["test", "check", "clippy", "build"],
    "make": None,
}

ALLOWED_PYTHON_JOB_MODULES = frozenset({"unittest", "pytest", "mypy", "ruff", "py_compile", "build"})


def _validate_job_command(binary: str, cmd_args: list[str], project_dir: str, ctx: ToolContext) -> list[str]:
    if binary not in ALLOWED_JOB_BINARIES:
        raise PermissionError(
            f"Binary '{binary}' is not allowlisted for async jobs. Allowed: {sorted(ALLOWED_JOB_BINARIES.keys())}"
        )
    if not isinstance(cmd_args, list) or not all(isinstance(a, str) for a in cmd_args):
        raise ValueError("'args' must be an array of strings.")

    allowed_subs = ALLOWED_JOB_BINARIES[binary]
    if allowed_subs is not None:
        if not cmd_args or cmd_args[0] not in allowed_subs:
            raise PermissionError(f"Subcommand for '{binary}' must be one of {allowed_subs}.")

    if binary == "docker" and len(cmd_args) >= 2 and cmd_args[0] == "compose":
        if cmd_args[1] not in {"build", "up", "run", "ps", "logs"}:
            raise PermissionError("For async 'docker compose', allowed subcommands are build, up, run, ps, logs.")

    if binary == "python3":
        if not cmd_args:
            raise PermissionError("python3 requires either '-m <module>' or a project-local .py script path.")
        if cmd_args[0] == "-m":
            if len(cmd_args) < 2 or cmd_args[1] not in ALLOWED_PYTHON_JOB_MODULES:
                raise PermissionError(
                    f"python3 -m module must be one of {sorted(ALLOWED_PYTHON_JOB_MODULES)}."
                )
        elif cmd_args[0].startswith("-"):
            raise PermissionError("python3 flags like '-c' are blocked. Use '-m <module>' or a project-local .py script.")
        else:
            # Allow running verified project-local scripts (e.g. .agent/rules/run_checks.py)
            script_path = ctx.guard.resolve_file(cmd_args[0], base_dir=project_dir)
            if not script_path.lower().endswith(".py"):
                raise PermissionError("Only .py scripts inside the approved project folder may be executed via python3.")

    safe_args = ctx.guard.validate_args(cmd_args, project_dir)
    return [binary, *safe_args]


def _handle_job_start(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    project_dir = ctx.guard.resolve_dir(args.get("project_dir", ""))
    binary = str(args.get("binary", "")).strip()
    cmd_args = args.get("args") or []
    name = str(args.get("name") or f"{binary} {' '.join(cmd_args[:2])}".strip())
    timeout_sec = int(args.get("timeout_sec", 900))
    initial_wait_sec = int(args.get("initial_wait_sec", 5))
    tail_lines = int(args.get("tail_lines", 60))

    cmd = _validate_job_command(binary, cmd_args, project_dir, ctx)
    use_xcode = binary in {"xcodebuild", "swift"}

    res = _jobs_for(ctx).start(
        name=name,
        cmd=cmd,
        cwd=project_dir,
        timeout_sec=timeout_sec,
        use_xcode_env=use_xcode,
        initial_wait_sec=initial_wait_sec,
        tail_lines=tail_lines,
    )
    ctx.runner.write_audit(
        {
            "event": "job_start",
            "job_id": res["job_id"],
            "cmd": cmd,
            "cwd": project_dir,
            "timeout_sec": min(timeout_sec, MAX_JOB_TIMEOUT_SEC),
        }
    )
    return _attach_job_postprocessing(res, ctx)


def _attach_job_postprocessing(res: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    status = res.get("status")
    if status == "running":
        res["next_action"] = build_next_action(
            action="poll",
            ask_user=False,
            tool="job_status",
            args={"job_id": res["job_id"], "wait_sec": DEFAULT_POLL_WAIT_SEC},
            reason="Job is still running; continue polling job_status automatically until completion.",
        )
        return res

    cwd = res.get("cwd")
    if status == "done" and res.get("exit_code") == 0 and cwd:
        fp = compute_workspace_fingerprint(cwd, ctx.runner)
        QualityGateStore(state_dir=ctx.config.audit_log_path.parent).record(
            project_dir=cwd,
            kind="verify",
            fingerprint=fp["fingerprint"],
            passed=True,
            detail=str(res.get("name") or "job"),
        )
        return res

    if status in ("done", "timed_out") and res.get("exit_code") not in (0, None):
        raw_log = ""
        log_path = res.get("log_path")
        if log_path and Path(log_path).is_file():
            try:
                raw_log = Path(log_path).read_text(encoding="utf-8", errors="replace")[:2_000_000]
            except OSError:
                raw_log = "\n".join(res.get("tail_logs") or [])
        else:
            raw_log = "\n".join(res.get("tail_logs") or [])
        parsed = parse_test_failures(raw_log)
        res["parsed_failures"] = parsed
        if cwd:
            known = LessonStore(state_dir=ctx.config.audit_log_path.parent).match_for_failures(cwd, parsed, limit=2)
            if known:
                res["known_bug_matches"] = known
        first = parsed["failures"][0] if parsed["failures"] else None
        if first and first.get("file") and cwd:
            ln = int(first.get("line") or 1)
            res["next_action"] = build_next_action(
                action="call_tool",
                tool="read_file",
                args={
                    "project_dir": cwd,
                    "file_path": first["file"],
                    "start_line": max(1, ln - 15),
                    "end_line": ln + 25,
                },
                ask_user=False,
                reason="Job failed. Read the first failing location from parsed_failures and fix it without asking the user.",
            )
        else:
            res["next_action"] = build_next_action(
                action="fix_and_retry",
                recommended_tools=["read_file", "apply_patch", "job_start"],
                ask_user=False,
                reason="Job failed. Inspect parsed_failures/error_highlights, fix the root cause, and re-run.",
            )
    return res


def _handle_job_status(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    job_id = str(args.get("job_id", "")).strip()
    if not job_id:
        raise ValueError("Missing required parameter: job_id.")
    wait_sec = int(args.get("wait_sec", DEFAULT_POLL_WAIT_SEC))
    tail_lines = int(args.get("tail_lines", 80))
    res = _jobs_for(ctx).status(job_id, wait_sec=wait_sec, tail_lines=tail_lines)
    return _attach_job_postprocessing(res, ctx)


def _handle_job_cancel(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    job_id = str(args.get("job_id", "")).strip()
    if not job_id:
        raise ValueError("Missing required parameter: job_id.")
    res = _jobs_for(ctx).cancel(job_id)
    ctx.runner.write_audit({"event": "job_cancel", "job_id": job_id})
    return res


def _handle_job_list(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    items = _jobs_for(ctx).list_jobs()
    return {"ok": True, "count": len(items), "jobs": items}


def register(registry: Registry) -> None:
    registry.register_tool(
        name="job_start",
        description=(
            "Start a long-running build, Docker image build, full test suite, or repo check script "
            "(e.g. 'docker build', 'pytest --cov', 'xcodebuild test', 'python3 .agent/rules/run_checks.py') "
            f"asynchronously so it NEVER hits MCP client timeouts. Poll with job_status(job_id, wait_sec={DEFAULT_POLL_WAIT_SEC})."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "binary": {"type": "string", "enum": sorted(ALLOWED_JOB_BINARIES.keys())},
                "args": {"type": "array", "items": {"type": "string"}},
                "name": {"type": "string", "description": "Optional human-readable label for the job."},
                "timeout_sec": {"type": "integer", "default": 900, "description": f"Max runtime in seconds (up to {MAX_JOB_TIMEOUT_SEC})."},
                "initial_wait_sec": {"type": "integer", "default": 5, "description": f"Seconds to wait before returning (capped at {MAX_POLL_WAIT_SEC})."},
                "tail_lines": {"type": "integer", "default": 60},
            },
            "required": ["project_dir", "binary"],
        },
        annotations={"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": False},
        handler=_handle_job_start,
    )
    registry.register_tool(
        name="job_status",
        description=(
            f"Wait up to {MAX_POLL_WAIT_SEC}s (default {DEFAULT_POLL_WAIT_SEC}s, safely under desktop MCP client RPC timeouts) for a background job "
            "started with job_start, returning status, duration, error highlights, and tail logs."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "job_id": {"type": "string"},
                "wait_sec": {"type": "integer", "default": DEFAULT_POLL_WAIT_SEC},
                "tail_lines": {"type": "integer", "default": 80},
            },
            "required": ["job_id"],
        },
        annotations={"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        handler=_handle_job_status,
    )
    registry.register_tool(
        name="job_cancel",
        description="Cancel a running background job cleanly by terminating its process group.",
        input_schema={
            "type": "object",
            "properties": {"job_id": {"type": "string"}},
            "required": ["job_id"],
        },
        annotations={"readOnlyHint": False, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        handler=_handle_job_cancel,
    )
    registry.register_tool(
        name="job_list",
        description="List active and recent background build/test jobs with status and duration.",
        input_schema={"type": "object", "properties": {}},
        annotations={"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        handler=_handle_job_list,
    )

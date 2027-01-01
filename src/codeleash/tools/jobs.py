"""Async long-running job tools (job_start, job_status, job_cancel, job_list) for Docker builds & large test suites."""

from __future__ import annotations

import json
import secrets
import time
from pathlib import Path
from typing import Any

from ..failure_parser import parse_test_failures, select_primary_failure_target
from .. import jobs as _jobs_mod
from ..jobs import JobManager, MAX_INITIAL_WAIT_SEC, MAX_JOB_TIMEOUT_SEC, MAX_POLL_WAIT_SEC

DEFAULT_POLL_WAIT_SEC = int(getattr(_jobs_mod, "DEFAULT_POLL_WAIT_SEC", 12))
from ..lessons import LessonStore
from ..policy import load_policy
from ..post_edit_pipeline import VerifyRetryBudgetStore, build_failure_signature
from ..quality_gate import QualityGateStore, compute_workspace_fingerprint
from ..registry import Registry, ToolContext
from ..sandbox import (
    extract_policy_python_modules,
    resolve_safe_pythonpath,
    resolve_safe_subdir,
    resolve_sandbox_settings,
)
from ..stacks import (
    is_allowed_stack_subcommand,
    merged_job_binaries,
    merged_local_wrappers,
    resolve_safe_local_wrapper,
    validate_stack_command_args,
)
from ..telemetry import record_job_outcome
from ..workflow import WorkflowStore, build_next_action


def _jobs_for(ctx: ToolContext) -> JobManager:
    if ctx.jobs is None:
        raise RuntimeError("JobManager is not initialized in ToolContext.")
    return ctx.jobs

ALLOWED_JOB_BINARIES: dict[str, list[str] | None] = merged_job_binaries()

ALLOWED_PYTHON_JOB_MODULES = frozenset({"unittest", "pytest", "mypy", "ruff", "py_compile", "build"})


def build_post_verify_next_action(
    project_dir: str,
    ctx: ToolContext,
    fp: dict[str, Any],
    gate_store: QualityGateStore,
) -> dict[str, Any] | None:
    """Suggest the next autonomous step after a passing verification/job so the agent does not stall."""
    try:
        wf_store = WorkflowStore(state_dir=ctx.config.audit_log_path.parent)
        active_wfs = wf_store.list_workflows(project_dir=project_dir, status="active", limit=3)
        for wf in active_wfs:
            next_step = wf.get("next_step")
            if isinstance(next_step, dict) and next_step.get("id"):
                return build_next_action(
                    action="continue_workflow",
                    ask_user=False,
                    reason=(
                        f"Verification passed. Continue active workflow '{wf.get('title') or wf.get('workflow_id')}' "
                        f"at step '{next_step['id']}' automatically without asking the user."
                    ),
                )
    except Exception:
        pass

    if not fp.get("dirty"):
        return None

    try:
        status = gate_store.check(project_dir, fp["fingerprint"])
        if ctx.config.subagent_review_gate_for(project_dir) == "on" and not status.get("subagent_review_verified"):
            return build_next_action(
                action="call_tool",
                tool="subagent_review_prepare",
                args={"project_dir": project_dir},
                ask_user=False,
                reason="Verification passed. Run independent subagent code review automatically before commit/push without asking the user.",
            )
        if status.get("ready_to_push"):
            return build_next_action(
                action="call_tool",
                tool="git_commit",
                args={"project_dir": project_dir},
                ask_user=False,
                reason="Verification and quality gates passed. Proceed to git_commit automatically without asking the user.",
            )
    except Exception:
        pass
    return None


def _validate_job_command(
    binary: str,
    cmd_args: list[str],
    run_cwd: str,
    ctx: ToolContext,
    *,
    policy_root: str | None = None,
) -> list[str]:
    local_wrappers = merged_local_wrappers()
    is_local_wrapper = binary in local_wrappers
    if binary not in ALLOWED_JOB_BINARIES and not is_local_wrapper:
        raise PermissionError(
            f"Binary '{binary}' is not allowlisted for async jobs. Allowed: {sorted(set(ALLOWED_JOB_BINARIES.keys()) | set(local_wrappers.keys()))}"
        )
    if not isinstance(cmd_args, list) or not all(isinstance(a, str) for a in cmd_args):
        raise ValueError("'args' must be an array of strings.")

    allowed_subs = local_wrappers[binary] if is_local_wrapper else ALLOWED_JOB_BINARIES[binary]
    if allowed_subs is not None:
        if not cmd_args or not is_allowed_stack_subcommand(binary, cmd_args[0], allowed_subs):
            raise PermissionError(f"Subcommand for '{binary}' must be one of {allowed_subs}.")
    validate_stack_command_args(binary, cmd_args, allowed_subs)
    exec_binary = (
        resolve_safe_local_wrapper(binary, run_cwd, policy_root or run_cwd, ctx.guard)
        if is_local_wrapper
        else binary
    )

    if binary == "docker" and len(cmd_args) >= 2 and cmd_args[0] == "compose":
        if cmd_args[1] == "down":
            raise PermissionError(
                "Destructive 'docker compose down' is intentionally blocked in job_start to enforce volume-protection guardrails. "
                "Use the dedicated 'docker_compose_down' tool instead."
            )
        if cmd_args[1] == "restart":
            raise PermissionError(
                "'docker compose restart' is not allowed in job_start. Use the dedicated 'docker_compose_restart' tool instead."
            )
        if cmd_args[1] not in {"build", "up", "run", "ps", "logs"}:
            raise PermissionError("For async 'docker compose', allowed subcommands are build, up, run, ps, logs.")

    if binary == "python3":
        if not cmd_args:
            raise PermissionError("python3 requires either '-m <module>' or a project-local .py script path.")
        if cmd_args[0] == "-m":
            policy = load_policy(policy_root or run_cwd)
            allowed_mods = ALLOWED_PYTHON_JOB_MODULES | extract_policy_python_modules(policy)
            if len(cmd_args) < 2 or cmd_args[1] not in allowed_mods:
                raise PermissionError(
                    f"python3 -m module must be one of {sorted(allowed_mods)} "
                    "(or declare the module in .mcp-policy.json 'allowed_python_modules', or run the repo-local .py script directly)."
                )
        elif cmd_args[0].startswith("-"):
            raise PermissionError("python3 flags like '-c' are blocked. Use '-m <module>' or a project-local .py script.")
        else:
            # Allow running verified project-local scripts (e.g. .agent/rules/run_checks.py)
            script_path = ctx.guard.resolve_file(cmd_args[0], base_dir=run_cwd)
            if not script_path.lower().endswith(".py"):
                raise PermissionError("Only .py scripts inside the approved project folder may be executed via python3.")

    safe_args = ctx.guard.validate_args(cmd_args, run_cwd)
    return [exec_binary, *safe_args]


def _job_start_error_response(res: dict[str, Any], *, event: str, cmd: list[str], cwd: str) -> dict[str, Any]:
    """Return a structured error instead of KeyError when JobManager.start() returns a backend error without job_id."""
    out: dict[str, Any] = {
        "ok": False,
        "event": event,
        "command": cmd,
        "cwd": cwd,
        "error": res.get("error") or "Failed to start background job (no job_id returned).",
        "execution_backend": res.get("execution_backend", "launch_agent"),
        "hint": (
            "The execution backend rejected or failed to start the job. Check server_diagnostics "
            "or restart LaunchAgent (scripts/install_mac.sh) if a newly allowlisted binary was rejected."
        ),
    }
    if res.get("http_status") is not None:
        out["http_status"] = res.get("http_status")
    return out


def _handle_job_start(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    project_dir = ctx.guard.resolve_dir(args.get("project_dir", ""))
    run_cwd = resolve_safe_subdir(project_dir, args.get("subdir"), ctx.guard)
    extra_env = resolve_safe_pythonpath(
        args.get("pythonpath"),
        base_dir=run_cwd,
        project_dir=project_dir,
        guard=ctx.guard,
    )
    binary = str(args.get("binary", "")).strip()
    cmd_args = args.get("args") or []
    name = str(args.get("name") or f"{binary} {' '.join(cmd_args[:2])}".strip())
    timeout_sec = int(args.get("timeout_sec", 900))
    initial_wait_sec = int(args.get("initial_wait_sec", 5))
    tail_lines = int(args.get("tail_lines", 60))

    cmd = _validate_job_command(binary, cmd_args, run_cwd, ctx, policy_root=project_dir)
    policy = load_policy(project_dir)
    sb_enabled, sb_net, sb_extra = resolve_sandbox_settings(project_dir, ctx.config, policy)
    if args.get("sandbox") is True:
        sb_enabled = True
    use_xcode = binary in {"xcodebuild", "swift"}
    from .workflow import _resolve_conversation_id

    conversation_id = _resolve_conversation_id(args.get("conversation_id"), ctx)

    res = _jobs_for(ctx).start(
        name=name,
        cmd=cmd,
        cwd=run_cwd,
        timeout_sec=timeout_sec,
        use_xcode_env=use_xcode,
        extra_env=extra_env,
        initial_wait_sec=initial_wait_sec,
        tail_lines=tail_lines,
        conversation_id=conversation_id,
        sandbox_project_dir=project_dir if sb_enabled else None,
        sandbox_allow_network=sb_net,
        sandbox_extra_write_paths=sb_extra,
    )
    if not res.get("job_id"):
        ctx.runner.write_audit(
            {
                "event": "job_start",
                "ok": False,
                "job_id": None,
                "cmd": cmd,
                "cwd": run_cwd,
                "project_dir": project_dir,
                "http_status": res.get("http_status"),
                "error": res.get("error"),
            }
        )
        return _job_start_error_response(res, event="job_start", cmd=cmd, cwd=run_cwd)
    ctx.runner.write_audit(
        {
            "event": "job_start",
            "job_id": res["job_id"],
            "cmd": cmd,
            "cwd": run_cwd,
            "project_dir": project_dir,
            "sandboxed": bool(res.get("sandboxed", False)),
            "timeout_sec": min(timeout_sec, MAX_JOB_TIMEOUT_SEC),
        }
    )
    return _attach_job_postprocessing(res, ctx, gate_project_dir=project_dir)


def _attach_job_postprocessing(
    res: dict[str, Any],
    ctx: ToolContext,
    *,
    gate_project_dir: str | None = None,
) -> dict[str, Any]:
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

    cwd = gate_project_dir or res.get("cwd")
    # Attach structured pipeline_summary when this job was launched by verify_pipeline
    cmd_list = res.get("command") or []
    if len(cmd_list) >= 3 and str(cmd_list[1]).endswith("pipeline_runner.py"):
        spec_p = Path(str(cmd_list[2]))
        res_p = spec_p.with_suffix(".result.json")
        if res_p.is_file():
            try:
                res["pipeline_summary"] = json.loads(res_p.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                pass
    if status == "done" and res.get("exit_code") == 0 and cwd:
        fp = compute_workspace_fingerprint(cwd, ctx.runner)
        gate_store = QualityGateStore(state_dir=ctx.config.audit_log_path.parent)
        job_name = str(res.get("name") or "job")
        gate_store.record(
            project_dir=cwd,
            kind="verify",
            fingerprint=fp["fingerprint"],
            passed=True,
            detail=job_name,
        )
        # Stamp per-pipeline verification when a named verify_pipeline job passes
        pipeline_name = ""
        psummary = res.get("pipeline_summary")
        if isinstance(psummary, dict) and isinstance(psummary.get("pipeline"), str):
            pipeline_name = psummary["pipeline"].strip()
        elif job_name.startswith("pipeline:"):
            pipeline_name = job_name[len("pipeline:") :].strip()
        if pipeline_name and pipeline_name != "adhoc":
            gate_store.record(
                project_dir=cwd,
                kind=f"pipeline:{pipeline_name}",
                fingerprint=fp["fingerprint"],
                passed=True,
                detail=f"verify_pipeline:{pipeline_name}",
            )
        record_job_outcome(
            ctx.config.audit_log_path.parent,
            ctx.config,
            cwd,
            str(res.get("job_id") or ""),
            failed=False,
            deja_vu_matched=False,
        )
        scope_key = f"pipeline:{pipeline_name}" if pipeline_name else f"job:{job_name or 'default'}"
        res["retry_budget"] = VerifyRetryBudgetStore(ctx.config.audit_log_path.parent).record_pass(cwd, scope_key)
        nxt = build_post_verify_next_action(cwd, ctx, fp, gate_store)
        if nxt is not None:
            res["next_action"] = nxt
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
            record_job_outcome(
                ctx.config.audit_log_path.parent,
                ctx.config,
                cwd,
                str(res.get("job_id") or ""),
                failed=True,
                deja_vu_matched=bool(known),
            )
        psummary = res.get("pipeline_summary")
        failed_stage_name = psummary.get("failed_stage") if isinstance(psummary, dict) else None
        retry_budget: dict[str, Any] | None = None
        if cwd:
            pol = load_policy(cwd)
            max_retries = int(pol.get("max_verify_retries", 2))
            job_name = str(res.get("name") or "")
            p_name = str(psummary.get("pipeline") or "").strip() if isinstance(psummary, dict) else ""
            if not p_name and job_name.startswith("pipeline:"):
                p_name = job_name[len("pipeline:") :].strip()
            scope_key = f"pipeline:{p_name}" if p_name else f"job:{job_name or 'default'}"
            sig = build_failure_signature(
                failed_stage=str(failed_stage_name or ""),
                parsed_failures=parsed,
                exit_code=res.get("exit_code"),
            )
            first_msg = ""
            if parsed.get("failures"):
                first_msg = str(parsed["failures"][0].get("message") or "")
            retry_budget = VerifyRetryBudgetStore(ctx.config.audit_log_path.parent).record_failure(
                cwd,
                scope_key,
                failure_signature=sig,
                detail=first_msg or str(failed_stage_name or f"exit={res.get('exit_code')}"),
                max_retries=max_retries,
                job_id=str(res.get("job_id") or ""),
            )
            res["retry_budget"] = retry_budget
            if retry_budget.get("escalate_to_human"):
                res["escalate_to_human"] = True
                res["next_action"] = build_next_action(
                    action="escalate_to_human",
                    ask_user=True,
                    reason=(
                        f"Verification retry budget exhausted ({retry_budget['consecutive_failures']}/"
                        f"{retry_budget['max_retries']} consecutive failures on '{scope_key}'). "
                        "Stop retrying and escalate to the user with the failure history."
                    ),
                )
                return res

        stage_cwd = cwd
        if isinstance(psummary, dict):
            for st in psummary.get("stages") or []:
                if isinstance(st, dict) and (st.get("name") == failed_stage_name or st.get("ok") is False):
                    if st.get("cwd"):
                        stage_cwd = str(st["cwd"])
                        break
        target = select_primary_failure_target(parsed["failures"], cwd=stage_cwd, project_dir=cwd) if cwd else None
        if target and cwd:
            rel_file, ln = target
            res["next_action"] = build_next_action(
                action="call_tool",
                tool="read_file",
                args={
                    "project_dir": cwd,
                    "file_path": rel_file,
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
    raw_ids = args.get("job_ids")
    job_id = str(args.get("job_id") or "").strip()
    wait_sec = int(args.get("wait_sec", DEFAULT_POLL_WAIT_SEC))
    tail_lines = int(args.get("tail_lines", 80))

    if isinstance(raw_ids, list) and raw_ids:
        multi = _jobs_for(ctx).status_multi(raw_ids, wait_sec=wait_sec, tail_lines=tail_lines)
        processed: list[dict[str, Any]] = []
        for item in multi["jobs"]:
            if item.get("status") == "not_found":
                processed.append(item)
            else:
                processed.append(_attach_job_postprocessing(item, ctx))
        multi["jobs"] = processed
        multi["ok"] = all(bool(r.get("ok")) for r in processed)
        if multi["running_job_ids"]:
            multi["next_action"] = build_next_action(
                action="poll",
                ask_user=False,
                tool="job_status",
                args={"job_ids": multi["running_job_ids"], "wait_sec": DEFAULT_POLL_WAIT_SEC},
                reason="One or more jobs are still running; poll all remaining jobs together in a single job_status(job_ids=...) call.",
            )
        return multi

    if not job_id:
        raise ValueError("Missing required parameter: provide 'job_id' or non-empty 'job_ids'.")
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


def _validate_pipeline_stage(
    spec: dict[str, Any],
    project_dir: str,
    ctx: ToolContext,
    *,
    is_finally: bool = False,
) -> dict[str, Any]:
    if not isinstance(spec, dict):
        raise ValueError("Each pipeline stage must be an object with 'binary' and optional 'args'.")
    binary = str(spec.get("binary") or "").strip()
    cmd_args = spec.get("args") or []
    name = str(spec.get("name") or f"{binary} {' '.join(cmd_args[:2])}".strip())
    stage_cwd = resolve_safe_subdir(project_dir, spec.get("subdir") or spec.get("cwd"), ctx.guard)
    stage_env = resolve_safe_pythonpath(
        spec.get("pythonpath"),
        base_dir=stage_cwd,
        project_dir=project_dir,
        guard=ctx.guard,
    )
    timeout_sec = max(10, min(int(spec.get("timeout_sec", 600)), MAX_JOB_TIMEOUT_SEC))

    # Allow safe `docker compose down` (without -v/--volumes) ONLY in `finally` cleanup stages
    if is_finally and binary == "docker" and len(cmd_args) >= 2 and cmd_args[0] == "compose" and cmd_args[1] == "down":
        for a in cmd_args[2:]:
            if a in ("-v", "--volumes", "--rmi"):
                raise PermissionError(f"Destructive flag '{a}' is blocked in pipeline finally cleanup.")
        safe_args = ctx.guard.validate_args(cmd_args, stage_cwd)
        cmd = [binary, *safe_args]
    else:
        cmd = _validate_job_command(binary, cmd_args, stage_cwd, ctx, policy_root=project_dir)

    stage_out: dict[str, Any] = {"name": name, "cmd": cmd, "cwd": stage_cwd, "timeout_sec": timeout_sec}
    if stage_env:
        stage_out["env"] = stage_env
    return stage_out


def _handle_verify_pipeline(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    """Run a declarative multi-stage verification pipeline (from .mcp-policy.json or ad-hoc stages) in 1 async job."""
    project_dir = ctx.guard.resolve_dir(args.get("project_dir", ""))
    pol = load_policy(project_dir)
    pipelines = pol.get("pipelines") if isinstance(pol.get("pipelines"), dict) else {}

    if bool(args.get("list_only", False)):
        return {
            "ok": True,
            "project_dir": project_dir,
            "pipelines": {
                k: {
                    "description": v.get("description", "") if isinstance(v, dict) else "",
                    "stages_count": len(v.get("stages") or []) if isinstance(v, dict) else 0,
                    "finally_count": len(v.get("finally") or []) if isinstance(v, dict) else 0,
                }
                for k, v in pipelines.items()
            },
        }

    raw_stages = args.get("stages")
    raw_finally = args.get("finally_stages")
    pipeline_name = str(args.get("pipeline") or "").strip()

    if isinstance(raw_stages, list) and raw_stages:
        pipeline_name = pipeline_name or "adhoc"
        stage_specs = raw_stages
        finally_specs = raw_finally if isinstance(raw_finally, list) else []
        default_timeout = 1200
    else:
        if not pipelines:
            return {
                "ok": False,
                "project_dir": project_dir,
                "error": (
                    "No 'pipelines' configured in .mcp-policy.json and no ad-hoc 'stages' provided. "
                    "Define 'pipelines' in .mcp-policy.json or pass 'stages' explicitly."
                ),
            }
        chosen_name = pipeline_name or ("default" if "default" in pipelines else next(iter(pipelines.keys())))
        pdef = pipelines.get(chosen_name)
        if not isinstance(pdef, dict) or not isinstance(pdef.get("stages"), list) or not pdef["stages"]:
            return {
                "ok": False,
                "project_dir": project_dir,
                "available_pipelines": sorted(pipelines.keys()),
                "error": f"Pipeline '{chosen_name}' not found or has no stages. Available: {sorted(pipelines.keys())}",
            }
        pipeline_name = chosen_name
        stage_specs = pdef["stages"]
        finally_specs = pdef.get("finally") if isinstance(pdef.get("finally"), list) else []
        default_timeout = int(pdef.get("timeout_sec", 1200))

    validated_stages = [_validate_pipeline_stage(s, project_dir, ctx, is_finally=False) for s in stage_specs]
    validated_finally = [_validate_pipeline_stage(s, project_dir, ctx, is_finally=True) for s in finally_specs]

    timeout_sec = max(10, min(int(args.get("timeout_sec", default_timeout)), MAX_JOB_TIMEOUT_SEC))
    initial_wait_sec = int(args.get("initial_wait_sec", 5))
    tail_lines = int(args.get("tail_lines", 80))

    jobs_dir = ctx.config.audit_log_path.parent / "jobs"
    jobs_dir.mkdir(parents=True, exist_ok=True)
    run_id = f"pipeline_{int(time.time())}_{secrets.token_hex(3)}"
    spec_path = jobs_dir / f"{run_id}.json"
    result_path = jobs_dir / f"{run_id}.result.json"
    spec_path.write_text(
        json.dumps(
            {
                "pipeline": pipeline_name,
                "project_dir": project_dir,
                "stages": validated_stages,
                "finally": validated_finally,
                "result_path": str(result_path),
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    runner_script = Path(__file__).resolve().parent.parent / "pipeline_runner.py"
    cmd = ["python3", str(runner_script), str(spec_path)]
    res = _jobs_for(ctx).start(
        name=f"pipeline:{pipeline_name}",
        cmd=cmd,
        cwd=project_dir,
        timeout_sec=timeout_sec,
        use_xcode_env=any(s["cmd"][0] in {"xcodebuild", "swift"} for s in validated_stages),
        initial_wait_sec=initial_wait_sec,
        tail_lines=tail_lines,
    )
    if not res.get("job_id"):
        ctx.runner.write_audit(
            {
                "event": "verify_pipeline",
                "ok": False,
                "pipeline": pipeline_name,
                "job_id": None,
                "stages": [s["name"] for s in validated_stages],
                "cwd": project_dir,
                "http_status": res.get("http_status"),
                "error": res.get("error"),
            }
        )
        return _job_start_error_response(res, event="verify_pipeline", cmd=cmd, cwd=project_dir)
    ctx.runner.write_audit(
        {
            "event": "verify_pipeline",
            "pipeline": pipeline_name,
            "job_id": res["job_id"],
            "stages": [s["name"] for s in validated_stages],
            "cwd": project_dir,
        }
    )
    return _attach_job_postprocessing(res, ctx)


def register(registry: Registry) -> None:
    registry.register_tool(
        name="job_start",
        description=(
            "Start a long-running build, Docker image build, full test suite, or repo check script "
            "(e.g. 'docker build', 'pytest --cov', 'xcodebuild test', 'python3 .agent/rules/run_checks.py') "
            f"asynchronously so it NEVER hits MCP client timeouts. Poll with job_status(job_id, wait_sec={DEFAULT_POLL_WAIT_SEC}). "
            "Do NOT use for quick <10s single-file checks or linters; use run_verify instead."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "binary": {
                    "type": "string",
                    "enum": sorted(set(ALLOWED_JOB_BINARIES.keys()) | set(merged_local_wrappers().keys())),
                    "examples": ["python3", "pytest", "xcodebuild", "docker"],
                },
                "args": {
                    "type": "array",
                    "items": {"type": "string"},
                    "examples": [["-m", "unittest", "discover", "-s", "tests"], ["build", "."]],
                },
                "subdir": {"type": "string", "description": "Optional relative subdirectory inside project_dir to use as working directory (e.g. 'engine', 'services/market-data-feed')."},
                "pythonpath": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional relative path(s) inside project_dir to set as PYTHONPATH (e.g. ['.'] or ['.', 'src']).",
                },
                "sandbox": {"type": "boolean", "description": "Optional macOS Seatbelt sandbox override (true forces Seatbelt confinement for eligible local binaries)."},
                "name": {"type": "string", "description": "Optional human-readable label for the job."},
                "timeout_sec": {"type": "integer", "default": 900, "description": f"Max runtime in seconds (up to {MAX_JOB_TIMEOUT_SEC})."},
                "initial_wait_sec": {
                    "type": "integer",
                    "default": 5,
                    "description": (
                        f"Seconds to wait before returning (hard-capped at {MAX_INITIAL_WAIT_SEC}s so job_id "
                        "is never lost to desktop MCP client RPC timeouts)."
                    ),
                },
                "tail_lines": {"type": "integer", "default": 60},
                "conversation_id": {"type": "string", "description": "Optional conversation/session ID to bind this job for safe teardown (auto-inherited from _meta when omitted)."},
            },
            "required": ["project_dir", "binary"],
        },
        output_schema={
            "type": "object",
            "properties": {
                "ok": {"type": "boolean"},
                "job_id": {"type": "string"},
                "status": {"type": "string"},
                "exit_code": {"type": ["integer", "null"]},
            },
            "required": ["ok", "job_id", "status"],
        },
        annotations={"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": False},
        handler=_handle_job_start,
    )
    registry.register_tool(
        name="job_status",
        description=(
            f"Wait up to {MAX_POLL_WAIT_SEC}s (default {DEFAULT_POLL_WAIT_SEC}s, hard-capped under desktop MCP client RPC timeouts) "
            "for one background job ('job_id') or multiple parallel jobs ('job_ids', returning early as soon as ANY finishes) "
            "started with job_start, returning status, duration, error highlights, parsed failures, and tail logs."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "job_id": {"type": "string", "description": "Single job_id to poll (mutually optional with job_ids)."},
                "job_ids": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Multiple job_ids to wait on together in 1 RPC (returns early as soon as ANY finishes, avoiding parallel MCP timeout stacking).",
                },
                "wait_sec": {
                    "type": "integer",
                    "default": DEFAULT_POLL_WAIT_SEC,
                    "description": f"Seconds to wait before returning (hard-capped at {MAX_POLL_WAIT_SEC}s).",
                },
                "tail_lines": {"type": "integer", "default": 80},
            },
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
    registry.register_tool(
        name="verify_pipeline",
        description=(
            "Execute a declarative multi-stage verification pipeline (from .mcp-policy.json 'pipelines' or explicit 'stages') "
            "with guaranteed 'finally' cleanup hooks inside a single managed background job, returning per-stage pass/fail summaries "
            "and automatically stamping the Stateful Quality Gate when all stages pass."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "pipeline": {"type": "string", "description": "Named pipeline in .mcp-policy.json 'pipelines' (defaults to 'default' or first defined)."},
                "stages": {
                    "type": "array",
                    "description": "Optional ad-hoc stages overriding .mcp-policy.json.",
                    "items": {
                        "type": "object",
                        "properties": {
                            "name": {"type": "string"},
                            "binary": {"type": "string", "enum": sorted(set(ALLOWED_JOB_BINARIES.keys()) | set(merged_local_wrappers().keys()))},
                            "args": {"type": "array", "items": {"type": "string"}},
                            "cwd": {"type": "string"},
                            "subdir": {"type": "string"},
                            "pythonpath": {
                                "type": "array",
                                "items": {"type": "string"},
                            },
                            "timeout_sec": {"type": "integer"},
                        },
                        "required": ["binary"],
                    },
                },
                "finally_stages": {
                    "type": "array",
                    "description": "Optional cleanup stages always executed even on failure (e.g. docker compose down).",
                    "items": {
                        "type": "object",
                        "properties": {
                            "name": {"type": "string"},
                            "binary": {"type": "string", "enum": sorted(set(ALLOWED_JOB_BINARIES.keys()) | set(merged_local_wrappers().keys()))},
                            "args": {"type": "array", "items": {"type": "string"}},
                            "cwd": {"type": "string"},
                            "subdir": {"type": "string"},
                            "pythonpath": {
                                "type": "array",
                                "items": {"type": "string"},
                            },
                            "timeout_sec": {"type": "integer"},
                        },
                        "required": ["binary"],
                    },
                },
                "list_only": {"type": "boolean", "default": False, "description": "List configured pipelines without running."},
                "timeout_sec": {"type": "integer", "default": 1200},
                "initial_wait_sec": {
                    "type": "integer",
                    "default": 5,
                    "description": f"Seconds to wait before returning (hard-capped at {MAX_INITIAL_WAIT_SEC}s).",
                },
                "tail_lines": {"type": "integer", "default": 80},
            },
            "required": ["project_dir"],
        },
        annotations={"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": False},
        handler=_handle_verify_pipeline,
    )

"""Agentic workflow, conversation, and task orchestration tools."""

from __future__ import annotations

import os
import threading
from typing import Any

from ..config import canonical_repo_dir
from ..gc import run_state_gc
from ..handoff import build_execution_brief, write_handoff_file
from ..indexer import CodeIndexer
from ..lessons import LessonStore
from ..policy import get_scoped_rules_for_file, load_policy
from ..profiles import infer_phase_for_workflow_step
from ..quality_gate import QualityGateStore, compute_workspace_fingerprint
from ..registry import Registry, ToolContext
from ..telemetry import record_plan_validated
from ..workflow import (
    AC_STATUSES,
    CONVERSATION_STATUSES,
    CRITIQUE_DECISIONS,
    CRITIQUE_FINDING_STATUSES,
    CRITIQUE_SEVERITIES,
    DONE_WHEN_CHECKS,
    GATE_LEVELS,
    SPEC_STATUSES,
    TASK_PRIORITIES,
    TASK_STATUSES,
    WORKFLOW_MODES,
    WORKFLOW_TEMPLATES,
    WorkflowStore,
    build_next_action,
    compute_ready_ids,
    validate_dag_dependencies,
)


def _store(ctx: ToolContext) -> WorkflowStore:
    return WorkflowStore(state_dir=ctx.config.audit_log_path.parent)


def _sync_workflow_phase(ctx: ToolContext, target_phase: str | None) -> dict[str, Any] | None:
    if not target_phase or ctx.on_phase_event is None:
        return None
    return ctx.on_phase_event(target_phase)


def _current_gate_status(project_dir: str, ctx: ToolContext) -> dict[str, Any]:
    fp = compute_workspace_fingerprint(project_dir, ctx.runner)
    return QualityGateStore(state_dir=ctx.config.audit_log_path.parent).check(project_dir, fp["fingerprint"])


def _extract_meta_conversation_id(ctx: ToolContext) -> str:
    meta = getattr(ctx, "meta", None)
    if not isinstance(meta, dict):
        return ""
    for key in ("conversationId", "conversation_id", "sessionId", "session_id"):
        val = meta.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()[:128]
    return ""


_SESSION_CONV_LOCK = threading.Lock()
_SESSION_CONV_BINDINGS: dict[tuple[str, str], str] = {}


def _session_binding_key(ctx: ToolContext, project_dir: str) -> tuple[str, str]:
    canon = canonical_repo_dir(project_dir, ctx.config.allowed_roots)
    return (str(ctx.config.audit_log_path.parent), canon)


def _remember_session_conversation(ctx: ToolContext, project_dir: str, conversation_id: str) -> None:
    if not project_dir or not conversation_id:
        return
    key = _session_binding_key(ctx, project_dir)
    with _SESSION_CONV_LOCK:
        _SESSION_CONV_BINDINGS[key] = conversation_id


def _forget_session_conversation(ctx: ToolContext, project_dir: str) -> None:
    if not project_dir:
        return
    key = _session_binding_key(ctx, project_dir)
    with _SESSION_CONV_LOCK:
        _SESSION_CONV_BINDINGS.pop(key, None)


def _get_session_conversation(ctx: ToolContext, project_dir: str) -> str:
    if not project_dir:
        return ""
    key = _session_binding_key(ctx, project_dir)
    with _SESSION_CONV_LOCK:
        return _SESSION_CONV_BINDINGS.get(key, "")


def _resolve_conversation_id(
    raw: Any,
    ctx: ToolContext,
    *,
    project_dir: str | None = None,
    git_branch: str = "",
    allow_reusable_lookup: bool = True,
    cross_client: bool = False,
) -> str:
    explicit = str(raw or "").strip()
    if explicit:
        cid = explicit[:128]
        if project_dir:
            _remember_session_conversation(ctx, project_dir, cid)
        return cid
    meta_cid = _extract_meta_conversation_id(ctx)
    if meta_cid and not cross_client:
        if project_dir:
            _remember_session_conversation(ctx, project_dir, meta_cid)
        return meta_cid
    if project_dir:
        if not cross_client:
            bound = _get_session_conversation(ctx, project_dir)
            if bound:
                return bound
        if allow_reusable_lookup:
            client_name = str(getattr(ctx, "client_name", "") or "").strip()
            branch = git_branch or _detect_git_branch(project_dir, ctx)
            found = _store(ctx).find_reusable_conversation(
                project_dir=project_dir,
                git_branch=branch,
                client_name=client_name,
                mcp_pid=os.getpid(),
                allowed_roots=ctx.config.allowed_roots,
                cross_client=cross_client,
            )
            if found:
                _remember_session_conversation(ctx, project_dir, found)
                return found
    return ""


def _detect_git_branch(project_dir: str, ctx: ToolContext) -> str:
    res = ctx.runner.run(
        ["git", "symbolic-ref", "--short", "HEAD"],
        cwd=project_dir,
        timeout_sec=3,
        req_id=ctx.req_id,
    )
    if not res.get("ok"):
        return ""
    branch = (res.get("stdout") or "").strip()
    return "" if (not branch or branch == "HEAD") else branch[:255]


def _handle_workflow_start(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    project_dir = ctx.guard.resolve_dir(args.get("project_dir", ""))
    goal = str(args.get("goal", "")).strip()
    template = str(args.get("template", "implement")).strip()
    max_retries = int(args.get("max_retries", 3))
    custom_steps = args.get("steps")
    conversation_id = _resolve_conversation_id(args.get("conversation_id"), ctx, project_dir=project_dir)
    mode = str(args.get("mode", "linear")).strip()
    raw_enforce = args.get("enforce_gates")
    enforce_gates = bool(raw_enforce) if raw_enforce is not None else None
    res = _store(ctx).start(
        project_dir=project_dir,
        goal=goal,
        template=template,
        max_retries=max_retries,
        custom_steps=custom_steps if isinstance(custom_steps, list) else None,
        conversation_id=conversation_id,
        mode=mode,
        enforce_gates=enforce_gates,
    )
    if res.get("ok"):
        record_plan_validated(
            ctx.config.audit_log_path.parent,
            ctx.config,
            project_dir,
            [],
            git_branch=_detect_git_branch(project_dir, ctx),
            explicit_cid=conversation_id,
        )
        cur_step = (res.get("workflow") or {}).get("current_step") or {}
        phase_change = _sync_workflow_phase(ctx, infer_phase_for_workflow_step(cur_step.get("id")))
        if phase_change:
            res["phase_transition"] = phase_change
    return res


def _handle_workflow_advance(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    wf_id = str(args.get("workflow_id", "")).strip()
    if not wf_id:
        raise ValueError("Missing required parameter: workflow_id.")
    outcome = str(args.get("outcome", "done"))
    user_override = bool(args.get("user_override", False))

    store = _store(ctx)
    gate_status: dict[str, Any] | None = None
    if outcome.strip().lower() == "done" and not user_override:
        cur_status = store.status(workflow_id=wf_id)
        wf_meta = cur_status.get("workflow") if cur_status.get("ok") else None
        if wf_meta and wf_meta.get("enforce_gates") and wf_meta.get("project_dir"):
            req_step_id = str(args.get("step_id") or "").strip()
            steps_list = wf_meta.get("steps") or []
            target_step = (
                next((s for s in steps_list if s.get("id") == req_step_id), None)
                if req_step_id
                else wf_meta.get("current_step")
            )
            if target_step and target_step.get("done_when"):
                gate_status = _current_gate_status(str(wf_meta["project_dir"]), ctx)

    res = store.advance(
        workflow_id=wf_id,
        outcome=outcome,
        note=str(args.get("note", "")),
        error=str(args.get("error", "")),
        step_id=args.get("step_id"),
        skip_reason=str(args.get("skip_reason", "")),
        user_override=user_override,
        gate_status=gate_status,
    )
    wf = res.get("workflow") if res.get("ok") else None
    if wf and wf.get("status") == "completed":
        proj = wf.get("project_dir")
        if proj:
            res["quality_gate"] = gate_status or _current_gate_status(str(proj), ctx)
    elif wf:
        cur_step = wf.get("current_step") or {}
        phase_change = _sync_workflow_phase(ctx, infer_phase_for_workflow_step(cur_step.get("id")))
        if phase_change:
            res["phase_transition"] = phase_change
    return res


def _handle_workflow_status(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    wf_id = args.get("workflow_id")
    raw_dir = args.get("project_dir")
    project_dir = ctx.guard.resolve_dir(str(raw_dir)) if raw_dir else None
    raw_conv = args.get("conversation_id")
    include_completed = bool(args.get("include_completed", False))
    limit = int(args.get("limit", 10))
    return _store(ctx).status(
        workflow_id=str(wf_id) if wf_id else None,
        project_dir=project_dir,
        conversation_id=str(raw_conv) if raw_conv else None,
        include_completed=include_completed,
        limit=limit,
    )


def _handle_conversation_upsert(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    project_dir = ctx.guard.resolve_dir(args.get("project_dir", ""))
    raw_meta = args.get("metadata")
    merged_meta: dict[str, Any] = dict(raw_meta) if isinstance(raw_meta, dict) else {}
    client_name = str(getattr(ctx, "client_name", "") or "").strip()
    if client_name and "client" not in merged_meta:
        merged_meta["client"] = client_name
    merged_meta.setdefault("mcp_pid", os.getpid())
    raw_branch = args.get("git_branch")
    git_branch = str(raw_branch).strip() if (raw_branch is not None and str(raw_branch).strip()) else _detect_git_branch(project_dir, ctx)
    force_new = bool(args.get("force_new", False))
    explicit_cid = str(args.get("conversation_id") or "").strip()[:128]
    if force_new:
        cid: str | None = explicit_cid or None
    else:
        cid = _resolve_conversation_id(
            explicit_cid,
            ctx,
            project_dir=project_dir,
            git_branch=git_branch,
            allow_reusable_lookup=True,
        ) or None
    res = _store(ctx).upsert_conversation(
        project_dir=project_dir,
        conversation_id=cid,
        title=args.get("title"),
        summary=args.get("summary"),
        status=args.get("status"),
        git_branch=git_branch,
        metadata=merged_meta,
    )
    conv = res.get("conversation") if isinstance(res, dict) else None
    if isinstance(conv, dict) and conv.get("conversation_id"):
        _remember_session_conversation(ctx, project_dir, str(conv["conversation_id"]))
        if not res.get("created") and not explicit_cid and not force_new:
            res["reused_session_conversation"] = True
    return res


def _handle_conversation_list(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    raw_dir = args.get("project_dir")
    project_dir = ctx.guard.resolve_dir(str(raw_dir)) if raw_dir else None
    return _store(ctx).list_conversations(
        project_dir=project_dir,
        branch=args.get("branch"),
        status=args.get("status"),
        query=args.get("query"),
        limit=int(args.get("limit", 20)),
    )


def _handle_conversation_get(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    raw_dir = args.get("project_dir")
    project_dir = ctx.guard.resolve_dir(str(raw_dir)) if raw_dir else None
    cross_client = bool(args.get("cross_client", False))
    cid = _resolve_conversation_id(
        args.get("conversation_id"),
        ctx,
        project_dir=project_dir,
        cross_client=cross_client,
    )
    if not cid:
        raise ValueError("Missing required parameter: conversation_id (or pass project_dir with cross_client=true).")
    return _store(ctx).get_conversation(conversation_id=cid)


def _handle_task_upsert(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    project_dir = ctx.guard.resolve_dir(args.get("project_dir", ""))
    cid = _resolve_conversation_id(args.get("conversation_id"), ctx, project_dir=project_dir)
    if not cid:
        raise ValueError("Missing required parameter: conversation_id.")
    raw_order = args.get("order_index")
    raw_branch = args.get("git_branch")
    git_branch = str(raw_branch).strip() if (raw_branch is not None and str(raw_branch).strip()) else _detect_git_branch(project_dir, ctx)
    client_name = str(getattr(ctx, "client_name", "") or "").strip() or None
    raw_status = args.get("status")
    user_override = bool(args.get("user_override", False))

    store = _store(ctx)
    raw_done_when = args.get("done_when") if isinstance(args.get("done_when"), list) else None
    gate_status: dict[str, Any] | None = None
    if isinstance(raw_status, str) and raw_status.strip().lower() == "done" and not user_override:
        needs_gate = bool(raw_done_when) or (
            bool(args.get("task_id")) and store.task_has_done_when(task_id=str(args.get("task_id")))
        )
        if needs_gate:
            gate_status = _current_gate_status(project_dir, ctx)

    return store.upsert_task(
        project_dir=project_dir,
        conversation_id=cid,
        task_id=args.get("task_id"),
        title=args.get("title"),
        description=args.get("description"),
        status=raw_status,
        priority=args.get("priority"),
        note=args.get("note"),
        blocked_reason=args.get("blocked_reason"),
        order_index=int(raw_order) if raw_order is not None else None,
        git_branch=git_branch,
        client_name=client_name,
        depends_on=args.get("depends_on") if isinstance(args.get("depends_on"), list) else None,
        gate_level=args.get("gate_level"),
        skip_reason=args.get("skip_reason"),
        done_when=args.get("done_when") if isinstance(args.get("done_when"), list) else None,
        target_files=args.get("target_files") if isinstance(args.get("target_files"), list) else None,
        assigned_to=args.get("assigned_to"),
        handoff_notes=args.get("handoff_notes"),
        user_override=user_override,
        gate_status=gate_status,
    )


def _handle_conversation_close(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    cid = _resolve_conversation_id(args.get("conversation_id"), ctx)
    if not cid:
        raise ValueError("Missing required parameter: conversation_id (and no _meta.conversationId present).")
    target_status = str(args.get("status") or "completed").strip().lower()
    if target_status not in {"completed", "archived"}:
        raise ValueError("status must be 'completed' or 'archived'.")
    summary = args.get("summary")
    stop_processes = bool(args.get("stop_processes", True))
    remove_worktree = bool(args.get("remove_worktree", False))
    delete_branch = bool(args.get("delete_branch", False))
    force_worktree = bool(args.get("force_worktree", False))
    run_gc = bool(args.get("run_gc", True))
    dry_run = bool(args.get("dry_run", False))

    store = _store(ctx)
    existing = store.get_conversation(conversation_id=cid)
    if not existing.get("ok") or not existing.get("conversation"):
        raise ValueError(f"Conversation '{cid}' not found.")

    conv = existing["conversation"]
    conv_project_dir = str(conv["project_dir"])
    meta = conv.get("metadata") if isinstance(conv.get("metadata"), dict) else {}
    linked_worktree = str(meta.get("worktree_path") or "").strip()
    if not linked_worktree and f"{os.sep}.worktrees{os.sep}" in conv_project_dir:
        linked_worktree = conv_project_dir
    if linked_worktree and not os.path.exists(linked_worktree):
        linked_worktree = ""

    services_mgr = getattr(ctx, "services", None)
    jobs_mgr = getattr(ctx, "jobs", None)
    active_services = (
        services_mgr.find_matching(
            cwd_prefix=linked_worktree or None,
            conversation_id=cid,
            running_only=True,
        )
        if services_mgr is not None and hasattr(services_mgr, "find_matching")
        else []
    )
    active_jobs = (
        jobs_mgr.find_matching(
            cwd_prefix=linked_worktree or None,
            conversation_id=cid,
            running_only=True,
        )
        if jobs_mgr is not None and hasattr(jobs_mgr, "find_matching")
        else []
    )

    from .worktree import _handle_git_worktree_remove

    worktree_result: dict[str, Any] | None = None
    if dry_run:
        if remove_worktree and linked_worktree:
            worktree_result = _handle_git_worktree_remove(
                {
                    "project_dir": linked_worktree,
                    "target": linked_worktree,
                    "delete_branch": delete_branch,
                    "force": force_worktree,
                    "stop_processes": stop_processes,
                    "dry_run": True,
                },
                ctx,
            )
        gc_preview = (
            run_state_gc(
                ctx.config.audit_log_path.parent,
                active_job_ids=jobs_mgr.active_job_ids() if jobs_mgr is not None and hasattr(jobs_mgr, "active_job_ids") else (),
                dry_run=True,
            )
            if run_gc
            else None
        )
        active_workflows = store.close_for_conversation(
            conversation_id=cid,
            target_status=target_status,
            dry_run=True,
        )
        return {
            "ok": True,
            "dry_run": True,
            "conversation_id": cid,
            "target_status": target_status,
            "linked_worktree": linked_worktree or None,
            "active_services": active_services,
            "active_jobs": active_jobs,
            "active_workflows": active_workflows,
            "worktree_preview": worktree_result,
            "gc_preview": gc_preview,
        }

    stopped_services: list[dict[str, Any]] = []
    cancelled_jobs: list[dict[str, Any]] = []
    if stop_processes:
        if services_mgr is not None and hasattr(services_mgr, "stop_matching"):
            stopped_services = services_mgr.stop_matching(cwd_prefix=linked_worktree or None, conversation_id=cid)
        if jobs_mgr is not None and hasattr(jobs_mgr, "cancel_matching"):
            cancelled_jobs = jobs_mgr.cancel_matching(cwd_prefix=linked_worktree or None, conversation_id=cid)

    if remove_worktree and linked_worktree:
        worktree_result = _handle_git_worktree_remove(
            {
                "project_dir": linked_worktree,
                "target": linked_worktree,
                "delete_branch": delete_branch,
                "force": force_worktree,
                "stop_processes": stop_processes,
                "dry_run": False,
            },
            ctx,
        )
        if not worktree_result.get("ok"):
            return {
                "ok": False,
                "blocked": bool(worktree_result.get("blocked", True)),
                "conversation_id": cid,
                "linked_worktree": linked_worktree,
                "stopped_services": stopped_services,
                "cancelled_jobs": cancelled_jobs,
                "worktree_result": worktree_result,
                "error": (
                    f"Conversation '{cid}' was NOT closed because removing worktree '{linked_worktree}' was blocked: "
                    f"{worktree_result.get('error', 'unknown error')}"
                ),
            }

    updated = store.upsert_conversation(
        project_dir=conv_project_dir,
        conversation_id=cid,
        summary=summary if summary is not None else None,
        status=target_status,
        metadata={"closed_cleanly": True, "worktree_removed": bool(worktree_result and worktree_result.get("ok"))}
        if linked_worktree
        else {"closed_cleanly": True},
    )

    closed_workflows = store.close_for_conversation(
        conversation_id=cid,
        target_status=target_status,
        dry_run=False,
    )

    if target_status == "archived":
        _forget_session_conversation(ctx, conv_project_dir)

    gc_result = (
        run_state_gc(
            ctx.config.audit_log_path.parent,
            active_job_ids=jobs_mgr.active_job_ids() if jobs_mgr is not None and hasattr(jobs_mgr, "active_job_ids") else (),
            dry_run=False,
        )
        if run_gc
        else None
    )

    return {
        "ok": True,
        "conversation": updated.get("conversation"),
        "closed_workflows": closed_workflows,
        "stopped_services": stopped_services,
        "cancelled_jobs": cancelled_jobs,
        "worktree_result": worktree_result,
        "gc_result": gc_result,
    }


def _handle_plan_validate(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    project_dir = ctx.guard.resolve_dir(args.get("project_dir", ""))
    raw_tasks = args.get("tasks")
    if not isinstance(raw_tasks, list) or not raw_tasks:
        raise ValueError("Missing required parameter: tasks (non-empty list of planned tasks).")
    check_impact = bool(args.get("check_impact", True))

    normalized: list[dict[str, Any]] = []
    all_target_files: list[str] = []
    seen_targets: set[str] = set()
    has_verification_gate = False

    for idx, raw in enumerate(raw_tasks[:30]):
        if not isinstance(raw, dict):
            raise ValueError(f"Task #{idx} must be an object.")
        tid = str(raw.get("id") or f"task_{idx + 1}").strip()
        raw_deps = raw.get("depends_on") if isinstance(raw.get("depends_on"), list) else []
        raw_done_when = raw.get("done_when") if isinstance(raw.get("done_when"), list) else []
        raw_targets = raw.get("target_files") if isinstance(raw.get("target_files"), list) else []
        deps = [str(d).strip() for d in raw_deps if str(d).strip()]
        gate_level = str(raw.get("gate_level") or "soft").strip().lower()
        done_when = [str(c).strip().lower() for c in raw_done_when if str(c).strip()]
        targets = [str(f).strip() for f in raw_targets if str(f).strip()]
        if gate_level == "hard_gate" or done_when:
            has_verification_gate = True
        normalized.append(
            {
                "id": tid,
                "title": str(raw.get("title") or tid),
                "depends_on": deps,
                "gate_level": gate_level,
                "done_when": done_when,
                "target_files": targets,
                "status": "pending",
            }
        )
        for tf in targets:
            norm_tf = tf.replace("\\", "/")
            while norm_tf.startswith("./"):
                norm_tf = norm_tf[2:]
            if norm_tf and norm_tf not in seen_targets:
                seen_targets.add(norm_tf)
                all_target_files.append(norm_tf)

    dag_check = validate_dag_dependencies(normalized, id_key="id")
    ready_task_ids = compute_ready_ids(normalized, id_key="id") if dag_check["ok"] else []

    issues: list[dict[str, Any]] = []
    for dup in dag_check["duplicate_ids"]:
        issues.append({"severity": "error", "kind": "duplicate_id", "message": f"Duplicate task id: '{dup}'."})
    for unk in dag_check["unknown_deps"]:
        issues.append(
            {
                "severity": "error",
                "kind": unk["reason"],
                "message": f"Task '{unk['id']}' depends on invalid id '{unk['depends_on']}'.",
            }
        )
    for cyc in dag_check["cycles"]:
        issues.append(
            {
                "severity": "error",
                "kind": "dependency_cycle",
                "message": f"Circular dependency detected: {' -> '.join(cyc)}.",
            }
        )

    for task in normalized:
        if task["gate_level"] not in GATE_LEVELS:
            issues.append(
                {
                    "severity": "error",
                    "kind": "invalid_gate_level",
                    "message": f"Task '{task['id']}' has invalid gate_level '{task['gate_level']}'.",
                }
            )
        for chk in task["done_when"]:
            if chk not in DONE_WHEN_CHECKS:
                issues.append(
                    {
                        "severity": "error",
                        "kind": "invalid_done_when",
                        "message": f"Task '{task['id']}' has unknown done_when check '{chk}'.",
                    }
                )

    existing_rel_files: list[str] = []
    resolved_target_set: set[str] = set()
    scoped_policy_rules: dict[str, list[str]] = {}
    relevant_lessons: list[dict[str, Any]] = []
    seen_lesson_ids: set[str] = set()
    lesson_store = LessonStore(state_dir=ctx.config.audit_log_path.parent)

    for rel in all_target_files:
        try:
            abs_path = ctx.guard.resolve_new_file(rel, base_dir=project_dir)
            rel_norm = os.path.relpath(abs_path, project_dir).replace(os.sep, "/")
            resolved_target_set.add(rel_norm)
        except Exception as exc:
            issues.append({"severity": "error", "kind": "invalid_path", "file": rel, "message": str(exc)})
            continue

        if os.path.isfile(abs_path):
            existing_rel_files.append(rel_norm)
            pol = load_policy(project_dir, rel_path=rel_norm)
            rules = get_scoped_rules_for_file(rel_norm, pol)
            if rules:
                scoped_policy_rules[rel_norm] = rules
            for lesson in lesson_store.match_for_file(project_dir, rel_norm, limit=2):
                lid = str(lesson.get("lesson_id") or "")
                if lid and lid not in seen_lesson_ids:
                    seen_lesson_ids.add(lid)
                    relevant_lessons.append(lesson)
        else:
            parent_dir = os.path.dirname(abs_path)
            if os.path.isdir(parent_dir):
                issues.append(
                    {
                        "severity": "info",
                        "kind": "new_file",
                        "file": rel_norm,
                        "message": f"File '{rel_norm}' does not exist yet (will be created).",
                    }
                )
            else:
                issues.append(
                    {
                        "severity": "warning",
                        "kind": "missing_parent_dir",
                        "file": rel_norm,
                        "message": f"Neither '{rel_norm}' nor its parent directory exists — verify path spelling.",
                    }
                )

    missing_impact_files: list[dict[str, Any]] = []
    if check_impact and existing_rel_files:
        indexer = CodeIndexer(state_dir=ctx.config.audit_log_path.parent / "indexes")
        seen_impact: set[str] = set()
        for rel_norm in existing_rel_files[:10]:
            try:
                impact = indexer.get_symbol_impact(project_dir, rel_norm, limit=15)
                for imp in impact.get("imported_by") or []:
                    imp_file = str(imp.get("file") or "").replace("\\", "/")
                    if imp_file and imp_file not in resolved_target_set and imp_file not in seen_impact:
                        seen_impact.add(imp_file)
                        missing_impact_files.append(
                            {
                                "file": imp_file,
                                "imports_target": rel_norm,
                                "line": imp.get("line"),
                            }
                        )
            except Exception:
                continue

    suggested_gates: list[str] = []
    if all_target_files and not has_verification_gate:
        suggested_gates.append(
            "Add at least one hard_gate verification task with done_when=['compliance_pass', 'tests_pass'] "
            "before final completion."
        )

    has_errors = any(i["severity"] == "error" for i in issues)
    approval_triggers = (
        []
        if has_errors
        else _detect_technical_approval_triggers(sorted(resolved_target_set), missing_impact_files)
    )
    requires_user_decision = bool(approval_triggers) or bool(args.get("require_user_approval", False))
    if not has_errors:
        record_plan_validated(
            ctx.config.audit_log_path.parent,
            ctx.config,
            project_dir,
            all_target_files,
            git_branch=_detect_git_branch(project_dir, ctx),
            explicit_cid=_extract_meta_conversation_id(ctx),
        )
    if has_errors:
        next_action = build_next_action(
            action="revise_plan",
            ask_user=False,
            reason="Fix error-level DAG or path issues before starting execution.",
        )
    elif requires_user_decision:
        trigger_kinds = ", ".join(t["kind"] for t in approval_triggers) or "explicit_request"
        next_action = build_next_action(
            action="request_approval",
            ask_user=True,
            recommended_tools=["spec_upsert", "critique_record"],
            reason=(
                f"Technical solution approval required ({trigger_kinds}). "
                "Present the proposed approach, trade-offs, and risks, and ask the user to approve before editing code."
            ),
        )
    else:
        next_action = build_next_action(
            action="start_execution",
            ask_user=False,
            recommended_tools=["workflow_start", "task_upsert"],
            reason=(
                f"Plan is grounded and valid. Ready starting task(s): {', '.join(ready_task_ids)}."
                if ready_task_ids
                else "Plan validated."
            ),
        )

    phase_change = (
        _sync_workflow_phase(ctx, "execute")
        if not has_errors and not requires_user_decision
        else None
    )
    payload = {
        "ok": not has_errors,
        "project_dir": project_dir,
        "valid_dag": dag_check["ok"],
        "task_count": len(normalized),
        "ready_task_ids": ready_task_ids,
        "requires_user_decision": requires_user_decision and not has_errors,
        "approval_triggers": approval_triggers,
        "issues": issues,
        "missing_impact_files": missing_impact_files[:20],
        "scoped_policy_rules": scoped_policy_rules,
        "relevant_lessons": relevant_lessons[:10],
        "suggested_gates": suggested_gates,
        "next_action": next_action,
    }
    if phase_change:
        payload["phase_transition"] = phase_change
    return payload


_DEPENDENCY_BASENAMES = frozenset({
    "package.json",
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "pyproject.toml",
    "uv.lock",
    "poetry.lock",
    "pipfile",
    "pipfile.lock",
    "cargo.toml",
    "cargo.lock",
    "package.swift",
    "go.mod",
    "go.sum",
    "gemfile",
    "gemfile.lock",
    "podfile",
    "podfile.lock",
    "composer.json",
    "composer.lock",
})

_SEC_DEPLOY_TOKENS = frozenset({
    "auth",
    "security",
    "rbac",
    "iam",
    "oauth",
    "jwt",
    "deploy",
    "k8s",
    "terraform",
    "helm",
})


def _detect_technical_approval_triggers(
    target_files: list[str],
    missing_impact_files: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Deterministically detect plan changes that require user approval of the technical solution."""
    schema_files: list[str] = []
    dep_files: list[str] = []
    sec_deploy_files: list[str] = []

    for raw in target_files:
        norm = raw.replace("\\", "/").lower()
        base = os.path.basename(norm)
        parts = set(norm.split("/"))
        stem = os.path.splitext(base)[0]
        stem_tokens = {tok for tok in stem.replace("-", "_").replace(".", "_").split("_") if tok}
        if (
            "migrations" in parts
            or "alembic" in parts
            or norm.endswith(".sql")
            or norm.endswith("schema.prisma")
            or "prisma/schema" in norm
        ):
            schema_files.append(raw)
        if base in _DEPENDENCY_BASENAMES or (
            base.startswith("requirements") and base.endswith((".txt", ".in"))
        ):
            dep_files.append(raw)
        if (
            base == "dockerfile"
            or base.startswith("dockerfile.")
            or (base.startswith("docker-compose") and base.endswith((".yml", ".yaml")))
            or base in {"compose.yml", "compose.yaml", ".gitlab-ci.yml", "wrangler.toml", "wrangler.json"}
            or norm.endswith((".tf", ".tfvars"))
            or ".github/workflows/" in norm
            or bool(parts & _SEC_DEPLOY_TOKENS)
            or bool(stem_tokens & _SEC_DEPLOY_TOKENS)
        ):
            sec_deploy_files.append(raw)

    triggers: list[dict[str, Any]] = []
    if schema_files:
        triggers.append({
            "kind": "schema_or_migration",
            "reason": "Plan modifies database schema or migration files; obtain user approval before editing.",
            "files": schema_files[:10],
        })
    if dep_files:
        triggers.append({
            "kind": "dependency_change",
            "reason": "Plan modifies dependency or runtime manifest files; obtain user approval before editing.",
            "files": dep_files[:10],
        })
    if sec_deploy_files:
        triggers.append({
            "kind": "auth_security_or_deploy",
            "reason": "Plan touches auth, security, CI/CD, or deployment configuration; obtain user approval before editing.",
            "files": sec_deploy_files[:10],
        })
    if len(target_files) >= 6 or len(missing_impact_files) >= 5:
        impact_list = [str(item.get("file") or "") for item in missing_impact_files[:10] if item.get("file")]
        triggers.append({
            "kind": "high_blast_radius",
            "reason": (
                f"Plan spans {len(target_files)} target file(s) with {len(missing_impact_files)} "
                "unlisted importing file(s); ask the user to confirm the technical approach."
            ),
            "files": impact_list or target_files[:10],
        })
    return triggers


def _handle_task_list(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    raw_dir = args.get("project_dir")
    project_dir = ctx.guard.resolve_dir(str(raw_dir)) if raw_dir else None
    cid = args.get("conversation_id")
    if not cid and project_dir and bool(args.get("cross_client", False)):
        cid = _resolve_conversation_id(None, ctx, project_dir=project_dir, cross_client=True) or None
    return _store(ctx).list_tasks(
        conversation_id=cid,
        project_dir=project_dir,
        status=args.get("status"),
        priority=args.get("priority"),
        query=args.get("query"),
        limit=int(args.get("limit", 50)),
    )


def _handle_task_claim(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    project_dir = ctx.guard.resolve_dir(args.get("project_dir", ""))
    cross_client = bool(args.get("cross_client", True))
    cid = _resolve_conversation_id(args.get("conversation_id"), ctx, project_dir=project_dir, cross_client=cross_client)
    if not cid:
        raise ValueError("Missing required parameter: conversation_id (no active plan found on this repo/branch).")
    task_id = str(args.get("task_id") or "").strip()
    if not task_id:
        raise ValueError("Missing required parameter: task_id.")
    executor = str(args.get("executor") or getattr(ctx, "client_name", "") or "executor").strip()
    res = _store(ctx).claim_task(
        project_dir=project_dir,
        conversation_id=cid,
        task_id=task_id,
        executor=executor,
        lease_sec=int(args.get("lease_sec", 1800)),
        force=bool(args.get("force", False)),
    )
    if res.get("ok"):
        phase_change = _sync_workflow_phase(ctx, "execute")
        if phase_change:
            res["phase_transition"] = phase_change
    return res


def _handle_task_handoff_submit(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    project_dir = ctx.guard.resolve_dir(args.get("project_dir", ""))
    cross_client = bool(args.get("cross_client", True))
    cid = _resolve_conversation_id(args.get("conversation_id"), ctx, project_dir=project_dir, cross_client=cross_client)
    if not cid:
        raise ValueError("Missing required parameter: conversation_id.")
    task_id = str(args.get("task_id") or "").strip()
    if not task_id:
        raise ValueError("Missing required parameter: task_id.")
    executor = str(args.get("executor") or getattr(ctx, "client_name", "") or "").strip()
    next_status = str(args.get("next_status") or "in_review")
    res = _store(ctx).release_task(
        project_dir=project_dir,
        conversation_id=cid,
        task_id=task_id,
        executor=executor,
        next_status=next_status,
        note=str(args.get("note") or ""),
        handoff_notes=args.get("handoff_notes"),
        force=bool(args.get("force", False)),
    )
    if res.get("ok") and next_status.strip().lower() == "in_review":
        phase_change = _sync_workflow_phase(ctx, "review")
        if phase_change:
            res["phase_transition"] = phase_change
    return res


def _handle_plan_handoff_export(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    project_dir = ctx.guard.resolve_dir(args.get("project_dir", ""))
    cross_client = bool(args.get("cross_client", True))
    cid = _resolve_conversation_id(args.get("conversation_id"), ctx, project_dir=project_dir, cross_client=cross_client)
    if not cid:
        raise ValueError("Missing required parameter: conversation_id (no active plan found on this repo/branch).")
    conv_payload = _store(ctx).get_conversation(conversation_id=cid)
    if not conv_payload.get("ok"):
        return conv_payload

    task_id = str(args.get("task_id") or "").strip() or None
    all_tasks = list(conv_payload.get("tasks") or [])
    target_tasks = (
        [t for t in all_tasks if str(t.get("task_id") or "") == task_id]
        if task_id
        else [t for t in all_tasks if str(t.get("status") or "") not in {"done", "skipped", "cancelled"}] or all_tasks
    )
    target_files: list[str] = []
    for t in target_tasks:
        for tf in t.get("target_files") or []:
            norm_tf = str(tf).replace("\\", "/").lstrip("./")
            if norm_tf and norm_tf not in target_files:
                target_files.append(norm_tf)

    scoped_rules: dict[str, list[str]] = {}
    relevant_lessons: list[dict[str, Any]] = []
    seen_lesson_ids: set[str] = set()
    lesson_store = LessonStore(state_dir=ctx.config.audit_log_path.parent)
    for rel in target_files[:20]:
        try:
            pol = load_policy(project_dir, rel_path=rel)
            rules = get_scoped_rules_for_file(rel, pol)
            if rules:
                scoped_rules[rel] = rules
            for les in lesson_store.match_for_file(project_dir, rel, limit=2):
                lid = str(les.get("lesson_id") or "")
                if lid and lid not in seen_lesson_ids:
                    seen_lesson_ids.add(lid)
                    relevant_lessons.append(les)
        except Exception:
            continue

    gate_status = _current_gate_status(project_dir, ctx) if bool(args.get("include_quality_gate", True)) else None
    brief = build_execution_brief(
        project_dir,
        conv_payload,
        task_id=task_id,
        scoped_policy_rules=scoped_rules,
        relevant_lessons=relevant_lessons,
        quality_gate=gate_status,
    )
    written_rel_path: str | None = None
    if bool(args.get("write_file", False)):
        raw_fname = str(args.get("filename") or (task_id or cid))
        written_rel_path = write_handoff_file(project_dir, ctx.guard, raw_fname, brief["markdown"])
    return {
        "ok": True,
        "written_file": written_rel_path,
        **brief,
    }


_CONV_ENSURE_LOCK = threading.Lock()


def _ensure_conversation_id(
    explicit_cid: Any,
    ctx: ToolContext,
    project_dir: str,
    *,
    default_title: str = "",
) -> tuple[str, bool]:
    """Resolve an existing/reusable conversation_id or auto-create a canonical session conversation."""
    with _CONV_ENSURE_LOCK:
        cid = _resolve_conversation_id(
            explicit_cid,
            ctx,
            project_dir=project_dir,
            allow_reusable_lookup=True,
        )
        if cid:
            return cid, False

        git_branch = _detect_git_branch(project_dir, ctx)
        client_name = str(getattr(ctx, "client_name", "") or "").strip()
        meta: dict[str, Any] = {"mcp_pid": os.getpid(), "auto_created": True}
        if client_name:
            meta["client"] = client_name
        repo_name = os.path.basename(project_dir.rstrip(os.sep)) or "repo"
        title = (default_title or f"{repo_name} session").strip()[:160]
        created = _store(ctx).upsert_conversation(
            project_dir=project_dir,
            conversation_id=None,
            title=title,
            git_branch=git_branch,
            metadata=meta,
        )
        conv = created.get("conversation") if isinstance(created, dict) else None
        new_cid = str(conv.get("conversation_id") or "") if isinstance(conv, dict) else ""
        if not new_cid:
            raise ValueError("Failed to auto-create conversation_id for session.")
        _remember_session_conversation(ctx, project_dir, new_cid)
        return new_cid, True


def _handle_spec_upsert(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    project_dir = ctx.guard.resolve_dir(args.get("project_dir", ""))
    default_title = str(args.get("problem_statement") or "").strip()[:120]
    conversation_id, auto_created = _ensure_conversation_id(
        args.get("conversation_id"),
        ctx,
        project_dir,
        default_title=default_title,
    )
    res = _store(ctx).upsert_spec(
        project_dir=project_dir,
        conversation_id=conversation_id,
        problem_statement=args.get("problem_statement"),
        customer_value=args.get("customer_value"),
        owner_outcome=args.get("owner_outcome"),
        goals=args.get("goals") if isinstance(args.get("goals"), list) else None,
        non_goals=args.get("non_goals") if isinstance(args.get("non_goals"), list) else None,
        constraints=args.get("constraints") if isinstance(args.get("constraints"), list) else None,
        unhappy_paths=args.get("unhappy_paths") if isinstance(args.get("unhappy_paths"), list) else None,
        ops_constraints=args.get("ops_constraints") if isinstance(args.get("ops_constraints"), list) else None,
        acceptance_criteria=args.get("acceptance_criteria") if isinstance(args.get("acceptance_criteria"), list) else None,
        status=args.get("status"),
        approved_by=args.get("approved_by"),
    )
    if auto_created and isinstance(res, dict):
        res["auto_created_conversation"] = True
        res.setdefault("conversation_id", conversation_id)
    return res


def _handle_critique_record(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    project_dir = ctx.guard.resolve_dir(args.get("project_dir", ""))
    default_title = str(args.get("summary") or "").strip()[:120]
    conversation_id, auto_created = _ensure_conversation_id(
        args.get("conversation_id"),
        ctx,
        project_dir,
        default_title=default_title,
    )
    res = _store(ctx).record_critique(
        project_dir=project_dir,
        conversation_id=conversation_id,
        summary=args.get("summary"),
        architecture_notes=args.get("architecture_notes"),
        product_alignment_notes=args.get("product_alignment_notes"),
        ops_readiness_notes=args.get("ops_readiness_notes"),
        simpler_alternative_considered=args.get("simpler_alternative_considered"),
        alternatives=args.get("alternatives") if isinstance(args.get("alternatives"), list) else None,
        pre_mortem=args.get("pre_mortem") if isinstance(args.get("pre_mortem"), list) else None,
        ux_edge_cases=args.get("ux_edge_cases") if isinstance(args.get("ux_edge_cases"), list) else None,
        findings=args.get("findings") if isinstance(args.get("findings"), list) else None,
        decision=args.get("decision"),
        require_product_ops_rubric=bool(args.get("require_product_ops_rubric", False)),
    )
    if auto_created and isinstance(res, dict):
        res["auto_created_conversation"] = True
        res.setdefault("conversation_id", conversation_id)
    return res


def _handle_acceptance_verify(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    project_dir = ctx.guard.resolve_dir(args.get("project_dir", ""))
    default_title = str(args.get("summary") or "").strip()[:120]
    conversation_id, auto_created = _ensure_conversation_id(
        args.get("conversation_id"),
        ctx,
        project_dir,
        default_title=default_title,
    )
    require_qg = bool(args.get("require_quality_gate", True))
    gate_status = _current_gate_status(project_dir, ctx) if require_qg else None
    res = _store(ctx).verify_acceptance(
        project_dir=project_dir,
        conversation_id=conversation_id,
        criteria_updates=args.get("criteria_updates") if isinstance(args.get("criteria_updates"), list) else None,
        summary=str(args.get("summary") or ""),
        signed_off_by=str(args.get("signed_off_by") or ""),
        require_quality_gate=require_qg,
        gate_status=gate_status,
    )
    if auto_created and isinstance(res, dict):
        res["auto_created_conversation"] = True
        res.setdefault("conversation_id", conversation_id)
    return res


def register(registry: Registry) -> None:
    registry.register_tool(
        name="workflow_start",
        description=(
            "Start a persistent multi-step agentic coding workflow (implement, bugfix, review, or custom) "
            "in 'linear' or flexible 'dag' mode with built-in circuit breaker, Adaptive Replan, Deterministic Stop-Gates, "
            "and next_action directives. Do not use for single one-line read queries."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "conversation_id": {"type": "string", "description": "Optional conversation ID to link this workflow to."},
                "goal": {"type": "string", "description": "Concise task goal."},
                "template": {
                    "type": "string",
                    "enum": sorted(WORKFLOW_TEMPLATES.keys()),
                    "default": "implement",
                },
                "mode": {
                    "type": "string",
                    "enum": list(WORKFLOW_MODES),
                    "default": "linear",
                    "description": "'linear' follows steps sequentially; 'dag' lets the agent reorder or skip soft steps while enforcing depends_on and hard_gate Stop-Gates.",
                },
                "enforce_gates": {
                    "type": "boolean",
                    "description": "When true, steps with done_when require fresh Quality Gate verification before marking done (defaults to true in dag mode, false in linear mode).",
                },
                "max_retries": {
                    "type": "integer",
                    "default": 3,
                    "description": "Circuit breaker retry limit per step (1-6) before pausing to ask the user.",
                },
                "steps": {
                    "type": "array",
                    "description": "Optional custom steps overriding template.",
                    "items": {
                        "type": "object",
                        "properties": {
                            "id": {"type": "string"},
                            "title": {"type": "string"},
                            "instruction": {"type": "string"},
                            "recommended_tools": {"type": "array", "items": {"type": "string"}},
                            "depends_on": {"type": "array", "items": {"type": "string"}},
                            "gate_level": {"type": "string", "enum": list(GATE_LEVELS), "default": "soft"},
                            "done_when": {"type": "array", "items": {"type": "string", "enum": list(DONE_WHEN_CHECKS)}},
                            "target_files": {"type": "array", "items": {"type": "string"}},
                            "ask_user": {"type": "boolean", "default": False},
                        },
                    },
                },
            },
            "required": ["project_dir", "goal"],
        },
        annotations={"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": False},
        handler=_handle_workflow_start,
    )
    registry.register_tool(
        name="workflow_advance",
        description=(
            "Mark a workflow step as 'done', 'failed', 'skipped', or 'reset' and receive the next_action directive. "
            "In DAG mode, pass any ready step_id to reorder work, or skip soft steps with skip_reason; "
            "hard_gate steps and done_when Stop-Gates are enforced deterministically unless user_override=true."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "workflow_id": {"type": "string"},
                "outcome": {"type": "string", "enum": ["done", "failed", "skipped", "reset"], "default": "done"},
                "step_id": {"type": "string", "description": "Target step id (required to reorder in DAG mode; guard in linear mode)."},
                "note": {"type": "string", "description": "Brief summary of what was completed."},
                "skip_reason": {"type": "string", "description": "Audit reason when outcome='skipped' on a soft step."},
                "error": {"type": "string", "description": "Error summary when outcome='failed'."},
                "user_override": {"type": "boolean", "default": False, "description": "Explicit user-approved bypass for hard_gate or Stop-Gate."},
            },
            "required": ["workflow_id"],
        },
        annotations={"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": False},
        handler=_handle_workflow_advance,
    )
    registry.register_tool(
        name="workflow_status",
        description="Inspect active or paused agentic workflows so an AI session can resume right where it left off.",
        input_schema={
            "type": "object",
            "properties": {
                "workflow_id": {"type": "string"},
                "project_dir": {"type": "string"},
                "conversation_id": {"type": "string", "description": "Optional filter by linked conversation ID."},
                "include_completed": {"type": "boolean", "default": False},
                "limit": {"type": "integer", "default": 10},
            },
        },
        annotations={"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        handler=_handle_workflow_status,
    )
    registry.register_tool(
        name="conversation_upsert",
        description=(
            "Create or update a persistent AI conversation record (title, summary, status, git_branch, metadata) "
            "scoped to an approved project_dir. Prefer passing the host app's real conversation_id (e.g. Gemini ID or Claude Code session_id); "
            "automatically inherits _meta.conversationId/sessionId, clientInfo.name, and current git branch when omitted."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "conversation_id": {"type": "string", "description": "Host app's real conversation/session ID (falls back to _meta or auto-generated)."},
                "title": {"type": "string", "description": "Required when creating a new conversation."},
                "summary": {"type": "string", "description": "Current context/handoff summary for resuming later."},
                "status": {"type": "string", "enum": list(CONVERSATION_STATUSES), "default": "active"},
                "git_branch": {"type": "string", "description": "Optional git branch (auto-detected from HEAD if omitted)."},
                "metadata": {"type": "object", "description": "Optional key/value metadata (pr_number, tags, client)."},
                "force_new": {
                    "type": "boolean",
                    "default": False,
                    "description": "Set to true to force creating a brand-new conversation instead of reusing the current session/branch conversation.",
                },
            },
            "required": ["project_dir"],
        },
        annotations={"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": False},
        handler=_handle_conversation_upsert,
    )
    registry.register_tool(
        name="conversation_list",
        description="List or search persistent AI conversations (filterable by project_dir, git branch, status, or query) with task count breakdowns.",
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "branch": {"type": "string", "description": "Optional exact git_branch filter for resuming work on a branch."},
                "status": {"type": "string", "enum": ["all", *CONVERSATION_STATUSES]},
                "query": {"type": "string", "description": "Optional substring filter on title, summary, or conversation_id."},
                "limit": {"type": "integer", "default": 20},
            },
        },
        annotations={"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        handler=_handle_conversation_list,
    )
    registry.register_tool(
        name="conversation_get",
        description="Fetch a conversation record together with all its ordered tasks and linked agentic workflows (supports cross_client=true with project_dir to attach to the Planner's active plan).",
        input_schema={
            "type": "object",
            "properties": {
                "conversation_id": {"type": "string"},
                "project_dir": {"type": "string", "description": "Optional approved project directory for cross-client active plan lookup."},
                "cross_client": {"type": "boolean", "default": False, "description": "When true with project_dir, attach to the active plan on the current repo/branch regardless of client/PID."},
            },
        },
        annotations={"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        handler=_handle_conversation_get,
    )
    registry.register_tool(
        name="conversation_close",
        description=(
            "Cleanly close or archive a conversation with deterministic resource teardown: stops bound dev services "
            "and background jobs, optionally removes its linked Git worktree (fail-closed if dirty/locked), cleans its "
            "SQLite index, and runs state GC on expired checkpoints/job logs. Supports dry_run=true to preview."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "conversation_id": {"type": "string", "description": "Conversation ID (falls back to _meta.conversationId when omitted)."},
                "status": {"type": "string", "enum": ["completed", "archived"], "default": "completed"},
                "summary": {"type": "string", "description": "Optional final handoff summary."},
                "stop_processes": {"type": "boolean", "default": True, "description": "Stop running services and cancel active jobs bound to this conversation or its worktree."},
                "remove_worktree": {"type": "boolean", "default": False, "description": "Safely remove the conversation's linked managed Git worktree (fail-closed if dirty/locked)."},
                "delete_branch": {"type": "boolean", "default": False, "description": "When remove_worktree=true, also delete the merged branch with safe `git branch -d`."},
                "force_worktree": {"type": "boolean", "default": False, "description": "Force worktree removal even if dirty (default: false)."},
                "run_gc": {"type": "boolean", "default": True, "description": "Run state GC for expired checkpoints, job logs, and orphan SQLite indexes."},
                "dry_run": {"type": "boolean", "default": False, "description": "Preview all teardown actions without mutating anything."},
            },
        },
        annotations={"readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": False},
        handler=_handle_conversation_close,
    )
    registry.register_tool(
        name="task_upsert",
        description=(
            "Create a new task or update an existing task inside a conversation (auto-creates the conversation if missing). "
            "Supports DAG dependencies (depends_on), gate_level ('soft' vs 'hard_gate'), auditable skip_reason, "
            "deterministic done_when Stop-Gates, target_files, priority, ordering, and append-only progress notes. "
            "Do NOT use to acquire an executor lease or submit a handoff for review; use task_claim and task_handoff_submit instead."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "conversation_id": {"type": "string", "description": "Host app's real conversation/session ID (falls back to _meta.conversationId/sessionId)."},
                "task_id": {"type": "string", "description": "Omit to create a new task; pass existing ID to update."},
                "title": {"type": "string", "description": "Required when creating a new task."},
                "description": {"type": "string"},
                "status": {"type": "string", "enum": list(TASK_STATUSES)},
                "priority": {"type": "string", "enum": list(TASK_PRIORITIES)},
                "note": {"type": "string", "description": "Progress note appended to the task's timestamped history."},
                "blocked_reason": {"type": "string"},
                "order_index": {"type": "integer"},
                "git_branch": {"type": "string", "description": "Optional git branch used when auto-creating the parent conversation."},
                "depends_on": {"type": "array", "items": {"type": "string"}, "description": "Prerequisite task_ids that must finish before this task closes."},
                "gate_level": {"type": "string", "enum": list(GATE_LEVELS), "description": "'soft' (agent may skip with reason) or 'hard_gate' (blocks autonomous skip)."},
                "skip_reason": {"type": "string", "description": "Audit reason recorded when status='skipped'."},
                "done_when": {"type": "array", "items": {"type": "string", "enum": list(DONE_WHEN_CHECKS)}, "description": "Deterministic Quality Gate predicates required before status='done'."},
                "target_files": {"type": "array", "items": {"type": "string"}, "description": "Planned relative file paths this task will edit."},
                "assigned_to": {"type": "string", "description": "Target executor/tool/model assigned to implement this task (e.g. 'cursor', 'claude-code', 'codex')."},
                "handoff_notes": {"type": "string", "description": "Structured Planner -> Executor instructions or Executor -> Planner review notes."},
                "user_override": {"type": "boolean", "default": False, "description": "Explicit user-approved override for hard_gate or Stop-Gate."},
            },
            "required": ["project_dir"],
        },
        annotations={"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": False},
        handler=_handle_task_upsert,
    )
    registry.register_tool(
        name="task_list",
        description="Query and filter tasks across a conversation or approved project by status, priority, or keyword. Returns ready_task_ids when scoped to a conversation.",
        input_schema={
            "type": "object",
            "properties": {
                "conversation_id": {"type": "string"},
                "project_dir": {"type": "string"},
                "cross_client": {"type": "boolean", "default": False, "description": "When true with project_dir, list tasks from the active plan on the current repo/branch across clients."},
                "status": {"type": "string", "enum": ["all", *TASK_STATUSES]},
                "priority": {"type": "string", "enum": ["all", *TASK_PRIORITIES]},
                "query": {"type": "string"},
                "limit": {"type": "integer", "default": 50},
            },
        },
        annotations={"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        handler=_handle_task_list,
    )
    registry.register_tool(
        name="plan_validate",
        description=(
            "Read-only Grounded Plan Pre-Flight: validate a proposed task DAG against real repo files, "
            "symbol import blast radius (missing_impact_files), active .mcp-policy.json rules, and Anti-Rot Bug Memory "
            "before applying edits. Use before starting multi-file changes; does not modify files or workflow state."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "check_impact": {"type": "boolean", "default": True, "description": "Run symbol/import blast-radius check for existing target_files."},
                "require_user_approval": {
                    "type": "boolean",
                    "default": False,
                    "description": "Explicitly require user approval of the technical solution before editing.",
                },
                "tasks": {
                    "type": "array",
                    "description": "Proposed task list to validate against the repository.",
                    "items": {
                        "type": "object",
                        "properties": {
                            "id": {"type": "string"},
                            "title": {"type": "string"},
                            "depends_on": {"type": "array", "items": {"type": "string"}},
                            "gate_level": {"type": "string", "enum": list(GATE_LEVELS), "default": "soft"},
                            "done_when": {"type": "array", "items": {"type": "string", "enum": list(DONE_WHEN_CHECKS)}},
                            "target_files": {"type": "array", "items": {"type": "string"}},
                        },
                        "required": ["id"],
                    },
                },
            },
            "required": ["project_dir", "tasks"],
        },
        annotations={"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        handler=_handle_plan_validate,
    )
    _register_governance_tools(registry)
    _register_handoff_tools(registry)


def _register_governance_tools(registry: Registry) -> None:
    registry.register_tool(
        name="spec_upsert",
        description=(
            "Create or update the Product & Requirements Spec + Acceptance Criteria for a conversation (Phase 1 governance). "
            "Captures customer_value, owner_outcome, unhappy_paths, ops_constraints, and testable Acceptance Criteria. "
            "Blocks status='approved' unless at least one testable Acceptance Criterion is defined."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "conversation_id": {"type": "string", "description": "Conversation ID (falls back to _meta.conversationId)."},
                "problem_statement": {"type": "string"},
                "customer_value": {
                    "type": "string",
                    "description": "Concrete end-user/customer value delivered (in user mental model, not internal engineering terms).",
                },
                "owner_outcome": {
                    "type": "string",
                    "description": "Business/product owner outcome or metric this change advances.",
                },
                "goals": {"type": "array", "items": {"type": "string"}},
                "non_goals": {"type": "array", "items": {"type": "string"}},
                "constraints": {"type": "array", "items": {"type": "string"}},
                "unhappy_paths": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "End-user unhappy paths to handle cleanly (empty state, offline/slow network, denied permission, legacy data, retries).",
                },
                "ops_constraints": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Real-world Day-2 operational constraints (deploy/upgrade compatibility, rollback, timeouts, cost/quota, observability).",
                },
                "acceptance_criteria": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "id": {"type": "string"},
                            "title": {"type": "string"},
                            "verification": {"type": "string"},
                            "status": {"type": "string", "enum": list(AC_STATUSES), "default": "pending"},
                            "evidence": {"type": "string"},
                            "required": {"type": "boolean", "default": True},
                        },
                        "required": ["title"],
                    },
                },
                "status": {"type": "string", "enum": list(SPEC_STATUSES)},
                "approved_by": {"type": "string"},
            },
            "required": ["project_dir"],
        },
        annotations={"readOnlyHint": False, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        handler=_handle_spec_upsert,
    )
    registry.register_tool(
        name="critique_record",
        description=(
            "Record an adversarial Product, Operations & Technical Critique before coding (Phase 2 governance). "
            "Captures owner/customer alignment, Day-2 ops readiness, UX edge cases, simpler alternatives, and Pre-Mortem failure modes. "
            "Fail-closed: refuses decision='approved' while any severity='blocker' finding remains status='open' "
            "(and when require_product_ops_rubric=true, requires product_alignment_notes, pre_mortem, and ops_readiness_notes)."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "conversation_id": {"type": "string"},
                "summary": {"type": "string"},
                "architecture_notes": {"type": "string"},
                "product_alignment_notes": {
                    "type": "string",
                    "description": "How this design serves the owner's product goal and customer mental model (and why it's not over-engineered).",
                },
                "ops_readiness_notes": {
                    "type": "string",
                    "description": "Day-2 operational reality: upgrade/migration safety, rollback path, resource/timeout limits, observability.",
                },
                "simpler_alternative_considered": {
                    "type": "string",
                    "description": "The simplest alternative (including no-code/config/reuse) considered and why it was accepted or rejected.",
                },
                "alternatives": {"type": "array", "items": {"type": "string"}},
                "pre_mortem": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Pre-Mortem scenarios: assume this broke in production 2 weeks after shipping — top concrete ways it failed.",
                },
                "ux_edge_cases": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "End-user edge/unhappy-path states checked (empty state, error recovery, mobile/desktop, legacy data).",
                },
                "findings": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "id": {"type": "string"},
                            "category": {"type": "string"},
                            "severity": {"type": "string", "enum": list(CRITIQUE_SEVERITIES)},
                            "description": {"type": "string"},
                            "mitigation": {"type": "string"},
                            "status": {"type": "string", "enum": list(CRITIQUE_FINDING_STATUSES)},
                        },
                        "required": ["description"],
                    },
                },
                "decision": {"type": "string", "enum": list(CRITIQUE_DECISIONS)},
                "require_product_ops_rubric": {
                    "type": "boolean",
                    "default": False,
                    "description": "When true, blocks decision='approved' unless product_alignment_notes, pre_mortem, and ops_readiness_notes are provided.",
                },
            },
            "required": ["project_dir"],
        },
        annotations={"readOnlyHint": False, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        handler=_handle_critique_record,
    )
    registry.register_tool(
        name="acceptance_verify",
        description=(
            "Verify Acceptance Criteria against concrete evidence and fresh Quality Gate stamps (Phase 4 sign-off). "
            "Fail-closed if any required criterion is unverified, critique blockers remain open, or Quality Gate is stale."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "conversation_id": {"type": "string"},
                "criteria_updates": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "id": {"type": "string"},
                            "status": {"type": "string", "enum": list(AC_STATUSES)},
                            "evidence": {"type": "string"},
                        },
                        "required": ["id", "status"],
                    },
                },
                "summary": {"type": "string"},
                "signed_off_by": {"type": "string"},
                "require_quality_gate": {"type": "boolean", "default": True},
            },
            "required": ["project_dir"],
        },
        annotations={"readOnlyHint": False, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        handler=_handle_acceptance_verify,
    )


def _register_handoff_tools(registry: Registry) -> None:
    registry.register_tool(
        name="task_claim",
        description=(
            "Atomically claim a ready task for an executor/model with a time-bounded lease and target_files overlap "
            "conflict protection. Prevents two parallel executors from editing the same task or overlapping files. "
            "Do NOT use to create new tasks; use task_upsert instead."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "conversation_id": {"type": "string", "description": "Plan conversation ID (auto-attaches cross-client to active repo/branch plan if omitted)."},
                "task_id": {"type": "string"},
                "executor": {
                    "type": "string",
                    "description": "Executor name/model claiming the task (e.g. 'cursor-sonnet', 'claude-code', 'codex').",
                    "examples": ["claude-code", "cursor-sonnet", "codex"],
                },
                "lease_sec": {"type": "integer", "default": 1800, "description": "Claim lease TTL in seconds (60-14400)."},
                "cross_client": {"type": "boolean", "default": True},
                "force": {"type": "boolean", "default": False, "description": "Override an active lease or file overlap conflict."},
            },
            "required": ["project_dir", "task_id"],
        },
        annotations={"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": False},
        handler=_handle_task_claim,
    )
    registry.register_tool(
        name="task_handoff_submit",
        description=(
            "Release an executor's active lease on a task and hand it back to the Planner (default status='in_review', "
            "or 'blocked'/'pending') with structured handoff_notes for review before closing. "
            "Do NOT use to mark a task fully done without Planner review; use task_upsert(status='done') after review."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "conversation_id": {"type": "string"},
                "task_id": {"type": "string"},
                "executor": {"type": "string"},
                "next_status": {"type": "string", "enum": ["in_review", "pending", "blocked"], "default": "in_review"},
                "note": {"type": "string", "description": "Short progress note appended to task history."},
                "handoff_notes": {"type": "string", "description": "Detailed handoff summary (changed files, test results, open risks) for Planner review."},
                "cross_client": {"type": "boolean", "default": True},
                "force": {"type": "boolean", "default": False},
            },
            "required": ["project_dir", "task_id"],
        },
        annotations={"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": False},
        handler=_handle_task_handoff_submit,
    )
    registry.register_tool(
        name="plan_handoff_export",
        description=(
            "Export a self-contained Execution Brief (structured JSON + Markdown) for an entire plan or a specific task, "
            "bundling Spec, Acceptance Criteria, Technical Critique, DAG tasks, scoped .mcp-policy.json rules, and Bug Memory "
            "lessons. Optionally writes .agent/handoff/<name>.md for non-MCP tools (Claude Code CLI, Codex, Aider, Cursor)."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "conversation_id": {"type": "string"},
                "task_id": {"type": "string", "description": "Optional single task_id to scope the brief to one executor assignment."},
                "cross_client": {"type": "boolean", "default": True},
                "include_quality_gate": {"type": "boolean", "default": True},
                "write_file": {"type": "boolean", "default": False, "description": "When true, safely writes .agent/handoff/<filename>.md inside project_dir."},
                "filename": {"type": "string", "description": "Optional filename slug under .agent/handoff/ when write_file=true."},
            },
            "required": ["project_dir"],
        },
        annotations={"readOnlyHint": False, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        handler=_handle_plan_handoff_export,
    )

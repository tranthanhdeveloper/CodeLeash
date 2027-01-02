"""Agentic workflow, conversation, and task orchestration tools."""

from __future__ import annotations

import os
import threading
from typing import Any

from ..config import canonical_repo_dir
from ..handoff import build_execution_brief, write_handoff_file
from ..lessons import LessonStore
from ..policy import evaluate_product_ops_policy, get_scoped_rules_for_file, load_policy
from ..profiles import infer_phase_for_workflow_step
from ..quality_gate import QualityGateStore, compute_workspace_fingerprint
from ..registry import Registry, ToolContext
from ..telemetry import record_plan_validated
from ..workflow import WorkflowStore
from ._workflow_plan import (
    _detect_technical_approval_triggers,
    _handle_conversation_close,
    _handle_plan_validate,
)
from ._workflow_schemas import (
    register_conversation_tools,
    register_core_workflow_tools,
    register_governance_tools,
    register_handoff_tools,
    register_task_and_plan_tools,
)


def _store(ctx: ToolContext) -> WorkflowStore:
    return WorkflowStore(state_dir=ctx.config.audit_log_path.parent)


def _sync_workflow_phase(ctx: ToolContext, target_phase: str | None) -> dict[str, Any] | None:
    if not target_phase or ctx.on_phase_event is None:
        return None
    return ctx.on_phase_event(target_phase)


def _list_changed_files(project_dir: str, ctx: ToolContext) -> list[str]:
    res = ctx.runner.run(["git", "status", "--porcelain=v1"], cwd=project_dir, timeout_sec=8)
    if not res.get("ok"):
        return []
    out: list[str] = []
    for line in (res.get("stdout") or "").splitlines():
        if len(line) > 3:
            out.append(line[3:].strip().strip('"'))
    return out


def _evaluate_repo_product_ops(project_dir: str, ctx: ToolContext) -> dict[str, Any]:
    pol = load_policy(project_dir)
    branch = _detect_git_branch(project_dir, ctx)
    changed = _list_changed_files(project_dir, ctx)
    return evaluate_product_ops_policy(pol, branch=branch, changed_files=changed)


def _current_gate_status(project_dir: str, ctx: ToolContext) -> dict[str, Any]:
    fp = compute_workspace_fingerprint(project_dir, ctx.runner)
    pog = _evaluate_repo_product_ops(project_dir, ctx)
    return QualityGateStore(state_dir=ctx.config.audit_log_path.parent).check(
        project_dir,
        fp["fingerprint"],
        require_visual_verification=bool(pog.get("require_visual_verification")),
    )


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
    pog = _evaluate_repo_product_ops(project_dir, ctx)
    if pog.get("require_spec_product_fields") and str(args.get("status") or "").strip().lower() == "approved":
        missing_fields = [
            f for f in ("customer_value", "owner_outcome") if not str(args.get(f) or "").strip()
        ]
        if missing_fields:
            return {
                "ok": False,
                "blocked": True,
                "missing_product_fields": missing_fields,
                "error": (
                    "Repo `.mcp-policy.json` product_ops_governance requires "
                    f"{', '.join(missing_fields)} before approving a spec."
                ),
            }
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
    if pog.get("enabled") and isinstance(res, dict):
        res["product_ops_policy"] = pog
    return res


def _handle_critique_record(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    project_dir = ctx.guard.resolve_dir(args.get("project_dir", ""))
    pog = _evaluate_repo_product_ops(project_dir, ctx)
    policy_enforced = bool(pog.get("require_product_ops_rubric"))
    effective_require = bool(args.get("require_product_ops_rubric", False)) or policy_enforced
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
        require_product_ops_rubric=effective_require,
    )
    if auto_created and isinstance(res, dict):
        res["auto_created_conversation"] = True
        res.setdefault("conversation_id", conversation_id)
    if isinstance(res, dict) and pog.get("enabled"):
        res["policy_enforced_rubric"] = policy_enforced
        res["product_ops_policy"] = pog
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
    handlers = {
        "workflow_start": _handle_workflow_start,
        "workflow_advance": _handle_workflow_advance,
        "workflow_status": _handle_workflow_status,
        "conversation_upsert": _handle_conversation_upsert,
        "conversation_list": _handle_conversation_list,
        "conversation_get": _handle_conversation_get,
        "conversation_close": _handle_conversation_close,
        "task_upsert": _handle_task_upsert,
        "task_list": _handle_task_list,
        "plan_validate": _handle_plan_validate,
        "spec_upsert": _handle_spec_upsert,
        "critique_record": _handle_critique_record,
        "acceptance_verify": _handle_acceptance_verify,
        "task_claim": _handle_task_claim,
        "task_handoff_submit": _handle_task_handoff_submit,
        "plan_handoff_export": _handle_plan_handoff_export,
    }
    register_core_workflow_tools(registry, handlers)
    register_conversation_tools(registry, handlers)
    register_task_and_plan_tools(registry, handlers)
    register_governance_tools(registry, handlers)
    register_handoff_tools(registry, handlers)

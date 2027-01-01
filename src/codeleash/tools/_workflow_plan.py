"""Conversation teardown and Grounded Plan Pre-Flight validation handlers."""

from __future__ import annotations

import os
from typing import Any

from ..gc import run_state_gc
from ..indexer import CodeIndexer
from ..lessons import LessonStore
from ..policy import get_scoped_rules_for_file, load_policy
from ..registry import ToolContext
from ..telemetry import record_plan_validated
from ..workflow import (
    DONE_WHEN_CHECKS,
    GATE_LEVELS,
    build_next_action,
    compute_ready_ids,
    validate_dag_dependencies,
)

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


def _handle_conversation_close(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    from .workflow import _forget_session_conversation, _resolve_conversation_id, _store
    from .worktree import _handle_git_worktree_remove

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
    active_job_ids = jobs_mgr.active_job_ids() if jobs_mgr is not None and hasattr(jobs_mgr, "active_job_ids") else ()
    wt_args = {
        "project_dir": linked_worktree,
        "target": linked_worktree,
        "delete_branch": delete_branch,
        "force": force_worktree,
        "stop_processes": stop_processes,
        "dry_run": dry_run,
    }

    if dry_run:
        active_services = (
            services_mgr.find_matching(cwd_prefix=linked_worktree or None, conversation_id=cid, running_only=True)
            if services_mgr is not None and hasattr(services_mgr, "find_matching")
            else []
        )
        active_jobs = (
            jobs_mgr.find_matching(cwd_prefix=linked_worktree or None, conversation_id=cid, running_only=True)
            if jobs_mgr is not None and hasattr(jobs_mgr, "find_matching")
            else []
        )
        return {
            "ok": True,
            "dry_run": True,
            "conversation_id": cid,
            "target_status": target_status,
            "linked_worktree": linked_worktree or None,
            "active_services": active_services,
            "active_jobs": active_jobs,
            "active_workflows": store.close_for_conversation(conversation_id=cid, target_status=target_status, dry_run=True),
            "worktree_preview": _handle_git_worktree_remove(wt_args, ctx) if (remove_worktree and linked_worktree) else None,
            "gc_preview": run_state_gc(ctx.config.audit_log_path.parent, active_job_ids=active_job_ids, dry_run=True) if run_gc else None,
        }

    stopped_services = (
        services_mgr.stop_matching(cwd_prefix=linked_worktree or None, conversation_id=cid)
        if stop_processes and services_mgr is not None and hasattr(services_mgr, "stop_matching")
        else []
    )
    cancelled_jobs = (
        jobs_mgr.cancel_matching(cwd_prefix=linked_worktree or None, conversation_id=cid)
        if stop_processes and jobs_mgr is not None and hasattr(jobs_mgr, "cancel_matching")
        else []
    )
    worktree_result = _handle_git_worktree_remove(wt_args, ctx) if (remove_worktree and linked_worktree) else None
    if worktree_result is not None and not worktree_result.get("ok"):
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
    closed_workflows = store.close_for_conversation(conversation_id=cid, target_status=target_status, dry_run=False)
    if target_status == "archived":
        _forget_session_conversation(ctx, conv_project_dir)
    gc_result = run_state_gc(ctx.config.audit_log_path.parent, active_job_ids=active_job_ids, dry_run=False) if run_gc else None
    return {
        "ok": True,
        "conversation": updated.get("conversation"),
        "closed_workflows": closed_workflows,
        "stopped_services": stopped_services,
        "cancelled_jobs": cancelled_jobs,
        "worktree_result": worktree_result,
        "gc_result": gc_result,
    }


def _normalize_plan_tasks(raw_tasks: list[Any]) -> tuple[list[dict[str, Any]], list[str], bool]:
    normalized: list[dict[str, Any]] = []
    all_target_files: list[str] = []
    seen_targets: set[str] = set()
    has_verification_gate = False
    for idx, raw in enumerate(raw_tasks[:30]):
        if not isinstance(raw, dict):
            raise ValueError(f"Task #{idx} must be an object.")
        tid = str(raw.get("id") or f"task_{idx + 1}").strip()
        deps = [str(d).strip() for d in (raw.get("depends_on") if isinstance(raw.get("depends_on"), list) else []) if str(d).strip()]
        gate_level = str(raw.get("gate_level") or "soft").strip().lower()
        done_when = [str(c).strip().lower() for c in (raw.get("done_when") if isinstance(raw.get("done_when"), list) else []) if str(c).strip()]
        targets = [str(f).strip() for f in (raw.get("target_files") if isinstance(raw.get("target_files"), list) else []) if str(f).strip()]
        if gate_level == "hard_gate" or done_when:
            has_verification_gate = True
        normalized.append({
            "id": tid,
            "title": str(raw.get("title") or tid),
            "depends_on": deps,
            "gate_level": gate_level,
            "done_when": done_when,
            "target_files": targets,
            "status": "pending",
        })
        for tf in targets:
            norm_tf = tf.replace("\\", "/")
            while norm_tf.startswith("./"):
                norm_tf = norm_tf[2:]
            if norm_tf and norm_tf not in seen_targets:
                seen_targets.add(norm_tf)
                all_target_files.append(norm_tf)
    return normalized, all_target_files, has_verification_gate


def _collect_plan_file_context(
    project_dir: str,
    all_target_files: list[str],
    ctx: ToolContext,
    issues: list[dict[str, Any]],
) -> tuple[list[str], set[str], dict[str, list[str]], list[dict[str, Any]]]:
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
            rules = get_scoped_rules_for_file(rel_norm, load_policy(project_dir, rel_path=rel_norm))
            if rules:
                scoped_policy_rules[rel_norm] = rules
            for lesson in lesson_store.match_for_file(project_dir, rel_norm, limit=2):
                lid = str(lesson.get("lesson_id") or "")
                if lid and lid not in seen_lesson_ids:
                    seen_lesson_ids.add(lid)
                    relevant_lessons.append(lesson)
        elif os.path.isdir(os.path.dirname(abs_path)):
            issues.append({"severity": "info", "kind": "new_file", "file": rel_norm, "message": f"File '{rel_norm}' does not exist yet (will be created)."})
        else:
            issues.append({"severity": "warning", "kind": "missing_parent_dir", "file": rel_norm, "message": f"Neither '{rel_norm}' nor its parent directory exists — verify path spelling."})
    return existing_rel_files, resolved_target_set, scoped_policy_rules, relevant_lessons


def _handle_plan_validate(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    from .workflow import _detect_git_branch, _extract_meta_conversation_id, _sync_workflow_phase

    project_dir = ctx.guard.resolve_dir(args.get("project_dir", ""))
    raw_tasks = args.get("tasks")
    if not isinstance(raw_tasks, list) or not raw_tasks:
        raise ValueError("Missing required parameter: tasks (non-empty list of planned tasks).")
    check_impact = bool(args.get("check_impact", True))

    normalized, all_target_files, has_verification_gate = _normalize_plan_tasks(raw_tasks)
    dag_check = validate_dag_dependencies(normalized, id_key="id")
    ready_task_ids = compute_ready_ids(normalized, id_key="id") if dag_check["ok"] else []

    issues: list[dict[str, Any]] = []
    for dup in dag_check["duplicate_ids"]:
        issues.append({"severity": "error", "kind": "duplicate_id", "message": f"Duplicate task id: '{dup}'."})
    for unk in dag_check["unknown_deps"]:
        issues.append({"severity": "error", "kind": unk["reason"], "message": f"Task '{unk['id']}' depends on invalid id '{unk['depends_on']}'."})
    for cyc in dag_check["cycles"]:
        issues.append({"severity": "error", "kind": "dependency_cycle", "message": f"Circular dependency detected: {' -> '.join(cyc)}."})
    for task in normalized:
        if task["gate_level"] not in GATE_LEVELS:
            issues.append({"severity": "error", "kind": "invalid_gate_level", "message": f"Task '{task['id']}' has invalid gate_level '{task['gate_level']}'."})
        for chk in task["done_when"]:
            if chk not in DONE_WHEN_CHECKS:
                issues.append({"severity": "error", "kind": "invalid_done_when", "message": f"Task '{task['id']}' has unknown done_when check '{chk}'."})

    existing_rel_files, resolved_target_set, scoped_policy_rules, relevant_lessons = _collect_plan_file_context(
        project_dir, all_target_files, ctx, issues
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
                        missing_impact_files.append({"file": imp_file, "imports_target": rel_norm, "line": imp.get("line")})
            except Exception:
                continue

    suggested_gates = (
        ["Add at least one hard_gate verification task with done_when=['compliance_pass', 'tests_pass'] before final completion."]
        if all_target_files and not has_verification_gate
        else []
    )
    has_errors = any(i["severity"] == "error" for i in issues)
    approval_triggers = [] if has_errors else _detect_technical_approval_triggers(sorted(resolved_target_set), missing_impact_files)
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
        next_action = build_next_action(action="revise_plan", ask_user=False, reason="Fix error-level DAG or path issues before starting execution.")
    elif requires_user_decision:
        trigger_kinds = ", ".join(t["kind"] for t in approval_triggers) or "explicit_request"
        next_action = build_next_action(
            action="request_approval",
            ask_user=True,
            recommended_tools=["spec_upsert", "critique_record"],
            reason=f"Technical solution approval required ({trigger_kinds}). Present the proposed approach, trade-offs, and risks, and ask the user to approve before editing code.",
        )
    else:
        next_action = build_next_action(
            action="start_execution",
            ask_user=False,
            recommended_tools=["workflow_start", "task_upsert"],
            reason=f"Plan is grounded and valid. Ready starting task(s): {', '.join(ready_task_ids)}." if ready_task_ids else "Plan validated.",
        )
    phase_change = _sync_workflow_phase(ctx, "execute") if not has_errors and not requires_user_decision else None
    payload: dict[str, Any] = {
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

"""Agentic workflow, conversation, and task orchestration tools."""

from __future__ import annotations

from typing import Any

from ..quality_gate import QualityGateStore, compute_workspace_fingerprint
from ..registry import Registry, ToolContext
from ..workflow import (
    CONVERSATION_STATUSES,
    TASK_PRIORITIES,
    TASK_STATUSES,
    WORKFLOW_TEMPLATES,
    WorkflowStore,
)


def _store(ctx: ToolContext) -> WorkflowStore:
    return WorkflowStore(state_dir=ctx.config.audit_log_path.parent)


def _extract_meta_conversation_id(ctx: ToolContext) -> str:
    meta = getattr(ctx, "meta", None)
    if not isinstance(meta, dict):
        return ""
    for key in ("conversationId", "conversation_id", "sessionId", "session_id"):
        val = meta.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()[:128]
    return ""


def _resolve_conversation_id(raw: Any, ctx: ToolContext) -> str:
    explicit = str(raw or "").strip()
    if explicit:
        return explicit[:128]
    return _extract_meta_conversation_id(ctx)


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
    conversation_id = _resolve_conversation_id(args.get("conversation_id"), ctx)
    return _store(ctx).start(
        project_dir=project_dir,
        goal=goal,
        template=template,
        max_retries=max_retries,
        custom_steps=custom_steps if isinstance(custom_steps, list) else None,
        conversation_id=conversation_id,
    )


def _handle_workflow_advance(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    wf_id = str(args.get("workflow_id", "")).strip()
    if not wf_id:
        raise ValueError("Missing required parameter: workflow_id.")
    res = _store(ctx).advance(
        workflow_id=wf_id,
        outcome=str(args.get("outcome", "done")),
        note=str(args.get("note", "")),
        error=str(args.get("error", "")),
        step_id=args.get("step_id"),
    )
    wf = res.get("workflow") if res.get("ok") else None
    if wf and wf.get("status") == "completed":
        proj = wf.get("project_dir")
        if proj:
            fp = compute_workspace_fingerprint(proj, ctx.runner)
            res["quality_gate"] = QualityGateStore(state_dir=ctx.config.audit_log_path.parent).check(proj, fp["fingerprint"])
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
    merged_meta: dict[str, Any] | None = dict(raw_meta) if isinstance(raw_meta, dict) else None
    client_name = str(getattr(ctx, "client_name", "") or "").strip()
    if client_name:
        if merged_meta is None:
            merged_meta = {"client": client_name}
        elif "client" not in merged_meta:
            merged_meta["client"] = client_name
    raw_branch = args.get("git_branch")
    git_branch = str(raw_branch).strip() if (raw_branch is not None and str(raw_branch).strip()) else _detect_git_branch(project_dir, ctx)
    cid = _resolve_conversation_id(args.get("conversation_id"), ctx) or None
    return _store(ctx).upsert_conversation(
        project_dir=project_dir,
        conversation_id=cid,
        title=args.get("title"),
        summary=args.get("summary"),
        status=args.get("status"),
        git_branch=git_branch,
        metadata=merged_meta,
    )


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
    cid = _resolve_conversation_id(args.get("conversation_id"), ctx)
    if not cid:
        raise ValueError("Missing required parameter: conversation_id.")
    return _store(ctx).get_conversation(conversation_id=cid)


def _handle_task_upsert(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    project_dir = ctx.guard.resolve_dir(args.get("project_dir", ""))
    cid = _resolve_conversation_id(args.get("conversation_id"), ctx)
    if not cid:
        raise ValueError("Missing required parameter: conversation_id.")
    raw_order = args.get("order_index")
    raw_branch = args.get("git_branch")
    git_branch = str(raw_branch).strip() if (raw_branch is not None and str(raw_branch).strip()) else _detect_git_branch(project_dir, ctx)
    client_name = str(getattr(ctx, "client_name", "") or "").strip() or None
    return _store(ctx).upsert_task(
        project_dir=project_dir,
        conversation_id=cid,
        task_id=args.get("task_id"),
        title=args.get("title"),
        description=args.get("description"),
        status=args.get("status"),
        priority=args.get("priority"),
        note=args.get("note"),
        blocked_reason=args.get("blocked_reason"),
        order_index=int(raw_order) if raw_order is not None else None,
        git_branch=git_branch,
        client_name=client_name,
    )


def _handle_task_list(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    raw_dir = args.get("project_dir")
    project_dir = ctx.guard.resolve_dir(str(raw_dir)) if raw_dir else None
    return _store(ctx).list_tasks(
        conversation_id=args.get("conversation_id"),
        project_dir=project_dir,
        status=args.get("status"),
        priority=args.get("priority"),
        query=args.get("query"),
        limit=int(args.get("limit", 50)),
    )


def register(registry: Registry) -> None:
    registry.register_tool(
        name="workflow_start",
        description=(
            "Start a persistent multi-step agentic coding workflow (implement, bugfix, review, or custom) "
            "with built-in circuit breaker and next_action directives so the AI continues autonomously "
            "without asking the user between routine technical steps."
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
            "Mark the current workflow step as 'done', 'failed', or 'skipped' and immediately receive "
            "the next_action directive. Automatically trips the circuit breaker after max_retries failures."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "workflow_id": {"type": "string"},
                "outcome": {"type": "string", "enum": ["done", "failed", "skipped", "reset"], "default": "done"},
                "step_id": {"type": "string", "description": "Optional guard asserting the current step id."},
                "note": {"type": "string", "description": "Brief summary of what was completed."},
                "error": {"type": "string", "description": "Error summary when outcome='failed'."},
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
        description="Fetch a conversation record together with all its ordered tasks and linked agentic workflows (falls back to _meta.conversationId when omitted).",
        input_schema={
            "type": "object",
            "properties": {
                "conversation_id": {"type": "string"},
            },
        },
        annotations={"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        handler=_handle_conversation_get,
    )
    registry.register_tool(
        name="task_upsert",
        description=(
            "Create a new task or update an existing task inside a conversation (auto-creates the conversation if missing). "
            "Supports flexible status transitions (pending, in_progress, blocked, done, skipped, failed, cancelled), "
            "priority, blocked_reason, ordering, and append-only timestamped progress notes."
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
            },
            "required": ["project_dir"],
        },
        annotations={"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": False},
        handler=_handle_task_upsert,
    )
    registry.register_tool(
        name="task_list",
        description="Query and filter tasks across a conversation or approved project by status, priority, or keyword.",
        input_schema={
            "type": "object",
            "properties": {
                "conversation_id": {"type": "string"},
                "project_dir": {"type": "string"},
                "status": {"type": "string", "enum": ["all", *TASK_STATUSES]},
                "priority": {"type": "string", "enum": ["all", *TASK_PRIORITIES]},
                "query": {"type": "string"},
                "limit": {"type": "integer", "default": 50},
            },
        },
        annotations={"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        handler=_handle_task_list,
    )

"""Agentic workflow orchestration tools: workflow_start, workflow_advance, workflow_status."""

from __future__ import annotations

from typing import Any

from ..quality_gate import QualityGateStore, compute_workspace_fingerprint
from ..registry import Registry, ToolContext
from ..workflow import WORKFLOW_TEMPLATES, WorkflowStore


def _store(ctx: ToolContext) -> WorkflowStore:
    return WorkflowStore(state_dir=ctx.config.audit_log_path.parent)


def _handle_workflow_start(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    project_dir = ctx.guard.resolve_dir(args.get("project_dir", ""))
    goal = str(args.get("goal", "")).strip()
    template = str(args.get("template", "implement")).strip()
    max_retries = int(args.get("max_retries", 3))
    custom_steps = args.get("steps")
    return _store(ctx).start(
        project_dir=project_dir,
        goal=goal,
        template=template,
        max_retries=max_retries,
        custom_steps=custom_steps if isinstance(custom_steps, list) else None,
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
    include_completed = bool(args.get("include_completed", False))
    limit = int(args.get("limit", 10))
    return _store(ctx).status(
        workflow_id=str(wf_id) if wf_id else None,
        project_dir=project_dir,
        include_completed=include_completed,
        limit=limit,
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
                "outcome": {"type": "string", "enum": ["done", "failed", "skipped"], "default": "done"},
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
                "include_completed": {"type": "boolean", "default": False},
                "limit": {"type": "integer", "default": 10},
            },
        },
        annotations={"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        handler=_handle_workflow_status,
    )

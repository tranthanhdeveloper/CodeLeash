"""AI feedback tools (submit_tool_feedback, review_tool_feedback, update_feedback_status) for continuous MCP improvement."""

from __future__ import annotations

from typing import Any

from ..feedback import (
    FEEDBACK_CATEGORIES,
    FEEDBACK_SEVERITIES,
    FEEDBACK_STATUSES,
    FeedbackStore,
)
from ..registry import Registry, ToolContext


def _store_for(ctx: ToolContext) -> FeedbackStore:
    return FeedbackStore(state_dir=ctx.config.audit_log_path.parent)


def _handle_submit_tool_feedback(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    store = _store_for(ctx)
    res = store.submit(
        tool_name=str(args.get("tool_name", "general")),
        category=str(args.get("category", "other")),
        summary=str(args.get("summary", "")),
        severity=str(args.get("severity", "medium")),
        details=str(args.get("details", "")),
        sample_input=args.get("sample_input"),
        suggested_fix=str(args.get("suggested_fix", "")),
        project_dir=str(args.get("project_dir", "")),
        client_name=str(args.get("client_name", "")),
    )
    ctx.runner.write_audit(
        {
            "event": "submit_tool_feedback",
            "feedback_id": res["feedback"]["feedback_id"],
            "tool_name": res["feedback"]["tool_name"],
            "category": res["feedback"]["category"],
            "severity": res["feedback"]["severity"],
        }
    )
    return res


def _handle_review_tool_feedback(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    store = _store_for(ctx)
    return store.review(
        status=str(args.get("status", "open")),
        tool_name=args.get("tool_name"),
        category=args.get("category"),
        severity=args.get("severity"),
        limit=int(args.get("limit", 30)),
    )


def _handle_update_feedback_status(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    store = _store_for(ctx)
    res = store.update_status(
        feedback_id=str(args.get("feedback_id", "")),
        status=str(args.get("status", "")),
        resolution_note=str(args.get("resolution_note", "")),
    )
    if res.get("ok"):
        ctx.runner.write_audit(
            {
                "event": "update_feedback_status",
                "feedback_id": args.get("feedback_id"),
                "status": args.get("status"),
            }
        )
    return res


def register(registry: Registry) -> None:
    registry.register_tool(
        name="submit_tool_feedback",
        description=(
            "Log structured AI feedback about any CodeLeash tool, input schema, output verbosity, "
            "timeout, false-positive compliance rule, or missing capability so the server can be reviewed and improved iteratively. "
            "Secrets are automatically redacted."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "tool_name": {"type": "string", "description": "Target tool name (e.g. 'apply_patch', 'job_start', 'general')."},
                "category": {"type": "string", "enum": list(FEEDBACK_CATEGORIES)},
                "severity": {"type": "string", "enum": list(FEEDBACK_SEVERITIES), "default": "medium"},
                "summary": {"type": "string", "description": "Concise 1-line description of the friction or improvement idea."},
                "details": {"type": "string", "description": "Detailed context: what happened vs what was expected."},
                "sample_input": {
                    "description": "Optional sanitized tool input payload (object or string) that triggered the issue."
                },
                "suggested_fix": {"type": "string", "description": "Concrete suggestion for improving the tool, schema, or output."},
                "project_dir": {"type": "string", "description": "Optional project path where this occurred."},
                "client_name": {"type": "string", "description": "Optional AI client name (e.g. 'claude-desktop', 'chatgpt-desktop', 'gemini')."},
            },
            "required": ["tool_name", "category", "summary"],
        },
        annotations={"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": False},
        handler=_handle_submit_tool_feedback,
    )
    registry.register_tool(
        name="review_tool_feedback",
        description=(
            "Review collected AI feedback on MCP tools and inputs, returning prioritized hotspots "
            "(ranked by frequency and severity), status counts, and actionable items."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "status": {"type": "string", "enum": [*FEEDBACK_STATUSES, "all"], "default": "open"},
                "tool_name": {"type": "string"},
                "category": {"type": "string", "enum": list(FEEDBACK_CATEGORIES)},
                "severity": {"type": "string", "enum": list(FEEDBACK_SEVERITIES)},
                "limit": {"type": "integer", "default": 30},
            },
        },
        annotations={"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        handler=_handle_review_tool_feedback,
    )
    registry.register_tool(
        name="update_feedback_status",
        description="Update a feedback item's status (open, triaged, resolved, wontfix) and attach a resolution_note.",
        input_schema={
            "type": "object",
            "properties": {
                "feedback_id": {"type": "string"},
                "status": {"type": "string", "enum": list(FEEDBACK_STATUSES)},
                "resolution_note": {"type": "string", "default": ""},
            },
            "required": ["feedback_id", "status"],
        },
        annotations={"readOnlyHint": False, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        handler=_handle_update_feedback_status,
    )

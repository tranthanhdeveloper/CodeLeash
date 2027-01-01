"""AI feedback tools (submit_tool_feedback, review_tool_feedback, update_feedback_status) for continuous MCP improvement."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from ..config import redact_secrets
from ..feedback import (
    FEEDBACK_CATEGORIES,
    FEEDBACK_SEVERITIES,
    FEEDBACK_STATUSES,
    FeedbackStore,
)
from ..registry import Registry, ToolContext
from ..telemetry import compute_gate_telemetry_summary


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


def _handle_telemetry_report(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    window_days = max(1, min(int(args.get("window_days", 14)), 90))
    state_dir = ctx.config.audit_log_path.parent
    report = compute_gate_telemetry_summary(state_dir, ctx.config, window_days=window_days)
    raw_dir = str(args.get("project_dir") or "").strip()
    if raw_dir:
        resolved = ctx.guard.resolve_dir(raw_dir)
        repos = [r for r in report.get("repos", []) if r.get("project_dir") == resolved]
        report = {**report, "repos": repos, "filtered_project_dir": resolved}
    return {"ok": True, **report}


def _handle_token_savings_report(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    from ..token_meter import compute_token_savings_report

    window_days = max(1, min(int(args.get("window_days", 14)), 90))
    raw_dir = str(args.get("project_dir") or "").strip()
    resolved = ctx.guard.resolve_dir(raw_dir) if raw_dir else None
    include_claude = bool(args.get("include_claude_logs", False))
    return compute_token_savings_report(
        ctx.config.audit_log_path,
        window_days=window_days,
        project_dir=resolved,
        include_claude_logs=include_claude,
    )


def _handle_server_logs(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    source = str(args.get("source") or "audit").strip().lower()
    if source not in {"audit", "server", "dashboard"}:
        raise ValueError("source must be 'audit', 'server', or 'dashboard'.")
    tail_lines = max(1, min(int(args.get("tail_lines", 60)), 200))
    state_dir = ctx.config.audit_log_path.parent
    if source == "audit":
        target = ctx.config.audit_log_path
    elif source == "server":
        target = state_dir / "server.log"
    else:
        target = state_dir / "dashboard.log"

    if not target.is_file():
        return {"ok": True, "source": source, "path": str(target), "exists": False, "line_count": 0, "lines": []}
    try:
        raw = target.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return {"ok": False, "source": source, "path": str(target), "error": str(exc)}
    all_lines = [redact_secrets(ln) for ln in raw.splitlines()]
    sliced = all_lines[-tail_lines:]
    return {
        "ok": True,
        "source": source,
        "path": str(target),
        "exists": True,
        "total_lines": len(all_lines),
        "line_count": len(sliced),
        "lines": sliced,
    }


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
    registry.register_tool(
        name="telemetry_report",
        description=(
            "Read-only Gate Telemetry & Tuning report (fixup rate, churn, drift, test-fix loops, deja vu, "
            "and per-repo recommendations) from CodeLeash's SQLite metrics store."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "window_days": {"type": "integer", "default": 14, "description": "Rolling window in days (1-90)."},
                "project_dir": {"type": "string", "description": "Optional project_dir filter."},
            },
        },
        annotations={"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        handler=_handle_telemetry_report,
    )
    registry.register_tool(
        name="token_savings_report",
        description=(
            "Read-only Token Savings & ROI report: deterministic byte-measured savings (outline, scoped_read, "
            "log compression, diff filtering, --profile auto schema overhead), separately tracked avoided rework, "
            "and optional comparison against local Claude Code JSONL session logs."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "window_days": {"type": "integer", "default": 14, "description": "Rolling window in days (1-90)."},
                "project_dir": {"type": "string", "description": "Optional project_dir filter."},
                "include_claude_logs": {
                    "type": "boolean",
                    "default": False,
                    "description": "Also scan ~/.claude/projects/*/*.jsonl to compare real Claude Code token usage.",
                },
            },
        },
        annotations={"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        handler=_handle_token_savings_report,
    )
    registry.register_tool(
        name="server_logs",
        description=(
            "Read-only tail of CodeLeash's own diagnostic logs ('audit' for audit.jsonl, 'server' for server.log, "
            "'dashboard' for dashboard.log) with automatic secret redaction."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "source": {"type": "string", "enum": ["audit", "server", "dashboard"], "default": "audit"},
                "tail_lines": {"type": "integer", "default": 60, "description": "Number of tail lines to return (1-200)."},
            },
        },
        annotations={"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        handler=_handle_server_logs,
    )

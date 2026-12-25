"""Hot-reload and self-diagnostics MCP tools: reload_server, server_diagnostics."""

from __future__ import annotations

from typing import Any

from ..registry import Registry, ToolContext


def _handle_reload_server(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    if ctx.on_reload is None:
        return {
            "ok": False,
            "error": "Hot reload callback is not attached to this server instance.",
        }
    reload_code = bool(args.get("reload_code", True))
    reload_config = bool(args.get("reload_config", True))
    notify_client = bool(args.get("notify_client", True))
    return ctx.on_reload(
        reload_code=reload_code,
        reload_config=reload_config,
        notify_client=notify_client,
    )


def _handle_server_diagnostics(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    from ..cli import build_diagnostics_report

    raw_tail = args.get("tail_lines")
    raw_audit = args.get("audit_limit")
    tail_lines = max(1, min(int(25 if raw_tail is None else raw_tail), 100))
    audit_limit = max(0, min(int(200 if raw_audit is None else raw_audit), 1000))
    include_telemetry = bool(args.get("include_telemetry", True))
    report, _ = build_diagnostics_report(
        ctx.config,
        tail_lines=tail_lines,
        audit_limit=audit_limit,
        include_telemetry=include_telemetry,
    )
    return report


def register(registry: Registry) -> None:
    registry.register_tool(
        name="reload_server",
        description=(
            "Hot-reload CodeLeash Python modules, tools/resources/prompts registry, and config.json "
            "without dropping the MCP connection or stopping running background services/jobs. "
            "Runs a pre-flight syntax check first (aborts atomically on SyntaxError) and emits MCP "
            "notifications/*/list_changed so clients refresh immediately."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "reload_code": {
                    "type": "boolean",
                    "default": True,
                    "description": "Reload Python modules and rebuild tool/resource/prompt registry.",
                },
                "reload_config": {
                    "type": "boolean",
                    "default": True,
                    "description": "Re-read config.json (allowed_roots, flags, developer_dir).",
                },
                "notify_client": {
                    "type": "boolean",
                    "default": True,
                    "description": "Emit MCP list_changed notifications after reload.",
                },
            },
        },
        annotations={"readOnlyHint": False, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        handler=_handle_reload_server,
    )
    registry.register_tool(
        name="server_diagnostics",
        description=(
            "Inspect CodeLeash runtime health directly via MCP: LaunchAgent connectivity/version, "
            "redacted server.log and crash.log tails, audit.jsonl event/error hotspots, and optional "
            "lifecycle gate telemetry summary."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "tail_lines": {
                    "type": "integer",
                    "default": 25,
                    "description": "Number of recent server.log/crash.log lines to return (1-100).",
                },
                "audit_limit": {
                    "type": "integer",
                    "default": 200,
                    "description": "Number of recent audit.jsonl entries to summarize (0-1000).",
                },
                "include_telemetry": {
                    "type": "boolean",
                    "default": True,
                    "description": "Include aggregated lifecycle gate telemetry summary.",
                },
            },
        },
        annotations={"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        handler=_handle_server_diagnostics,
    )

"""Hot-reload and self-diagnostics MCP tools: reload_server, server_diagnostics."""

from __future__ import annotations

from typing import Any

from ..profiles import VALID_PHASES, VALID_PROFILES, VALID_TOOLSETS
from ..registry import Registry, ToolContext


def _handle_manage_toolsets(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    if ctx.on_toolsets_change is None:
        return {
            "ok": False,
            "error": "Dynamic toolset management callback is not attached to this server instance.",
        }
    action = str(args.get("action") or "list").strip().lower()
    profile = args.get("profile")
    phase = args.get("phase")
    raw_toolsets = args.get("toolsets")
    toolsets = [str(t) for t in raw_toolsets] if isinstance(raw_toolsets, list) else None
    notify_client = bool(args.get("notify_client", True))
    return ctx.on_toolsets_change(
        action=action,
        profile=str(profile) if profile is not None else None,
        phase=str(phase) if phase is not None else None,
        toolsets=toolsets,
        notify_client=notify_client,
    )


def _handle_reload_server(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    if ctx.on_reload is None:
        return {
            "ok": False,
            "error": "Hot reload callback is not attached to this server instance.",
        }
    reload_code = bool(args.get("reload_code", True))
    reload_config = bool(args.get("reload_config", True))
    notify_client = bool(args.get("notify_client", True))
    restart_agent_on_drift = bool(args.get("restart_agent_on_drift", True))
    res = ctx.on_reload(
        reload_code=reload_code,
        reload_config=reload_config,
        notify_client=notify_client,
    )
    if isinstance(res, dict) and ctx.config.agent_mode != "off":
        import time

        from ..agent import call_agent_restart, detect_agent_drift

        drift = detect_agent_drift(ctx.config)
        res["launch_agent_sync"] = drift
        can_auto_restart = bool(
            restart_agent_on_drift
            and drift.get("reachable")
            and (drift.get("version_mismatch") or drift.get("code_fingerprint_mismatch"))
            and drift.get("supports_auto_restart") is True
        )
        if can_auto_restart:
            restart_res = call_agent_restart(ctx.config)
            res["launch_agent_restart"] = restart_res
            if restart_res.get("ok"):
                deadline = time.monotonic() + 5.0
                refreshed = drift
                while time.monotonic() < deadline:
                    time.sleep(0.25)
                    refreshed = detect_agent_drift(ctx.config)
                    if refreshed.get("reachable") and not refreshed.get("drift_detected"):
                        break
                res["launch_agent_sync"] = refreshed
                res["launch_agent_restarted"] = True
                drift = refreshed
        if drift.get("drift_detected"):
            res["launch_agent_drift"] = True
            restart_note = ""
            if isinstance(res.get("launch_agent_restart"), dict) and not res["launch_agent_restart"].get("ok"):
                restart_note = f" Auto-restart skipped: {res['launch_agent_restart'].get('error') or 'unknown error'}."
            res["warning"] = (
                "MCP server hot-reloaded, but LaunchAgent daemon drift was detected: "
                + "; ".join(drift.get("reasons") or [])
                + "."
                + restart_note
                + " "
                + str(drift.get("remediation") or "")
            )
    return res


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
                "restart_agent_on_drift": {
                    "type": "boolean",
                    "default": True,
                    "description": "Gracefully self-restart LaunchAgent daemon when code/version drift is detected and no jobs are running.",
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
    registry.register_tool(
        name="manage_toolsets",
        title="Manage Toolsets & Workflow Phase",
        description=(
            "Inspect or dynamically adjust the two orthogonal CodeLeash visibility axes for this MCP session: "
            "(1) stack/capability profile ('full', 'minimal', 'web', 'apple', 'backend', 'auto') and domain toolsets "
            "(e.g. 'docker', 'xcode', 'node', 'github'), and (2) workflow phase ('all', 'plan', 'execute', 'review'; "
            "blocked if --lock-phase is set). Emits notifications/tools/list_changed so clients refresh immediately."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["list", "enable", "disable", "set_profile", "set_phase"],
                    "default": "list",
                    "description": "Operation to perform on the current session's stack profile, toolsets, or workflow phase.",
                },
                "profile": {
                    "type": "string",
                    "enum": sorted(VALID_PROFILES),
                    "description": "Target stack/capability profile when action='set_profile'.",
                    "examples": ["auto", "web", "apple", "backend", "minimal", "full"],
                },
                "phase": {
                    "type": "string",
                    "enum": sorted(VALID_PHASES),
                    "description": "Target workflow phase when action='set_phase'.",
                    "examples": ["plan", "execute", "review", "all"],
                },
                "toolsets": {
                    "type": "array",
                    "items": {"type": "string", "enum": sorted(VALID_TOOLSETS)},
                    "description": "Toolset names to enable or disable when action='enable' or 'disable'.",
                    "examples": [["docker"], ["github", "worktree"]],
                },
                "notify_client": {
                    "type": "boolean",
                    "default": True,
                    "description": "Emit notifications/tools/list_changed after changing active tools.",
                },
            },
        },
        output_schema={
            "type": "object",
            "properties": {
                "ok": {"type": "boolean"},
                "action": {"type": "string"},
                "changed": {"type": "boolean"},
                "notified": {"type": "boolean"},
                "profile": {"type": "string"},
                "phase": {"type": "string"},
                "lock_phase": {"type": "boolean"},
                "active_tools_count": {"type": "integer"},
                "total_tools_count": {"type": "integer"},
            },
            "required": ["ok"],
        },
        annotations={"readOnlyHint": False, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        handler=_handle_manage_toolsets,
    )

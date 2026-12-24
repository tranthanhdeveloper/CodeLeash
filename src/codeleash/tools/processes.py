"""Background dev-server management tools (start, list, logs, stop)."""

from __future__ import annotations

from typing import Any

from ..registry import Registry, ToolContext
from .node import build_script_cmd, detect_package_manager, read_package_json
from .workflow import _resolve_conversation_id

ALLOWED_SERVICE_BINARIES = frozenset({"npm", "pnpm", "yarn", "bun", "npx", "node", "docker", "python3"})


def _handle_service_start(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    project_dir = ctx.guard.resolve_dir(args.get("project_dir", ""))
    name = args.get("name") or "dev-service"
    health_url = args.get("health_url")
    wait_ready_sec = max(0, min(int(args.get("wait_ready_sec", 3)), 60))

    if args.get("node_script"):
        script = str(args["node_script"])
        pkg = read_package_json(project_dir)
        scripts = pkg.get("scripts") or {}
        if script not in scripts:
            raise ValueError(f"Script '{script}' not found in package.json.")
        pm = detect_package_manager(project_dir, args.get("package_manager"))
        extra_args = ctx.guard.validate_args(args.get("args") or [], project_dir)
        cmd = build_script_cmd(pm, script, extra_args=extra_args)
    else:
        raw_cmd = args.get("command")
        if not isinstance(raw_cmd, list) or not raw_cmd or not all(isinstance(c, str) for c in raw_cmd):
            raise ValueError("Provide either 'node_script' or a non-empty 'command' array.")
        if raw_cmd[0] not in ALLOWED_SERVICE_BINARIES:
            raise PermissionError(
                f"Binary '{raw_cmd[0]}' is not allowed for background services. "
                f"Allowed: {sorted(ALLOWED_SERVICE_BINARIES)}"
            )
        if raw_cmd[0] == "docker":
            if len(raw_cmd) < 3 or raw_cmd[1] != "compose" or raw_cmd[2] not in {"up", "watch", "logs"}:
                raise PermissionError(
                    "For background docker services, only 'docker compose up|watch|logs' is allowed."
                )
        safe_args = ctx.guard.validate_args(raw_cmd[1:], project_dir)
        cmd = [raw_cmd[0], *safe_args]

    conversation_id = _resolve_conversation_id(args.get("conversation_id"), ctx)
    info = ctx.services.start(
        name=name,
        cmd=cmd,
        cwd=project_dir,
        health_url=health_url,
        wait_ready_sec=wait_ready_sec,
        conversation_id=conversation_id,
    )
    ctx.runner.write_audit({"event": "service_start", "service_id": info["service_id"], "cmd": cmd, "cwd": project_dir})
    return {"ok": True, **info}


def _handle_service_list(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    items = ctx.services.list_services()
    return {"ok": True, "count": len(items), "services": items}


def _handle_service_logs(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    sid = args.get("service_id", "")
    lines = int(args.get("lines", 80))
    return {"ok": True, **ctx.services.get_logs(sid, lines=lines)}


def _handle_service_stop(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    sid = args.get("service_id", "")
    info = ctx.services.stop(sid)
    ctx.runner.write_audit({"event": "service_stop", "service_id": sid})
    return {"ok": True, **info}


def register(registry: Registry) -> None:
    registry.register_tool(
        name="service_start",
        description="Start a managed background dev server (e.g. Node.js dev script) with log capture and optional localhost health check.",
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "name": {"type": "string", "default": "dev-service"},
                "node_script": {"type": "string", "description": "package.json script name (e.g. 'dev', 'start')."},
                "package_manager": {"type": "string", "enum": ["npm", "pnpm", "yarn", "bun"]},
                "args": {"type": "array", "items": {"type": "string"}},
                "command": {"type": "array", "items": {"type": "string"}, "description": "Alternative allowlisted argv command."},
                "health_url": {"type": "string", "description": "Optional localhost URL to poll until ready, e.g. http://127.0.0.1:3000/api/health."},
                "wait_ready_sec": {"type": "integer", "default": 3},
                "conversation_id": {"type": "string", "description": "Optional conversation/session ID to bind this service for safe teardown (auto-inherited from _meta when omitted)."},
            },
            "required": ["project_dir"],
        },
        annotations={"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": False},
        handler=_handle_service_start,
    )
    registry.register_tool(
        name="service_list",
        description="List all managed background dev services and their running status/PIDs.",
        input_schema={"type": "object", "properties": {}},
        annotations={"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        handler=_handle_service_list,
    )
    registry.register_tool(
        name="service_logs",
        description="Read buffered stdout/stderr logs from a managed background service.",
        input_schema={
            "type": "object",
            "properties": {
                "service_id": {"type": "string"},
                "lines": {"type": "integer", "default": 80},
            },
            "required": ["service_id"],
        },
        annotations={"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        handler=_handle_service_logs,
    )
    registry.register_tool(
        name="service_stop",
        description="Stop a managed background service cleanly by terminating its process group.",
        input_schema={
            "type": "object",
            "properties": {"service_id": {"type": "string"}},
            "required": ["service_id"],
        },
        annotations={"readOnlyHint": False, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        handler=_handle_service_stop,
    )

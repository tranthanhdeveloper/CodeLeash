"""Hot-reload MCP tool: reload_server."""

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

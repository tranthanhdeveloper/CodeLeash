"""Live MCP Resources exposing workspace roots, services, Docker, Xcode simulators, and audit log."""

from __future__ import annotations

from typing import Any

from .registry import Registry, ToolContext
from .tools.docker import _handle_docker_ps
from .tools.workspace import detect_project_stacks
from .tools.xcode import _list_simulators


def _res_roots(ctx: ToolContext) -> dict[str, Any]:
    return {
        "allowed_roots": [
            {"path": r, "stacks": detect_project_stacks(r)["stacks"]}
            for r in ctx.guard.roots()
        ],
        "developer_dir": ctx.config.developer_dir,
    }


def _res_audit_recent(ctx: ToolContext) -> dict[str, Any]:
    return {
        "audit_log_path": str(ctx.config.audit_log_path),
        "recent": ctx.runner.read_recent_audit(limit=30),
    }


def _res_services(ctx: ToolContext) -> dict[str, Any]:
    return {"services": ctx.services.list_services()}


def _res_docker_containers(ctx: ToolContext) -> dict[str, Any]:
    return _handle_docker_ps({"all": True}, ctx)


def _res_xcode_simulators(ctx: ToolContext) -> dict[str, Any]:
    return _list_simulators(ctx, runtime_filter="iOS")


def register_all_resources(registry: Registry) -> None:
    registry.register_resource(
        uri="dev://roots",
        name="Approved Workspace Roots",
        description="List of approved local folders and auto-detected tech stacks.",
        handler=_res_roots,
    )
    registry.register_resource(
        uri="dev://services",
        name="Managed Background Services",
        description="Status and PIDs of running background dev servers.",
        handler=_res_services,
    )
    registry.register_resource(
        uri="dev://audit/recent",
        name="Recent Audit Log",
        description="Last 30 commands executed through Local Dev MCP.",
        handler=_res_audit_recent,
    )
    registry.register_resource(
        uri="docker://containers",
        name="Docker Containers",
        description="Live snapshot of local Docker containers (running & stopped).",
        handler=_res_docker_containers,
    )
    registry.register_resource(
        uri="xcode://simulators",
        name="Xcode iOS Simulators",
        description="Available iOS Simulators and their current Booted/Shutdown state.",
        handler=_res_xcode_simulators,
    )

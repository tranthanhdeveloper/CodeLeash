"""Tool module registration for Local Dev MCP."""

from __future__ import annotations

from ..registry import Registry
from . import code_intel, compliance, docker, editor, jobs, node, processes, workspace, xcode


def register_all_tools(registry: Registry) -> None:
    workspace.register(registry)
    code_intel.register(registry)
    compliance.register(registry)
    editor.register(registry)
    jobs.register(registry)
    xcode.register(registry)
    docker.register(registry)
    node.register(registry)
    processes.register(registry)

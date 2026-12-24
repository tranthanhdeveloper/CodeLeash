"""Tool module registration for CodeLeash."""

from __future__ import annotations

from ..registry import Registry
from . import code_intel, compliance, docker, editor, feedback, github, jobs, lessons, node, processes, reload, workflow, workspace, worktree, xcode


def register_all_tools(registry: Registry) -> None:
    workspace.register(registry)
    code_intel.register(registry)
    compliance.register(registry)
    editor.register(registry)
    worktree.register(registry)
    github.register(registry)
    jobs.register(registry)
    feedback.register(registry)
    lessons.register(registry)
    workflow.register(registry)
    reload.register(registry)
    xcode.register(registry)
    docker.register(registry)
    node.register(registry)
    processes.register(registry)

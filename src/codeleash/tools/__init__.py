"""Tool module registration for CodeLeash."""

from __future__ import annotations

from ..registry import Registry
from ..repo_context import wrap_registry_with_repo_context
from . import code_intel, compliance, docker, editor, feedback, git_ops, github, jobs, lessons, node, processes, reload, repo_context, web_screenshot, workflow, workspace, worktree, xcode


def register_all_tools(registry: Registry) -> None:
    workspace.register(registry)
    code_intel.register(registry)
    compliance.register(registry)
    editor.register(registry)
    git_ops.register(registry)
    worktree.register(registry)
    github.register(registry)
    jobs.register(registry)
    feedback.register(registry)
    lessons.register(registry)
    repo_context.register(registry)
    workflow.register(registry)
    reload.register(registry)
    xcode.register(registry)
    docker.register(registry)
    node.register(registry)
    web_screenshot.register(registry)
    processes.register(registry)
    wrap_registry_with_repo_context(registry)

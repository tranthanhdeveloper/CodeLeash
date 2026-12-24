"""Live MCP Resources exposing workspace roots, services, Docker, Xcode simulators, and audit log."""

from __future__ import annotations

from typing import Any

import os

from .registry import Registry, ToolContext
from .tools.docker import _handle_docker_ps
from .tools.github import _handle_github_pr_list
from .tools.workspace import detect_project_stacks
from .tools.worktree import _handle_git_worktree_list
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


def _res_feedback_open(ctx: ToolContext) -> dict[str, Any]:
    from .feedback import FeedbackStore

    return FeedbackStore(state_dir=ctx.config.audit_log_path.parent).review(status="open", limit=30)


def _res_workflows_active(ctx: ToolContext) -> dict[str, Any]:
    from .workflow import WorkflowStore

    return WorkflowStore(state_dir=ctx.config.audit_log_path.parent).status(include_completed=False, limit=20)


def _res_conversations_active(ctx: ToolContext) -> dict[str, Any]:
    from .workflow import WorkflowStore

    return WorkflowStore(state_dir=ctx.config.audit_log_path.parent).list_conversations(status="active", limit=20)


def _res_quality_status(ctx: ToolContext) -> dict[str, Any]:
    from .quality_gate import QualityGateStore

    stamps = QualityGateStore(state_dir=ctx.config.audit_log_path.parent).list_all(limit=30)
    return {"count": len(stamps), "stamps": stamps}


def _res_lessons_active(ctx: ToolContext) -> dict[str, Any]:
    from .lessons import LessonStore

    return LessonStore(state_dir=ctx.config.audit_log_path.parent).search(include_stale=False, limit=30)


def _res_github_prs_open(ctx: ToolContext) -> dict[str, Any]:
    repos: list[dict[str, Any]] = []
    for root in ctx.guard.roots()[:5]:
        if not os.path.exists(os.path.join(root, ".git")):
            continue
        res = _handle_github_pr_list({"project_dir": root, "state": "open", "limit": 10}, ctx)
        repos.append(
            {
                "project_dir": root,
                "ok": bool(res.get("ok")),
                "count": res.get("count", 0),
                "pull_requests": res.get("pull_requests", []),
                "error": res.get("error"),
            }
        )
    return {"repos": repos}


def _res_git_worktrees(ctx: ToolContext) -> dict[str, Any]:
    repos: list[dict[str, Any]] = []
    for root in ctx.guard.roots()[:5]:
        if not os.path.exists(os.path.join(root, ".git")):
            continue
        res = _handle_git_worktree_list({"project_dir": root, "include_status": True}, ctx)
        repos.append(
            {
                "project_dir": root,
                "ok": bool(res.get("ok")),
                "count": res.get("count", 0),
                "worktrees": res.get("worktrees", []),
                "error": res.get("error"),
            }
        )
    return {"repos": repos}


def _res_workflow_playbook(ctx: ToolContext) -> dict[str, Any]:
    from . import __version__
    from .protocol import SERVER_INSTRUCTIONS

    return {
        "version": __version__,
        "instructions": SERVER_INSTRUCTIONS,
        "rules": {
            "exclusive_local_tooling": True,
            "anti_false_disconnect": (
                "Inspect all available/deferred tool catalogs, load required tools, and retry once on "
                "transient transport/restart errors before declaring CodeLeash offline."
            ),
            "job_timeouts": {
                "job_start_initial_wait_sec_max": 10,
                "job_status_wait_sec_max": 12,
            },
            "conversation_tracking": (
                "Always pass the host app's real conversation_id to conversation_upsert/task_upsert; "
                "recover active sessions via conversation_list(project_dir, branch)."
            ),
        },
        "recommended_sequence": [
            "list_allowed_roots",
            "project_overview",
            "plan_validate",
            "workflow_start(mode='dag') or task_upsert",
            "get_file_outline / read_file / find_reusable",
            "apply_patch / apply_batch_patch",
            "check_compliance",
            "run_verify / job_start + job_status",
            "git_commit / git_push / github_pr_create",
        ],
    }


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
        description="Last 30 commands executed through CodeLeash.",
        handler=_res_audit_recent,
    )
    registry.register_resource(
        uri="dev://feedback/open",
        name="Open AI Tool Feedback",
        description="Prioritized open AI feedback hotspots and improvement items for CodeLeash.",
        handler=_res_feedback_open,
    )
    registry.register_resource(
        uri="dev://workflows/active",
        name="Active Agentic Workflows",
        description="Currently active or paused multi-step coding workflows with next_action state.",
        handler=_res_workflows_active,
    )
    registry.register_resource(
        uri="dev://conversations/active",
        name="Active AI Conversations",
        description="Active AI conversations with task count breakdowns by status.",
        handler=_res_conversations_active,
    )
    registry.register_resource(
        uri="dev://quality/status",
        name="Stateful Quality Gate Status",
        description="Recent compliance and test verification stamps tied to workspace fingerprints.",
        handler=_res_quality_status,
    )
    registry.register_resource(
        uri="dev://lessons/active",
        name="Active Bug Lessons",
        description="Verified, anchored, non-stale bug lessons ranked by recurrence count.",
        handler=_res_lessons_active,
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
    registry.register_resource(
        uri="github://prs/open",
        name="Open GitHub Pull Requests",
        description="Snapshot of open GitHub Pull Requests across approved git repositories.",
        handler=_res_github_prs_open,
    )
    registry.register_resource(
        uri="dev://workflow/playbook",
        name="CodeLeash Agentic Workflow Playbook",
        description="Self-loading workflow rules, DAG/Stop-Gate guidelines, and anti-sandbox guardrails for any MCP client.",
        handler=_res_workflow_playbook,
    )
    registry.register_resource(
        uri="git://worktrees",
        name="Git Worktrees",
        description="Live snapshot of Git worktrees, branches, dirty status, and parallel slots across approved repositories.",
        handler=_res_git_worktrees,
    )

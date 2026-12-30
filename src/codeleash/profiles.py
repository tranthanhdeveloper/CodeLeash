"""Tool profiles, dynamic toolsets, and tool-selection helpers for CodeLeash."""

from __future__ import annotations

import difflib
from typing import Any, Sequence

TOOLSET_DESCRIPTIONS: dict[str, str] = {
    "core": "Read-only workspace discovery, file/image reading, grep, code intelligence, and manage_toolsets.",
    "planning": "Agentic workflows, conversations, task DAGs, plan_validate, spec/critique/acceptance governance.",
    "handoff": "Multi-tool Planner-to-Executor handoff: task_claim, task_handoff_submit, plan_handoff_export.",
    "editing": "Atomic file patching (apply_patch, apply_batch_patch), rollback checkpoints, and compliance.",
    "verify": "Fast verification (run_verify), async jobs (job_start/status/cancel/list), and verify_pipeline.",
    "git_read": "Read-only Git inspection: git_inspect (working tree/staged) and git_show (commits/ranges).",
    "git_write": "Guarded Git mutations: commit, push, checkout, pull, mv, rm, restore, stash, fetch, branch, remote, init.",
    "worktree": "Isolated Git worktree lifecycle: list, create, remove, prune.",
    "github": "GitHub CLI (gh) PRs, diffs, comments, merge/close, CI status, and issues.",
    "review": "Independent subagent code review gate: subagent_review_prepare and subagent_review_record.",
    "memory": "Per-repo context digest, runbooks, operational memory, and bug lessons.",
    "docker": "Docker daemon, containers, compose stack, logs, exec, and image builds.",
    "node": "Node.js package manager info, scripts, tests, lint/typecheck, and install.",
    "xcode": "macOS Xcode schemes, builds, tests, SwiftPM tests, and iOS Simulator control.",
    "processes": "Managed background dev servers: service_start, service_list, service_logs, service_stop.",
    "admin": "Hot reload, server diagnostics, state GC, telemetry, server logs, and tool feedback.",
}

TOOL_TOOLSETS: dict[str, str] = {
    # core
    "list_allowed_roots": "core",
    "detect_project": "core",
    "project_overview": "core",
    "find_files": "core",
    "read_file": "core",
    "read_image": "core",
    "grep_code": "core",
    "get_file_outline": "core",
    "find_reusable": "core",
    "get_symbol_impact": "core",
    "manage_toolsets": "core",
    # planning
    "workflow_start": "planning",
    "workflow_advance": "planning",
    "workflow_status": "planning",
    "conversation_upsert": "planning",
    "conversation_list": "planning",
    "conversation_get": "planning",
    "conversation_close": "planning",
    "task_upsert": "planning",
    "task_list": "planning",
    "plan_validate": "planning",
    "spec_upsert": "planning",
    "critique_record": "planning",
    "acceptance_verify": "planning",
    # handoff
    "task_claim": "handoff",
    "task_handoff_submit": "handoff",
    "plan_handoff_export": "handoff",
    # editing
    "apply_patch": "editing",
    "apply_batch_patch": "editing",
    "rollback_checkpoint": "editing",
    "check_compliance": "editing",
    "list_policies": "editing",
    "init_policy": "editing",
    # verify
    "run_verify": "verify",
    "job_start": "verify",
    "job_status": "verify",
    "job_cancel": "verify",
    "job_list": "verify",
    "verify_pipeline": "verify",
    # git_read
    "git_inspect": "git_read",
    "git_show": "git_read",
    # git_write
    "git_commit": "git_write",
    "git_push": "git_write",
    "git_checkout": "git_write",
    "git_pull": "git_write",
    "git_mv": "git_write",
    "git_rm": "git_write",
    "git_restore": "git_write",
    "git_stash": "git_write",
    "git_fetch": "git_write",
    "git_branch": "git_write",
    "git_remote": "git_write",
    "git_init": "git_write",
    # worktree
    "git_worktree_list": "worktree",
    "git_worktree_create": "worktree",
    "git_worktree_remove": "worktree",
    "git_worktree_prune": "worktree",
    # github
    "github_auth_status": "github",
    "github_repo_info": "github",
    "github_pr_list": "github",
    "github_pr_view": "github",
    "github_pr_diff": "github",
    "github_pr_create": "github",
    "github_pr_comment": "github",
    "github_pr_merge": "github",
    "github_pr_close": "github",
    "github_ci_status": "github",
    "github_issue_list": "github",
    "github_issue_view": "github",
    "github_issue_create": "github",
    # review
    "subagent_review_prepare": "review",
    "subagent_review_record": "review",
    # memory
    "repo_context_get": "memory",
    "repo_runbook_list": "memory",
    "repo_runbook_get": "memory",
    "repo_memory_upsert": "memory",
    "repo_memory_list": "memory",
    "repo_memory_delete": "memory",
    "promote_memory_to_guard": "memory",
    "record_bug_lesson": "memory",
    "search_bug_lessons": "memory",
    "promote_lesson_to_policy": "memory",
    # docker
    "docker_status": "docker",
    "docker_ps": "docker",
    "docker_logs": "docker",
    "docker_inspect": "docker",
    "docker_compose_ps": "docker",
    "docker_compose_up": "docker",
    "docker_compose_down": "docker",
    "docker_compose_restart": "docker",
    "docker_compose_logs": "docker",
    "docker_exec": "docker",
    "docker_build": "docker",
    # node
    "node_info": "node",
    "node_list_scripts": "node",
    "node_run_script": "node",
    "node_test": "node",
    "node_lint_typecheck": "node",
    "node_install": "node",
    # xcode
    "xcode_list_simulators": "xcode",
    "xcode_list_schemes": "xcode",
    "xcode_build": "xcode",
    "xcode_test": "xcode",
    "swift_test": "xcode",
    "xcode_simulator_control": "xcode",
    # processes
    "service_start": "processes",
    "service_list": "processes",
    "service_logs": "processes",
    "service_stop": "processes",
    # admin
    "reload_server": "admin",
    "server_diagnostics": "admin",
    "workspace_gc": "admin",
    "submit_tool_feedback": "admin",
    "review_tool_feedback": "admin",
    "update_feedback_status": "admin",
    "telemetry_report": "admin",
    "server_logs": "admin",
}

VALID_TOOLSETS: frozenset[str] = frozenset(TOOLSET_DESCRIPTIONS.keys())

PROFILES: dict[str, dict[str, Any]] = {
    "full": {
        "description": "All registered CodeLeash tools (default, 100% backward compatible).",
        "toolsets": tuple(TOOLSET_DESCRIPTIONS.keys()),
        "extra_tools": (),
        "excluded_tools": (),
    },
    "planner": {
        "description": (
            "Read-only codebase intelligence, planning, DAG/Spec/Critique governance, "
            "and Planner-to-Executor handoff export (excludes code-editing and build tools)."
        ),
        "toolsets": ("core", "planning", "handoff", "git_read", "review"),
        "extra_tools": ("repo_context_get", "search_bug_lessons", "list_policies"),
        "excluded_tools": (),
    },
    "executor": {
        "description": (
            "Focused implementation profile: core reading, atomic editing, compliance, "
            "verification/jobs, task handoff, and guarded Git operations."
        ),
        "toolsets": ("core", "editing", "verify", "handoff", "git_read", "git_write"),
        "extra_tools": (
            "conversation_get",
            "task_list",
            "task_upsert",
            "repo_context_get",
            "search_bug_lessons",
        ),
        "excluded_tools": (),
    },
    "reviewer": {
        "description": (
            "Read-only code review and PR audit profile: code intelligence, compliance, "
            "Git diffs, GitHub PR view/diff/comment, subagent review, and acceptance sign-off."
        ),
        "toolsets": ("core", "git_read", "review"),
        "extra_tools": (
            "check_compliance",
            "list_policies",
            "github_pr_list",
            "github_pr_view",
            "github_pr_diff",
            "github_pr_comment",
            "github_ci_status",
            "repo_context_get",
            "search_bug_lessons",
            "conversation_get",
            "task_list",
            "acceptance_verify",
        ),
        "excluded_tools": (),
    },
    "compact": {
        "description": (
            "Ultra-lean starter set (~21 core/edit/verify/git tools) plus manage_toolsets "
            "to dynamically enable domain toolsets (docker, xcode, node, github, planning) on demand."
        ),
        "toolsets": ("core", "editing", "git_read"),
        "extra_tools": ("run_verify", "git_commit"),
        "excluded_tools": (),
    },
}

VALID_PROFILES: frozenset[str] = frozenset(PROFILES.keys())
ALWAYS_ENABLED_TOOLS: frozenset[str] = frozenset({"manage_toolsets"})


def tool_category(tool_name: str, explicit_category: str = "") -> str:
    """Return the canonical toolset name for a tool."""
    if explicit_category and explicit_category in VALID_TOOLSETS:
        return explicit_category
    return TOOL_TOOLSETS.get(tool_name, "other")


def normalize_profile(profile: str | None) -> str:
    norm = str(profile or "full").strip().lower()
    return norm if norm in VALID_PROFILES else "full"


def parse_toolset_list(raw: Any) -> list[str]:
    """Parse a comma-separated string or sequence of toolset names, keeping valid ones."""
    items: list[str] = []
    if isinstance(raw, str):
        candidates = [part.strip().lower() for part in raw.split(",") if part.strip()]
    elif isinstance(raw, (list, tuple, set, frozenset)):
        candidates = [str(part).strip().lower() for part in raw if str(part).strip()]
    else:
        candidates = []
    seen: set[str] = set()
    for name in candidates:
        if name in VALID_TOOLSETS and name not in seen:
            seen.add(name)
            items.append(name)
    return items


def resolve_active_tools(
    all_tool_names: Sequence[str],
    *,
    profile: str = "full",
    enabled_toolsets: Sequence[str] = (),
    disabled_toolsets: Sequence[str] = (),
    tool_categories: dict[str, str] | None = None,
) -> set[str]:
    """Compute the exact set of active tool names for a session."""
    all_set = set(all_tool_names)
    prof_name = normalize_profile(profile)
    disabled_set = {t.strip().lower() for t in disabled_toolsets if str(t).strip()}

    if prof_name == "full" and not disabled_set:
        return all_set

    spec = PROFILES[prof_name]
    active_toolsets = set(spec["toolsets"])
    for ts in enabled_toolsets:
        norm = str(ts).strip().lower()
        if norm in VALID_TOOLSETS:
            active_toolsets.add(norm)
    active_toolsets -= disabled_set

    extra_tools = set(spec["extra_tools"])
    excluded_tools = set(spec["excluded_tools"])
    cat_map = tool_categories or {}

    active: set[str] = set()
    for name in all_set:
        if name in ALWAYS_ENABLED_TOOLS:
            active.add(name)
            continue
        cat = tool_category(name, cat_map.get(name, ""))
        if cat in disabled_set:
            continue
        if prof_name == "full":
            active.add(name)
        elif name in excluded_tools:
            continue
        elif cat in active_toolsets or name in extra_tools:
            active.add(name)
    return active


def build_toolsets_summary(
    all_tool_names: Sequence[str],
    active_names: set[str],
    tool_categories: dict[str, str] | None = None,
) -> dict[str, dict[str, Any]]:
    """Summarize each toolset's total vs active tool counts for manage_toolsets."""
    cat_map = tool_categories or {}
    buckets: dict[str, list[str]] = {ts: [] for ts in TOOLSET_DESCRIPTIONS}
    for name in sorted(all_tool_names):
        cat = tool_category(name, cat_map.get(name, ""))
        buckets.setdefault(cat, []).append(name)

    summary: dict[str, dict[str, Any]] = {}
    for ts, names in buckets.items():
        if not names:
            continue
        active_in_ts = [n for n in names if n in active_names]
        summary[ts] = {
            "description": TOOLSET_DESCRIPTIONS.get(ts, "Custom or dynamically registered tools."),
            "total": len(names),
            "active": len(active_in_ts),
            "enabled": len(active_in_ts) == len(names),
        }
    return summary


def suggest_similar_tools(
    unknown_name: str,
    available_names: Sequence[str],
    *,
    limit: int = 3,
) -> list[str]:
    """Return close tool name matches for actionable self-correction on unknown tool calls."""
    if not unknown_name or not available_names:
        return []
    return difflib.get_close_matches(unknown_name, list(available_names), n=limit, cutoff=0.5)

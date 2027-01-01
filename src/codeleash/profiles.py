"""Two-axis tool visibility for CodeLeash: Capability/Stack Envelope x Dynamic Workflow Phase.

Axis 1 (Profile / Toolsets): static capability & stack scope for the server/workspace
  ('full', 'minimal', 'web', 'apple', 'backend', 'auto').
Axis 2 (Workflow Phase): dynamic execution stage mask
  ('all', 'plan', 'execute', 'review') with optional hard lock (--lock-phase).

Active tools are computed via pure set intersection:
  Active = (Envelope(profile, toolsets) & PhaseMask(phase)) | ALWAYS_ENABLED_TOOLS
"""

from __future__ import annotations

import difflib
from pathlib import Path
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
    "web_screenshot": "node",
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
    "token_savings_report": "admin",
    "server_logs": "admin",
}

VALID_TOOLSETS: frozenset[str] = frozenset(TOOLSET_DESCRIPTIONS.keys())

_UNIVERSAL_STACK_TOOLSETS: tuple[str, ...] = (
    "core",
    "planning",
    "handoff",
    "editing",
    "verify",
    "git_read",
    "git_write",
    "github",
    "review",
    "memory",
)

# Axis 1: Capability / Stack Envelope (static workspace/client capability scope)
PROFILES: dict[str, dict[str, Any]] = {
    "full": {
        "description": "All registered CodeLeash toolsets (default, 100% backward compatible).",
        "toolsets": tuple(TOOLSET_DESCRIPTIONS.keys()),
    },
    "minimal": {
        "description": (
            "Lean language-agnostic core (core, editing, verify, git_read, git_write) without "
            "stack-specific toolsets (docker, node, xcode, github, admin)."
        ),
        "toolsets": ("core", "editing", "verify", "git_read", "git_write"),
    },
    "web": {
        "description": "Web / TypeScript / Node.js stack envelope (universal core + node).",
        "toolsets": (*_UNIVERSAL_STACK_TOOLSETS, "node"),
    },
    "apple": {
        "description": "macOS / iOS / Swift stack envelope (universal core + xcode).",
        "toolsets": (*_UNIVERSAL_STACK_TOOLSETS, "xcode"),
    },
    "backend": {
        "description": "Backend / containerized services stack envelope (universal core + docker + processes).",
        "toolsets": (*_UNIVERSAL_STACK_TOOLSETS, "docker", "processes"),
    },
    "auto": {
        "description": (
            "Auto-detect stack toolsets (node, docker, xcode) from allowed_roots manifests on top of "
            "the universal core toolsets."
        ),
        "toolsets": _UNIVERSAL_STACK_TOOLSETS,
    },
}

# Axis 2: Dynamic Workflow Phase Mask (runtime execution stage)
PHASES: dict[str, dict[str, Any]] = {
    "all": {
        "description": "No phase restriction; exposes every tool permitted by the active stack profile (default).",
        "toolsets": tuple(TOOLSET_DESCRIPTIONS.keys()),
        "extra_tools": (),
    },
    "plan": {
        "description": (
            "Planning & discovery phase: read-only codebase intelligence, DAG/Spec/Critique governance, "
            "and handoff export (blocks code editing, git writes, and build/deploy tools)."
        ),
        "toolsets": ("core", "planning", "handoff", "git_read", "review"),
        "extra_tools": ("repo_context_get", "search_bug_lessons", "list_policies"),
    },
    "execute": {
        "description": (
            "Implementation & verification phase: core reading, atomic editing, compliance, verify/jobs, "
            "task handoff, guarded Git writes, worktrees, and stack build/test toolsets allowed by profile."
        ),
        "toolsets": (
            "core",
            "editing",
            "verify",
            "handoff",
            "git_read",
            "git_write",
            "worktree",
            "docker",
            "node",
            "xcode",
            "processes",
        ),
        "extra_tools": (
            "conversation_get",
            "task_list",
            "task_upsert",
            "repo_context_get",
            "search_bug_lessons",
        ),
    },
    "review": {
        "description": (
            "Code review & sign-off phase: read-only code intelligence, compliance audit, Git diffs, "
            "GitHub PR view/diff/comment, subagent review, and acceptance sign-off."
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
            "web_screenshot",
        ),
    },
}

VALID_PROFILES: frozenset[str] = frozenset(PROFILES.keys())
VALID_PHASES: frozenset[str] = frozenset(PHASES.keys())
ALWAYS_ENABLED_TOOLS: frozenset[str] = frozenset({"manage_toolsets"})

_AUTO_SUBDIRS = ("apps", "services", "packages", "backend", "frontend", "mobile", "ios")
_COMPOSE_NAMES = ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml")

_STEP_PHASE_MAP: dict[str, str] = {
    "discover": "plan",
    "reuse_check": "plan",
    "plan": "plan",
    "design": "plan",
    "spec": "plan",
    "critique": "plan",
    "implement": "execute",
    "implement_patch": "execute",
    "reproduce": "execute",
    "fix": "execute",
    "verify": "execute",
    "test": "execute",
    "compliance_audit": "execute",
    "subagent_review": "review",
    "final_review": "review",
    "review": "review",
    "acceptance": "review",
    "audit": "review",
}


def tool_category(tool_name: str, explicit_category: str = "") -> str:
    """Return the canonical toolset name for a tool."""
    if explicit_category and explicit_category in VALID_TOOLSETS:
        return explicit_category
    return TOOL_TOOLSETS.get(tool_name, "other")


def normalize_profile(profile: str | None) -> str:
    norm = str(profile or "full").strip().lower()
    return norm if norm in VALID_PROFILES else "full"


def normalize_phase(phase: str | None) -> str:
    norm = str(phase or "all").strip().lower()
    return norm if norm in VALID_PHASES else "all"


def infer_phase_for_workflow_step(step_id: str | None) -> str | None:
    """Map a canonical workflow step ID to its corresponding workflow phase."""
    key = str(step_id or "").strip().lower()
    if not key:
        return None
    if key in _STEP_PHASE_MAP:
        return _STEP_PHASE_MAP[key]
    if any(tok in key for tok in ("review", "accept", "audit")):
        return "review"
    if any(tok in key for tok in ("plan", "discover", "spec", "critique", "design")):
        return "plan"
    if any(tok in key for tok in ("implement", "patch", "fix", "verify", "test", "build")):
        return "execute"
    return None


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


def _scan_dir_for_stacks(directory: Path, detected: set[str]) -> None:
    try:
        entries = list(directory.iterdir())
    except OSError:
        return
    names = {p.name for p in entries}
    if "package.json" in names:
        detected.add("node")
    if (
        "Dockerfile" in names
        or any(n.startswith("Dockerfile.") for n in names)
        or any(n in names for n in _COMPOSE_NAMES)
    ):
        detected.add("docker")
    if (
        "Package.swift" in names
        or any(n.endswith((".xcodeproj", ".xcworkspace")) for n in names)
    ):
        detected.add("xcode")


def detect_auto_toolsets(allowed_roots: Sequence[str] = ()) -> list[str]:
    """Detect optional stack toolsets (node, docker, xcode) from allowed_roots manifests."""
    detected: set[str] = set()
    for raw_root in allowed_roots:
        root = Path(raw_root)
        if not root.is_dir():
            continue
        _scan_dir_for_stacks(root, detected)
        for sub_name in _AUTO_SUBDIRS:
            sub = root / sub_name
            if not sub.is_dir():
                continue
            _scan_dir_for_stacks(sub, detected)
            try:
                for child in sub.iterdir():
                    if child.is_dir() and not child.name.startswith("."):
                        _scan_dir_for_stacks(child, detected)
            except OSError:
                continue
        if len(detected) == 3:
            break
    return sorted(detected)


def _resolve_envelope(
    all_set: set[str],
    *,
    profile: str,
    enabled_toolsets: Sequence[str],
    disabled_toolsets: Sequence[str],
    allowed_roots: Sequence[str],
    cat_map: dict[str, str],
) -> set[str]:
    prof_name = normalize_profile(profile)
    disabled_set = {str(t).strip().lower() for t in disabled_toolsets if str(t).strip()}

    if prof_name == "full" and not disabled_set:
        return set(all_set)

    active_toolsets = set(PROFILES[prof_name]["toolsets"])
    if prof_name == "auto":
        active_toolsets.update(detect_auto_toolsets(allowed_roots))
    for ts in enabled_toolsets:
        norm = str(ts).strip().lower()
        if norm in VALID_TOOLSETS:
            active_toolsets.add(norm)
    active_toolsets -= disabled_set

    result: set[str] = set()
    for name in all_set:
        cat = tool_category(name, cat_map.get(name, ""))
        if cat in disabled_set:
            continue
        if prof_name == "full" or cat in active_toolsets:
            result.add(name)
    return result


def _resolve_phase_mask(
    all_set: set[str],
    *,
    phase: str,
    cat_map: dict[str, str],
) -> set[str]:
    phase_name = normalize_phase(phase)
    if phase_name == "all":
        return set(all_set)

    spec = PHASES[phase_name]
    allowed_toolsets = set(spec["toolsets"])
    extra_tools = set(spec["extra_tools"])

    result: set[str] = set()
    for name in all_set:
        cat = tool_category(name, cat_map.get(name, ""))
        if cat in allowed_toolsets or name in extra_tools:
            result.add(name)
    return result


def resolve_active_tools(
    all_tool_names: Sequence[str],
    *,
    profile: str = "full",
    phase: str = "all",
    enabled_toolsets: Sequence[str] = (),
    disabled_toolsets: Sequence[str] = (),
    allowed_roots: Sequence[str] = (),
    tool_categories: dict[str, str] | None = None,
) -> set[str]:
    """Compute active tools as (Stack Envelope & Workflow Phase Mask) | ALWAYS_ENABLED_TOOLS."""
    all_set = set(all_tool_names)
    cat_map = tool_categories or {}
    envelope = _resolve_envelope(
        all_set,
        profile=profile,
        enabled_toolsets=enabled_toolsets,
        disabled_toolsets=disabled_toolsets,
        allowed_roots=allowed_roots,
        cat_map=cat_map,
    )
    phase_mask = _resolve_phase_mask(all_set, phase=phase, cat_map=cat_map)
    return (envelope & phase_mask) | (ALWAYS_ENABLED_TOOLS & all_set)


def explain_tool_disabled(
    tool_name: str,
    *,
    explicit_category: str = "",
    profile: str = "full",
    phase: str = "all",
    lock_phase: bool = False,
    enabled_toolsets: Sequence[str] = (),
    disabled_toolsets: Sequence[str] = (),
    allowed_roots: Sequence[str] = (),
) -> dict[str, Any]:
    """Build an actionable, lock-aware explanation for why a registered tool is disabled."""
    cat = tool_category(tool_name, explicit_category)
    cat_map = {tool_name: explicit_category} if explicit_category else {}
    in_envelope = tool_name in _resolve_envelope(
        {tool_name},
        profile=profile,
        enabled_toolsets=enabled_toolsets,
        disabled_toolsets=disabled_toolsets,
        allowed_roots=allowed_roots,
        cat_map=cat_map,
    )
    in_phase = tool_name in _resolve_phase_mask({tool_name}, phase=phase, cat_map=cat_map)

    if not in_phase:
        if lock_phase:
            hint = (
                f"Session phase is hard-locked to '{phase}' (--lock-phase). "
                "Complete your current phase work or hand off to an executor client."
            )
        else:
            hint = (
                f"Advance the workflow or call manage_toolsets(action='set_phase', phase='execute') "
                "(or phase='all') to unlock tools outside phase '{phase}'."
            ).replace("{phase}", phase)
        reason = f"Tool '{tool_name}' (toolset '{cat}') is not permitted in active workflow phase '{phase}'."
        blocked_by = "phase" if in_envelope else "profile_and_phase"
    else:
        reason = f"Tool '{tool_name}' (toolset '{cat}') is disabled in active stack profile '{profile}'."
        hint = (
            f"Call manage_toolsets(action='enable', toolsets=['{cat}']) "
            "or manage_toolsets(action='set_profile', profile='full') to activate it."
        )
        blocked_by = "profile"

    return {
        "ok": False,
        "error": reason,
        "tool": tool_name,
        "toolset": cat,
        "profile": profile,
        "phase": phase,
        "lock_phase": lock_phase,
        "blocked_by": blocked_by,
        "recovery_hint": hint,
    }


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

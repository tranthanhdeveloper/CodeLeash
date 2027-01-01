"""Schema, templates, constants, and pure DAG/Stop-Gate helpers for CodeLeash workflows."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .config import redact_secrets

DEFAULT_WORKFLOW_DIR = Path.home() / ".local" / "state" / "codeleash" / "workflows"

WORKFLOW_MODES = ("linear", "dag")
GATE_LEVELS = ("soft", "hard_gate")
DONE_WHEN_CHECKS = (
    "compliance_pass",
    "tests_pass",
    "verify_pass",
    "quality_gate_pass",
    "subagent_review_pass",
    "spec_approved",
    "critique_passed",
    "acceptance_passed",
)
SPEC_STATUSES = ("draft", "approved", "revised")
AC_STATUSES = ("pending", "verified", "failed", "waived")
CRITIQUE_SEVERITIES = ("blocker", "major", "minor", "info")
CRITIQUE_FINDING_STATUSES = ("open", "mitigated", "accepted", "resolved")
CRITIQUE_DECISIONS = ("pending", "approved", "changes_requested", "rejected")
ACCEPTANCE_STATUSES = ("pending", "passed", "blocked")

WORKFLOW_TEMPLATES: dict[str, list[dict[str, Any]]] = {
    "implement": [
        {
            "id": "discover",
            "title": "Detect stack and load active policies",
            "recommended_tools": ["detect_project", "list_policies"],
            "ask_user": False,
            "depends_on": [],
            "gate_level": "soft",
            "done_when": [],
            "instruction": "Call detect_project and list_policies once to know the stack and compliance rules.",
        },
        {
            "id": "reuse_check",
            "title": "Find existing reusable helpers",
            "recommended_tools": ["find_reusable"],
            "ask_user": False,
            "depends_on": ["discover"],
            "gate_level": "soft",
            "done_when": [],
            "instruction": "Call find_reusable with relevant keywords so existing utilities are reused instead of duplicated.",
        },
        {
            "id": "implement_patch",
            "title": "Apply surgical code edits",
            "recommended_tools": ["get_file_outline", "read_file", "apply_patch"],
            "ask_user": False,
            "depends_on": ["discover"],
            "gate_level": "soft",
            "done_when": [],
            "instruction": "Read only targeted line ranges and apply changes via apply_patch (keep verify_compliance=true).",
        },
        {
            "id": "verify",
            "title": "Run tests and lint checks",
            "recommended_tools": ["run_verify", "node_test", "xcode_test", "job_start"],
            "ask_user": False,
            "depends_on": ["implement_patch"],
            "gate_level": "hard_gate",
            "done_when": ["tests_pass"],
            "instruction": "Run relevant tests/lint; use job_start + job_status(wait_sec=12) for commands >30s.",
        },
        {
            "id": "compliance_audit",
            "title": "Run deterministic compliance audit",
            "recommended_tools": ["check_compliance"],
            "ask_user": False,
            "depends_on": ["implement_patch"],
            "gate_level": "hard_gate",
            "done_when": ["compliance_pass"],
            "instruction": "Call check_compliance on changed files and auto-fix any errors.",
        },
        {
            "id": "subagent_review",
            "title": "Independent subagent code review",
            "recommended_tools": ["subagent_review_prepare", "subagent_review_record"],
            "ask_user": False,
            "depends_on": ["verify", "compliance_audit"],
            "gate_level": "hard_gate",
            "done_when": ["subagent_review_pass"],
            "instruction": (
                "Call subagent_review_prepare, spawn a fresh read-only review subagent to audit the diff for logic bugs, "
                "regressions, and security issues, then record the verdict via subagent_review_record(reviewer_type='subagent')."
            ),
        },
        {
            "id": "final_review",
            "title": "Inspect git diff and prepare concise report",
            "recommended_tools": ["git_inspect"],
            "ask_user": False,
            "depends_on": ["subagent_review"],
            "gate_level": "soft",
            "done_when": [],
            "instruction": "Call git_inspect to verify clean diff, then report results to the user.",
        },
    ],
    "bugfix": [
        {
            "id": "reproduce",
            "title": "Reproduce failing test or error",
            "recommended_tools": ["detect_project", "run_verify", "node_test", "xcode_test"],
            "ask_user": False,
            "depends_on": [],
            "gate_level": "soft",
            "done_when": [],
            "instruction": "Run the failing test or command to confirm the exact failure.",
        },
        {
            "id": "localize",
            "title": "Locate root cause with minimal reads",
            "recommended_tools": ["get_file_outline", "read_file", "grep_code"],
            "ask_user": False,
            "depends_on": ["reproduce"],
            "gate_level": "soft",
            "done_when": [],
            "instruction": "Inspect only the relevant symbol ranges to identify the root cause.",
        },
        {
            "id": "patch",
            "title": "Apply minimal fix",
            "recommended_tools": ["apply_patch"],
            "ask_user": False,
            "depends_on": ["localize"],
            "gate_level": "soft",
            "done_when": [],
            "instruction": "Patch minimally with apply_patch (verify_compliance=true).",
        },
        {
            "id": "verify_fix",
            "title": "Re-run tests and compliance check",
            "recommended_tools": ["run_verify", "check_compliance"],
            "ask_user": False,
            "depends_on": ["patch"],
            "gate_level": "hard_gate",
            "done_when": ["tests_pass", "compliance_pass"],
            "instruction": "Re-run failing tests plus check_compliance until green.",
        },
        {
            "id": "subagent_review",
            "title": "Independent subagent code review",
            "recommended_tools": ["subagent_review_prepare", "subagent_review_record"],
            "ask_user": False,
            "depends_on": ["verify_fix"],
            "gate_level": "hard_gate",
            "done_when": ["subagent_review_pass"],
            "instruction": (
                "Call subagent_review_prepare, spawn a fresh read-only review subagent to audit the fix for regressions "
                "and edge cases, then record the verdict via subagent_review_record(reviewer_type='subagent')."
            ),
        },
        {
            "id": "final_review",
            "title": "Inspect git diff and summarize",
            "recommended_tools": ["git_inspect"],
            "ask_user": False,
            "depends_on": ["subagent_review"],
            "gate_level": "soft",
            "done_when": [],
            "instruction": "Verify clean diff with git_inspect and report to the user.",
        },
    ],
    "review": [
        {
            "id": "inspect_diff",
            "title": "Inspect uncommitted changes",
            "recommended_tools": ["git_inspect"],
            "ask_user": False,
            "depends_on": [],
            "gate_level": "soft",
            "done_when": [],
            "instruction": "Call git_inspect to view status and compact diff.",
        },
        {
            "id": "compliance_audit",
            "title": "Run deterministic compliance checks",
            "recommended_tools": ["check_compliance"],
            "ask_user": False,
            "depends_on": ["inspect_diff"],
            "gate_level": "hard_gate",
            "done_when": ["compliance_pass"],
            "instruction": "Call check_compliance on all changed files.",
        },
        {
            "id": "impact_check",
            "title": "Check blast radius of modified symbols",
            "recommended_tools": ["get_symbol_impact"],
            "ask_user": False,
            "depends_on": ["inspect_diff"],
            "gate_level": "soft",
            "done_when": [],
            "instruction": "Call get_symbol_impact on key modified symbols and report findings by severity.",
        },
    ],
    "full_lifecycle": [
        {
            "id": "requirements_spec",
            "title": "Analyze requirements, scope, and Acceptance Criteria",
            "recommended_tools": ["detect_project", "project_overview", "spec_upsert"],
            "ask_user": True,
            "depends_on": [],
            "gate_level": "hard_gate",
            "done_when": ["spec_approved"],
            "instruction": (
                "Record problem statement, goals, non-goals, constraints, and testable Acceptance Criteria via "
                "spec_upsert(status='draft'), then pause and ask the user to approve the scope/solution before "
                "setting status='approved' and advancing."
            ),
        },
        {
            "id": "technical_plan",
            "title": "Build and validate grounded implementation plan",
            "recommended_tools": ["plan_validate", "find_reusable", "task_upsert"],
            "ask_user": False,
            "depends_on": ["requirements_spec"],
            "gate_level": "soft",
            "done_when": [],
            "instruction": "Run plan_validate against real repo files/policies/lessons and create DAG tasks via task_upsert.",
        },
        {
            "id": "technical_critique",
            "title": "Adversarial technical critique & risk review",
            "recommended_tools": ["critique_record", "get_symbol_impact", "search_bug_lessons"],
            "ask_user": True,
            "depends_on": ["technical_plan"],
            "gate_level": "hard_gate",
            "done_when": ["critique_passed"],
            "instruction": (
                "Stress-test the design for edge cases, security, concurrency, and regressions via critique_record. "
                "Resolve blocker findings, present trade-offs/risks, and ask the user to approve the technical solution "
                "before moving to implement."
            ),
        },
        {
            "id": "implement",
            "title": "Apply surgical code changes",
            "recommended_tools": ["get_file_outline", "read_file", "apply_patch", "apply_batch_patch"],
            "ask_user": False,
            "depends_on": ["technical_critique"],
            "gate_level": "soft",
            "done_when": [],
            "instruction": "Implement approved tasks using surgical patches with verify_compliance=true.",
        },
        {
            "id": "verify_tests",
            "title": "Run automated test suite",
            "recommended_tools": ["run_verify", "job_start", "job_status"],
            "ask_user": False,
            "depends_on": ["implement"],
            "gate_level": "hard_gate",
            "done_when": ["tests_pass"],
            "instruction": "Run unit/integration tests until green; use job_start + job_status for suites >15s.",
        },
        {
            "id": "compliance_audit",
            "title": "Run deterministic compliance audit",
            "recommended_tools": ["check_compliance"],
            "ask_user": False,
            "depends_on": ["implement"],
            "gate_level": "hard_gate",
            "done_when": ["compliance_pass"],
            "instruction": "Call check_compliance on all modified files and fix any errors.",
        },
        {
            "id": "acceptance_signoff",
            "title": "Verify Acceptance Criteria and sign off delivery",
            "recommended_tools": ["acceptance_verify", "git_inspect"],
            "ask_user": False,
            "depends_on": ["verify_tests", "compliance_audit"],
            "gate_level": "hard_gate",
            "done_when": ["acceptance_passed"],
            "instruction": (
                "Map every Acceptance Criterion to concrete verification evidence via acceptance_verify and "
                "inspect final diff via git_inspect."
            ),
        },
    ],
}


def build_next_action(
    *,
    action: str,
    ask_user: bool,
    reason: str,
    tool: str | None = None,
    recommended_tools: list[str] | None = None,
    args: dict[str, Any] | None = None,
    step_id: str | None = None,
    attempts_remaining: int | None = None,
) -> dict[str, Any]:
    out: dict[str, Any] = {
        "action": action,
        "ask_user": ask_user,
        "reason": reason,
    }
    if tool:
        out["tool"] = tool
    if recommended_tools:
        out["recommended_tools"] = recommended_tools
    if args:
        out["args"] = args
    if step_id:
        out["step_id"] = step_id
    if attempts_remaining is not None:
        out["attempts_remaining"] = attempts_remaining
    return out


CONVERSATION_STATUSES = ("active", "paused", "completed", "archived")
TASK_STATUSES = ("pending", "in_progress", "in_review", "blocked", "done", "skipped", "failed", "cancelled")
TASK_PRIORITIES = ("low", "normal", "high", "urgent")
_MAX_TASK_NOTES = 50


_WORKFLOW_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS workflows (
    workflow_id TEXT PRIMARY KEY,
    project_dir TEXT NOT NULL,
    conversation_id TEXT NOT NULL DEFAULT '',
    goal TEXT NOT NULL,
    template TEXT NOT NULL,
    status TEXT NOT NULL,
    current_index INTEGER NOT NULL,
    max_retries INTEGER NOT NULL,
    steps_json TEXT NOT NULL,
    mode TEXT NOT NULL DEFAULT 'linear',
    enforce_gates INTEGER NOT NULL DEFAULT 0,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS conversations (
    conversation_id TEXT PRIMARY KEY,
    project_dir TEXT NOT NULL,
    git_branch TEXT NOT NULL DEFAULT '',
    title TEXT NOT NULL,
    summary TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'active',
    metadata_json TEXT NOT NULL DEFAULT '{}',
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_conversations_project_status
    ON conversations (project_dir, status, updated_at DESC);

CREATE TABLE IF NOT EXISTS conversation_tasks (
    task_id TEXT PRIMARY KEY,
    conversation_id TEXT NOT NULL,
    project_dir TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'pending',
    priority TEXT NOT NULL DEFAULT 'normal',
    notes_json TEXT NOT NULL DEFAULT '[]',
    blocked_reason TEXT NOT NULL DEFAULT '',
    order_index INTEGER NOT NULL DEFAULT 0,
    depends_on_json TEXT NOT NULL DEFAULT '[]',
    gate_level TEXT NOT NULL DEFAULT 'soft',
    skip_reason TEXT NOT NULL DEFAULT '',
    done_when_json TEXT NOT NULL DEFAULT '[]',
    target_files_json TEXT NOT NULL DEFAULT '[]',
    assigned_to TEXT NOT NULL DEFAULT '',
    claimed_by TEXT NOT NULL DEFAULT '',
    lease_expires_at REAL,
    handoff_notes TEXT NOT NULL DEFAULT '',
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    FOREIGN KEY (conversation_id) REFERENCES conversations(conversation_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_tasks_conversation
    ON conversation_tasks (conversation_id, order_index ASC, created_at ASC);

CREATE TABLE IF NOT EXISTS lifecycle_specs (
    conversation_id TEXT PRIMARY KEY,
    project_dir TEXT NOT NULL,
    problem_statement TEXT NOT NULL DEFAULT '',
    customer_value TEXT NOT NULL DEFAULT '',
    owner_outcome TEXT NOT NULL DEFAULT '',
    goals_json TEXT NOT NULL DEFAULT '[]',
    non_goals_json TEXT NOT NULL DEFAULT '[]',
    constraints_json TEXT NOT NULL DEFAULT '[]',
    unhappy_paths_json TEXT NOT NULL DEFAULT '[]',
    ops_constraints_json TEXT NOT NULL DEFAULT '[]',
    acceptance_criteria_json TEXT NOT NULL DEFAULT '[]',
    status TEXT NOT NULL DEFAULT 'draft',
    approved_by TEXT NOT NULL DEFAULT '',
    approved_at REAL,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    FOREIGN KEY (conversation_id) REFERENCES conversations(conversation_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS lifecycle_critiques (
    conversation_id TEXT PRIMARY KEY,
    project_dir TEXT NOT NULL,
    summary TEXT NOT NULL DEFAULT '',
    architecture_notes TEXT NOT NULL DEFAULT '',
    product_alignment_notes TEXT NOT NULL DEFAULT '',
    ops_readiness_notes TEXT NOT NULL DEFAULT '',
    simpler_alternative_considered TEXT NOT NULL DEFAULT '',
    alternatives_json TEXT NOT NULL DEFAULT '[]',
    pre_mortem_json TEXT NOT NULL DEFAULT '[]',
    ux_edge_cases_json TEXT NOT NULL DEFAULT '[]',
    findings_json TEXT NOT NULL DEFAULT '[]',
    decision TEXT NOT NULL DEFAULT 'pending',
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    FOREIGN KEY (conversation_id) REFERENCES conversations(conversation_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS lifecycle_acceptances (
    conversation_id TEXT PRIMARY KEY,
    project_dir TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    summary TEXT NOT NULL DEFAULT '',
    criteria_results_json TEXT NOT NULL DEFAULT '[]',
    quality_gate_snapshot_json TEXT NOT NULL DEFAULT '{}',
    signed_off_by TEXT NOT NULL DEFAULT '',
    signed_off_at REAL,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    FOREIGN KEY (conversation_id) REFERENCES conversations(conversation_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_tasks_project_status
    ON conversation_tasks (project_dir, status, updated_at DESC);
"""


def _sanitize_str_list(raw: Any, *, max_items: int = 25, max_len: int = 200) -> list[str]:
    if not isinstance(raw, list):
        return []
    out: list[str] = []
    seen: set[str] = set()
    for item in raw:
        s = redact_secrets(str(item or "").strip())[:max_len]
        if s and s not in seen:
            seen.add(s)
            out.append(s)
            if len(out) >= max_items:
                break
    return out


def _normalize_gate_level(raw: Any, default: str = "soft") -> str:
    if raw is None or not str(raw).strip():
        return default
    val = str(raw).strip().lower()
    if val not in GATE_LEVELS:
        raise ValueError(f"gate_level must be one of: {', '.join(GATE_LEVELS)}.")
    return val


def _normalize_done_when(raw: Any) -> list[str]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise ValueError("done_when must be a list of check names.")
    out: list[str] = []
    for item in raw:
        val = str(item or "").strip().lower()
        if not val:
            continue
        if val not in DONE_WHEN_CHECKS:
            raise ValueError(f"Unknown done_when check '{val}'. Choose from: {', '.join(DONE_WHEN_CHECKS)}.")
        if val not in out:
            out.append(val)
    return out


def _parse_json_str_list(raw: Any) -> list[str]:
    try:
        parsed = json.loads(raw) if isinstance(raw, str) else raw
        if isinstance(parsed, list):
            return [str(x) for x in parsed if str(x).strip()]
    except (json.JSONDecodeError, TypeError, ValueError):
        pass
    return []


def validate_dag_dependencies(items: list[dict[str, Any]], *, id_key: str = "id") -> dict[str, Any]:
    """Validate DAG integrity: detect duplicate IDs, unknown depends_on targets, and dependency cycles."""
    ids: list[str] = []
    seen: set[str] = set()
    duplicates: list[str] = []
    dep_map: dict[str, list[str]] = {}

    for item in items:
        item_id = str(item.get(id_key) or "").strip()
        if not item_id:
            continue
        if item_id in seen:
            if item_id not in duplicates:
                duplicates.append(item_id)
        else:
            seen.add(item_id)
            ids.append(item_id)
        raw_deps = item.get("depends_on") or []
        dep_map[item_id] = [str(d).strip() for d in raw_deps if str(d).strip()]

    unknown_deps: list[dict[str, str]] = []
    for item_id, deps in dep_map.items():
        for dep in deps:
            if dep == item_id:
                unknown_deps.append({"id": item_id, "depends_on": dep, "reason": "self_dependency"})
            elif dep not in seen:
                unknown_deps.append({"id": item_id, "depends_on": dep, "reason": "unknown_id"})

    color: dict[str, int] = {i: 0 for i in ids}
    cycles: list[list[str]] = []
    stack: list[str] = []

    def _dfs(node: str) -> None:
        color[node] = 1
        stack.append(node)
        for dep in dep_map.get(node, []):
            if dep not in color:
                continue
            if color[dep] == 1:
                idx = stack.index(dep)
                cycles.append(stack[idx:] + [dep])
            elif color[dep] == 0:
                _dfs(dep)
        stack.pop()
        color[node] = 2

    for item_id in ids:
        if color[item_id] == 0:
            _dfs(item_id)

    return {
        "ok": not duplicates and not unknown_deps and not cycles,
        "duplicate_ids": duplicates,
        "unknown_deps": unknown_deps,
        "cycles": cycles,
    }


def compute_ready_ids(
    items: list[dict[str, Any]],
    *,
    id_key: str = "id",
    runnable_statuses: tuple[str, ...] = ("pending", "retrying"),
) -> list[str]:
    """Return IDs of runnable items whose depends_on prerequisites are all done or skipped."""
    status_by_id = {str(it.get(id_key) or ""): str(it.get("status") or "pending") for it in items}
    ready: list[str] = []
    for it in items:
        item_id = str(it.get(id_key) or "")
        if not item_id:
            continue
        if status_by_id.get(item_id) not in runnable_statuses:
            continue
        deps = it.get("depends_on") or []
        if all(status_by_id.get(str(d)) in {"done", "skipped"} for d in deps):
            ready.append(item_id)
    return ready


def evaluate_done_when(
    done_when: list[str],
    gate_status: dict[str, Any] | None,
    lifecycle_status: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Check deterministic Stop-Gate predicates against QualityGate and full-lifecycle governance state."""
    if not done_when:
        return {"passed": True, "missing": [], "recommended_tools": [], "reason": ""}

    status = gate_status or {}
    lc = lifecycle_status or {}
    compliance_ok = bool(status.get("compliance_verified"))
    tests_ok = bool(status.get("tests_verified"))
    visual_req = bool(status.get("visual_verification_required"))
    visual_ok = bool(status.get("visual_verified"))
    ready_to_push = bool(status.get("ready_to_push"))
    subagent_review_ok = bool(status.get("subagent_review_verified"))
    spec_ok = bool(lc.get("spec_approved"))
    critique_ok = bool(lc.get("critique_passed"))
    acceptance_ok = bool(lc.get("acceptance_passed"))

    missing: list[str] = []
    rec_tools: list[str] = []
    for check in done_when:
        if check == "compliance_pass" and not compliance_ok:
            missing.append("compliance_pass")
            if "check_compliance" not in rec_tools:
                rec_tools.append("check_compliance")
        elif check in {"tests_pass", "verify_pass"} and not tests_ok:
            missing.append(check)
            if "run_verify" not in rec_tools:
                rec_tools.append("run_verify")
        elif check == "quality_gate_pass" and not ready_to_push:
            missing.append("quality_gate_pass")
            if not compliance_ok and "check_compliance" not in rec_tools:
                rec_tools.append("check_compliance")
            if not tests_ok and "run_verify" not in rec_tools:
                rec_tools.append("run_verify")
            if visual_req and not visual_ok and "web_screenshot" not in rec_tools:
                rec_tools.append("web_screenshot")
        elif check == "subagent_review_pass" and not subagent_review_ok:
            missing.append("subagent_review_pass")
            for t in ("subagent_review_prepare", "subagent_review_record"):
                if t not in rec_tools:
                    rec_tools.append(t)
        elif check == "spec_approved" and not spec_ok:
            missing.append("spec_approved")
            if "spec_upsert" not in rec_tools:
                rec_tools.append("spec_upsert")
        elif check == "critique_passed" and not critique_ok:
            missing.append("critique_passed")
            if "critique_record" not in rec_tools:
                rec_tools.append("critique_record")
        elif check == "acceptance_passed" and not acceptance_ok:
            missing.append("acceptance_passed")
            if "acceptance_verify" not in rec_tools:
                rec_tools.append("acceptance_verify")

    if not missing:
        return {"passed": True, "missing": [], "recommended_tools": [], "reason": ""}

    return {
        "passed": False,
        "missing": missing,
        "recommended_tools": rec_tools or ["check_compliance", "run_verify"],
        "reason": (
            f"Deterministic Stop-Gate blocked completion: missing fresh verification for {', '.join(missing)} "
            f"on the current workspace/lifecycle state. Run {', '.join(rec_tools or ['check_compliance', 'run_verify'])} first."
        ),
    }


def _sanitize_metadata(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict):
        return {}
    cleaned: dict[str, Any] = {}
    for k, v in list(raw.items())[:30]:
        key = str(k).strip()[:64]
        if not key:
            continue
        if isinstance(v, str):
            cleaned[key] = redact_secrets(v.strip())[:300]
        elif isinstance(v, (int, float, bool)) or v is None:
            cleaned[key] = v
        elif isinstance(v, list):
            cleaned[key] = [redact_secrets(str(x))[:120] for x in v[:20]]
        else:
            cleaned[key] = redact_secrets(str(v))[:200]
    return cleaned


def _summarize_task_counts(statuses: list[str]) -> dict[str, Any]:
    counts: dict[str, int] = {s: 0 for s in TASK_STATUSES}
    for st in statuses:
        counts[st] = counts.get(st, 0) + 1
    total = len(statuses)
    completed = counts.get("done", 0) + counts.get("skipped", 0)
    return {
        "total": total,
        "completed": completed,
        "progress": f"{completed}/{total}",
        "by_status": counts,
    }

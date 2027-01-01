"""SQLite-backed Agentic Workflow State Machine with next_action directives and Circuit Breaker."""

from __future__ import annotations

import json
import os
import posixpath
import secrets
import sqlite3
import time
from pathlib import Path
from typing import Any

from .config import canonical_repo_dir, open_sqlite_wal, redact_secrets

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

    # 3-color DFS cycle detection (0=unvisited, 1=visiting, 2=visited)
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


class WorkflowStore:
    """SQLite-backed persistent agentic workflow, conversation, and task engine."""

    def __init__(self, state_dir: Path | None = None) -> None:
        base = (state_dir / "workflows") if state_dir is not None else DEFAULT_WORKFLOW_DIR
        base.mkdir(parents=True, exist_ok=True)
        self.db_path = base / "workflows.sqlite"

    def _connect(self) -> sqlite3.Connection:
        conn = open_sqlite_wal(self.db_path, _WORKFLOW_SCHEMA_SQL)
        # Safe in-place migrations for legacy workflows.sqlite
        wf_cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(workflows)").fetchall()}
        if "conversation_id" not in wf_cols:
            conn.execute("ALTER TABLE workflows ADD COLUMN conversation_id TEXT NOT NULL DEFAULT ''")
        if "mode" not in wf_cols:
            conn.execute("ALTER TABLE workflows ADD COLUMN mode TEXT NOT NULL DEFAULT 'linear'")
        if "enforce_gates" not in wf_cols:
            conn.execute("ALTER TABLE workflows ADD COLUMN enforce_gates INTEGER NOT NULL DEFAULT 0")

        conv_cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(conversations)").fetchall()}
        if "git_branch" not in conv_cols:
            conn.execute("ALTER TABLE conversations ADD COLUMN git_branch TEXT NOT NULL DEFAULT ''")

        task_cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(conversation_tasks)").fetchall()}
        if "depends_on_json" not in task_cols:
            conn.execute("ALTER TABLE conversation_tasks ADD COLUMN depends_on_json TEXT NOT NULL DEFAULT '[]'")
        if "gate_level" not in task_cols:
            conn.execute("ALTER TABLE conversation_tasks ADD COLUMN gate_level TEXT NOT NULL DEFAULT 'soft'")
        if "skip_reason" not in task_cols:
            conn.execute("ALTER TABLE conversation_tasks ADD COLUMN skip_reason TEXT NOT NULL DEFAULT ''")
        if "done_when_json" not in task_cols:
            conn.execute("ALTER TABLE conversation_tasks ADD COLUMN done_when_json TEXT NOT NULL DEFAULT '[]'")
        if "target_files_json" not in task_cols:
            conn.execute("ALTER TABLE conversation_tasks ADD COLUMN target_files_json TEXT NOT NULL DEFAULT '[]'")
        if "assigned_to" not in task_cols:
            conn.execute("ALTER TABLE conversation_tasks ADD COLUMN assigned_to TEXT NOT NULL DEFAULT ''")
        if "claimed_by" not in task_cols:
            conn.execute("ALTER TABLE conversation_tasks ADD COLUMN claimed_by TEXT NOT NULL DEFAULT ''")
        if "lease_expires_at" not in task_cols:
            conn.execute("ALTER TABLE conversation_tasks ADD COLUMN lease_expires_at REAL")
        if "handoff_notes" not in task_cols:
            conn.execute("ALTER TABLE conversation_tasks ADD COLUMN handoff_notes TEXT NOT NULL DEFAULT ''")

        spec_cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(lifecycle_specs)").fetchall()}
        if "customer_value" not in spec_cols:
            conn.execute("ALTER TABLE lifecycle_specs ADD COLUMN customer_value TEXT NOT NULL DEFAULT ''")
        if "owner_outcome" not in spec_cols:
            conn.execute("ALTER TABLE lifecycle_specs ADD COLUMN owner_outcome TEXT NOT NULL DEFAULT ''")
        if "unhappy_paths_json" not in spec_cols:
            conn.execute("ALTER TABLE lifecycle_specs ADD COLUMN unhappy_paths_json TEXT NOT NULL DEFAULT '[]'")
        if "ops_constraints_json" not in spec_cols:
            conn.execute("ALTER TABLE lifecycle_specs ADD COLUMN ops_constraints_json TEXT NOT NULL DEFAULT '[]'")

        crit_cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(lifecycle_critiques)").fetchall()}
        if "product_alignment_notes" not in crit_cols:
            conn.execute("ALTER TABLE lifecycle_critiques ADD COLUMN product_alignment_notes TEXT NOT NULL DEFAULT ''")
        if "ops_readiness_notes" not in crit_cols:
            conn.execute("ALTER TABLE lifecycle_critiques ADD COLUMN ops_readiness_notes TEXT NOT NULL DEFAULT ''")
        if "simpler_alternative_considered" not in crit_cols:
            conn.execute(
                "ALTER TABLE lifecycle_critiques ADD COLUMN simpler_alternative_considered TEXT NOT NULL DEFAULT ''"
            )
        if "pre_mortem_json" not in crit_cols:
            conn.execute("ALTER TABLE lifecycle_critiques ADD COLUMN pre_mortem_json TEXT NOT NULL DEFAULT '[]'")
        if "ux_edge_cases_json" not in crit_cols:
            conn.execute("ALTER TABLE lifecycle_critiques ADD COLUMN ux_edge_cases_json TEXT NOT NULL DEFAULT '[]'")

        conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_workflows_conversation
                ON workflows (conversation_id, updated_at DESC)
            """
        )
        conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_conversations_project_branch
                ON conversations (project_dir, git_branch, updated_at DESC)
            """
        )
        conn.execute("PRAGMA foreign_keys = ON")
        conn.commit()
        return conn

    def _format_workflow(self, row: sqlite3.Row) -> dict[str, Any]:
        row_keys = set(row.keys())
        steps: list[dict[str, Any]] = json.loads(row["steps_json"])
        status = row["status"]
        idx = int(row["current_index"])
        max_retries = int(row["max_retries"])
        mode = str(row["mode"]) if "mode" in row_keys and row["mode"] else "linear"
        enforce_gates = bool(row["enforce_gates"]) if "enforce_gates" in row_keys else False
        done_count = sum(1 for s in steps if s.get("status") in {"done", "skipped"})
        ready_steps = compute_ready_ids(steps, id_key="id")
        requires_user = False

        all_complete = status == "completed" or (
            done_count >= len(steps) if mode == "dag" else idx >= len(steps)
        )

        if all_complete:
            next_action = build_next_action(
                action="report_to_user",
                ask_user=False,
                reason="All workflow steps completed. Summarize results concisely for the user.",
            )
            current_step = None
        else:
            if mode == "dag":
                if status == "blocked":
                    current_step = next((s for s in steps if s.get("status") == "blocked"), steps[min(idx, len(steps) - 1)])
                elif ready_steps:
                    first_ready = ready_steps[0]
                    current_step = next((s for s in steps if s["id"] == first_ready), steps[0])
                else:
                    current_step = next(
                        (s for s in steps if s.get("status") not in {"done", "skipped"}),
                        steps[min(idx, len(steps) - 1)],
                    )
            else:
                current_step = steps[idx]

            attempts = int(current_step.get("attempts", 0))
            if status == "blocked":
                requires_user = True
                next_action = build_next_action(
                    action="ask_user",
                    ask_user=True,
                    step_id=current_step["id"],
                    reason=(
                        f"Circuit breaker tripped on step '{current_step['id']}' after {attempts}/{max_retries} "
                        f"failed attempt(s). Ask the user how to proceed."
                    ),
                )
            elif current_step.get("ask_user"):
                requires_user = True
                next_action = build_next_action(
                    action="request_approval",
                    ask_user=True,
                    step_id=current_step["id"],
                    recommended_tools=current_step.get("recommended_tools") or [],
                    reason=current_step.get("instruction") or "This step requires explicit user approval.",
                )
            elif attempts >= 2 and attempts < max_retries:
                next_action = build_next_action(
                    action="replan",
                    ask_user=False,
                    step_id=current_step["id"],
                    recommended_tools=current_step.get("recommended_tools") or ["git_inspect", "plan_validate"],
                    attempts_remaining=max(0, max_retries - attempts),
                    reason=(
                        f"Adaptive Replan triggered on step '{current_step['id']}' after {attempts} consecutive failures "
                        f"(last error: {current_step.get('last_error') or 'unknown'}). "
                        f"Stop blind retries: inspect root cause, split/reorder tasks, or change approach before the next attempt."
                    ),
                )
            else:
                reason = current_step.get("instruction") or f"Execute step '{current_step['id']}'."
                if mode == "dag" and len(ready_steps) > 1:
                    reason = f"{reason} (Ready DAG steps you may execute in any order: {', '.join(ready_steps)}.)"
                next_action = build_next_action(
                    action="execute_step" if attempts == 0 else "retry_step",
                    ask_user=False,
                    step_id=current_step["id"],
                    recommended_tools=current_step.get("recommended_tools") or [],
                    attempts_remaining=max(0, max_retries - attempts),
                    reason=reason,
                )

        return {
            "workflow_id": row["workflow_id"],
            "project_dir": row["project_dir"],
            "conversation_id": row["conversation_id"] if "conversation_id" in row_keys else "",
            "goal": row["goal"],
            "template": row["template"],
            "mode": mode,
            "enforce_gates": enforce_gates,
            "status": status,
            "progress": f"{done_count}/{len(steps)}",
            "ready_steps": ready_steps,
            "current_step": current_step,
            "requires_user_decision": requires_user,
            "next_action": next_action,
            "steps": steps,
            "updated_at": row["updated_at"],
        }

    def start(
        self,
        *,
        project_dir: str,
        goal: str,
        template: str = "implement",
        max_retries: int = 3,
        custom_steps: list[dict[str, Any]] | None = None,
        conversation_id: str = "",
        mode: str = "linear",
        enforce_gates: bool | None = None,
    ) -> dict[str, Any]:
        clean_goal = redact_secrets(goal.strip())
        if not clean_goal:
            raise ValueError("Missing required parameter: goal.")
        retries = max(1, min(int(max_retries), 6))
        clean_mode = (mode or "linear").strip().lower()
        if clean_mode not in WORKFLOW_MODES:
            raise ValueError(f"mode must be one of: {', '.join(WORKFLOW_MODES)}.")
        effective_enforce_gates = (clean_mode == "dag") if enforce_gates is None else bool(enforce_gates)

        if custom_steps:
            steps = []
            for i, raw in enumerate(custom_steps[:15]):
                if not isinstance(raw, dict):
                    raise ValueError(f"Step #{i} must be an object.")
                sid = str(raw.get("id") or f"step_{i + 1}").strip()
                steps.append(
                    {
                        "id": sid,
                        "title": str(raw.get("title") or sid),
                        "recommended_tools": _sanitize_str_list(raw.get("recommended_tools")),
                        "ask_user": bool(raw.get("ask_user", False)),
                        "depends_on": _sanitize_str_list(raw.get("depends_on")),
                        "gate_level": _normalize_gate_level(raw.get("gate_level"), default="soft"),
                        "done_when": _normalize_done_when(raw.get("done_when")),
                        "target_files": _sanitize_str_list(raw.get("target_files")),
                        "instruction": str(raw.get("instruction") or f"Complete step '{sid}'."),
                        "status": "pending",
                        "attempts": 0,
                        "note": "",
                        "skip_reason": "",
                        "last_error": "",
                    }
                )
            tpl_name = "custom"
        else:
            tpl_name = template.strip().lower()
            if tpl_name not in WORKFLOW_TEMPLATES:
                raise ValueError(f"Unknown template '{template}'. Choose from {sorted(WORKFLOW_TEMPLATES)}.")
            steps = [
                {
                    **s,
                    "depends_on": list(s.get("depends_on") or []),
                    "gate_level": s.get("gate_level", "soft"),
                    "done_when": list(s.get("done_when") or []),
                    "target_files": [],
                    "status": "pending",
                    "attempts": 0,
                    "note": "",
                    "skip_reason": "",
                    "last_error": "",
                }
                for s in WORKFLOW_TEMPLATES[tpl_name]
            ]

        dag_check = validate_dag_dependencies(steps, id_key="id")
        if not dag_check["ok"]:
            reasons: list[str] = []
            if dag_check["duplicate_ids"]:
                reasons.append(f"duplicate step ids: {dag_check['duplicate_ids']}")
            if dag_check["unknown_deps"]:
                reasons.append(f"invalid depends_on: {dag_check['unknown_deps']}")
            if dag_check["cycles"]:
                reasons.append(f"dependency cycle detected: {dag_check['cycles'][0]}")
            raise ValueError("Invalid workflow DAG: " + "; ".join(reasons))

        wf_id = f"wf_{int(time.time())}_{secrets.token_hex(4)}"
        now = time.time()
        norm_dir = os.path.realpath(project_dir)
        clean_conv_id = conversation_id.strip()[:128]
        conn = self._connect()
        try:
            if clean_conv_id:
                conv_row = conn.execute(
                    "SELECT project_dir FROM conversations WHERE conversation_id = ?",
                    (clean_conv_id,),
                ).fetchone()
                if conv_row is not None and str(conv_row["project_dir"]) != norm_dir:
                    raise ValueError(
                        f"Conversation '{clean_conv_id}' belongs to project '{conv_row['project_dir']}', not '{norm_dir}'."
                    )
            conn.execute(
                """
                INSERT INTO workflows (
                    workflow_id, project_dir, conversation_id, goal, template, status,
                    current_index, max_retries, steps_json, mode, enforce_gates, created_at, updated_at
                )
                VALUES (?, ?, ?, ?, ?, 'active', 0, ?, ?, ?, ?, ?, ?)
                """,
                (
                    wf_id,
                    norm_dir,
                    clean_conv_id,
                    clean_goal,
                    tpl_name,
                    retries,
                    json.dumps(steps),
                    clean_mode,
                    1 if effective_enforce_gates else 0,
                    now,
                    now,
                ),
            )
            conn.commit()
            row = conn.execute("SELECT * FROM workflows WHERE workflow_id = ?", (wf_id,)).fetchone()
        finally:
            conn.close()
        return {"ok": True, "workflow": self._format_workflow(row)}

    def advance(
        self,
        *,
        workflow_id: str,
        outcome: str = "done",
        note: str = "",
        error: str = "",
        step_id: str | None = None,
        skip_reason: str = "",
        user_override: bool = False,
        gate_status: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        clean_outcome = outcome.strip().lower()
        if clean_outcome not in {"done", "failed", "skipped", "reset"}:
            raise ValueError("outcome must be one of: 'done', 'failed', 'skipped', 'reset'.")

        conn = self._connect()
        try:
            row = conn.execute("SELECT * FROM workflows WHERE workflow_id = ?", (workflow_id.strip(),)).fetchone()
            if row is None:
                return {"ok": False, "error": f"Workflow not found: {workflow_id}"}

            row_keys = set(row.keys())
            steps: list[dict[str, Any]] = json.loads(row["steps_json"])
            idx = int(row["current_index"])
            max_retries = int(row["max_retries"])
            status = row["status"]
            mode = str(row["mode"]) if "mode" in row_keys and row["mode"] else "linear"
            enforce_gates = bool(row["enforce_gates"]) if "enforce_gates" in row_keys else False

            done_count = sum(1 for s in steps if s.get("status") in {"done", "skipped"})
            if status == "completed" or (done_count >= len(steps) if mode == "dag" else idx >= len(steps)):
                return {"ok": True, "workflow": self._format_workflow(row)}

            # Locate target step
            if mode == "dag":
                ready_steps = compute_ready_ids(steps, id_key="id")
                if step_id and step_id.strip():
                    target_id = step_id.strip()
                elif clean_outcome == "reset":
                    blocked_step = next((s["id"] for s in steps if s.get("status") == "blocked"), None)
                    retrying_step = next((s["id"] for s in steps if s.get("status") == "retrying"), None)
                    target_id = blocked_step or retrying_step or (ready_steps[0] if ready_steps else "")
                else:
                    target_id = ready_steps[0] if ready_steps else ""
                target_idx = next((i for i, s in enumerate(steps) if s["id"] == target_id), None)
                if target_idx is None:
                    return {
                        "ok": False,
                        "error": f"Unknown step_id '{step_id}'. Available steps: {[s['id'] for s in steps]}",
                        "ready_steps": ready_steps,
                        "workflow": self._format_workflow(row),
                    }
                cur = steps[target_idx]
                if cur.get("status") == "done" and clean_outcome == "done":
                    return {
                        "ok": True,
                        "already_done": True,
                        "ready_steps": ready_steps,
                        "workflow": self._format_workflow(row),
                    }
                if cur.get("status") in {"done", "skipped"} and clean_outcome != "reset":
                    return {
                        "ok": False,
                        "error": f"Step '{cur['id']}' is already '{cur.get('status')}'. Ready steps: {ready_steps}",
                        "ready_steps": ready_steps,
                        "workflow": self._format_workflow(row),
                    }
                if clean_outcome in {"done", "skipped", "failed"} and not user_override:
                    status_by_id = {s["id"]: s.get("status", "pending") for s in steps}
                    unsatisfied = [
                        d for d in (cur.get("depends_on") or [])
                        if status_by_id.get(d) not in {"done", "skipped"}
                    ]
                    if unsatisfied:
                        return {
                            "ok": False,
                            "error": (
                                f"Cannot advance step '{cur['id']}': prerequisite step(s) {unsatisfied} not completed yet. "
                                f"Ready steps: {ready_steps}"
                            ),
                            "unsatisfied_dependencies": unsatisfied,
                            "ready_steps": ready_steps,
                            "workflow": self._format_workflow(row),
                            "next_action": build_next_action(
                                action="execute_step",
                                ask_user=False,
                                step_id=ready_steps[0] if ready_steps else unsatisfied[0],
                                reason=f"Complete prerequisite step(s) {unsatisfied} before '{cur['id']}'.",
                            ),
                        }
            else:
                target_idx = idx
                cur = steps[idx]
                if step_id and step_id.strip() != cur["id"]:
                    return {
                        "ok": False,
                        "error": f"Expected current step '{cur['id']}', got '{step_id}'.",
                        "workflow": self._format_workflow(row),
                    }

            clean_note = redact_secrets(note.strip())[:500]
            clean_err = redact_secrets(error.strip())[:500]
            clean_skip = redact_secrets((skip_reason or "").strip())[:300]

            # Guard 1: Skip policy (hard_gate blocks skip unless user_override=True)
            if clean_outcome == "skipped":
                gate_level = cur.get("gate_level", "soft")
                if gate_level == "hard_gate" and not user_override:
                    return {
                        "ok": False,
                        "gate_blocked": True,
                        "error": (
                            f"Step '{cur['id']}' is a hard_gate and cannot be skipped autonomously. "
                            f"Execute it or obtain explicit user_override=true."
                        ),
                        "workflow": self._format_workflow(row),
                        "next_action": build_next_action(
                            action="execute_step",
                            ask_user=False,
                            step_id=cur["id"],
                            recommended_tools=cur.get("recommended_tools") or [],
                            reason=f"Complete mandatory hard_gate step '{cur['id']}' before proceeding.",
                        ),
                    }
                effective_skip_reason = clean_skip or clean_note
                if mode == "dag" and not effective_skip_reason:
                    return {
                        "ok": False,
                        "error": f"Skipping soft step '{cur['id']}' in DAG mode requires a non-empty skip_reason (or note).",
                        "workflow": self._format_workflow(row),
                    }
                cur["skip_reason"] = effective_skip_reason

            # Guard 2: Deterministic Stop-Gate (done_when)
            step_done_when = list(cur.get("done_when") or [])
            if clean_outcome == "done" and step_done_when and enforce_gates and not user_override:
                wf_cid = str(row["conversation_id"] or "") if "conversation_id" in set(row.keys()) else ""
                lc_status = self._lifecycle_summary_conn(conn, wf_cid) if wf_cid else None
                gate_eval = evaluate_done_when(step_done_when, gate_status, lifecycle_status=lc_status)
                if not gate_eval["passed"]:
                    return {
                        "ok": False,
                        "stop_gate_blocked": True,
                        "missing_checks": gate_eval["missing"],
                        "error": gate_eval["reason"],
                        "workflow": self._format_workflow(row),
                        "next_action": build_next_action(
                            action="verify_changes",
                            ask_user=False,
                            step_id=cur["id"],
                            recommended_tools=gate_eval["recommended_tools"],
                            reason=gate_eval["reason"],
                        ),
                    }

            if clean_outcome in {"done", "skipped"}:
                cur["status"] = clean_outcome
                cur["note"] = clean_note
                if mode == "dag":
                    all_done = all(s.get("status") in {"done", "skipped"} for s in steps)
                    status = "completed" if all_done else "active"
                    next_ready = compute_ready_ids(steps, id_key="id")
                    if next_ready:
                        idx = next((i for i, s in enumerate(steps) if s["id"] == next_ready[0]), len(steps))
                    else:
                        idx = len(steps) if all_done else idx
                else:
                    idx += 1
                    status = "completed" if idx >= len(steps) else "active"
            elif clean_outcome == "reset":
                cur["attempts"] = 0
                cur["last_error"] = ""
                cur["status"] = "pending"
                cur["skip_reason"] = ""
                if clean_note:
                    cur["note"] = clean_note
                if mode == "dag":
                    has_other_blocked = any(s.get("status") == "blocked" for s in steps)
                    status = "blocked" if has_other_blocked else "active"
                    idx = target_idx
                else:
                    status = "active"
            else:
                cur["attempts"] = int(cur.get("attempts", 0)) + 1
                cur["last_error"] = clean_err or clean_note or "Step failed."
                if cur["attempts"] >= max_retries:
                    cur["status"] = "blocked"
                    status = "blocked"
                else:
                    cur["status"] = "retrying"
                    status = "active"
                if mode == "dag":
                    idx = target_idx

            now = time.time()
            conn.execute(
                "UPDATE workflows SET status = ?, current_index = ?, steps_json = ?, updated_at = ? WHERE workflow_id = ?",
                (status, idx, json.dumps(steps), now, workflow_id.strip()),
            )
            conn.commit()
            updated = conn.execute("SELECT * FROM workflows WHERE workflow_id = ?", (workflow_id.strip(),)).fetchone()
        finally:
            conn.close()
        return {"ok": True, "workflow": self._format_workflow(updated)}

    def status(
        self,
        *,
        workflow_id: str | None = None,
        project_dir: str | None = None,
        conversation_id: str | None = None,
        include_completed: bool = False,
        limit: int = 10,
    ) -> dict[str, Any]:
        conn = self._connect()
        try:
            if workflow_id:
                row = conn.execute("SELECT * FROM workflows WHERE workflow_id = ?", (workflow_id.strip(),)).fetchone()
                if row is None:
                    return {"ok": False, "error": f"Workflow not found: {workflow_id}"}
                return {"ok": True, "workflow": self._format_workflow(row)}

            clauses: list[str] = []
            params: list[Any] = []
            if project_dir:
                clauses.append("project_dir = ?")
                params.append(os.path.realpath(project_dir))
            if conversation_id:
                clauses.append("conversation_id = ?")
                params.append(conversation_id.strip())
            if not include_completed:
                clauses.append("status NOT IN ('completed', 'archived')")
            where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
            rows = conn.execute(
                f"SELECT * FROM workflows {where} ORDER BY updated_at DESC LIMIT ?",
                (*params, max(1, min(limit, 50))),
            ).fetchall()
        finally:
            conn.close()
        return {
            "ok": True,
            "count": len(rows),
            "workflows": [self._format_workflow(r) for r in rows],
        }

    def close_for_conversation(
        self,
        *,
        conversation_id: str,
        target_status: str = "completed",
        dry_run: bool = False,
    ) -> list[dict[str, Any]]:
        """Close any still-active/paused/blocked workflows linked to a conversation being closed."""
        cid = (conversation_id or "").strip()
        if not cid:
            return []
        clean_target = (target_status or "completed").strip().lower()
        if clean_target not in {"completed", "archived"}:
            raise ValueError("target_status must be 'completed' or 'archived'.")
        new_status = clean_target
        now = time.time()
        conn = self._connect()
        try:
            rows = conn.execute(
                """
                SELECT * FROM workflows
                WHERE conversation_id = ? AND status NOT IN ('completed', 'archived')
                ORDER BY updated_at DESC
                """,
                (cid,),
            ).fetchall()
            closed: list[dict[str, Any]] = []
            wf_ids: list[str] = []
            for r in rows:
                steps: list[dict[str, Any]] = json.loads(r["steps_json"])
                done_count = sum(1 for s in steps if s.get("status") in {"done", "skipped"})
                wf_ids.append(r["workflow_id"])
                closed.append(
                    {
                        "workflow_id": r["workflow_id"],
                        "goal": r["goal"],
                        "previous_status": r["status"],
                        "new_status": new_status,
                        "progress": f"{done_count}/{len(steps)}",
                    }
                )
            if not dry_run and wf_ids:
                placeholders = ",".join("?" for _ in wf_ids)
                conn.execute(
                    f"""
                    UPDATE workflows
                    SET status = ?, updated_at = ?
                    WHERE workflow_id IN ({placeholders})
                    """,
                    (new_status, now, *wf_ids),
                )
                conn.commit()
        finally:
            conn.close()
        return closed

    # --- Conversation & Task Tracking ---

    def _format_task(self, row: sqlite3.Row) -> dict[str, Any]:
        row_keys = set(row.keys())
        try:
            notes = json.loads(row["notes_json"])
            if not isinstance(notes, list):
                notes = []
        except (json.JSONDecodeError, TypeError, ValueError):
            notes = []
        lease_exp = row["lease_expires_at"] if "lease_expires_at" in row_keys else None
        claimed_by = str(row["claimed_by"]) if ("claimed_by" in row_keys and row["claimed_by"]) else ""
        lease_active = bool(claimed_by and lease_exp is not None and float(lease_exp) > time.time())
        return {
            "task_id": row["task_id"],
            "conversation_id": row["conversation_id"],
            "project_dir": row["project_dir"],
            "title": row["title"],
            "description": row["description"],
            "status": row["status"],
            "priority": row["priority"],
            "blocked_reason": row["blocked_reason"],
            "order_index": int(row["order_index"]),
            "depends_on": _parse_json_str_list(row["depends_on_json"]) if "depends_on_json" in row_keys else [],
            "gate_level": str(row["gate_level"]) if "gate_level" in row_keys and row["gate_level"] else "soft",
            "skip_reason": str(row["skip_reason"]) if "skip_reason" in row_keys and row["skip_reason"] else "",
            "done_when": _parse_json_str_list(row["done_when_json"]) if "done_when_json" in row_keys else [],
            "target_files": _parse_json_str_list(row["target_files_json"]) if "target_files_json" in row_keys else [],
            "assigned_to": str(row["assigned_to"]) if ("assigned_to" in row_keys and row["assigned_to"]) else "",
            "claimed_by": claimed_by,
            "lease_expires_at": float(lease_exp) if lease_exp is not None else None,
            "lease_active": lease_active,
            "handoff_notes": str(row["handoff_notes"]) if ("handoff_notes" in row_keys and row["handoff_notes"]) else "",
            "notes": notes,
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def _format_conversation(self, row: sqlite3.Row, task_statuses: list[str] | None = None) -> dict[str, Any]:
        try:
            metadata = json.loads(row["metadata_json"])
            if not isinstance(metadata, dict):
                metadata = {}
        except (json.JSONDecodeError, TypeError, ValueError):
            metadata = {}
        row_keys = set(row.keys())
        out: dict[str, Any] = {
            "conversation_id": row["conversation_id"],
            "project_dir": row["project_dir"],
            "git_branch": row["git_branch"] if "git_branch" in row_keys else "",
            "title": row["title"],
            "summary": row["summary"],
            "status": row["status"],
            "metadata": metadata,
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }
        if task_statuses is not None:
            out["task_summary"] = _summarize_task_counts(task_statuses)
        return out

    def find_reusable_conversation(
        self,
        *,
        project_dir: str,
        git_branch: str = "",
        client_name: str = "",
        mcp_pid: int | None = None,
        max_age_sec: float = 86400.0,
        allowed_roots: list[str] | None = None,
        cross_client: bool = False,
    ) -> str:
        """Find an existing active/paused conversation to reuse for the same host chat/branch.

        Prevents duplicate conversations when an MCP client (e.g. Gemini Desktop) omits
        _meta.conversationId across turns, worktree transitions, compactions, or hot-reloads,
        while never hijacking already-completed or archived conversations.
        """
        norm_dir = os.path.realpath(project_dir)
        target_canon = canonical_repo_dir(norm_dir, allowed_roots)
        clean_branch = (git_branch or "").strip()
        clean_client = (client_name or "").strip()
        now = time.time()

        conn = self._connect()
        try:
            rows = conn.execute(
                """
                SELECT conversation_id, project_dir, git_branch, status, metadata_json, updated_at
                FROM conversations
                WHERE status IN ('active', 'paused', 'completed')
                ORDER BY updated_at DESC
                LIMIT 50
                """
            ).fetchall()
        finally:
            conn.close()

        # Filter to same canonical repo (covers main repo <-> worktree transitions)
        active_rows = []
        completed_rows = []
        for row in rows:
            row_dir = os.path.realpath(str(row["project_dir"] or ""))
            if row_dir == norm_dir or canonical_repo_dir(row_dir, allowed_roots) == target_canon:
                if str(row["status"] or "") == "completed":
                    completed_rows.append((row, row_dir))
                else:
                    active_rows.append((row, row_dir))

        def _parse_meta(raw: Any) -> dict[str, Any]:
            try:
                parsed = json.loads(raw or "{}")
                return parsed if isinstance(parsed, dict) else {}
            except (json.JSONDecodeError, TypeError, ValueError):
                return {}

        # Priority 1: Same MCP stdio process on same canonical repo (survives worktree switch & reload)
        if mcp_pid is not None and mcp_pid > 0:
            for row, _ in active_rows:
                meta = _parse_meta(row["metadata_json"])
                if meta.get("mcp_pid") == mcp_pid:
                    return str(row["conversation_id"])

        # Priority 2: Active/paused conversation on the exact same feature branch in the same canonical repo
        if clean_branch and clean_branch not in {"main", "master"}:
            for row, _ in active_rows:
                row_branch = str(row["git_branch"] or "").strip()
                if row_branch == clean_branch:
                    return str(row["conversation_id"])

        # Priority 3: Exact project_dir + same client_name within max_age_sec (active/paused only)
        if clean_client:
            for row, row_dir in active_rows:
                if row_dir != norm_dir:
                    continue
                meta = _parse_meta(row["metadata_json"])
                if str(meta.get("client") or "").strip() != clean_client:
                    continue
                updated_at = float(row["updated_at"] or 0.0)
                if (now - updated_at) <= max_age_sec:
                    return str(row["conversation_id"])

        # Priority 4: Active/paused conversation on exact same (project_dir, git_branch)
        for row, row_dir in active_rows:
            if row_dir != norm_dir:
                continue
            row_branch = str(row["git_branch"] or "").strip()
            if clean_branch and row_branch == clean_branch:
                return str(row["conversation_id"])
            if not clean_branch and not row_branch:
                return str(row["conversation_id"])

        # Priority 4b (cross-client handoff): Active/paused conversation on same canonical repo & branch
        # (only fall back to unbranched plans when clean_branch is known, avoiding silent cross-branch attach)
        if cross_client and active_rows:
            for row, _ in active_rows:
                row_branch = str(row["git_branch"] or "").strip()
                if clean_branch and row_branch == clean_branch:
                    return str(row["conversation_id"])
            for row, _ in active_rows:
                row_branch = str(row["git_branch"] or "").strip()
                if not clean_branch or not row_branch:
                    return str(row["conversation_id"])

        # Priority 5: Same live MCP process continuing a recently completed conversation in the same chat/dir/branch
        if mcp_pid is not None and mcp_pid > 0:
            for row, row_dir in completed_rows:
                if row_dir != norm_dir:
                    continue
                meta = _parse_meta(row["metadata_json"])
                if meta.get("mcp_pid") != mcp_pid:
                    continue
                if clean_client and str(meta.get("client") or "").strip() != clean_client:
                    continue
                row_branch = str(row["git_branch"] or "").strip()
                if clean_branch and row_branch and row_branch != clean_branch:
                    continue
                updated_at = float(row["updated_at"] or 0.0)
                if (now - updated_at) <= max_age_sec:
                    return str(row["conversation_id"])

        return ""

    def upsert_conversation(
        self,
        *,
        project_dir: str,
        conversation_id: str | None = None,
        title: str | None = None,
        summary: str | None = None,
        status: str | None = None,
        git_branch: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        norm_dir = os.path.realpath(project_dir)
        now = time.time()
        clean_id = (conversation_id or "").strip()[:128] or f"conv_{int(now)}_{secrets.token_hex(4)}"
        clean_branch = redact_secrets((git_branch or "").strip())[:255] if git_branch is not None else None

        clean_status: str | None = None
        if status is not None and status.strip():
            clean_status = status.strip().lower()
            if clean_status not in CONVERSATION_STATUSES:
                raise ValueError(f"status must be one of: {', '.join(CONVERSATION_STATUSES)}.")

        conn = self._connect()
        try:
            existing = conn.execute(
                "SELECT * FROM conversations WHERE conversation_id = ?",
                (clean_id,),
            ).fetchone()
            if existing is None:
                clean_title = redact_secrets((title or "").strip())[:200]
                if not clean_title:
                    raise ValueError("Missing required parameter: title (for new conversation).")
                clean_summary = redact_secrets((summary or "").strip())[:2000]
                merged_meta = _sanitize_metadata(metadata)
                conn.execute(
                    """
                    INSERT INTO conversations (conversation_id, project_dir, git_branch, title, summary, status, metadata_json, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        clean_id,
                        norm_dir,
                        clean_branch or "",
                        clean_title,
                        clean_summary,
                        clean_status or "active",
                        json.dumps(merged_meta),
                        now,
                        now,
                    ),
                )
                created = True
            else:
                existing_dir = str(existing["project_dir"])
                if existing_dir != norm_dir:
                    if canonical_repo_dir(existing_dir) != canonical_repo_dir(norm_dir):
                        raise ValueError(
                            f"Conversation '{clean_id}' belongs to project '{existing_dir}', not '{norm_dir}'."
                        )
                new_title = redact_secrets(title.strip())[:200] if (title is not None and title.strip()) else existing["title"]
                new_summary = redact_secrets(summary.strip())[:2000] if summary is not None else existing["summary"]
                new_status = clean_status or existing["status"]
                new_branch = clean_branch if (clean_branch is not None and clean_branch) else existing["git_branch"]
                try:
                    existing_meta = json.loads(existing["metadata_json"])
                    if not isinstance(existing_meta, dict):
                        existing_meta = {}
                except (json.JSONDecodeError, TypeError, ValueError):
                    existing_meta = {}
                if metadata is not None:
                    existing_meta.update(_sanitize_metadata(metadata))
                conn.execute(
                    """
                    UPDATE conversations
                    SET project_dir = ?, git_branch = ?, title = ?, summary = ?, status = ?, metadata_json = ?, updated_at = ?
                    WHERE conversation_id = ?
                    """,
                    (norm_dir, new_branch, new_title, new_summary, new_status, json.dumps(existing_meta), now, clean_id),
                )
                created = False
            conn.commit()
            row = conn.execute("SELECT * FROM conversations WHERE conversation_id = ?", (clean_id,)).fetchone()
            st_rows = conn.execute(
                "SELECT status FROM conversation_tasks WHERE conversation_id = ?",
                (clean_id,),
            ).fetchall()
        finally:
            conn.close()
        return {
            "ok": True,
            "created": created,
            "conversation": self._format_conversation(row, [str(r["status"]) for r in st_rows]),
        }

    def list_conversations(
        self,
        *,
        project_dir: str | None = None,
        branch: str | None = None,
        status: str | None = None,
        query: str | None = None,
        limit: int = 20,
    ) -> dict[str, Any]:
        clauses: list[str] = []
        params: list[Any] = []
        if project_dir:
            clauses.append("project_dir = ?")
            params.append(os.path.realpath(project_dir))
        if branch and branch.strip():
            clauses.append("git_branch = ?")
            params.append(branch.strip())
        if status and status.strip().lower() != "all":
            clean_status = status.strip().lower()
            if clean_status not in CONVERSATION_STATUSES:
                raise ValueError(f"status must be one of: all, {', '.join(CONVERSATION_STATUSES)}.")
            clauses.append("status = ?")
            params.append(clean_status)
        if query and query.strip():
            like = f"%{query.strip()}%"
            clauses.append("(title LIKE ? OR summary LIKE ? OR conversation_id LIKE ?)")
            params.extend([like, like, like])
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        lim = max(1, min(int(limit), 50))

        conn = self._connect()
        try:
            rows = conn.execute(
                f"SELECT * FROM conversations {where} ORDER BY updated_at DESC LIMIT ?",
                (*params, lim),
            ).fetchall()
            conv_ids = [str(r["conversation_id"]) for r in rows]
            statuses_by_conv: dict[str, list[str]] = {cid: [] for cid in conv_ids}
            if conv_ids:
                placeholders = ",".join("?" for _ in conv_ids)
                t_rows = conn.execute(
                    f"SELECT conversation_id, status FROM conversation_tasks WHERE conversation_id IN ({placeholders})",
                    tuple(conv_ids),
                ).fetchall()
                for tr in t_rows:
                    statuses_by_conv.setdefault(str(tr["conversation_id"]), []).append(str(tr["status"]))
        finally:
            conn.close()
        return {
            "ok": True,
            "count": len(rows),
            "conversations": [
                self._format_conversation(r, statuses_by_conv.get(str(r["conversation_id"]), []))
                for r in rows
            ],
        }

    def get_conversation(self, *, conversation_id: str) -> dict[str, Any]:
        cid = conversation_id.strip()
        if not cid:
            raise ValueError("Missing required parameter: conversation_id.")
        conn = self._connect()
        try:
            row = conn.execute("SELECT * FROM conversations WHERE conversation_id = ?", (cid,)).fetchone()
            if row is None:
                return {"ok": False, "error": f"Conversation not found: {cid}"}
            task_rows = conn.execute(
                "SELECT * FROM conversation_tasks WHERE conversation_id = ? ORDER BY order_index ASC, created_at ASC",
                (cid,),
            ).fetchall()
            wf_rows = conn.execute(
                "SELECT * FROM workflows WHERE conversation_id = ? ORDER BY updated_at DESC LIMIT 20",
                (cid,),
            ).fetchall()
            lifecycle = self._lifecycle_summary_conn(conn, cid)
        finally:
            conn.close()
        tasks = [self._format_task(r) for r in task_rows]
        ready_task_ids = compute_ready_ids(tasks, id_key="task_id", runnable_statuses=("pending", "in_progress"))
        return {
            "ok": True,
            "conversation": self._format_conversation(row, [t["status"] for t in tasks]),
            "ready_task_ids": ready_task_ids,
            "tasks": tasks,
            "workflows": [self._format_workflow(w) for w in wf_rows],
            "lifecycle": lifecycle,
        }

    def upsert_task(
        self,
        *,
        project_dir: str,
        conversation_id: str,
        task_id: str | None = None,
        title: str | None = None,
        description: str | None = None,
        status: str | None = None,
        priority: str | None = None,
        note: str | None = None,
        blocked_reason: str | None = None,
        order_index: int | None = None,
        git_branch: str | None = None,
        client_name: str | None = None,
        depends_on: list[str] | None = None,
        gate_level: str | None = None,
        skip_reason: str | None = None,
        done_when: list[str] | None = None,
        target_files: list[str] | None = None,
        assigned_to: str | None = None,
        handoff_notes: str | None = None,
        user_override: bool = False,
        gate_status: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        norm_dir = os.path.realpath(project_dir)
        cid = conversation_id.strip()[:128]
        if not cid:
            raise ValueError("Missing required parameter: conversation_id.")
        clean_tid = (task_id or "").strip()[:128]
        now = time.time()

        clean_status: str | None = None
        if status is not None and status.strip():
            clean_status = status.strip().lower()
            if clean_status not in TASK_STATUSES:
                raise ValueError(f"status must be one of: {', '.join(TASK_STATUSES)}.")

        clean_priority: str | None = None
        if priority is not None and priority.strip():
            clean_priority = priority.strip().lower()
            if clean_priority not in TASK_PRIORITIES:
                raise ValueError(f"priority must be one of: {', '.join(TASK_PRIORITIES)}.")

        clean_gate = _normalize_gate_level(gate_level, default="") if gate_level is not None else None
        clean_done_when = _normalize_done_when(done_when) if done_when is not None else None
        clean_depends_on = _sanitize_str_list(depends_on) if depends_on is not None else None
        clean_target_files = _sanitize_str_list(target_files) if target_files is not None else None
        clean_skip_reason = redact_secrets((skip_reason or "").strip())[:300] if skip_reason is not None else None
        clean_assigned_to = redact_secrets((assigned_to or "").strip())[:120] if assigned_to is not None else None
        clean_handoff_notes = redact_secrets((handoff_notes or "").strip())[:2000] if handoff_notes is not None else None
        clean_note = redact_secrets((note or "").strip())[:500] if note else ""

        conn = self._connect()
        try:
            # Validate existing task BEFORE auto-creating any parent conversation (prevents cross-conv/project hijacking)
            existing = None
            if clean_tid:
                existing = conn.execute(
                    "SELECT * FROM conversation_tasks WHERE task_id = ?",
                    (clean_tid,),
                ).fetchone()
                if existing is not None:
                    if str(existing["conversation_id"]) != cid:
                        raise ValueError(
                            f"Task '{clean_tid}' belongs to conversation '{existing['conversation_id']}', not '{cid}'."
                        )
                    if str(existing["project_dir"]) != norm_dir:
                        raise ValueError(
                            f"Task '{clean_tid}' belongs to project '{existing['project_dir']}', not '{norm_dir}'."
                        )

            # Validate new task title early before any guards or auto-conversation insert
            if existing is None:
                clean_title = redact_secrets((title or "").strip())[:200]
                if not clean_title:
                    raise ValueError("Missing required parameter: title (for new task).")

            # Resolve effective DAG & Gate attributes
            existing_keys = set(existing.keys()) if existing is not None else set()
            existing_deps = _parse_json_str_list(existing["depends_on_json"]) if ("depends_on_json" in existing_keys) else []
            existing_gate = str(existing["gate_level"]) if ("gate_level" in existing_keys and existing["gate_level"]) else "soft"
            existing_skip = str(existing["skip_reason"]) if ("skip_reason" in existing_keys and existing["skip_reason"]) else ""
            existing_done_when = _parse_json_str_list(existing["done_when_json"]) if ("done_when_json" in existing_keys) else []
            existing_targets = _parse_json_str_list(existing["target_files_json"]) if ("target_files_json" in existing_keys) else []

            # Guard 0: Prevent silent downgrade of existing hard_gate or removal of done_when Stop-Gate predicates
            if existing is not None and not user_override:
                if existing_gate == "hard_gate" and clean_gate == "soft":
                    return {
                        "ok": False,
                        "gate_blocked": True,
                        "error": (
                            f"Cannot downgrade hard_gate task '{existing['task_id']}' to 'soft' without user_override=true."
                        ),
                        "next_action": build_next_action(
                            action="execute_step",
                            ask_user=False,
                            step_id=str(existing["task_id"]),
                            reason=f"Keep hard_gate intact on task '{existing['task_id']}' or obtain explicit user_override=true.",
                        ),
                    }
                if clean_done_when is not None and existing_done_when:
                    removed_checks = [c for c in existing_done_when if c not in clean_done_when]
                    if removed_checks:
                        return {
                            "ok": False,
                            "stop_gate_blocked": True,
                            "error": (
                                f"Cannot remove done_when Stop-Gate check(s) {removed_checks} from task "
                                f"'{existing['task_id']}' without user_override=true."
                            ),
                            "next_action": build_next_action(
                                action="verify_changes",
                                ask_user=False,
                                step_id=str(existing["task_id"]),
                                reason=f"Satisfy done_when check(s) {removed_checks} instead of removing them.",
                            ),
                        }

            eff_deps = clean_depends_on if clean_depends_on is not None else existing_deps
            eff_gate = (clean_gate or existing_gate) if existing is not None else (clean_gate or "soft")
            eff_done_when = clean_done_when if clean_done_when is not None else existing_done_when
            eff_targets = clean_target_files if clean_target_files is not None else existing_targets
            eff_status = clean_status or (str(existing["status"]) if existing is not None else "pending")
            eff_skip = clean_skip_reason if clean_skip_reason is not None else existing_skip
            if eff_status == "skipped" and not eff_skip and clean_note:
                eff_skip = clean_note[:300]

            tid = str(existing["task_id"]) if existing is not None else (clean_tid or f"task_{int(now)}_{secrets.token_hex(4)}")

            # Load sibling tasks for DAG cycle & dependency validation
            sibling_rows = conn.execute(
                "SELECT task_id, status, depends_on_json FROM conversation_tasks WHERE conversation_id = ?",
                (cid,),
            ).fetchall()
            if clean_depends_on is not None:
                dag_items = [
                    {
                        "task_id": str(r["task_id"]),
                        "depends_on": _parse_json_str_list(r["depends_on_json"]),
                    }
                    for r in sibling_rows
                    if str(r["task_id"]) != tid
                ]
                dag_items.append({"task_id": tid, "depends_on": eff_deps})
                dag_check = validate_dag_dependencies(dag_items, id_key="task_id")
                if dag_check["cycles"]:
                    raise ValueError(f"Invalid task dependency cycle detected: {dag_check['cycles'][0]}")
                for unk in dag_check["unknown_deps"]:
                    if unk.get("reason") == "self_dependency":
                        raise ValueError(f"Task '{tid}' cannot depend on itself.")

            # Guard 1: Hard-gate skip/cancel protection
            if eff_status in {"skipped", "cancelled"} and eff_gate == "hard_gate" and not user_override:
                return {
                    "ok": False,
                    "gate_blocked": True,
                    "error": (
                        f"Task '{tid}' is a hard_gate and cannot be {eff_status} autonomously. "
                        f"Complete it or pass user_override=true."
                    ),
                    "next_action": build_next_action(
                        action="execute_step",
                        ask_user=False,
                        step_id=tid,
                        reason=f"Complete mandatory hard_gate task '{tid}' instead of marking it {eff_status}.",
                    ),
                }

            # Guard 2: Dependency completion guard before marking done
            if eff_status == "done" and eff_deps and not user_override:
                status_by_id = {str(r["task_id"]): str(r["status"]) for r in sibling_rows}
                unsatisfied = [d for d in eff_deps if status_by_id.get(d) not in {"done", "skipped"}]
                if unsatisfied:
                    return {
                        "ok": False,
                        "unsatisfied_dependencies": unsatisfied,
                        "error": f"Cannot mark task '{tid}' done while prerequisite task(s) {unsatisfied} are incomplete.",
                        "next_action": build_next_action(
                            action="execute_step",
                            ask_user=False,
                            step_id=unsatisfied[0],
                            reason=f"Complete prerequisite task(s) {unsatisfied} before closing '{tid}'.",
                        ),
                    }

            # Guard 3: Deterministic Stop-Gate (done_when) before marking done
            if eff_status == "done" and eff_done_when and not user_override:
                lc_status = self._lifecycle_summary_conn(conn, cid)
                gate_eval = evaluate_done_when(eff_done_when, gate_status, lifecycle_status=lc_status)
                if not gate_eval["passed"]:
                    return {
                        "ok": False,
                        "stop_gate_blocked": True,
                        "missing_checks": gate_eval["missing"],
                        "error": gate_eval["reason"],
                        "next_action": build_next_action(
                            action="verify_changes",
                            ask_user=False,
                            step_id=tid,
                            recommended_tools=gate_eval["recommended_tools"],
                            reason=gate_eval["reason"],
                        ),
                    }

            # Ensure parent conversation exists and matches project_dir (only after all guards pass)
            conv_row = conn.execute(
                "SELECT conversation_id, project_dir FROM conversations WHERE conversation_id = ?",
                (cid,),
            ).fetchone()
            if conv_row is None:
                auto_title = redact_secrets((title or "").strip())[:120] or cid
                auto_branch = redact_secrets((git_branch or "").strip())[:255]
                auto_meta = _sanitize_metadata({"client": client_name}) if client_name else {}
                conn.execute(
                    """
                    INSERT INTO conversations (conversation_id, project_dir, git_branch, title, summary, status, metadata_json, created_at, updated_at)
                    VALUES (?, ?, ?, ?, '', 'active', ?, ?, ?)
                    """,
                    (cid, norm_dir, auto_branch, auto_title, json.dumps(auto_meta), now, now),
                )
            elif str(conv_row["project_dir"]) != norm_dir:
                raise ValueError(
                    f"Conversation '{cid}' belongs to project '{conv_row['project_dir']}', not '{norm_dir}'."
                )

            if existing is None:
                clean_desc = redact_secrets((description or "").strip())[:1500]
                clean_blocked = redact_secrets((blocked_reason or "").strip())[:500]
                if order_index is None:
                    max_row = conn.execute(
                        "SELECT COALESCE(MAX(order_index), -1) FROM conversation_tasks WHERE conversation_id = ?",
                        (cid,),
                    ).fetchone()
                    idx_val = int(max_row[0]) + 1 if max_row else 0
                else:
                    idx_val = int(order_index)
                notes = [{"at": now, "status": eff_status, "text": clean_note}] if clean_note else []
                conn.execute(
                    """
                    INSERT INTO conversation_tasks (
                        task_id, conversation_id, project_dir, title, description, status, priority,
                        notes_json, blocked_reason, order_index, depends_on_json, gate_level,
                        skip_reason, done_when_json, target_files_json, assigned_to, claimed_by,
                        lease_expires_at, handoff_notes, created_at, updated_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', NULL, ?, ?, ?)
                    """,
                    (
                        tid,
                        cid,
                        norm_dir,
                        clean_title,
                        clean_desc,
                        eff_status,
                        clean_priority or "normal",
                        json.dumps(notes),
                        clean_blocked,
                        idx_val,
                        json.dumps(eff_deps),
                        eff_gate,
                        eff_skip,
                        json.dumps(eff_done_when),
                        json.dumps(eff_targets),
                        clean_assigned_to or "",
                        clean_handoff_notes or "",
                        now,
                        now,
                    ),
                )
                created = True
            else:
                new_status = eff_status
                new_priority = clean_priority or str(existing["priority"])
                new_title = redact_secrets(title.strip())[:200] if (title is not None and title.strip()) else existing["title"]
                new_desc = redact_secrets(description.strip())[:1500] if description is not None else existing["description"]
                new_order = int(order_index) if order_index is not None else int(existing["order_index"])
                new_assigned = clean_assigned_to if clean_assigned_to is not None else (
                    str(existing["assigned_to"]) if "assigned_to" in existing_keys and existing["assigned_to"] else ""
                )
                new_handoff = clean_handoff_notes if clean_handoff_notes is not None else (
                    str(existing["handoff_notes"]) if "handoff_notes" in existing_keys and existing["handoff_notes"] else ""
                )
                new_claimed = str(existing["claimed_by"]) if ("claimed_by" in existing_keys and existing["claimed_by"]) else ""
                new_lease_exp = existing["lease_expires_at"] if "lease_expires_at" in existing_keys else None
                if new_status in {"done", "skipped", "cancelled", "in_review"}:
                    new_claimed = ""
                    new_lease_exp = None
                if blocked_reason is not None:
                    new_blocked = redact_secrets(blocked_reason.strip())[:500]
                elif new_status in {"done", "skipped", "in_progress", "in_review", "cancelled"}:
                    new_blocked = ""
                else:
                    new_blocked = existing["blocked_reason"]
                try:
                    notes = json.loads(existing["notes_json"])
                    if not isinstance(notes, list):
                        notes = []
                except (json.JSONDecodeError, TypeError, ValueError):
                    notes = []
                if clean_note:
                    notes.append({"at": now, "status": new_status, "text": clean_note})
                    notes = notes[-_MAX_TASK_NOTES:]
                conn.execute(
                    """
                    UPDATE conversation_tasks
                    SET title = ?, description = ?, status = ?, priority = ?, notes_json = ?,
                        blocked_reason = ?, order_index = ?, depends_on_json = ?, gate_level = ?,
                        skip_reason = ?, done_when_json = ?, target_files_json = ?,
                        assigned_to = ?, claimed_by = ?, lease_expires_at = ?, handoff_notes = ?,
                        updated_at = ?
                    WHERE task_id = ?
                    """,
                    (
                        new_title,
                        new_desc,
                        new_status,
                        new_priority,
                        json.dumps(notes),
                        new_blocked,
                        new_order,
                        json.dumps(eff_deps),
                        eff_gate,
                        eff_skip,
                        json.dumps(eff_done_when),
                        json.dumps(eff_targets),
                        new_assigned,
                        new_claimed,
                        new_lease_exp,
                        new_handoff,
                        now,
                        tid,
                    ),
                )
                created = False

            conn.execute("UPDATE conversations SET updated_at = ? WHERE conversation_id = ?", (now, cid))
            conn.commit()
            t_row = conn.execute("SELECT * FROM conversation_tasks WHERE task_id = ?", (tid,)).fetchone()
            all_rows = conn.execute(
                "SELECT * FROM conversation_tasks WHERE conversation_id = ? ORDER BY order_index ASC, created_at ASC",
                (cid,),
            ).fetchall()
        finally:
            conn.close()
        all_tasks = [self._format_task(r) for r in all_rows]
        return {
            "ok": True,
            "created": created,
            "task": self._format_task(t_row),
            "ready_task_ids": compute_ready_ids(all_tasks, id_key="task_id", runnable_statuses=("pending", "in_progress")),
            "conversation_task_summary": _summarize_task_counts([t["status"] for t in all_tasks]),
        }

    def claim_task(
        self,
        *,
        project_dir: str,
        conversation_id: str,
        task_id: str,
        executor: str,
        lease_sec: int = 1800,
        force: bool = False,
    ) -> dict[str, Any]:
        """Atomically claim a ready task for an executor with lease and target_files overlap protection."""
        norm_dir = os.path.realpath(project_dir)
        cid = conversation_id.strip()[:128]
        tid = task_id.strip()[:128]
        clean_exec = redact_secrets(executor.strip())[:120]
        if not cid or not tid or not clean_exec:
            raise ValueError("conversation_id, task_id, and executor are required.")
        ttl = max(60, min(int(lease_sec), 14400))
        now = time.time()
        lease_exp = now + ttl

        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT * FROM conversation_tasks WHERE task_id = ?", (tid,)).fetchone()
            if row is None:
                conn.rollback()
                return {"ok": False, "error": f"Task not found: {tid}"}
            if str(row["conversation_id"]) != cid or str(row["project_dir"]) != norm_dir:
                conn.rollback()
                raise ValueError(f"Task '{tid}' does not belong to conversation '{cid}' in '{norm_dir}'.")

            cur_status = str(row["status"] or "pending")
            if cur_status in {"done", "skipped", "cancelled", "in_review"} and not force:
                conn.rollback()
                return {"ok": False, "error": f"Task '{tid}' is currently '{cur_status}' and cannot be claimed without force=true."}

            all_rows = conn.execute(
                "SELECT * FROM conversation_tasks WHERE conversation_id = ?",
                (cid,),
            ).fetchall()
            deps = _parse_json_str_list(row["depends_on_json"])
            if deps and not force:
                status_by_id = {str(r["task_id"]): str(r["status"]) for r in all_rows}
                unsatisfied = [d for d in deps if status_by_id.get(d) not in {"done", "skipped"}]
                if unsatisfied:
                    conn.rollback()
                    return {
                        "ok": False,
                        "unsatisfied_dependencies": unsatisfied,
                        "error": f"Cannot claim task '{tid}' while prerequisite task(s) {unsatisfied} are incomplete.",
                    }

            cur_claimer = str(row["claimed_by"] or "")
            cur_exp = float(row["lease_expires_at"]) if row["lease_expires_at"] is not None else 0.0
            if cur_claimer and cur_claimer != clean_exec and cur_exp > now and not force:
                conn.rollback()
                return {
                    "ok": False,
                    "claim_conflict": True,
                    "claimed_by": cur_claimer,
                    "lease_expires_at": cur_exp,
                    "error": f"Task '{tid}' is currently claimed by '{cur_claimer}' until {int(cur_exp)}.",
                }

            def _norm_target(raw_path: str) -> str:
                cleaned = raw_path.strip().replace("\\", "/")
                if not cleaned:
                    return ""
                norm = posixpath.normpath(cleaned).lstrip("/")
                return "" if norm in {"", "."} else norm

            def _find_overlaps(a_set: set[str], b_set: set[str]) -> list[str]:
                hits: set[str] = set()
                for a in a_set:
                    for b in b_set:
                        if a == b or a.startswith(b + "/") or b.startswith(a + "/"):
                            hits.add(a if len(a) >= len(b) else b)
                return sorted(hits)

            my_targets = {p for p in (_norm_target(f) for f in _parse_json_str_list(row["target_files_json"])) if p}
            if my_targets and not force:
                conflicts: list[dict[str, Any]] = []
                for other in all_rows:
                    otid = str(other["task_id"])
                    if otid == tid or str(other["status"]) != "in_progress":
                        continue
                    o_claimer = str(other["claimed_by"] or "")
                    o_exp = float(other["lease_expires_at"]) if other["lease_expires_at"] is not None else 0.0
                    if not o_claimer or o_claimer == clean_exec or o_exp <= now:
                        continue
                    o_targets = {p for p in (_norm_target(f) for f in _parse_json_str_list(other["target_files_json"])) if p}
                    overlap = _find_overlaps(my_targets, o_targets)
                    if overlap:
                        conflicts.append({"task_id": otid, "claimed_by": o_claimer, "overlapping_files": overlap})
                if conflicts:
                    conn.rollback()
                    return {
                        "ok": False,
                        "file_conflicts": conflicts,
                        "error": f"Task '{tid}' target_files overlap with active task(s) claimed by another executor.",
                    }

            try:
                notes = json.loads(row["notes_json"])
                if not isinstance(notes, list):
                    notes = []
            except (json.JSONDecodeError, TypeError, ValueError):
                notes = []
            notes.append({"at": now, "status": "in_progress", "text": f"Claimed by {clean_exec} (lease {ttl}s)"})
            notes = notes[-_MAX_TASK_NOTES:]
            new_assigned = clean_exec if (force or not str(row["assigned_to"] or "")) else str(row["assigned_to"])
            conn.execute(
                """
                UPDATE conversation_tasks
                SET status = 'in_progress', assigned_to = ?, claimed_by = ?, lease_expires_at = ?,
                    blocked_reason = '', notes_json = ?, updated_at = ?
                WHERE task_id = ?
                """,
                (new_assigned, clean_exec, lease_exp, json.dumps(notes), now, tid),
            )
            conn.execute("UPDATE conversations SET updated_at = ? WHERE conversation_id = ?", (now, cid))
            conn.commit()
            updated = conn.execute("SELECT * FROM conversation_tasks WHERE task_id = ?", (tid,)).fetchone()
        finally:
            conn.close()
        return {
            "ok": True,
            "task": self._format_task(updated),
            "lease_expires_at": lease_exp,
        }

    def release_task(
        self,
        *,
        project_dir: str,
        conversation_id: str,
        task_id: str,
        executor: str = "",
        next_status: str = "in_review",
        note: str = "",
        handoff_notes: str | None = None,
        force: bool = False,
    ) -> dict[str, Any]:
        """Release an active task lease and hand the task back (in_review, pending, or blocked)."""
        norm_dir = os.path.realpath(project_dir)
        cid = conversation_id.strip()[:128]
        tid = task_id.strip()[:128]
        clean_next = next_status.strip().lower()
        if clean_next not in {"in_review", "pending", "blocked"}:
            raise ValueError("next_status must be one of: in_review, pending, blocked.")
        clean_exec = redact_secrets(executor.strip())[:120]
        clean_note = redact_secrets(note.strip())[:500]
        clean_handoff = redact_secrets(handoff_notes.strip())[:2000] if handoff_notes is not None else None
        now = time.time()

        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT * FROM conversation_tasks WHERE task_id = ?", (tid,)).fetchone()
            if row is None:
                conn.rollback()
                return {"ok": False, "error": f"Task not found: {tid}"}
            if str(row["conversation_id"]) != cid or str(row["project_dir"]) != norm_dir:
                conn.rollback()
                raise ValueError(f"Task '{tid}' does not belong to conversation '{cid}' in '{norm_dir}'.")

            cur_claimer = str(row["claimed_by"] or "")
            cur_exp = float(row["lease_expires_at"]) if row["lease_expires_at"] is not None else 0.0
            if cur_claimer and cur_claimer != clean_exec and cur_exp > now and not force:
                conn.rollback()
                return {
                    "ok": False,
                    "claim_conflict": True,
                    "claimed_by": cur_claimer,
                    "error": f"Task '{tid}' is currently leased by '{cur_claimer}'; pass force=true to override.",
                }

            try:
                notes = json.loads(row["notes_json"])
                if not isinstance(notes, list):
                    notes = []
            except (json.JSONDecodeError, TypeError, ValueError):
                notes = []
            entry_text = clean_note or (f"Handed off to {clean_next} by {clean_exec}" if clean_exec else f"Moved to {clean_next}")
            notes.append({"at": now, "status": clean_next, "text": entry_text})
            notes = notes[-_MAX_TASK_NOTES:]
            new_handoff = clean_handoff if clean_handoff is not None else str(row["handoff_notes"] or "")
            new_blocked = clean_note if clean_next == "blocked" else ""
            conn.execute(
                """
                UPDATE conversation_tasks
                SET status = ?, claimed_by = '', lease_expires_at = NULL,
                    handoff_notes = ?, blocked_reason = ?, notes_json = ?, updated_at = ?
                WHERE task_id = ?
                """,
                (clean_next, new_handoff, new_blocked, json.dumps(notes), now, tid),
            )
            conn.execute("UPDATE conversations SET updated_at = ? WHERE conversation_id = ?", (now, cid))
            conn.commit()
            updated = conn.execute("SELECT * FROM conversation_tasks WHERE task_id = ?", (tid,)).fetchone()
        finally:
            conn.close()
        return {
            "ok": True,
            "task": self._format_task(updated),
        }

    def list_tasks(
        self,
        *,
        conversation_id: str | None = None,
        project_dir: str | None = None,
        status: str | None = None,
        priority: str | None = None,
        query: str | None = None,
        limit: int = 50,
    ) -> dict[str, Any]:
        clauses: list[str] = []
        params: list[Any] = []
        if conversation_id and conversation_id.strip():
            clauses.append("conversation_id = ?")
            params.append(conversation_id.strip())
        if project_dir:
            clauses.append("project_dir = ?")
            params.append(os.path.realpath(project_dir))
        if status and status.strip().lower() != "all":
            clean_status = status.strip().lower()
            if clean_status not in TASK_STATUSES:
                raise ValueError(f"status must be one of: all, {', '.join(TASK_STATUSES)}.")
            clauses.append("status = ?")
            params.append(clean_status)
        if priority and priority.strip().lower() != "all":
            clean_priority = priority.strip().lower()
            if clean_priority not in TASK_PRIORITIES:
                raise ValueError(f"priority must be one of: all, {', '.join(TASK_PRIORITIES)}.")
            clauses.append("priority = ?")
            params.append(clean_priority)
        if query and query.strip():
            like = f"%{query.strip()}%"
            clauses.append("(title LIKE ? OR description LIKE ? OR notes_json LIKE ?)")
            params.extend([like, like, like])
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        lim = max(1, min(int(limit), 100))

        conn = self._connect()
        try:
            rows = conn.execute(
                f"SELECT * FROM conversation_tasks {where} ORDER BY order_index ASC, updated_at DESC LIMIT ?",
                (*params, lim),
            ).fetchall()
        finally:
            conn.close()
        tasks = [self._format_task(r) for r in rows]
        return {
            "ok": True,
            "count": len(tasks),
            "task_summary": _summarize_task_counts([t["status"] for t in tasks]),
            "tasks": tasks,
            **(
                {"ready_task_ids": compute_ready_ids(tasks, id_key="task_id", runnable_statuses=("pending", "in_progress"))}
                if conversation_id and conversation_id.strip()
                else {}
            ),
        }

    def _ensure_conversation_row(self, conn: sqlite3.Connection, *, cid: str, norm_dir: str, title: str, now: float) -> None:
        existing = conn.execute("SELECT 1 FROM conversations WHERE conversation_id = ?", (cid,)).fetchone()
        if existing is None:
            conn.execute(
                """
                INSERT INTO conversations
                (conversation_id, project_dir, git_branch, title, summary, status, metadata_json, created_at, updated_at)
                VALUES (?, ?, '', ?, '', 'active', '{}', ?, ?)
                """,
                (cid, norm_dir, redact_secrets(title)[:200], now, now),
            )

    def _format_spec(self, row: sqlite3.Row | None) -> dict[str, Any] | None:
        if row is None:
            return None
        keys = set(row.keys())
        try:
            criteria = json.loads(row["acceptance_criteria_json"] or "[]")
        except (TypeError, ValueError):
            criteria = []
        return {
            "conversation_id": row["conversation_id"],
            "project_dir": row["project_dir"],
            "problem_statement": row["problem_statement"],
            "customer_value": row["customer_value"] if "customer_value" in keys else "",
            "owner_outcome": row["owner_outcome"] if "owner_outcome" in keys else "",
            "goals": _parse_json_str_list(row["goals_json"]),
            "non_goals": _parse_json_str_list(row["non_goals_json"]),
            "constraints": _parse_json_str_list(row["constraints_json"]),
            "unhappy_paths": _parse_json_str_list(row["unhappy_paths_json"]) if "unhappy_paths_json" in keys else [],
            "ops_constraints": (
                _parse_json_str_list(row["ops_constraints_json"]) if "ops_constraints_json" in keys else []
            ),
            "acceptance_criteria": criteria if isinstance(criteria, list) else [],
            "status": row["status"],
            "approved_by": row["approved_by"],
            "approved_at": row["approved_at"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def _format_critique(self, row: sqlite3.Row | None) -> dict[str, Any] | None:
        if row is None:
            return None
        keys = set(row.keys())
        try:
            findings = json.loads(row["findings_json"] or "[]")
        except (TypeError, ValueError):
            findings = []
        findings_list = findings if isinstance(findings, list) else []
        open_blockers = sum(
            1
            for f in findings_list
            if isinstance(f, dict) and f.get("severity") == "blocker" and f.get("status", "open") == "open"
        )
        product_notes = row["product_alignment_notes"] if "product_alignment_notes" in keys else ""
        ops_notes = row["ops_readiness_notes"] if "ops_readiness_notes" in keys else ""
        simpler_alt = row["simpler_alternative_considered"] if "simpler_alternative_considered" in keys else ""
        pre_mortem = _parse_json_str_list(row["pre_mortem_json"]) if "pre_mortem_json" in keys else []
        ux_edges = _parse_json_str_list(row["ux_edge_cases_json"]) if "ux_edge_cases_json" in keys else []
        completeness = {
            "product_alignment": bool((product_notes or "").strip()),
            "pre_mortem": bool(pre_mortem),
            "ux_edge_cases": bool(ux_edges),
            "ops_readiness": bool((ops_notes or "").strip()),
            "simpler_alternative": bool((simpler_alt or "").strip()),
        }
        return {
            "conversation_id": row["conversation_id"],
            "project_dir": row["project_dir"],
            "summary": row["summary"],
            "architecture_notes": row["architecture_notes"],
            "product_alignment_notes": product_notes,
            "ops_readiness_notes": ops_notes,
            "simpler_alternative_considered": simpler_alt,
            "alternatives": _parse_json_str_list(row["alternatives_json"]),
            "pre_mortem": pre_mortem,
            "ux_edge_cases": ux_edges,
            "product_ops_completeness": completeness,
            "findings": findings_list,
            "open_blockers": open_blockers,
            "decision": row["decision"],
            "critique_passed": row["decision"] == "approved" and open_blockers == 0,
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def _format_acceptance(self, row: sqlite3.Row | None) -> dict[str, Any] | None:
        if row is None:
            return None
        try:
            results = json.loads(row["criteria_results_json"] or "[]")
        except (TypeError, ValueError):
            results = []
        try:
            qg = json.loads(row["quality_gate_snapshot_json"] or "{}")
        except (TypeError, ValueError):
            qg = {}
        return {
            "conversation_id": row["conversation_id"],
            "project_dir": row["project_dir"],
            "status": row["status"],
            "summary": row["summary"],
            "criteria_results": results if isinstance(results, list) else [],
            "quality_gate_snapshot": qg if isinstance(qg, dict) else {},
            "signed_off_by": row["signed_off_by"],
            "signed_off_at": row["signed_off_at"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def _lifecycle_summary_conn(self, conn: sqlite3.Connection, conversation_id: str) -> dict[str, Any]:
        cid = (conversation_id or "").strip()
        if not cid:
            return {
                "phase": "requirements",
                "spec_approved": False,
                "critique_passed": False,
                "acceptance_passed": False,
                "open_blockers": 0,
                "ac_verified": 0,
                "ac_total": 0,
                "spec": None,
                "critique": None,
                "acceptance": None,
            }
        spec_row = conn.execute("SELECT * FROM lifecycle_specs WHERE conversation_id = ?", (cid,)).fetchone()
        crit_row = conn.execute("SELECT * FROM lifecycle_critiques WHERE conversation_id = ?", (cid,)).fetchone()
        acc_row = conn.execute("SELECT * FROM lifecycle_acceptances WHERE conversation_id = ?", (cid,)).fetchone()

        spec = self._format_spec(spec_row)
        crit = self._format_critique(crit_row)
        acc = self._format_acceptance(acc_row)

        spec_approved = bool(spec and spec["status"] == "approved")
        critique_passed = bool(crit and crit["critique_passed"])
        acceptance_passed = bool(acc and acc["status"] == "passed")
        open_blockers = int(crit["open_blockers"]) if crit else 0
        ac_list = spec["acceptance_criteria"] if spec else []
        ac_total = len(ac_list)
        ac_verified = sum(1 for c in ac_list if isinstance(c, dict) and c.get("status") in {"verified", "waived"})

        # Observe actual workflow DAG, telemetry metrics & conversation close status so Mission Control never stays frozen on 'Pending'
        conv_row = conn.execute(
            "SELECT status, metadata_json FROM conversations WHERE conversation_id = ?", (cid,)
        ).fetchone()
        conv_status = str(conv_row["status"] or "") if conv_row else ""
        conv_closed = conv_status in {"completed", "archived"}

        metrics_patches = 0
        metrics_passed_tests = 0
        metrics_commits = False
        try:
            mrow = conn.execute(
                "SELECT total_patches, passed_test_runs, commits_json FROM conversation_metrics WHERE conversation_id = ?",
                (cid,),
            ).fetchone()
            if mrow:
                metrics_patches = int(mrow["total_patches"] or 0)
                metrics_passed_tests = int(mrow["passed_test_runs"] or 0)
                raw_commits = json.loads(mrow["commits_json"] or "[]")
                metrics_commits = isinstance(raw_commits, list) and len(raw_commits) > 0
        except Exception:
            pass

        wf_rows = conn.execute(
            "SELECT status, steps_json FROM workflows WHERE conversation_id = ? ORDER BY updated_at DESC",
            (cid,),
        ).fetchall()
        has_workflow = bool(wf_rows)
        done_step_ids: set[str] = set()
        any_wf_completed = False
        for wr in wf_rows:
            if wr["status"] == "completed":
                any_wf_completed = True
            try:
                for st in json.loads(wr["steps_json"] or "[]"):
                    if isinstance(st, dict) and st.get("status") == "done":
                        done_step_ids.add(str(st.get("id") or ""))
            except Exception:
                pass

        subagent_review_passed = "subagent_review" in done_step_ids
        code_started = bool(
            (done_step_ids & {"implement_patch", "patch", "localize", "reproduce", "discover"})
            or metrics_patches > 0
            or metrics_commits
            or conv_closed
        )
        code_verify_passed = bool(
            acceptance_passed
            or any_wf_completed
            or ({"verify", "compliance_audit"} <= done_step_ids)
            or ("verify_fix" in done_step_ids)
            or metrics_passed_tests > 0
            or (conv_closed and open_blockers == 0)
        )
        requirements_ok = bool(spec_approved or has_workflow or code_started or conv_closed)
        critique_or_review_ok = bool(
            critique_passed
            or subagent_review_passed
            or (conv_closed and open_blockers == 0)
        )
        acceptance_or_done_ok = bool(
            acceptance_passed
            or (conv_closed and open_blockers == 0)
        )

        if acceptance_or_done_ok:
            phase = "accepted"
        elif code_verify_passed or code_started:
            phase = "delivery"
        elif critique_or_review_ok:
            phase = "delivery"
        elif requirements_ok:
            phase = "critique"
        else:
            phase = "requirements"

        return {
            "phase": phase,
            "spec_approved": spec_approved,
            "critique_passed": critique_passed,
            "acceptance_passed": acceptance_passed,
            "requirements_ok": requirements_ok,
            "critique_or_review_ok": critique_or_review_ok,
            "code_verify_passed": code_verify_passed,
            "subagent_review_passed": subagent_review_passed,
            "acceptance_or_done_ok": acceptance_or_done_ok,
            "open_blockers": open_blockers,
            "ac_verified": ac_verified,
            "ac_total": ac_total,
            "spec": spec,
            "critique": crit,
            "acceptance": acc,
        }

    def auto_progress_for_tool(
        self,
        *,
        project_dir: str,
        tool_name: str,
        ok: bool,
        conversation_id: str = "",
        result: dict[str, Any] | None = None,
    ) -> dict[str, Any] | None:
        """Automatically advance active workflow DAG steps based on real tool execution so nodes never stay stuck on 'pending'."""
        tool_to_steps: dict[str, tuple[str, ...]] = {
            "detect_project": ("discover",),
            "list_policies": ("discover",),
            "project_overview": ("discover",),
            "repo_context_get": ("discover",),
            "find_reusable": ("reuse_check",),
            "read_file": ("localize",),
            "get_file_outline": ("localize",),
            "grep_code": ("localize",),
            "find_files": ("localize",),
            "apply_patch": ("implement_patch", "patch"),
            "apply_batch_patch": ("implement_patch", "patch"),
            "run_verify": ("verify", "verify_fix", "reproduce"),
            "node_test": ("verify", "verify_fix", "reproduce"),
            "xcode_test": ("verify", "verify_fix", "reproduce"),
            "swift_test": ("verify", "verify_fix", "reproduce"),
            "verify_pipeline": ("verify", "verify_fix"),
            "job_status": ("verify", "verify_fix"),
            "check_compliance": ("compliance_audit", "verify_fix"),
            "subagent_review_record": ("subagent_review",),
            "git_inspect": ("inspect_diff",),
            "git_commit": ("final_review",),
            "git_push": ("final_review",),
            "github_pr_create": ("final_review",),
        }
        candidate_step_ids = tool_to_steps.get(tool_name)
        if not candidate_step_ids:
            return None

        res = result or {}
        if tool_name == "job_status":
            if res.get("status") != "done" or res.get("exit_code") != 0:
                return None
        if tool_name == "check_compliance" and int(res.get("error_count", 0) or 0) > 0:
            return None
        if tool_name == "subagent_review_record":
            if not res.get("review_passed"):
                return None

        norm_dir = os.path.realpath(project_dir)
        cid = (conversation_id or "").strip()
        conn = self._connect()
        try:
            row = None
            if cid:
                row = conn.execute(
                    "SELECT * FROM workflows WHERE conversation_id = ? AND status = 'active' ORDER BY updated_at DESC LIMIT 1",
                    (cid,),
                ).fetchone()
            if row is None:
                row = conn.execute(
                    "SELECT * FROM workflows WHERE project_dir = ? AND status = 'active' ORDER BY updated_at DESC LIMIT 1",
                    (norm_dir,),
                ).fetchone()
            if row is None:
                return None

            steps: list[dict[str, Any]] = json.loads(row["steps_json"] or "[]")
            if not steps:
                return None

            by_id = {str(s.get("id") or ""): s for s in steps if isinstance(s, dict)}
            changed = False
            now = time.time()

            # For bugfix 'reproduce', a failing test BEFORE patch still marks reproduce done
            if not ok:
                if tool_name in ("run_verify", "node_test", "xcode_test", "swift_test") and "reproduce" in by_id:
                    if by_id["reproduce"].get("status") == "pending":
                        by_id["reproduce"]["status"] = "done"
                        by_id["reproduce"]["note"] = f"Auto-marked via {tool_name} failure reproduction"
                        changed = True
                if not changed:
                    return None
            else:
                for sid in candidate_step_ids:
                    if sid not in by_id:
                        continue
                    step = by_id[sid]
                    # Do not mark reproduce done after patch is already done
                    if sid == "reproduce" and by_id.get("patch", {}).get("status") == "done":
                        continue
                    # For verify_fix, require patch to be done before marking verify_fix done
                    if sid == "verify_fix" and by_id.get("patch", {}).get("status") != "done":
                        continue
                    # For final_review, only mark done if subagent_review is done or absent
                    if sid == "final_review" and "subagent_review" in by_id and by_id["subagent_review"].get("status") != "done":
                        continue
                    if step.get("status") != "done":
                        step["status"] = "done"
                        step["note"] = f"Auto-progressed via {tool_name}"
                        changed = True
                    # Also auto-mark soft prerequisite steps (discover, localize, reproduce, reuse_check) done
                    # when downstream work (like patch/implement_patch) has already completed
                    if sid in ("implement_patch", "patch"):
                        for pre in ("discover", "reuse_check", "reproduce", "localize"):
                            if pre in by_id and by_id[pre].get("status") == "pending":
                                by_id[pre]["status"] = "done"
                                by_id[pre]["note"] = f"Auto-completed prerequisite before {sid}"
                                changed = True

            if not changed:
                return None

            next_idx = len(steps)
            for idx, st in enumerate(steps):
                if st.get("status") not in ("done", "skipped"):
                    next_idx = idx
                    break
            new_status = "completed" if next_idx >= len(steps) else row["status"]
            conn.execute(
                "UPDATE workflows SET steps_json = ?, current_index = ?, status = ?, updated_at = ? WHERE workflow_id = ?",
                (json.dumps(steps), min(next_idx, max(0, len(steps) - 1)), new_status, now, row["workflow_id"]),
            )
            conn.commit()
            return {"workflow_id": row["workflow_id"], "status": new_status, "current_index": next_idx}
        finally:
            conn.close()

    def get_lifecycle(self, *, conversation_id: str) -> dict[str, Any]:
        conn = self._connect()
        try:
            summary = self._lifecycle_summary_conn(conn, conversation_id)
        finally:
            conn.close()
        return {"ok": True, "conversation_id": conversation_id.strip(), "lifecycle": summary}

    def upsert_spec(
        self,
        *,
        project_dir: str,
        conversation_id: str,
        problem_statement: str | None = None,
        customer_value: str | None = None,
        owner_outcome: str | None = None,
        goals: list[str] | None = None,
        non_goals: list[str] | None = None,
        constraints: list[str] | None = None,
        unhappy_paths: list[str] | None = None,
        ops_constraints: list[str] | None = None,
        acceptance_criteria: list[dict[str, Any]] | None = None,
        status: str | None = None,
        approved_by: str | None = None,
    ) -> dict[str, Any]:
        norm_dir = os.path.realpath(project_dir)
        cid = (conversation_id or "").strip()[:128]
        if not cid:
            raise ValueError("Missing required parameter: conversation_id.")
        clean_status = (status or "").strip().lower() if status is not None else None
        if clean_status is not None and clean_status not in SPEC_STATUSES:
            raise ValueError(f"status must be one of: {', '.join(SPEC_STATUSES)}.")

        now = time.time()
        conn = self._connect()
        try:
            self._ensure_conversation_row(conn, cid=cid, norm_dir=norm_dir, title=(problem_statement or f"Spec {cid}")[:120], now=now)
            existing = conn.execute("SELECT * FROM lifecycle_specs WHERE conversation_id = ?", (cid,)).fetchone()
            prev = self._format_spec(existing) or {}

            eff_problem = redact_secrets(problem_statement.strip())[:2000] if problem_statement is not None else str(prev.get("problem_statement") or "")
            eff_customer_value = redact_secrets(customer_value.strip())[:1000] if customer_value is not None else str(prev.get("customer_value") or "")
            eff_owner_outcome = redact_secrets(owner_outcome.strip())[:1000] if owner_outcome is not None else str(prev.get("owner_outcome") or "")
            eff_goals = _sanitize_str_list(goals)[:25] if goals is not None else list(prev.get("goals") or [])
            eff_non_goals = _sanitize_str_list(non_goals)[:25] if non_goals is not None else list(prev.get("non_goals") or [])
            eff_constraints = _sanitize_str_list(constraints)[:25] if constraints is not None else list(prev.get("constraints") or [])
            eff_unhappy = _sanitize_str_list(unhappy_paths, max_items=20, max_len=300) if unhappy_paths is not None else list(prev.get("unhappy_paths") or [])
            eff_ops = _sanitize_str_list(ops_constraints, max_items=20, max_len=300) if ops_constraints is not None else list(prev.get("ops_constraints") or [])

            if acceptance_criteria is not None:
                norm_ac: list[dict[str, Any]] = []
                for idx, raw_item in enumerate(acceptance_criteria[:40], start=1):
                    if not isinstance(raw_item, dict):
                        continue
                    ac_id = str(raw_item.get("id") or f"AC-{idx}").strip()[:40]
                    title = redact_secrets(str(raw_item.get("title") or raw_item.get("description") or "").strip())[:300]
                    if not title:
                        raise ValueError(f"Acceptance criterion '{ac_id}' requires a non-empty title.")
                    ac_st = str(raw_item.get("status") or "pending").strip().lower()
                    if ac_st not in AC_STATUSES:
                        raise ValueError(f"Acceptance criterion '{ac_id}' status must be one of: {', '.join(AC_STATUSES)}.")
                    norm_ac.append(
                        {
                            "id": ac_id,
                            "title": title,
                            "verification": redact_secrets(str(raw_item.get("verification") or "automated_test").strip())[:200],
                            "status": ac_st,
                            "evidence": redact_secrets(str(raw_item.get("evidence") or "").strip())[:400],
                            "required": bool(raw_item.get("required", True)),
                        }
                    )
                eff_ac = norm_ac
            else:
                eff_ac = list(prev.get("acceptance_criteria") or [])

            eff_status = clean_status or str(prev.get("status") or "draft")
            if eff_status == "approved" and not eff_ac:
                return {
                    "ok": False,
                    "blocked": True,
                    "error": "Cannot approve Requirements Spec without at least one testable acceptance criterion.",
                }
            eff_approved_by = redact_secrets((approved_by or "").strip())[:100] if approved_by is not None else str(prev.get("approved_by") or "")
            eff_approved_at = now if eff_status == "approved" else prev.get("approved_at")

            if existing is None:
                conn.execute(
                    """
                    INSERT INTO lifecycle_specs
                    (conversation_id, project_dir, problem_statement, customer_value, owner_outcome,
                     goals_json, non_goals_json, constraints_json, unhappy_paths_json, ops_constraints_json,
                     acceptance_criteria_json, status, approved_by, approved_at, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        cid,
                        norm_dir,
                        eff_problem,
                        eff_customer_value,
                        eff_owner_outcome,
                        json.dumps(eff_goals),
                        json.dumps(eff_non_goals),
                        json.dumps(eff_constraints),
                        json.dumps(eff_unhappy),
                        json.dumps(eff_ops),
                        json.dumps(eff_ac),
                        eff_status,
                        eff_approved_by,
                        eff_approved_at,
                        now,
                        now,
                    ),
                )
            else:
                conn.execute(
                    """
                    UPDATE lifecycle_specs
                    SET problem_statement = ?, customer_value = ?, owner_outcome = ?,
                        goals_json = ?, non_goals_json = ?, constraints_json = ?,
                        unhappy_paths_json = ?, ops_constraints_json = ?,
                        acceptance_criteria_json = ?, status = ?, approved_by = ?, approved_at = ?, updated_at = ?
                    WHERE conversation_id = ?
                    """,
                    (
                        eff_problem,
                        eff_customer_value,
                        eff_owner_outcome,
                        json.dumps(eff_goals),
                        json.dumps(eff_non_goals),
                        json.dumps(eff_constraints),
                        json.dumps(eff_unhappy),
                        json.dumps(eff_ops),
                        json.dumps(eff_ac),
                        eff_status,
                        eff_approved_by,
                        eff_approved_at,
                        now,
                        cid,
                    ),
                )
            conn.execute("UPDATE conversations SET updated_at = ? WHERE conversation_id = ?", (now, cid))
            conn.commit()
            lc = self._lifecycle_summary_conn(conn, cid)
        finally:
            conn.close()
        return {
            "ok": True,
            "spec": lc["spec"],
            "lifecycle": lc,
            "next_action": build_next_action(
                action="plan_and_critique" if lc["spec_approved"] else "approve_spec",
                ask_user=False,
                recommended_tools=["plan_validate", "critique_record"] if lc["spec_approved"] else ["spec_upsert"],
                reason=(
                    "Requirements Spec approved. Proceed to plan_validate and technical critique (critique_record)."
                    if lc["spec_approved"]
                    else "Requirements Spec saved as draft. Finalize Acceptance Criteria and set status='approved'."
                ),
            ),
        }

    def record_critique(
        self,
        *,
        project_dir: str,
        conversation_id: str,
        summary: str | None = None,
        architecture_notes: str | None = None,
        product_alignment_notes: str | None = None,
        ops_readiness_notes: str | None = None,
        simpler_alternative_considered: str | None = None,
        alternatives: list[str] | None = None,
        pre_mortem: list[str] | None = None,
        ux_edge_cases: list[str] | None = None,
        findings: list[dict[str, Any]] | None = None,
        decision: str | None = None,
        require_product_ops_rubric: bool = False,
    ) -> dict[str, Any]:
        norm_dir = os.path.realpath(project_dir)
        cid = (conversation_id or "").strip()[:128]
        if not cid:
            raise ValueError("Missing required parameter: conversation_id.")
        clean_decision = (decision or "").strip().lower() if decision is not None else None
        if clean_decision is not None and clean_decision not in CRITIQUE_DECISIONS:
            raise ValueError(f"decision must be one of: {', '.join(CRITIQUE_DECISIONS)}.")

        now = time.time()
        conn = self._connect()
        try:
            self._ensure_conversation_row(conn, cid=cid, norm_dir=norm_dir, title=f"Critique {cid}", now=now)
            existing = conn.execute("SELECT * FROM lifecycle_critiques WHERE conversation_id = ?", (cid,)).fetchone()
            prev = self._format_critique(existing) or {}

            eff_summary = redact_secrets(summary.strip())[:1500] if summary is not None else str(prev.get("summary") or "")
            eff_arch = redact_secrets(architecture_notes.strip())[:2500] if architecture_notes is not None else str(prev.get("architecture_notes") or "")
            eff_prod = redact_secrets(product_alignment_notes.strip())[:2000] if product_alignment_notes is not None else str(prev.get("product_alignment_notes") or "")
            eff_ops = redact_secrets(ops_readiness_notes.strip())[:2000] if ops_readiness_notes is not None else str(prev.get("ops_readiness_notes") or "")
            eff_simpler = redact_secrets(simpler_alternative_considered.strip())[:1000] if simpler_alternative_considered is not None else str(prev.get("simpler_alternative_considered") or "")
            eff_alts = _sanitize_str_list(alternatives)[:15] if alternatives is not None else list(prev.get("alternatives") or [])
            eff_premortem = _sanitize_str_list(pre_mortem, max_items=15, max_len=350) if pre_mortem is not None else list(prev.get("pre_mortem") or [])
            eff_ux = _sanitize_str_list(ux_edge_cases, max_items=15, max_len=300) if ux_edge_cases is not None else list(prev.get("ux_edge_cases") or [])

            if findings is not None:
                norm_findings: list[dict[str, Any]] = []
                for idx, raw_f in enumerate(findings[:50], start=1):
                    if not isinstance(raw_f, dict):
                        continue
                    fid = str(raw_f.get("id") or f"CR-{idx}").strip()[:40]
                    sev = str(raw_f.get("severity") or "major").strip().lower()
                    if sev not in CRITIQUE_SEVERITIES:
                        raise ValueError(f"Finding '{fid}' severity must be one of: {', '.join(CRITIQUE_SEVERITIES)}.")
                    fst = str(raw_f.get("status") or "open").strip().lower()
                    if fst not in CRITIQUE_FINDING_STATUSES:
                        raise ValueError(f"Finding '{fid}' status must be one of: {', '.join(CRITIQUE_FINDING_STATUSES)}.")
                    desc = redact_secrets(str(raw_f.get("description") or "").strip())[:500]
                    if not desc:
                        raise ValueError(f"Finding '{fid}' requires a non-empty description.")
                    norm_findings.append(
                        {
                            "id": fid,
                            "category": redact_secrets(str(raw_f.get("category") or "architecture").strip())[:60],
                            "severity": sev,
                            "description": desc,
                            "mitigation": redact_secrets(str(raw_f.get("mitigation") or "").strip())[:400],
                            "status": fst,
                        }
                    )
                eff_findings = norm_findings
            else:
                eff_findings = list(prev.get("findings") or [])

            eff_decision = clean_decision or str(prev.get("decision") or "pending")
            open_blockers = [
                f for f in eff_findings if f.get("severity") == "blocker" and f.get("status", "open") == "open"
            ]
            if eff_decision == "approved" and open_blockers:
                return {
                    "ok": False,
                    "blocked": True,
                    "open_blockers": open_blockers,
                    "error": (
                        f"Cannot approve technical critique while {len(open_blockers)} blocker finding(s) remain open: "
                        f"{[b['id'] for b in open_blockers]}. Resolve or mitigate them first."
                    ),
                }

            missing_lenses: list[str] = []
            if not eff_prod:
                missing_lenses.append("product_alignment_notes")
            if not eff_premortem:
                missing_lenses.append("pre_mortem")
            if not eff_ux:
                missing_lenses.append("ux_edge_cases")
            if not eff_ops:
                missing_lenses.append("ops_readiness_notes")

            if require_product_ops_rubric and eff_decision == "approved":
                required_missing = [m for m in ("product_alignment_notes", "pre_mortem", "ops_readiness_notes") if m in missing_lenses]
                if required_missing:
                    return {
                        "ok": False,
                        "blocked": True,
                        "missing_rubric_fields": required_missing,
                        "error": (
                            "Cannot approve critique with require_product_ops_rubric=true while Product/Ops fields are empty: "
                            f"{required_missing}. Document owner/customer alignment, Day-2 ops readiness, and at least one pre-mortem failure scenario."
                        ),
                    }

            if existing is None:
                conn.execute(
                    """
                    INSERT INTO lifecycle_critiques
                    (conversation_id, project_dir, summary, architecture_notes,
                     product_alignment_notes, ops_readiness_notes, simpler_alternative_considered,
                     alternatives_json, pre_mortem_json, ux_edge_cases_json, findings_json,
                     decision, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        cid,
                        norm_dir,
                        eff_summary,
                        eff_arch,
                        eff_prod,
                        eff_ops,
                        eff_simpler,
                        json.dumps(eff_alts),
                        json.dumps(eff_premortem),
                        json.dumps(eff_ux),
                        json.dumps(eff_findings),
                        eff_decision,
                        now,
                        now,
                    ),
                )
            else:
                conn.execute(
                    """
                    UPDATE lifecycle_critiques
                    SET summary = ?, architecture_notes = ?,
                        product_alignment_notes = ?, ops_readiness_notes = ?, simpler_alternative_considered = ?,
                        alternatives_json = ?, pre_mortem_json = ?, ux_edge_cases_json = ?,
                        findings_json = ?, decision = ?, updated_at = ?
                    WHERE conversation_id = ?
                    """,
                    (
                        eff_summary,
                        eff_arch,
                        eff_prod,
                        eff_ops,
                        eff_simpler,
                        json.dumps(eff_alts),
                        json.dumps(eff_premortem),
                        json.dumps(eff_ux),
                        json.dumps(eff_findings),
                        eff_decision,
                        now,
                        cid,
                    ),
                )
            conn.execute("UPDATE conversations SET updated_at = ? WHERE conversation_id = ?", (now, cid))
            conn.commit()
            lc = self._lifecycle_summary_conn(conn, cid)
        finally:
            conn.close()
        blindspot_warnings = [
            f"Missing Product/Ops lens '{m}' — consider documenting it before coding to avoid product or Day-2 operational blindspots."
            for m in missing_lenses
        ]
        return {
            "ok": True,
            "critique": lc["critique"],
            "blindspot_warnings": blindspot_warnings,
            "lifecycle": lc,
            "next_action": build_next_action(
                action="implement" if lc["critique_passed"] else "resolve_critique",
                ask_user=False,
                recommended_tools=["apply_patch", "apply_batch_patch"] if lc["critique_passed"] else ["critique_record"],
                reason=(
                    "Technical critique approved with 0 open blockers. Proceed to implementation."
                    if lc["critique_passed"]
                    else "Address open critique findings before approving technical design."
                ),
            ),
        }

    def verify_acceptance(
        self,
        *,
        project_dir: str,
        conversation_id: str,
        criteria_updates: list[dict[str, Any]] | None = None,
        summary: str = "",
        signed_off_by: str = "",
        require_quality_gate: bool = True,
        gate_status: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        norm_dir = os.path.realpath(project_dir)
        cid = (conversation_id or "").strip()[:128]
        if not cid:
            raise ValueError("Missing required parameter: conversation_id.")

        now = time.time()
        conn = self._connect()
        try:
            self._ensure_conversation_row(conn, cid=cid, norm_dir=norm_dir, title=f"Acceptance {cid}", now=now)
            spec_row = conn.execute("SELECT * FROM lifecycle_specs WHERE conversation_id = ?", (cid,)).fetchone()
            spec = self._format_spec(spec_row)
            if spec is None or not spec.get("acceptance_criteria"):
                return {
                    "ok": False,
                    "blocked": True,
                    "error": "No Requirements Spec with Acceptance Criteria found. Call spec_upsert first.",
                }

            # Apply any criteria status/evidence updates directly to the spec's criteria list
            criteria = [dict(c) for c in spec["acceptance_criteria"]]
            if criteria_updates:
                by_id = {str(c.get("id")): c for c in criteria}
                for upd in criteria_updates:
                    if not isinstance(upd, dict):
                        continue
                    ac_id = str(upd.get("id") or "").strip()
                    if ac_id not in by_id:
                        raise ValueError(f"Unknown acceptance criterion id '{ac_id}'.")
                    new_st = str(upd.get("status") or by_id[ac_id].get("status") or "pending").strip().lower()
                    if new_st not in AC_STATUSES:
                        raise ValueError(f"Acceptance criterion '{ac_id}' status must be one of: {', '.join(AC_STATUSES)}.")
                    by_id[ac_id]["status"] = new_st
                    if "evidence" in upd and upd["evidence"] is not None:
                        by_id[ac_id]["evidence"] = redact_secrets(str(upd["evidence"]).strip())[:400]
                conn.execute(
                    "UPDATE lifecycle_specs SET acceptance_criteria_json = ?, updated_at = ? WHERE conversation_id = ?",
                    (json.dumps(criteria), now, cid),
                )

            missing_criteria = [
                c
                for c in criteria
                if c.get("required", True) and c.get("status") not in {"verified", "waived"}
            ]
            crit_row = conn.execute("SELECT * FROM lifecycle_critiques WHERE conversation_id = ?", (cid,)).fetchone()
            crit = self._format_critique(crit_row)
            open_blockers = int(crit["open_blockers"]) if crit else 0

            qg = gate_status or {}
            qg_missing: list[str] = []
            if require_quality_gate:
                if not qg.get("compliance_verified"):
                    qg_missing.append("compliance_verified")
                if not qg.get("tests_verified"):
                    qg_missing.append("tests_verified")

            blockers: list[str] = []
            if missing_criteria:
                blockers.append(
                    f"Unverified required Acceptance Criteria: {[c['id'] for c in missing_criteria]}"
                )
            if open_blockers > 0:
                blockers.append(f"{open_blockers} open blocker finding(s) in technical critique")
            if qg_missing:
                blockers.append(f"Quality Gate missing fresh stamps: {qg_missing}")

            acc_status = "blocked" if blockers else "passed"
            clean_summary = redact_secrets((summary or "").strip())[:1500]
            clean_signer = redact_secrets((signed_off_by or "").strip())[:100]
            signed_at = now if acc_status == "passed" else None

            existing_acc = conn.execute("SELECT 1 FROM lifecycle_acceptances WHERE conversation_id = ?", (cid,)).fetchone()
            if existing_acc is None:
                conn.execute(
                    """
                    INSERT INTO lifecycle_acceptances
                    (conversation_id, project_dir, status, summary, criteria_results_json, quality_gate_snapshot_json,
                     signed_off_by, signed_off_at, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        cid,
                        norm_dir,
                        acc_status,
                        clean_summary,
                        json.dumps(criteria),
                        json.dumps(qg),
                        clean_signer,
                        signed_at,
                        now,
                        now,
                    ),
                )
            else:
                conn.execute(
                    """
                    UPDATE lifecycle_acceptances
                    SET status = ?, summary = ?, criteria_results_json = ?, quality_gate_snapshot_json = ?,
                        signed_off_by = ?, signed_off_at = ?, updated_at = ?
                    WHERE conversation_id = ?
                    """,
                    (
                        acc_status,
                        clean_summary,
                        json.dumps(criteria),
                        json.dumps(qg),
                        clean_signer,
                        signed_at,
                        now,
                        cid,
                    ),
                )
            conn.execute("UPDATE conversations SET updated_at = ? WHERE conversation_id = ?", (now, cid))
            conn.commit()
            lc = self._lifecycle_summary_conn(conn, cid)
        finally:
            conn.close()

        if blockers:
            return {
                "ok": False,
                "blocked": True,
                "blockers": blockers,
                "missing_criteria": missing_criteria,
                "quality_gate_missing": qg_missing,
                "acceptance": lc["acceptance"],
                "lifecycle": lc,
                "error": "Acceptance Gate blocked: " + "; ".join(blockers),
            }
        return {
            "ok": True,
            "blocked": False,
            "acceptance": lc["acceptance"],
            "lifecycle": lc,
            "next_action": build_next_action(
                action="report_to_user",
                ask_user=False,
                recommended_tools=["git_inspect", "git_commit"],
                reason="All Acceptance Criteria verified and Quality Gate is green. Ready to commit and report.",
            ),
        }

    def task_has_done_when(self, *, task_id: str) -> bool:
        """Fast check whether an existing task has non-empty done_when Stop-Gate predicates."""
        tid = (task_id or "").strip()
        if not tid:
            return False
        conn = self._connect()
        try:
            row = conn.execute("SELECT done_when_json FROM conversation_tasks WHERE task_id = ?", (tid,)).fetchone()
        finally:
            conn.close()
        if row is None:
            return False
        return bool(_parse_json_str_list(row["done_when_json"]))

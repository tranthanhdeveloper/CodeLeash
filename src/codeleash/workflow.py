"""SQLite-backed Agentic Workflow State Machine with next_action directives and Circuit Breaker."""

from __future__ import annotations

import json
import os
import secrets
import sqlite3
import time
from pathlib import Path
from typing import Any

from .config import open_sqlite_wal, redact_secrets
from .workflow_conversations import WorkflowConversationsMixin
from .workflow_governance import WorkflowGovernanceMixin
from .workflow_schema import (
    _MAX_TASK_NOTES,
    _WORKFLOW_SCHEMA_SQL,
    ACCEPTANCE_STATUSES,
    AC_STATUSES,
    CONVERSATION_STATUSES,
    CRITIQUE_DECISIONS,
    CRITIQUE_FINDING_STATUSES,
    CRITIQUE_SEVERITIES,
    DEFAULT_WORKFLOW_DIR,
    DONE_WHEN_CHECKS,
    GATE_LEVELS,
    SPEC_STATUSES,
    TASK_PRIORITIES,
    TASK_STATUSES,
    WORKFLOW_MODES,
    WORKFLOW_TEMPLATES,
    _normalize_done_when,
    _normalize_gate_level,
    _parse_json_str_list,
    _sanitize_metadata,
    _sanitize_str_list,
    _summarize_task_counts,
    build_next_action,
    compute_ready_ids,
    evaluate_done_when,
    validate_dag_dependencies,
)
from .workflow_tasks import WorkflowTasksMixin

__all__ = [
    "ACCEPTANCE_STATUSES",
    "AC_STATUSES",
    "CONVERSATION_STATUSES",
    "CRITIQUE_DECISIONS",
    "CRITIQUE_FINDING_STATUSES",
    "CRITIQUE_SEVERITIES",
    "DEFAULT_WORKFLOW_DIR",
    "DONE_WHEN_CHECKS",
    "GATE_LEVELS",
    "SPEC_STATUSES",
    "TASK_PRIORITIES",
    "TASK_STATUSES",
    "WORKFLOW_MODES",
    "WORKFLOW_TEMPLATES",
    "WorkflowStore",
    "_MAX_TASK_NOTES",
    "_WORKFLOW_SCHEMA_SQL",
    "_normalize_done_when",
    "_normalize_gate_level",
    "_parse_json_str_list",
    "_sanitize_metadata",
    "_sanitize_str_list",
    "_summarize_task_counts",
    "build_next_action",
    "compute_ready_ids",
    "evaluate_done_when",
    "validate_dag_dependencies",
]


class WorkflowStore(WorkflowConversationsMixin, WorkflowTasksMixin, WorkflowGovernanceMixin):
    """SQLite-backed persistent agentic workflow, conversation, and task engine."""

    def __init__(self, state_dir: Path | None = None) -> None:
        base = (state_dir / "workflows") if state_dir is not None else DEFAULT_WORKFLOW_DIR
        base.mkdir(parents=True, exist_ok=True)
        self.db_path = base / "workflows.sqlite"

    def _connect(self) -> sqlite3.Connection:
        conn = open_sqlite_wal(self.db_path, _WORKFLOW_SCHEMA_SQL)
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
                    if sid == "reproduce" and by_id.get("patch", {}).get("status") == "done":
                        continue
                    if sid == "verify_fix" and by_id.get("patch", {}).get("status") != "done":
                        continue
                    if sid == "final_review" and "subagent_review" in by_id and by_id["subagent_review"].get("status") != "done":
                        continue
                    if step.get("status") != "done":
                        step["status"] = "done"
                        step["note"] = f"Auto-progressed via {tool_name}"
                        changed = True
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

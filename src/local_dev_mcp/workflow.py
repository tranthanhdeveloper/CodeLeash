"""SQLite-backed Agentic Workflow State Machine with next_action directives and Circuit Breaker."""

from __future__ import annotations

import json
import os
import secrets
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

from .config import redact_secrets

DEFAULT_WORKFLOW_DIR = Path.home() / ".local" / "state" / "local-dev-mcp" / "workflows"

WORKFLOW_TEMPLATES: dict[str, list[dict[str, Any]]] = {
    "implement": [
        {
            "id": "discover",
            "title": "Detect stack and load active policies",
            "recommended_tools": ["detect_project", "list_policies"],
            "ask_user": False,
            "instruction": "Call detect_project and list_policies once to know the stack and compliance rules.",
        },
        {
            "id": "reuse_check",
            "title": "Find existing reusable helpers",
            "recommended_tools": ["find_reusable"],
            "ask_user": False,
            "instruction": "Call find_reusable with relevant keywords so existing utilities are reused instead of duplicated.",
        },
        {
            "id": "implement_patch",
            "title": "Apply surgical code edits",
            "recommended_tools": ["get_file_outline", "read_file", "apply_patch"],
            "ask_user": False,
            "instruction": "Read only targeted line ranges and apply changes via apply_patch (keep verify_compliance=true).",
        },
        {
            "id": "verify",
            "title": "Run tests and lint checks",
            "recommended_tools": ["run_verify", "node_test", "xcode_test", "job_start"],
            "ask_user": False,
            "instruction": "Run relevant tests/lint; use job_start + job_status(wait_sec=25) for commands >30s.",
        },
        {
            "id": "compliance_audit",
            "title": "Run deterministic compliance audit",
            "recommended_tools": ["check_compliance"],
            "ask_user": False,
            "instruction": "Call check_compliance on changed files and auto-fix any errors.",
        },
        {
            "id": "final_review",
            "title": "Inspect git diff and prepare concise report",
            "recommended_tools": ["git_inspect"],
            "ask_user": False,
            "instruction": "Call git_inspect to verify clean diff, then report results to the user.",
        },
    ],
    "bugfix": [
        {
            "id": "reproduce",
            "title": "Reproduce failing test or error",
            "recommended_tools": ["detect_project", "run_verify", "node_test", "xcode_test"],
            "ask_user": False,
            "instruction": "Run the failing test or command to confirm the exact failure.",
        },
        {
            "id": "localize",
            "title": "Locate root cause with minimal reads",
            "recommended_tools": ["get_file_outline", "read_file", "grep_code"],
            "ask_user": False,
            "instruction": "Inspect only the relevant symbol ranges to identify the root cause.",
        },
        {
            "id": "patch",
            "title": "Apply minimal fix",
            "recommended_tools": ["apply_patch"],
            "ask_user": False,
            "instruction": "Patch minimally with apply_patch (verify_compliance=true).",
        },
        {
            "id": "verify_fix",
            "title": "Re-run tests and compliance check",
            "recommended_tools": ["run_verify", "check_compliance"],
            "ask_user": False,
            "instruction": "Re-run failing tests plus check_compliance until green.",
        },
        {
            "id": "final_review",
            "title": "Inspect git diff and summarize",
            "recommended_tools": ["git_inspect"],
            "ask_user": False,
            "instruction": "Verify clean diff with git_inspect and report to the user.",
        },
    ],
    "review": [
        {
            "id": "inspect_diff",
            "title": "Inspect uncommitted changes",
            "recommended_tools": ["git_inspect"],
            "ask_user": False,
            "instruction": "Call git_inspect to view status and compact diff.",
        },
        {
            "id": "compliance_audit",
            "title": "Run deterministic compliance checks",
            "recommended_tools": ["check_compliance"],
            "ask_user": False,
            "instruction": "Call check_compliance on all changed files.",
        },
        {
            "id": "impact_check",
            "title": "Check blast radius of modified symbols",
            "recommended_tools": ["get_symbol_impact"],
            "ask_user": False,
            "instruction": "Call get_symbol_impact on key modified symbols and report findings by severity.",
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


_WORKFLOW_INIT_LOCK = threading.Lock()
_INITIALIZED_WORKFLOW_DBS: set[str] = set()


class WorkflowStore:
    """SQLite-backed persistent agentic workflow engine with circuit breaker."""

    def __init__(self, state_dir: Path | None = None) -> None:
        base = (state_dir / "workflows") if state_dir is not None else DEFAULT_WORKFLOW_DIR
        base.mkdir(parents=True, exist_ok=True)
        self.db_path = base / "workflows.sqlite"

    def _connect(self) -> sqlite3.Connection:
        db_key = str(self.db_path.resolve())
        need_init = db_key not in _INITIALIZED_WORKFLOW_DBS or not self.db_path.is_file()
        if need_init:
            with _WORKFLOW_INIT_LOCK:
                if db_key not in _INITIALIZED_WORKFLOW_DBS or not self.db_path.is_file():
                    self.db_path.parent.mkdir(parents=True, exist_ok=True)
                    init_conn = sqlite3.connect(str(self.db_path), timeout=10.0)
                    try:
                        init_conn.execute("PRAGMA busy_timeout=10000")
                        init_conn.execute("PRAGMA journal_mode=WAL")
                        init_conn.execute("PRAGMA synchronous=NORMAL")
                        init_conn.execute(
                            """
                            CREATE TABLE IF NOT EXISTS workflows (
                                workflow_id TEXT PRIMARY KEY,
                                project_dir TEXT NOT NULL,
                                goal TEXT NOT NULL,
                                template TEXT NOT NULL,
                                status TEXT NOT NULL,
                                current_index INTEGER NOT NULL,
                                max_retries INTEGER NOT NULL,
                                steps_json TEXT NOT NULL,
                                created_at REAL NOT NULL,
                                updated_at REAL NOT NULL
                            )
                            """
                        )
                        init_conn.commit()
                    finally:
                        init_conn.close()
                    _INITIALIZED_WORKFLOW_DBS.add(db_key)
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=10000")
        return conn

    def _format_workflow(self, row: sqlite3.Row) -> dict[str, Any]:
        steps: list[dict[str, Any]] = json.loads(row["steps_json"])
        status = row["status"]
        idx = int(row["current_index"])
        max_retries = int(row["max_retries"])
        done_count = sum(1 for s in steps if s.get("status") in {"done", "skipped"})
        requires_user = False

        if status == "completed" or idx >= len(steps):
            next_action = build_next_action(
                action="report_to_user",
                ask_user=False,
                reason="All workflow steps completed. Summarize results concisely for the user.",
            )
            current_step = None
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
            else:
                next_action = build_next_action(
                    action="execute_step" if attempts == 0 else "retry_step",
                    ask_user=False,
                    step_id=current_step["id"],
                    recommended_tools=current_step.get("recommended_tools") or [],
                    attempts_remaining=max(0, max_retries - attempts),
                    reason=current_step.get("instruction") or f"Execute step '{current_step['id']}'.",
                )

        return {
            "workflow_id": row["workflow_id"],
            "project_dir": row["project_dir"],
            "goal": row["goal"],
            "template": row["template"],
            "status": status,
            "progress": f"{done_count}/{len(steps)}",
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
    ) -> dict[str, Any]:
        clean_goal = redact_secrets(goal.strip())
        if not clean_goal:
            raise ValueError("Missing required parameter: goal.")
        retries = max(1, min(int(max_retries), 6))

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
                        "recommended_tools": list(raw.get("recommended_tools") or []),
                        "ask_user": bool(raw.get("ask_user", False)),
                        "instruction": str(raw.get("instruction") or f"Complete step '{sid}'."),
                        "status": "pending",
                        "attempts": 0,
                        "note": "",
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
                    "status": "pending",
                    "attempts": 0,
                    "note": "",
                    "last_error": "",
                }
                for s in WORKFLOW_TEMPLATES[tpl_name]
            ]

        wf_id = f"wf_{int(time.time())}_{secrets.token_hex(4)}"
        now = time.time()
        norm_dir = os.path.realpath(project_dir)
        conn = self._connect()
        try:
            conn.execute(
                """
                INSERT INTO workflows (workflow_id, project_dir, goal, template, status, current_index, max_retries, steps_json, created_at, updated_at)
                VALUES (?, ?, ?, ?, 'active', 0, ?, ?, ?, ?)
                """,
                (wf_id, norm_dir, clean_goal, tpl_name, retries, json.dumps(steps), now, now),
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
    ) -> dict[str, Any]:
        clean_outcome = outcome.strip().lower()
        if clean_outcome not in {"done", "failed", "skipped"}:
            raise ValueError("outcome must be one of: 'done', 'failed', 'skipped'.")

        conn = self._connect()
        try:
            row = conn.execute("SELECT * FROM workflows WHERE workflow_id = ?", (workflow_id.strip(),)).fetchone()
            if row is None:
                return {"ok": False, "error": f"Workflow not found: {workflow_id}"}

            steps: list[dict[str, Any]] = json.loads(row["steps_json"])
            idx = int(row["current_index"])
            max_retries = int(row["max_retries"])
            status = row["status"]

            if status == "completed" or idx >= len(steps):
                return {"ok": True, "workflow": self._format_workflow(row)}

            cur = steps[idx]
            if step_id and step_id.strip() != cur["id"]:
                return {
                    "ok": False,
                    "error": f"Expected current step '{cur['id']}', got '{step_id}'.",
                    "workflow": self._format_workflow(row),
                }

            clean_note = redact_secrets(note.strip())[:500]
            clean_err = redact_secrets(error.strip())[:500]

            if clean_outcome in {"done", "skipped"}:
                cur["status"] = clean_outcome
                cur["note"] = clean_note
                idx += 1
                status = "completed" if idx >= len(steps) else "active"
            else:
                cur["attempts"] = int(cur.get("attempts", 0)) + 1
                cur["last_error"] = clean_err or clean_note or "Step failed."
                if cur["attempts"] >= max_retries:
                    cur["status"] = "blocked"
                    status = "blocked"
                else:
                    cur["status"] = "retrying"
                    status = "active"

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
            if not include_completed:
                clauses.append("status != 'completed'")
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

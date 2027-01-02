"""DAG task management, claiming, and leasing mixin for WorkflowStore."""

from __future__ import annotations

import json
import os
import posixpath
import secrets
import time
from typing import Any

from .config import redact_secrets
from .workflow_schema import (
    _MAX_TASK_NOTES,
    TASK_PRIORITIES,
    TASK_STATUSES,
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


class WorkflowTasksMixin:
    """DAG task upsert, atomic lease claiming, handoff release, and query methods."""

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

            if existing is None:
                clean_title = redact_secrets((title or "").strip())[:200]
                if not clean_title:
                    raise ValueError("Missing required parameter: title (for new task).")

            existing_keys = set(existing.keys()) if existing is not None else set()
            existing_deps = _parse_json_str_list(existing["depends_on_json"]) if ("depends_on_json" in existing_keys) else []
            existing_gate = str(existing["gate_level"]) if ("gate_level" in existing_keys and existing["gate_level"]) else "soft"
            existing_skip = str(existing["skip_reason"]) if ("skip_reason" in existing_keys and existing["skip_reason"]) else ""
            existing_done_when = _parse_json_str_list(existing["done_when_json"]) if ("done_when_json" in existing_keys) else []
            existing_targets = _parse_json_str_list(existing["target_files_json"]) if ("target_files_json" in existing_keys) else []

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

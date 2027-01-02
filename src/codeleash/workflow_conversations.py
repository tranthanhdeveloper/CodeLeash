"""Conversation tracking mixin for WorkflowStore."""

from __future__ import annotations

import json
import os
import secrets
import sqlite3
import time
from typing import Any

from .config import canonical_repo_dir, redact_secrets
from .workflow_schema import (
    CONVERSATION_STATUSES,
    _parse_json_str_list,
    _sanitize_metadata,
    _summarize_task_counts,
    compute_ready_ids,
)


class WorkflowConversationsMixin:
    """Conversation persistence, deduplication, and formatting methods."""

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

    def _ensure_conversation_row(
        self,
        conn: sqlite3.Connection,
        *,
        cid: str,
        norm_dir: str,
        title: str,
        now: float,
    ) -> None:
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
        """Find an existing active/paused conversation to reuse for the same host chat/branch."""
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

        if mcp_pid is not None and mcp_pid > 0:
            for row, _ in active_rows:
                meta = _parse_meta(row["metadata_json"])
                if meta.get("mcp_pid") == mcp_pid:
                    return str(row["conversation_id"])

        if clean_branch and clean_branch not in {"main", "master"}:
            for row, _ in active_rows:
                row_branch = str(row["git_branch"] or "").strip()
                if row_branch == clean_branch:
                    return str(row["conversation_id"])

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

        for row, row_dir in active_rows:
            if row_dir != norm_dir:
                continue
            row_branch = str(row["git_branch"] or "").strip()
            if clean_branch and row_branch == clean_branch:
                return str(row["conversation_id"])
            if not clean_branch and not row_branch:
                return str(row["conversation_id"])

        if cross_client and active_rows:
            for row, _ in active_rows:
                row_branch = str(row["git_branch"] or "").strip()
                if clean_branch and row_branch == clean_branch:
                    return str(row["conversation_id"])
            for row, _ in active_rows:
                row_branch = str(row["git_branch"] or "").strip()
                if not clean_branch or not row_branch:
                    return str(row["conversation_id"])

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

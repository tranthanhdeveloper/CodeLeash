"""Zero-dependency SQLite store for AI tool/input feedback and iterative MCP improvement."""

from __future__ import annotations

import json
import secrets
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

from .config import redact_secrets

FEEDBACK_CATEGORIES = (
    "bug",
    "missing_feature",
    "unclear_schema",
    "too_verbose",
    "false_positive_rule",
    "timeout",
    "ux_friction",
    "other",
)
FEEDBACK_SEVERITIES = ("low", "medium", "high", "critical")
FEEDBACK_STATUSES = ("open", "triaged", "resolved", "wontfix")

_SEVERITY_WEIGHT = {"low": 1, "medium": 2, "high": 4, "critical": 8}


def _sanitize_input_payload(sample_input: Any) -> str:
    if sample_input is None:
        return ""
    if isinstance(sample_input, str):
        raw = sample_input
    else:
        try:
            raw = json.dumps(sample_input, ensure_ascii=False)
        except Exception:
            raw = str(sample_input)
    return redact_secrets(raw)[:4000]


_FEEDBACK_INIT_LOCK = threading.Lock()
_INITIALIZED_FEEDBACK_DBS: set[str] = set()


class FeedbackStore:
    """SQLite-backed store capturing AI feedback on MCP tools, schemas, and inputs."""

    def __init__(self, state_dir: Path) -> None:
        self.db_dir = state_dir / "feedback"
        self.db_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.db_dir / "feedback.sqlite"

    def _connect(self) -> sqlite3.Connection:
        db_key = str(self.db_path.resolve())
        need_init = db_key not in _INITIALIZED_FEEDBACK_DBS or not self.db_path.is_file()
        if need_init:
            with _FEEDBACK_INIT_LOCK:
                if db_key not in _INITIALIZED_FEEDBACK_DBS or not self.db_path.is_file():
                    self.db_dir.mkdir(parents=True, exist_ok=True)
                    init_conn = sqlite3.connect(str(self.db_path), timeout=10.0)
                    try:
                        init_conn.execute("PRAGMA busy_timeout=10000")
                        init_conn.execute("PRAGMA journal_mode=WAL")
                        init_conn.execute("PRAGMA synchronous=NORMAL")
                        init_conn.executescript(
                            """
                            CREATE TABLE IF NOT EXISTS feedback (
                                feedback_id TEXT PRIMARY KEY,
                                created_at REAL NOT NULL,
                                updated_at REAL NOT NULL,
                                status TEXT NOT NULL,
                                tool_name TEXT NOT NULL,
                                category TEXT NOT NULL,
                                severity TEXT NOT NULL,
                                summary TEXT NOT NULL,
                                details TEXT NOT NULL,
                                sample_input TEXT NOT NULL,
                                suggested_fix TEXT NOT NULL,
                                project_dir TEXT NOT NULL,
                                client_name TEXT NOT NULL,
                                resolution_note TEXT NOT NULL
                            );
                            CREATE INDEX IF NOT EXISTS idx_feedback_status ON feedback(status);
                            CREATE INDEX IF NOT EXISTS idx_feedback_tool ON feedback(tool_name);
                            """
                        )
                        init_conn.commit()
                    finally:
                        init_conn.close()
                    _INITIALIZED_FEEDBACK_DBS.add(db_key)
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=10000")
        return conn

    def submit(
        self,
        *,
        tool_name: str,
        category: str,
        summary: str,
        severity: str = "medium",
        details: str = "",
        sample_input: Any = None,
        suggested_fix: str = "",
        project_dir: str = "",
        client_name: str = "",
    ) -> dict[str, Any]:
        clean_tool = str(tool_name or "general").strip()[:120]
        clean_cat = str(category or "other").strip().lower()
        if clean_cat not in FEEDBACK_CATEGORIES:
            raise ValueError(f"Invalid category '{clean_cat}'. Allowed: {FEEDBACK_CATEGORIES}")
        clean_sev = str(severity or "medium").strip().lower()
        if clean_sev not in FEEDBACK_SEVERITIES:
            raise ValueError(f"Invalid severity '{clean_sev}'. Allowed: {FEEDBACK_SEVERITIES}")
        clean_summary = redact_secrets(str(summary or "").strip())[:300]
        if not clean_summary:
            raise ValueError("Missing required parameter: summary.")

        now = time.time()
        fid = f"fb_{int(now)}_{secrets.token_hex(3)}"
        record = {
            "feedback_id": fid,
            "created_at": now,
            "updated_at": now,
            "status": "open",
            "tool_name": clean_tool,
            "category": clean_cat,
            "severity": clean_sev,
            "summary": clean_summary,
            "details": redact_secrets(str(details or "").strip())[:4000],
            "sample_input": _sanitize_input_payload(sample_input),
            "suggested_fix": redact_secrets(str(suggested_fix or "").strip())[:2000],
            "project_dir": str(project_dir or "").strip()[:500],
            "client_name": str(client_name or "").strip()[:100],
            "resolution_note": "",
        }

        conn = self._connect()
        try:
            conn.execute(
                """
                INSERT INTO feedback (
                    feedback_id, created_at, updated_at, status, tool_name, category, severity,
                    summary, details, sample_input, suggested_fix, project_dir, client_name, resolution_note
                ) VALUES (
                    :feedback_id, :created_at, :updated_at, :status, :tool_name, :category, :severity,
                    :summary, :details, :sample_input, :suggested_fix, :project_dir, :client_name, :resolution_note
                )
                """,
                record,
            )
            conn.commit()
        finally:
            conn.close()

        return {"ok": True, "feedback": record}

    def review(
        self,
        *,
        status: str = "open",
        tool_name: str | None = None,
        category: str | None = None,
        severity: str | None = None,
        limit: int = 30,
    ) -> dict[str, Any]:
        clauses: list[str] = []
        params: list[Any] = []

        norm_status = str(status or "open").strip().lower()
        if norm_status != "all":
            if norm_status not in FEEDBACK_STATUSES:
                raise ValueError(f"Invalid status '{norm_status}'. Allowed: {(*FEEDBACK_STATUSES, 'all')}")
            clauses.append("status = ?")
            params.append(norm_status)
        if tool_name:
            clauses.append("tool_name = ?")
            params.append(str(tool_name).strip())
        if category:
            clauses.append("category = ?")
            params.append(str(category).strip().lower())
        if severity:
            clauses.append("severity = ?")
            params.append(str(severity).strip().lower())

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        lim = max(1, min(int(limit), 200))

        conn = self._connect()
        try:
            rows = conn.execute(
                f"SELECT * FROM feedback {where_sql} ORDER BY created_at DESC LIMIT ?",
                [*params, lim],
            ).fetchall()
            all_open = conn.execute(
                "SELECT tool_name, category, severity FROM feedback WHERE status IN ('open', 'triaged')"
            ).fetchall()
            status_counts = {
                row["status"]: row["cnt"]
                for row in conn.execute("SELECT status, COUNT(*) AS cnt FROM feedback GROUP BY status").fetchall()
            }
        finally:
            conn.close()

        # Compute prioritized hotspots by (tool_name, category) weighted by severity
        hotspot_map: dict[tuple[str, str], dict[str, Any]] = {}
        for row in all_open:
            key = (row["tool_name"], row["category"])
            entry = hotspot_map.setdefault(
                key,
                {"tool_name": key[0], "category": key[1], "count": 0, "priority_score": 0},
            )
            entry["count"] += 1
            entry["priority_score"] += _SEVERITY_WEIGHT.get(row["severity"], 1)

        hotspots = sorted(
            hotspot_map.values(),
            key=lambda x: (-x["priority_score"], -x["count"], x["tool_name"]),
        )[:15]

        items = [dict(r) for r in rows]
        return {
            "ok": True,
            "filter": {
                "status": norm_status,
                "tool_name": tool_name,
                "category": category,
                "severity": severity,
            },
            "status_counts": status_counts,
            "hotspots": hotspots,
            "returned_count": len(items),
            "items": items,
            "db_path": str(self.db_path),
        }

    def update_status(
        self,
        *,
        feedback_id: str,
        status: str,
        resolution_note: str = "",
    ) -> dict[str, Any]:
        fid = str(feedback_id or "").strip()
        if not fid:
            raise ValueError("Missing required parameter: feedback_id.")
        norm_status = str(status or "").strip().lower()
        if norm_status not in FEEDBACK_STATUSES:
            raise ValueError(f"Invalid status '{norm_status}'. Allowed: {FEEDBACK_STATUSES}")
        clean_note = redact_secrets(str(resolution_note or "").strip())[:2000]
        now = time.time()

        conn = self._connect()
        try:
            cur = conn.execute(
                "UPDATE feedback SET status = ?, resolution_note = ?, updated_at = ? WHERE feedback_id = ?",
                (norm_status, clean_note, now, fid),
            )
            if cur.rowcount == 0:
                return {"ok": False, "error": f"Feedback not found: {fid}"}
            conn.commit()
            row = conn.execute("SELECT * FROM feedback WHERE feedback_id = ?", (fid,)).fetchone()
        finally:
            conn.close()

        return {"ok": True, "feedback": dict(row) if row else {"feedback_id": fid, "status": norm_status}}

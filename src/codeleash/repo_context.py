"""Per-Repo Context Engine: Context Compiler, Glob-Scoped Rules, On-Demand Runbooks,
Per-Repo Persistent Operational Memory, Anti-Compaction Auto-Bootstrap, and Deterministic Operational Guards.
"""

from __future__ import annotations

import fnmatch
import hashlib
import json
import os
import re
import secrets
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from .config import open_sqlite_wal, redact_secrets
from .registry import ToolContext

DEFAULT_REPO_MEMORY_DIR = Path.home() / ".local" / "state" / "codeleash" / "repo_memory"
DEFAULT_MAX_DIGEST_CHARS = 3200
MAX_RULE_CHARS = 1800
MAX_RUNBOOK_CHARS = 12000

AUTONOMY_POLICY: dict[str, Any] = {
    "mode": "autonomous",
    "auto_execute_without_asking": [
        "local builds (cargo/swift/npm/docker build)",
        "declared repo scripts, fixture generators, and pipelines (job_start/verify_pipeline with subdir & pythonpath)",
        "tests, lint, typecheck, and compliance fixes",
        "independent subagent code review (subagent_review_prepare -> subagent -> subagent_review_record)",
        "git_commit on working branch, git_push on feature branches, and github_pr_create",
    ],
    "pause_only_on": [
        "production deploy or irreversible infra change",
        "merging into main/master or force-push",
        "destructive deletion of user data/volumes",
        "missing credentials/secrets or external auth wall",
        "technical solution & architecture decisions requiring user approval (DB schema/migrations, new dependencies, auth/security/deploy config, high-blast-radius changes, or plan_validate requires_user_decision=true)",
        "genuine product/architecture ambiguity",
    ],
}

VALID_MEMORY_CATEGORIES = frozenset({
    "product",
    "deploy",
    "workflow",
    "architecture",
    "tooling",
    "environment",
    "security",
    "general",
})
PRODUCT_CHARTER_CANDIDATES: tuple[str, ...] = (
    ".codeleash/product-charter.md",
    ".codeleash/charter.md",
)
VALID_MEMORY_PRIORITIES = frozenset({"critical", "high", "normal"})

_REPO_MEMORY_SCHEMA = """
CREATE TABLE IF NOT EXISTS repo_memories (
    memory_id TEXT PRIMARY KEY,
    project_dir TEXT NOT NULL,
    category TEXT NOT NULL DEFAULT 'general',
    title TEXT NOT NULL,
    content TEXT NOT NULL,
    globs_json TEXT NOT NULL DEFAULT '[]',
    tools_json TEXT NOT NULL DEFAULT '[]',
    priority TEXT NOT NULL DEFAULT 'high',
    must_follow INTEGER NOT NULL DEFAULT 1,
    violation_count INTEGER NOT NULL DEFAULT 0,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_repo_memories_project ON repo_memories(project_dir, priority, updated_at DESC);

CREATE TABLE IF NOT EXISTS runbook_reads (
    session_key TEXT NOT NULL,
    project_dir TEXT NOT NULL,
    runbook_name TEXT NOT NULL,
    content_hash TEXT NOT NULL,
    read_at REAL NOT NULL,
    PRIMARY KEY (session_key, project_dir, runbook_name)
);

CREATE TABLE IF NOT EXISTS context_deliveries (
    session_key TEXT NOT NULL,
    project_dir TEXT NOT NULL,
    context_hash TEXT NOT NULL,
    delivered_at REAL NOT NULL,
    PRIMARY KEY (session_key, project_dir)
);
"""

# Tools that should never be blocked by operational guards or trigger recursive auto-bootstrap
_GUARD_EXEMPT_TOOLS = frozenset({
    "list_allowed_roots",
    "reload_server",
    "repo_context_get",
    "repo_runbook_list",
    "repo_runbook_get",
    "repo_memory_upsert",
    "repo_memory_list",
    "repo_memory_delete",
    "promote_memory_to_guard",
    "subagent_review_prepare",
    "subagent_review_record",
    "conversation_list",
    "conversation_get",
    "conversation_upsert",
    "task_list",
    "task_upsert",
    "workflow_status",
    "list_policies",
    "submit_tool_feedback",
    "review_tool_feedback",
    "update_feedback_status",
})

_BOOTSTRAP_SKIP_TOOLS = frozenset({
    "list_allowed_roots",
    "reload_server",
    "repo_context_get",
    "repo_runbook_list",
    "repo_runbook_get",
    "repo_memory_upsert",
    "repo_memory_list",
    "repo_memory_delete",
    "promote_memory_to_guard",
    "subagent_review_prepare",
    "subagent_review_record",
    "submit_tool_feedback",
    "review_tool_feedback",
    "update_feedback_status",
    "job_status",
    "service_logs",
})

_ALWAYS_REFRESH_TOOLS = frozenset({
    "workflow_start",
    "project_overview",
})

_WRITE_TOOLS = frozenset({
    "apply_patch",
    "apply_batch_patch",
    "git_mv",
    "git_rm",
    "git_restore",
})


def _state_base_dir(ctx: ToolContext) -> Path:
    return ctx.config.audit_log_path.parent


def _norm_project_dir(project_dir: str) -> str:
    return os.path.realpath(project_dir)


def _norm_rel_path(project_dir: str, file_path: str) -> str:
    if not file_path:
        return ""
    root = _norm_project_dir(project_dir)
    if os.path.isabs(file_path):
        try:
            rel = os.path.relpath(os.path.realpath(file_path), root)
        except ValueError:
            rel = file_path
    else:
        rel = file_path
    return rel.replace("\\", "/").lstrip("./")


def match_glob_pattern(rel_path: str, pattern: str) -> bool:
    """Match a repo-relative path against a glob pattern, supporting ** recursive globs."""
    norm_path = rel_path.replace("\\", "/").strip("/")
    norm_pat = pattern.replace("\\", "/").strip("/")
    if not norm_pat:
        return False
    if norm_pat in ("*", "**", "**/*"):
        return True
    if fnmatch.fnmatch(norm_path, norm_pat):
        return True
    if "/" not in norm_pat and fnmatch.fnmatch(os.path.basename(norm_path), norm_pat):
        return True
    if "**" in norm_pat:
        regex_parts: list[str] = []
        i = 0
        n = len(norm_pat)
        while i < n:
            if norm_pat[i : i + 3] == "**/":
                regex_parts.append("(?:.+/)?")
                i += 3
            elif norm_pat[i : i + 2] == "**":
                regex_parts.append(".*")
                i += 2
            elif norm_pat[i] == "*":
                regex_parts.append("[^/]*")
                i += 1
            elif norm_pat[i] == "?":
                regex_parts.append("[^/]")
                i += 1
            else:
                regex_parts.append(re.escape(norm_pat[i]))
                i += 1
        try:
            return re.match("^" + "".join(regex_parts) + "$", norm_path) is not None
        except re.error:
            return False
    return False


def parse_frontmatter(raw_text: str) -> tuple[dict[str, Any], str]:
    """Parse lightweight YAML-subset frontmatter (--- ... ---) without external dependencies."""
    if not raw_text.startswith("---"):
        return {}, raw_text
    lines = raw_text.splitlines()
    if not lines or lines[0].strip() != "---":
        return {}, raw_text
    end_idx = -1
    for idx in range(1, len(lines)):
        if lines[idx].strip() == "---":
            end_idx = idx
            break
    if end_idx == -1:
        return {}, raw_text

    meta: dict[str, Any] = {}
    current_list_key: str | None = None
    for raw_line in lines[1:end_idx]:
        line = raw_line.rstrip()
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("- ") and current_list_key is not None:
            item = stripped[2:].strip().strip('"').strip("'")
            if item:
                meta.setdefault(current_list_key, []).append(item)
            continue
        if ":" not in stripped:
            current_list_key = None
            continue
        key, val = stripped.split(":", 1)
        key = key.strip()
        val = val.strip()
        if not key:
            continue
        if val == "":
            meta[key] = []
            current_list_key = key
            continue
        current_list_key = None
        if val.startswith("[") and val.endswith("]"):
            inner = val[1:-1].strip()
            if not inner:
                meta[key] = []
            else:
                meta[key] = [
                    part.strip().strip('"').strip("'")
                    for part in inner.split(",")
                    if part.strip().strip('"').strip("'")
                ]
        elif val.lower() in ("true", "yes"):
            meta[key] = True
        elif val.lower() in ("false", "no"):
            meta[key] = False
        else:
            cleaned = val.strip('"').strip("'")
            if key in ("globs", "paths", "triggers", "tools", "required_before_tools", "checklist") and "," in cleaned:
                meta[key] = [p.strip().strip('"').strip("'") for p in cleaned.split(",") if p.strip()]
            else:
                meta[key] = cleaned

    body = "\n".join(lines[end_idx + 1 :]).lstrip("\n")
    return meta, body


def _as_str_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        if not value.strip():
            return []
        if "," in value:
            return [v.strip() for v in value.split(",") if v.strip()]
        return [value.strip()]
    if isinstance(value, list):
        return [str(v).strip() for v in value if str(v).strip()]
    return []


def derive_session_key(ctx: ToolContext | None, args: dict[str, Any] | None = None) -> str:
    """Derive a stable per-conversation/session key so context survives turns and refreshes on compaction/new chat."""
    if isinstance(args, dict):
        for k in ("conversation_id", "session_id"):
            val = args.get(k)
            if isinstance(val, str) and val.strip():
                return f"conv:{val.strip()}"
    if ctx is not None and isinstance(ctx.meta, dict):
        for k in ("conversationId", "conversation_id", "sessionId", "session_id", "threadId", "thread_id"):
            val = ctx.meta.get(k)
            if isinstance(val, str) and val.strip():
                return f"meta:{val.strip()}"
    if ctx is not None and ctx.client_name:
        return f"client:{ctx.client_name}:{os.getpid()}"
    return f"proc:{os.getpid()}"


class RepoMemoryStore:
    """SQLite-backed durable Per-Repo Operational Memory + session runbook/context tracking."""

    def __init__(self, state_dir: Path | None = None) -> None:
        self.state_dir = state_dir or DEFAULT_REPO_MEMORY_DIR
        self.db_path = self.state_dir / "repo_memory.sqlite"

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = open_sqlite_wal(self.db_path, _REPO_MEMORY_SCHEMA)
        try:
            yield conn
        finally:
            conn.close()

    def _row_to_dict(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "memory_id": row["memory_id"],
            "project_dir": row["project_dir"],
            "category": row["category"],
            "title": row["title"],
            "content": row["content"],
            "globs": json.loads(row["globs_json"] or "[]"),
            "tools": json.loads(row["tools_json"] or "[]"),
            "priority": row["priority"],
            "must_follow": bool(row["must_follow"]),
            "violation_count": int(row["violation_count"] or 0),
            "source": "sqlite",
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def _load_repo_committed_memories(self, project_dir: str) -> list[dict[str, Any]]:
        """Read optional git-tracked .codeleash/repo-memory.json so team rules travel with the repo."""
        root = Path(_norm_project_dir(project_dir))
        mem_file = root / ".codeleash" / "repo-memory.json"
        if not mem_file.is_file():
            return []
        try:
            raw = json.loads(mem_file.read_text(encoding="utf-8"))
        except Exception:
            return []
        items = raw.get("memories") if isinstance(raw, dict) else raw
        if not isinstance(items, list):
            return []
        results: list[dict[str, Any]] = []
        for idx, item in enumerate(items):
            if not isinstance(item, dict):
                continue
            title = str(item.get("title") or "").strip()
            content = str(item.get("content") or "").strip()
            if not title or not content:
                continue
            mid = str(item.get("memory_id") or item.get("id") or f"repo_file_{idx + 1}")
            results.append(
                {
                    "memory_id": mid,
                    "project_dir": _norm_project_dir(project_dir),
                    "category": str(item.get("category") or "general").lower(),
                    "title": redact_secrets(title),
                    "content": redact_secrets(content),
                    "globs": _as_str_list(item.get("globs")),
                    "tools": _as_str_list(item.get("tools")),
                    "priority": str(item.get("priority") or "high").lower(),
                    "must_follow": bool(item.get("must_follow", True)),
                    "violation_count": int(item.get("violation_count", 0) or 0),
                    "source": ".codeleash/repo-memory.json",
                }
            )
        return results

    def upsert(
        self,
        *,
        project_dir: str,
        title: str,
        content: str,
        category: str = "general",
        globs: list[str] | None = None,
        tools: list[str] | None = None,
        priority: str = "high",
        must_follow: bool = True,
        memory_id: str | None = None,
        sync_to_repo_file: bool = False,
    ) -> dict[str, Any]:
        norm_dir = _norm_project_dir(project_dir)
        clean_title = redact_secrets(title.strip())
        clean_content = redact_secrets(content.strip())
        if not clean_title or not clean_content:
            raise ValueError("Both 'title' and 'content' are required.")
        cat = category.strip().lower() if category else "general"
        if cat not in VALID_MEMORY_CATEGORIES:
            cat = "general"
        prio = priority.strip().lower() if priority else "high"
        if prio not in VALID_MEMORY_PRIORITIES:
            prio = "high"
        glob_list = _as_str_list(globs)
        tool_list = _as_str_list(tools)
        now = time.time()
        mid = (memory_id or "").strip() or f"rmem_{int(now)}_{secrets.token_hex(4)}"

        with self._connect() as conn:
            existing = conn.execute(
                "SELECT memory_id, created_at, violation_count FROM repo_memories WHERE memory_id = ?",
                (mid,),
            ).fetchone()
            if existing:
                conn.execute(
                    """
                    UPDATE repo_memories
                    SET category = ?, title = ?, content = ?, globs_json = ?, tools_json = ?,
                        priority = ?, must_follow = ?, updated_at = ?
                    WHERE memory_id = ? AND project_dir = ?
                    """,
                    (
                        cat,
                        clean_title,
                        clean_content,
                        json.dumps(glob_list),
                        json.dumps(tool_list),
                        prio,
                        1 if must_follow else 0,
                        now,
                        mid,
                        norm_dir,
                    ),
                )
                created = False
            else:
                conn.execute(
                    """
                    INSERT INTO repo_memories (
                        memory_id, project_dir, category, title, content,
                        globs_json, tools_json, priority, must_follow,
                        violation_count, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)
                    """,
                    (
                        mid,
                        norm_dir,
                        cat,
                        clean_title,
                        clean_content,
                        json.dumps(glob_list),
                        json.dumps(tool_list),
                        prio,
                        1 if must_follow else 0,
                        now,
                        now,
                    ),
                )
                created = True
            conn.commit()
            row = conn.execute("SELECT * FROM repo_memories WHERE memory_id = ?", (mid,)).fetchone()
            record = self._row_to_dict(row)

        if sync_to_repo_file:
            self._sync_record_to_repo_file(norm_dir, record)
        return {"ok": True, "created": created, "memory": record}

    def _sync_record_to_repo_file(self, norm_dir: str, record: dict[str, Any]) -> None:
        mem_file = Path(norm_dir) / ".codeleash" / "repo-memory.json"
        mem_file.parent.mkdir(parents=True, exist_ok=True)
        existing_items: list[dict[str, Any]] = []
        if mem_file.is_file():
            try:
                raw = json.loads(mem_file.read_text(encoding="utf-8"))
                if isinstance(raw, dict) and isinstance(raw.get("memories"), list):
                    existing_items = [x for x in raw["memories"] if isinstance(x, dict)]
            except Exception:
                existing_items = []
        entry = {
            "memory_id": record["memory_id"],
            "category": record["category"],
            "title": record["title"],
            "content": record["content"],
            "globs": record["globs"],
            "tools": record["tools"],
            "priority": record["priority"],
            "must_follow": record["must_follow"],
        }
        replaced = False
        for i, item in enumerate(existing_items):
            if item.get("memory_id") == entry["memory_id"]:
                existing_items[i] = entry
                replaced = True
                break
        if not replaced:
            existing_items.append(entry)
        mem_file.write_text(
            json.dumps({"version": "1.0", "memories": existing_items}, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )

    def get_memory(self, project_dir: str, memory_id: str) -> dict[str, Any] | None:
        for rec in self.list_memories(project_dir):
            if rec["memory_id"] == memory_id:
                return rec
        return None

    def list_memories(
        self,
        project_dir: str,
        *,
        category: str | None = None,
        rel_path: str | None = None,
        tool_name: str | None = None,
        query: str | None = None,
    ) -> list[dict[str, Any]]:
        norm_dir = _norm_project_dir(project_dir)
        by_id: dict[str, dict[str, Any]] = {}
        for item in self._load_repo_committed_memories(norm_dir):
            by_id[item["memory_id"]] = item

        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM repo_memories WHERE project_dir = ? ORDER BY updated_at DESC",
                (norm_dir,),
            ).fetchall()
            for row in rows:
                rec = self._row_to_dict(row)
                by_id[rec["memory_id"]] = rec

        prio_rank = {"critical": 0, "high": 1, "normal": 2}
        q = (query or "").strip().lower()
        cat = (category or "").strip().lower()
        norm_rel = _norm_rel_path(norm_dir, rel_path) if rel_path else ""

        filtered: list[dict[str, Any]] = []
        for rec in by_id.values():
            if cat and rec["category"] != cat:
                continue
            if q and q not in f"{rec['title']} {rec['content']} {rec['category']}".lower():
                continue
            if norm_rel:
                globs = rec.get("globs") or []
                if globs and not any(match_glob_pattern(norm_rel, g) for g in globs):
                    continue
            if tool_name:
                tools = rec.get("tools") or []
                if tools and tool_name not in tools:
                    continue
            filtered.append(rec)

        filtered.sort(key=lambda r: (prio_rank.get(r["priority"], 2), 0 if r["must_follow"] else 1, r["title"]))
        return filtered

    def delete(self, project_dir: str, memory_id: str) -> dict[str, Any]:
        norm_dir = _norm_project_dir(project_dir)
        with self._connect() as conn:
            cur = conn.execute(
                "DELETE FROM repo_memories WHERE project_dir = ? AND memory_id = ?",
                (norm_dir, memory_id),
            )
            conn.commit()
            deleted = cur.rowcount > 0
        return {"ok": True, "deleted": deleted, "memory_id": memory_id}

    def mark_runbook_read(self, session_key: str, project_dir: str, runbook_name: str, content_hash: str) -> None:
        norm_dir = _norm_project_dir(project_dir)
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO runbook_reads (session_key, project_dir, runbook_name, content_hash, read_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(session_key, project_dir, runbook_name) DO UPDATE SET
                    content_hash = excluded.content_hash,
                    read_at = excluded.read_at
                """,
                (session_key, norm_dir, runbook_name, content_hash, time.time()),
            )
            conn.commit()

    def has_read_runbook(
        self, session_key: str, project_dir: str, runbook_name: str, expected_hash: str | None = None
    ) -> bool:
        norm_dir = _norm_project_dir(project_dir)
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT content_hash FROM runbook_reads
                WHERE session_key = ? AND project_dir = ? AND runbook_name = ?
                """,
                (session_key, norm_dir, runbook_name),
            ).fetchone()
        if row is None:
            return False
        if expected_hash and row["content_hash"] != expected_hash:
            return False
        return True

    def get_read_runbooks(self, session_key: str, project_dir: str) -> dict[str, str]:
        norm_dir = _norm_project_dir(project_dir)
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT runbook_name, content_hash FROM runbook_reads WHERE session_key = ? AND project_dir = ?",
                (session_key, norm_dir),
            ).fetchall()
        return {row["runbook_name"]: row["content_hash"] for row in rows}

    def should_deliver_context(self, session_key: str, project_dir: str, context_hash: str) -> bool:
        norm_dir = _norm_project_dir(project_dir)
        with self._connect() as conn:
            row = conn.execute(
                "SELECT context_hash FROM context_deliveries WHERE session_key = ? AND project_dir = ?",
                (session_key, norm_dir),
            ).fetchone()
        if row is None:
            return True
        return row["context_hash"] != context_hash

    def record_context_delivery(self, session_key: str, project_dir: str, context_hash: str) -> None:
        norm_dir = _norm_project_dir(project_dir)
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO context_deliveries (session_key, project_dir, context_hash, delivered_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(session_key, project_dir) DO UPDATE SET
                    context_hash = excluded.context_hash,
                    delivered_at = excluded.delivered_at
                """,
                (session_key, norm_dir, context_hash, time.time()),
            )
            conn.commit()


# Re-export compiler & operational guard APIs for 100% backward compatibility
from .repo_context_compiler import (  # noqa: E402, F401
    compile_repo_context,
    discover_runbooks,
    discover_scoped_rules,
    load_product_charter,
    match_scoped_rules,
)
from .repo_context_guards import (  # noqa: E402, F401
    _current_git_branch,
    _extract_command_text,
    _extract_target_rel_paths,
    _guard_block_response,
    evaluate_operational_guards,
    wrap_registry_with_repo_context,
)

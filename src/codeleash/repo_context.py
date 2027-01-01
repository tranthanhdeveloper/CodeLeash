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
from .policy import load_policy
from .quality_gate import QualityGateStore, compute_workspace_fingerprint
from .registry import Registry, ToolContext, ToolHandler
from .workflow import WorkflowStore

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


def discover_runbooks(project_dir: str) -> list[dict[str, Any]]:
    """Discover on-demand repo runbooks from .codeleash/runbooks/*.md and .claude/skills/*/SKILL.md."""
    root = Path(_norm_project_dir(project_dir))
    candidates: list[tuple[str, Path]] = []

    rb_dir = root / ".codeleash" / "runbooks"
    if rb_dir.is_dir():
        for p in sorted(rb_dir.glob("*.md")):
            if p.is_file():
                candidates.append((p.stem, p))

    skills_dir = root / ".claude" / "skills"
    if skills_dir.is_dir():
        for p in sorted(skills_dir.glob("*/SKILL.md")):
            if p.is_file():
                candidates.append((p.parent.name, p))

    seen: set[str] = set()
    runbooks: list[dict[str, Any]] = []
    for default_name, path in candidates:
        try:
            raw = redact_secrets(path.read_text(encoding="utf-8", errors="replace"))
        except OSError:
            continue
        meta, body = parse_frontmatter(raw)
        name = str(meta.get("name") or default_name).strip()
        if not name or name in seen:
            continue
        seen.add(name)
        content_hash = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]
        first_line = ""
        for ln in body.splitlines():
            s = ln.strip().lstrip("#").strip()
            if s:
                first_line = s[:140]
                break
        runbooks.append(
            {
                "name": name,
                "title": str(meta.get("title") or name),
                "description": str(meta.get("description") or first_line),
                "triggers": _as_str_list(meta.get("triggers")),
                "required_before_tools": _as_str_list(meta.get("required_before_tools")),
                "globs": _as_str_list(meta.get("globs") or meta.get("paths")),
                "checklist": _as_str_list(meta.get("checklist")),
                "rel_path": os.path.relpath(path, root).replace(os.sep, "/"),
                "content_hash": content_hash,
                "body": body,
            }
        )
    return runbooks


def discover_scoped_rules(project_dir: str) -> list[dict[str, Any]]:
    """Discover scoped rules from .codeleash/rules/*.md, .claude/rules/*.md, .cursor/rules/*.mdc, .agent/rules/*.md."""
    root = Path(_norm_project_dir(project_dir))
    rule_dirs = [
        (root / ".codeleash" / "rules", "*.md"),
        (root / ".claude" / "rules", "*.md"),
        (root / ".cursor" / "rules", "*.mdc"),
        (root / ".agent" / "rules", "*.md"),
    ]
    rules: list[dict[str, Any]] = []
    for directory, glob_pat in rule_dirs:
        if not directory.is_dir():
            continue
        for p in sorted(directory.glob(glob_pat)):
            if not p.is_file() or p.name.upper() == "README.MD":
                continue
            try:
                raw = redact_secrets(p.read_text(encoding="utf-8", errors="replace"))
            except OSError:
                continue
            meta, body = parse_frontmatter(raw)
            globs = _as_str_list(meta.get("globs") or meta.get("paths"))
            tools = _as_str_list(meta.get("tools") or meta.get("triggers"))
            always_apply = bool(meta.get("alwaysApply") or meta.get("always_apply"))
            body_trimmed = body.strip()
            if len(body_trimmed) > MAX_RULE_CHARS:
                body_trimmed = body_trimmed[:MAX_RULE_CHARS] + "\n... [truncated]"
            rules.append(
                {
                    "name": str(meta.get("name") or p.stem),
                    "description": str(meta.get("description") or ""),
                    "globs": globs,
                    "tools": tools,
                    "always_apply": always_apply,
                    "rel_path": os.path.relpath(p, root).replace(os.sep, "/"),
                    "content": body_trimmed,
                }
            )
    return rules


def match_scoped_rules(
    project_dir: str,
    *,
    rel_paths: list[str] | None = None,
    tool_name: str | None = None,
    store: RepoMemoryStore | None = None,
) -> list[dict[str, Any]]:
    """Return only the scoped rules & glob-scoped memories matching the target file(s) or tool."""
    norm_dir = _norm_project_dir(project_dir)
    norm_paths = [_norm_rel_path(norm_dir, p) for p in (rel_paths or []) if p]
    matched: list[dict[str, Any]] = []

    for rule in discover_scoped_rules(norm_dir):
        hit = False
        if rule["always_apply"] and not norm_paths and not tool_name:
            hit = True
        if norm_paths and rule["globs"]:
            if any(match_glob_pattern(rp, g) for rp in norm_paths for g in rule["globs"]):
                hit = True
        if tool_name and rule["tools"] and tool_name in rule["tools"]:
            hit = True
        if hit:
            matched.append(
                {
                    "source": rule["rel_path"],
                    "name": rule["name"],
                    "description": rule["description"],
                    "content": rule["content"],
                }
            )

    if store is not None:
        all_memories = store.list_memories(norm_dir)
        for mem in all_memories:
            globs = mem.get("globs") or []
            tools = mem.get("tools") or []
            hit = False
            if norm_paths and globs and any(match_glob_pattern(rp, g) for rp in norm_paths for g in globs):
                hit = True
            if tool_name and tools and tool_name in tools:
                hit = True
            if hit:
                matched.append(
                    {
                        "source": f"repo_memory:{mem['memory_id']}",
                        "name": f"[{mem['category'].upper()}] {mem['title']}",
                        "priority": mem["priority"],
                        "must_follow": mem["must_follow"],
                        "content": mem["content"],
                    }
                )
    return matched


def load_product_charter(project_dir: str, *, max_chars: int = 2400) -> dict[str, Any]:
    """Load the repo's Product & Operations Charter (.codeleash/product-charter.md or .codeleash/charter.md)."""
    norm_dir = _norm_project_dir(project_dir)
    root = Path(norm_dir)
    for rel in PRODUCT_CHARTER_CANDIDATES:
        p = root / rel
        if not p.is_file() or p.is_symlink():
            continue
        real_p = os.path.realpath(str(p))
        if not (real_p == norm_dir or real_p.startswith(norm_dir + os.sep)):
            continue
        try:
            text = redact_secrets(p.read_text(encoding="utf-8", errors="replace")).strip()
        except OSError:
            continue
        if not text:
            continue
        truncated = len(text) > max_chars
        content = text[:max_chars] + ("\n... [charter truncated]" if truncated else "")
        return {
            "found": True,
            "path": rel,
            "chars": len(text),
            "truncated": truncated,
            "content": content,
        }
    return {
        "found": False,
        "path": "",
        "chars": 0,
        "truncated": False,
        "content": "",
    }


def compile_repo_context(
    project_dir: str,
    *,
    rel_path: str | None = None,
    store: RepoMemoryStore | None = None,
    session_key: str | None = None,
    max_digest_chars: int = DEFAULT_MAX_DIGEST_CHARS,
    include_full: bool = False,
    subagent_review_gate: str | None = None,
    sandbox_mode: str | None = None,
) -> dict[str, Any]:
    """Compile a concise, token-budgeted, hierarchical Per-Repo Context Digest (Lớp 1-4)."""
    norm_dir = _norm_project_dir(project_dir)
    root = Path(norm_dir)
    mem_store = store or RepoMemoryStore()
    norm_rel = _norm_rel_path(norm_dir, rel_path) if rel_path else ""

    dirs_to_check: list[Path] = [root]
    if norm_rel:
        cur = root
        for part in Path(norm_rel).parent.parts:
            if part in ("", "."):
                continue
            cur = cur / part
            if cur.is_dir():
                dirs_to_check.append(cur)

    guardrail_sources: list[dict[str, Any]] = []
    digest_sections: list[str] = []
    budget_left = max_digest_chars if not include_full else 20000

    candidate_names = (
        ".codeleash/product-charter.md",
        ".codeleash/charter.md",
        ".codeleash/context.md",
        "AGENTS.md",
        "CLAUDE.md",
        ".agent/rules/README.md",
    )
    for idx, d in enumerate(dirs_to_check):
        for fname in candidate_names:
            if idx > 0 and fname.startswith("."):
                continue
            p = d / fname
            if not p.is_file():
                continue
            try:
                text = redact_secrets(p.read_text(encoding="utf-8", errors="replace")).strip()
            except OSError:
                continue
            if not text:
                continue
            rel = os.path.relpath(p, root).replace(os.sep, "/")
            guardrail_sources.append({"path": rel, "chars": len(text)})
            if budget_left > 120:
                chunk = text[:budget_left]
                if len(text) > budget_left:
                    chunk += "\n... [truncated; call repo_context_get(include_full=true) for full file]"
                digest_sections.append(f"## {rel}\n{chunk}")
                budget_left -= len(chunk)

    all_rules = discover_scoped_rules(norm_dir)
    always_rules = [r for r in all_rules if r["always_apply"]]
    for rule in always_rules:
        if budget_left > 120:
            chunk = rule["content"][: min(budget_left, 800)]
            digest_sections.append(f"## Rule: {rule['rel_path']}\n{chunk}")
            budget_left -= len(chunk)

    memories = mem_store.list_memories(norm_dir)
    always_memories = [
        m for m in memories
        if (not m.get("globs") and not m.get("tools")) or m["priority"] == "critical"
    ]
    if always_memories:
        mem_lines = []
        for m in always_memories[:12]:
            flag = "MUST" if m["must_follow"] else "NOTE"
            mem_lines.append(f"- [{flag}/{m['category']}] {m['title']}: {m['content']}")
        digest_sections.append("## Repo Operational Memory\n" + "\n".join(mem_lines))

    runbooks = discover_runbooks(norm_dir)
    read_map = mem_store.get_read_runbooks(session_key, norm_dir) if session_key else {}
    runbook_index = [
        {
            "name": rb["name"],
            "description": rb["description"],
            "triggers": rb["triggers"],
            "required_before_tools": rb["required_before_tools"],
            "read_in_session": read_map.get(rb["name"]) == rb["content_hash"],
        }
        for rb in runbooks
    ]

    policy = load_policy(norm_dir, norm_rel or None)
    op_guards = policy.get("operational_guards") or {}
    guards_summary = {
        "blocked_commands": [
            {
                "id": g.get("id", ""),
                "pattern": g.get("pattern", ""),
                "instead_do": g.get("instead_do", ""),
            }
            for g in (op_guards.get("blocked_commands") or [])
            if isinstance(g, dict)
        ],
        "protected_paths": [
            {
                "id": g.get("id", ""),
                "globs": g.get("globs", []),
                "require_runbook": g.get("require_runbook", ""),
                "block_direct_edit": bool(g.get("block_direct_edit", False)),
            }
            for g in (op_guards.get("protected_paths") or [])
            if isinstance(g, dict)
        ],
        "required_preconditions": [
            {
                "id": g.get("id", ""),
                "tools": g.get("tools", []),
                "require_runbook": g.get("require_runbook", ""),
                "require_quality_gate": bool(g.get("require_quality_gate", False)),
                "require_subagent_review": bool(g.get("require_subagent_review", False)),
            }
            for g in (op_guards.get("required_preconditions") or [])
            if isinstance(g, dict)
        ],
    }
    if subagent_review_gate is not None:
        guards_summary["subagent_review_gate"] = subagent_review_gate
    if sandbox_mode is not None:
        guards_summary["sandbox_mode"] = sandbox_mode

    digest_text = "\n\n".join(digest_sections)
    hash_input = json.dumps(
        {
            "digest": digest_text,
            "runbooks": [(r["name"], r["content_hash"]) for r in runbooks],
            "guards": guards_summary,
        },
        sort_keys=True,
    )
    context_hash = hashlib.sha256(hash_input.encode("utf-8")).hexdigest()[:16]

    has_context = bool(
        digest_sections
        or runbook_index
        or guards_summary["blocked_commands"]
        or guards_summary["protected_paths"]
        or guards_summary["required_preconditions"]
    )

    return {
        "project_dir": norm_dir,
        "has_context": has_context,
        "context_hash": context_hash,
        "guardrail_sources": guardrail_sources,
        "digest": digest_text,
        "scoped_rules_count": len(all_rules),
        "memories_count": len(memories),
        "runbook_index": runbook_index,
        "operational_guards": guards_summary,
        "autonomy_policy": AUTONOMY_POLICY,
    }


def _extract_command_text(tool_name: str, args: dict[str, Any]) -> str:
    """Reconstruct an inspectable command string from tool arguments for deterministic command guards."""
    if tool_name == "run_verify":
        binary = str(args.get("binary") or "").strip()
        raw_args = args.get("args") or []
        parts = [binary] + [str(a) for a in raw_args if a is not None]
        return " ".join(p for p in parts if p).strip()
    if tool_name in ("job_start", "docker_exec"):
        cmd = args.get("command")
        if isinstance(cmd, list):
            return " ".join(str(c) for c in cmd)
        return str(cmd or "").strip()
    if tool_name == "node_run_script":
        script = str(args.get("script") or "").strip()
        extra = args.get("args") or []
        parts = ["npm", "run", script] + [str(a) for a in extra]
        return " ".join(p for p in parts if p).strip()
    if tool_name == "docker_build":
        tag = str(args.get("tag") or "").strip()
        df = str(args.get("dockerfile") or "Dockerfile").strip()
        return f"docker build -f {df} -t {tag}".strip()
    if tool_name == "docker_compose_up":
        svcs = args.get("services") or []
        return "docker compose up " + " ".join(str(s) for s in svcs)
    if tool_name == "git_push":
        remote = str(args.get("remote") or "origin").strip()
        branch = str(args.get("branch") or "").strip()
        return f"git push {remote} {branch}".strip()
    if tool_name == "github_pr_merge":
        num = str(args.get("pr_number") or "").strip()
        method = str(args.get("method") or "squash").strip()
        return f"gh pr merge {num} --{method}".strip()
    return ""


def _extract_target_rel_paths(project_dir: str, tool_name: str, args: dict[str, Any]) -> list[str]:
    paths: list[str] = []
    fp = args.get("file_path")
    if isinstance(fp, str) and fp.strip():
        paths.append(_norm_rel_path(project_dir, fp))
    if tool_name == "apply_batch_patch" and isinstance(args.get("files"), list):
        for spec in args["files"]:
            if isinstance(spec, dict) and isinstance(spec.get("file_path"), str):
                paths.append(_norm_rel_path(project_dir, spec["file_path"]))
    if tool_name == "git_mv":
        for k in ("source", "destination"):
            v = args.get(k)
            if isinstance(v, str) and v.strip():
                paths.append(_norm_rel_path(project_dir, v))
    if tool_name in ("git_rm", "git_restore") and isinstance(args.get("paths"), list):
        for v in args["paths"]:
            if isinstance(v, str) and v.strip():
                paths.append(_norm_rel_path(project_dir, v))
    return list(dict.fromkeys(p for p in paths if p))


def _current_git_branch(project_dir: str, ctx: ToolContext) -> str:
    res = ctx.runner.run(["git", "rev-parse", "--abbrev-ref", "HEAD"], cwd=project_dir, timeout_sec=5)
    if res.get("ok"):
        branch = (res.get("stdout") or "").strip()
        if branch:
            return branch
    sym = ctx.runner.run(["git", "symbolic-ref", "--quiet", "--short", "HEAD"], cwd=project_dir, timeout_sec=5)
    if sym.get("ok"):
        return (sym.get("stdout") or "").strip()
    return ""


def _guard_block_response(
    *,
    guard_id: str,
    tool_name: str,
    message: str,
    instead_do: str = "",
    required_runbook: str = "",
    project_dir: str = "",
) -> dict[str, Any]:
    resp: dict[str, Any] = {
        "ok": False,
        "error_code": "OPERATIONAL_GUARD_BLOCKED",
        "guard_id": guard_id,
        "tool": tool_name,
        "error": message,
    }
    if instead_do:
        resp["instead_do"] = instead_do
    if required_runbook:
        resp["required_runbook"] = required_runbook
        resp["next_action"] = {
            "tool": "repo_runbook_get",
            "arguments": {"project_dir": project_dir, "name": required_runbook},
            "reason": f"Read and acknowledge the '{required_runbook}' runbook before running '{tool_name}'.",
        }
    return resp


def evaluate_operational_guards(
    *,
    tool_name: str,
    args: dict[str, Any],
    project_dir: str,
    ctx: ToolContext,
    store: RepoMemoryStore,
    session_key: str,
) -> dict[str, Any] | None:
    """Deterministically enforce .mcp-policy.json operational_guards & runbook required_before_tools.
    Returns a fail-closed error dict if blocked, or None if allowed.
    """
    if tool_name in _GUARD_EXEMPT_TOOLS:
        return None

    norm_dir = _norm_project_dir(project_dir)
    target_paths = _extract_target_rel_paths(norm_dir, tool_name, args)
    primary_rel = target_paths[0] if target_paths else None
    policy = load_policy(norm_dir, primary_rel)
    op_guards = policy.get("operational_guards") or {}
    cmd_text = _extract_command_text(tool_name, args)
    runbooks = {rb["name"]: rb for rb in discover_runbooks(norm_dir)}

    # 1. Runbook-declared required_before_tools
    for rb_name, rb in runbooks.items():
        if tool_name in rb.get("required_before_tools", []):
            if not store.has_read_runbook(session_key, norm_dir, rb_name, rb["content_hash"]):
                return _guard_block_response(
                    guard_id=f"runbook-required:{rb_name}",
                    tool_name=tool_name,
                    message=(
                        f"Repo runbook '{rb_name}' ({rb['rel_path']}) must be read before calling '{tool_name}'."
                    ),
                    instead_do=f"Call repo_runbook_get(project_dir='{norm_dir}', name='{rb_name}') first.",
                    required_runbook=rb_name,
                    project_dir=norm_dir,
                )

    # 2. blocked_commands
    for rule in op_guards.get("blocked_commands") or []:
        if not isinstance(rule, dict):
            continue
        allowed_tools = _as_str_list(rule.get("tools"))
        if allowed_tools and tool_name not in allowed_tools:
            continue
        pattern = str(rule.get("pattern") or "")
        if not pattern or not cmd_text:
            continue
        is_regex = bool(rule.get("is_regex", True))
        matched = False
        if is_regex:
            try:
                matched = re.search(pattern, cmd_text, re.IGNORECASE) is not None
            except re.error:
                matched = pattern.lower() in cmd_text.lower()
        else:
            matched = pattern.lower() in cmd_text.lower()
        if matched:
            return _guard_block_response(
                guard_id=str(rule.get("id") or "blocked-command"),
                tool_name=tool_name,
                message=str(rule.get("message") or f"Command '{cmd_text}' is blocked by repo operational policy."),
                instead_do=str(rule.get("instead_do") or ""),
                project_dir=norm_dir,
            )

    # 3. protected_paths (on write tools)
    if tool_name in _WRITE_TOOLS and target_paths:
        for rule in op_guards.get("protected_paths") or []:
            if not isinstance(rule, dict):
                continue
            globs = _as_str_list(rule.get("globs"))
            if not globs:
                continue
            hit_path = next((tp for tp in target_paths if any(match_glob_pattern(tp, g) for g in globs)), None)
            if not hit_path:
                continue
            if bool(rule.get("block_direct_edit", False)):
                return _guard_block_response(
                    guard_id=str(rule.get("id") or "protected-path"),
                    tool_name=tool_name,
                    message=str(
                        rule.get("message")
                        or f"Direct edits to protected path '{hit_path}' are blocked by repo policy."
                    ),
                    instead_do=str(rule.get("instead_do") or ""),
                    project_dir=norm_dir,
                )
            req_rb = str(rule.get("require_runbook") or "").strip()
            if req_rb:
                rb = runbooks.get(req_rb)
                expected_hash = rb["content_hash"] if rb else None
                if not store.has_read_runbook(session_key, norm_dir, req_rb, expected_hash):
                    return _guard_block_response(
                        guard_id=str(rule.get("id") or f"protected-path:{req_rb}"),
                        tool_name=tool_name,
                        message=str(
                            rule.get("message")
                            or f"Path '{hit_path}' requires reading runbook '{req_rb}' before editing."
                        ),
                        instead_do=f"Call repo_runbook_get(project_dir='{norm_dir}', name='{req_rb}') first.",
                        required_runbook=req_rb,
                        project_dir=norm_dir,
                    )

    # 4. required_preconditions
    for rule in op_guards.get("required_preconditions") or []:
        if not isinstance(rule, dict):
            continue
        tools = _as_str_list(rule.get("tools"))
        if tools and tool_name not in tools:
            continue
        cmd_pat = str(rule.get("command_pattern") or "").strip()
        if cmd_pat:
            if not cmd_text:
                continue
            try:
                if re.search(cmd_pat, cmd_text, re.IGNORECASE) is None:
                    continue
            except re.error:
                if cmd_pat.lower() not in cmd_text.lower():
                    continue
        gid = str(rule.get("id") or "required-precondition")
        custom_msg = str(rule.get("message") or "")
        instead_do = str(rule.get("instead_do") or "")

        req_rb = str(rule.get("require_runbook") or "").strip()
        if req_rb:
            rb = runbooks.get(req_rb)
            expected_hash = rb["content_hash"] if rb else None
            if not store.has_read_runbook(session_key, norm_dir, req_rb, expected_hash):
                return _guard_block_response(
                    guard_id=gid,
                    tool_name=tool_name,
                    message=custom_msg
                    or f"Precondition '{gid}' requires reading runbook '{req_rb}' before '{tool_name}'.",
                    instead_do=instead_do or f"Call repo_runbook_get(project_dir='{norm_dir}', name='{req_rb}') first.",
                    required_runbook=req_rb,
                    project_dir=norm_dir,
                )

        allowed_branches = _as_str_list(rule.get("allowed_branches"))
        blocked_branches = _as_str_list(rule.get("blocked_branches"))
        if allowed_branches or blocked_branches:
            cur_branch = _current_git_branch(norm_dir, ctx)
            if blocked_branches and any(match_glob_pattern(cur_branch, b) for b in blocked_branches):
                return _guard_block_response(
                    guard_id=gid,
                    tool_name=tool_name,
                    message=custom_msg
                    or f"'{tool_name}' is blocked on branch '{cur_branch}' by repo policy ({gid}).",
                    instead_do=instead_do or "Switch to an allowed branch before retrying.",
                    project_dir=norm_dir,
                )
            if allowed_branches and not any(match_glob_pattern(cur_branch, b) for b in allowed_branches):
                return _guard_block_response(
                    guard_id=gid,
                    tool_name=tool_name,
                    message=custom_msg
                    or f"'{tool_name}' is only allowed on branches {allowed_branches}, current branch is '{cur_branch}'.",
                    instead_do=instead_do or f"Checkout one of {allowed_branches} first.",
                    project_dir=norm_dir,
                )

        if bool(rule.get("require_quality_gate", False)):
            fp = compute_workspace_fingerprint(norm_dir, ctx.runner)
            gate_store = QualityGateStore(state_dir=_state_base_dir(ctx))
            status = gate_store.check(norm_dir, fp["fingerprint"])
            if not status.get("ready_to_push"):
                missing = ", ".join(status.get("missing_checks") or ["check_compliance", "run_verify_or_job"])
                return _guard_block_response(
                    guard_id=gid,
                    tool_name=tool_name,
                    message=custom_msg
                    or f"Precondition '{gid}' blocked '{tool_name}': missing verified Quality Gate stamps ({missing}) for current workspace.",
                    instead_do=instead_do or "Run check_compliance and verify_pipeline/run_verify on the current code before retrying.",
                    project_dir=norm_dir,
                )

        if bool(rule.get("require_subagent_review", False)):
            fp = compute_workspace_fingerprint(norm_dir, ctx.runner)
            gate_store = QualityGateStore(state_dir=_state_base_dir(ctx))
            status = gate_store.check(norm_dir, fp["fingerprint"])
            if not status.get("subagent_review_verified"):
                return _guard_block_response(
                    guard_id=gid,
                    tool_name=tool_name,
                    message=custom_msg
                    or (
                        f"Precondition '{gid}' blocked '{tool_name}': an independent subagent code review is required "
                        "for the current workspace diff before proceeding."
                    ),
                    instead_do=instead_do
                    or (
                        f"Call subagent_review_prepare(project_dir='{norm_dir}'), spawn a fresh read-only review subagent "
                        "to audit the diff, then record its verdict via subagent_review_record(reviewer_type='subagent')."
                    ),
                    project_dir=norm_dir,
                )

    # 5. Global default subagent code review gate (enabled by default for all repos via load_config)
    if tool_name in ("git_push", "github_pr_create") and ctx.config.subagent_review_gate_for(norm_dir) == "on":
        fp = compute_workspace_fingerprint(norm_dir, ctx.runner)
        gate_store = QualityGateStore(state_dir=_state_base_dir(ctx))
        status = gate_store.check(norm_dir, fp["fingerprint"])
        if not status.get("subagent_review_verified"):
            return _guard_block_response(
                guard_id="default-subagent-review-gate",
                tool_name=tool_name,
                message=(
                    f"Blocked '{tool_name}': independent subagent code review is enabled by default for all repos "
                    "and has not passed for the current workspace diff."
                ),
                instead_do=(
                    f"Call subagent_review_prepare(project_dir='{norm_dir}'), spawn a fresh read-only review subagent "
                    "to audit the diff, then record its verdict via subagent_review_record(reviewer_type='subagent')."
                ),
                project_dir=norm_dir,
            )

    return None


def wrap_registry_with_repo_context(registry: Registry) -> None:
    """Wrap all registered tool handlers with centralized Operational Guards + Anti-Compaction Repo Context Auto-Bootstrap."""
    for tool_name, spec in list(registry._tools.items()):
        original_handler = spec.handler

        def _make_wrapped(tname: str, fn: ToolHandler) -> ToolHandler:
            def _wrapped(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
                raw_dir = args.get("project_dir") if isinstance(args, dict) else None
                resolved_dir: str | None = None
                if isinstance(raw_dir, str) and raw_dir.strip():
                    try:
                        resolved_dir = ctx.guard.resolve_dir(raw_dir)
                    except Exception:
                        resolved_dir = None

                store = RepoMemoryStore(_state_base_dir(ctx) / "repo_memory")
                session_key = derive_session_key(ctx, args)

                # Pre-hook: Deterministic Operational & Deploy Guards (fail-closed)
                if resolved_dir is not None:
                    blocked = evaluate_operational_guards(
                        tool_name=tname,
                        args=args if isinstance(args, dict) else {},
                        project_dir=resolved_dir,
                        ctx=ctx,
                        store=store,
                        session_key=session_key,
                    )
                    if blocked is not None:
                        return blocked

                result = fn(args, ctx)

                # Auto-progress active workflow DAG steps based on real tool execution (even on failing reproduce tests)
                if resolved_dir is not None and isinstance(result, dict):
                    try:
                        cid_hint = ""
                        if isinstance(args, dict) and isinstance(args.get("conversation_id"), str):
                            cid_hint = args["conversation_id"]
                        elif isinstance(ctx.meta, dict):
                            for k in ("conversationId", "conversation_id"):
                                if isinstance(ctx.meta.get(k), str) and ctx.meta[k].strip():
                                    cid_hint = ctx.meta[k].strip()
                                    break
                        wf_store = WorkflowStore(state_dir=_state_base_dir(ctx))
                        wf_store.auto_progress_for_tool(
                            project_dir=resolved_dir,
                            tool_name=tname,
                            ok=bool(result.get("ok", True)),
                            conversation_id=cid_hint,
                            result=result,
                        )
                    except Exception:
                        pass

                # Post-hook: Anti-Compaction Repo Context Auto-Bootstrap + Glob-Scoped Rule Injection
                if resolved_dir is None or not isinstance(result, dict) or not result.get("ok", True):
                    return result

                try:
                    target_paths = _extract_target_rel_paths(
                        resolved_dir, tname, args if isinstance(args, dict) else {}
                    )
                    if tname not in _BOOTSTRAP_SKIP_TOOLS:
                        compiled = compile_repo_context(
                            resolved_dir,
                            rel_path=target_paths[0] if target_paths else None,
                            store=store,
                            session_key=session_key,
                            subagent_review_gate=ctx.config.subagent_review_gate_for(resolved_dir),
                            sandbox_mode=ctx.config.sandbox_mode_for(resolved_dir),
                        )
                        if compiled["has_context"] and (
                            tname in _ALWAYS_REFRESH_TOOLS
                            or store.should_deliver_context(session_key, resolved_dir, compiled["context_hash"])
                        ):
                            store.record_context_delivery(session_key, resolved_dir, compiled["context_hash"])
                            result["_repo_context"] = {
                                "auto_injected": True,
                                "context_hash": compiled["context_hash"],
                                "sources": [s["path"] for s in compiled["guardrail_sources"]],
                                "digest": compiled["digest"],
                                "runbooks": compiled["runbook_index"],
                                "operational_guards": compiled["operational_guards"],
                                "autonomy_policy": compiled["autonomy_policy"],
                            }

                    if target_paths or tname not in _BOOTSTRAP_SKIP_TOOLS:
                        scoped = match_scoped_rules(
                            resolved_dir,
                            rel_paths=target_paths,
                            tool_name=tname,
                            store=store,
                        )
                        if scoped:
                            result["_scoped_rules"] = scoped
                except Exception:
                    pass

                return result

            return _wrapped

        spec.handler = _make_wrapped(tool_name, original_handler)

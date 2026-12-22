"""Evidence-based, anti-rot Bug Lesson Store, Two-Sided Rule Gate, and Regression Test Integrity Checker."""

from __future__ import annotations

import fnmatch
import json
import os
import re
import secrets
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

from .config import redact_secrets

DEFAULT_LESSONS_DIR = Path.home() / ".local" / "state" / "local-dev-mcp" / "lessons"
DEFAULT_TTL_DAYS = 60

_TEST_FILE_PATTERNS = (
    "test_*.py",
    "*_test.py",
    "*.test.ts",
    "*.test.tsx",
    "*.test.js",
    "*.test.jsx",
    "*.spec.ts",
    "*.spec.tsx",
    "*.spec.js",
    "*.spec.jsx",
    "*Tests.swift",
    "*Test.swift",
    "*_test.go",
)

_TEST_DEF_RE = re.compile(
    r"^\s*(?:async\s+)?(?:def\s+test_\w+|func\s+test\w+\s*\(|func\s+Test\w+\s*\(|(?:it|test)\s*\()",
    re.MULTILINE,
)
_ASSERTION_RE = re.compile(
    r"\b(?:assert\b|self\.assert\w*\(|expect\s*\(|XCTAssert\w*\(|#expect\s*\(|t\.(?:Error|Fatal|Fail)\w*\()",
)
_SKIP_RE = re.compile(
    r"(?:@(?:unittest|pytest\.mark)\.skip\w*|\b(?:it|test|describe)\.skip\s*\(|\bx(?:it|test)\s*\(|\bXCTSkip\b|\bt\.Skip\s*\()",
)


def is_test_file(rel_path: str) -> bool:
    base = os.path.basename(rel_path)
    return any(fnmatch.fnmatch(base, pat) for pat in _TEST_FILE_PATTERNS)


def check_test_regression_integrity(rel_path: str, before_text: str, after_text: str) -> list[dict[str, Any]]:
    """Detect when an edit to an existing test file removes tests, weakens assertions, or introduces skips."""
    if not before_text or not is_test_file(rel_path):
        return []

    warnings: list[dict[str, Any]] = []
    before_tests = len(_TEST_DEF_RE.findall(before_text))
    after_tests = len(_TEST_DEF_RE.findall(after_text))
    if after_tests < before_tests:
        warnings.append(
            {
                "rule": "regression_test_removed",
                "severity": "warning",
                "file": rel_path,
                "message": (
                    f"Test count in '{rel_path}' decreased from {before_tests} to {after_tests}. "
                    "Verify you are fixing the bug rather than deleting an existing regression test."
                ),
            }
        )

    before_asserts = len(_ASSERTION_RE.findall(before_text))
    after_asserts = len(_ASSERTION_RE.findall(after_text))
    if after_asserts < before_asserts:
        warnings.append(
            {
                "rule": "regression_assertion_weakened",
                "severity": "warning",
                "file": rel_path,
                "message": (
                    f"Assertion count in '{rel_path}' decreased from {before_asserts} to {after_asserts}. "
                    "Avoid weakening existing test assertions to make a patch pass."
                ),
            }
        )

    before_skips = len(_SKIP_RE.findall(before_text))
    after_skips = len(_SKIP_RE.findall(after_text))
    if after_skips > before_skips:
        warnings.append(
            {
                "rule": "regression_test_skipped",
                "severity": "warning",
                "file": rel_path,
                "message": (
                    f"New skip marker(s) added in '{rel_path}' ({before_skips} -> {after_skips}). "
                    "Do not bypass failing regression tests by skipping them."
                ),
            }
        )

    return warnings


def validate_two_sided_regex(pattern: str, bad_example: str, good_example: str) -> dict[str, Any]:
    """Enforce Two-Sided Rule Gate: pattern MUST match bad_example and MUST NOT match good_example."""
    if not pattern or not pattern.strip():
        raise ValueError("anti_pattern_regex must be a non-empty regex string.")
    if not bad_example or not bad_example.strip():
        raise ValueError("Two-Sided Rule Gate requires a non-empty 'bad_example' that the regex must catch.")
    if not good_example or not good_example.strip():
        raise ValueError("Two-Sided Rule Gate requires a non-empty 'good_example' that the regex must allow.")
    try:
        compiled = re.compile(pattern)
    except re.error as exc:
        raise ValueError(f"Invalid regex '{pattern}': {exc}") from exc

    if compiled.search(bad_example) is None:
        raise ValueError(
            "Two-Sided Rule Gate failed (Negative Prevention): 'anti_pattern_regex' did NOT match 'bad_example'."
        )
    if compiled.search(good_example) is not None:
        raise ValueError(
            "Two-Sided Rule Gate failed (Positive Completion): 'anti_pattern_regex' falsely matched 'good_example'. "
            "Tighten the regex to prevent false positives."
        )
    return {"ok": True, "pattern": pattern}


def _is_concrete_path(anchor: str) -> bool:
    return not any(ch in anchor for ch in ("*", "?", "["))


def _matches_file_anchor(rel_path: str, anchor: str) -> bool:
    norm_rel = rel_path.replace("\\", "/").lstrip("./")
    norm_anc = anchor.replace("\\", "/").lstrip("./")
    if norm_rel == norm_anc:
        return True
    if fnmatch.fnmatch(norm_rel, norm_anc):
        return True
    if "/" not in norm_anc and fnmatch.fnmatch(os.path.basename(norm_rel), norm_anc):
        return True
    return False


_LESSONS_INIT_LOCK = threading.Lock()
_INITIALIZED_LESSONS_DBS: set[str] = set()


class LessonStore:
    """SQLite WAL store for verified, anchored, TTL-governed bug lessons."""

    def __init__(self, state_dir: Path | None = None) -> None:
        base = (state_dir / "lessons") if state_dir is not None else DEFAULT_LESSONS_DIR
        base.mkdir(parents=True, exist_ok=True)
        self.db_path = base / "lessons.sqlite"

    def _connect(self) -> sqlite3.Connection:
        db_key = str(self.db_path.resolve())
        need_init = db_key not in _INITIALIZED_LESSONS_DBS or not self.db_path.is_file()
        if need_init:
            with _LESSONS_INIT_LOCK:
                if db_key not in _INITIALIZED_LESSONS_DBS or not self.db_path.is_file():
                    self.db_path.parent.mkdir(parents=True, exist_ok=True)
                    init_conn = sqlite3.connect(str(self.db_path), timeout=10.0)
                    try:
                        init_conn.execute("PRAGMA busy_timeout=10000")
                        init_conn.execute("PRAGMA journal_mode=WAL")
                        init_conn.execute("PRAGMA synchronous=NORMAL")
                        init_conn.execute(
                            """
                            CREATE TABLE IF NOT EXISTS lessons (
                                lesson_id TEXT PRIMARY KEY,
                                project_dir TEXT NOT NULL,
                                scope TEXT NOT NULL,
                                title TEXT NOT NULL,
                                symptom TEXT NOT NULL,
                                error_signature TEXT NOT NULL,
                                root_cause TEXT NOT NULL,
                                instead_do TEXT NOT NULL,
                                file_anchors_json TEXT NOT NULL,
                                symbol_anchors_json TEXT NOT NULL,
                                anti_pattern_regex TEXT NOT NULL,
                                bad_example TEXT NOT NULL,
                                good_example TEXT NOT NULL,
                                severity TEXT NOT NULL,
                                status TEXT NOT NULL,
                                hit_count INTEGER NOT NULL DEFAULT 0,
                                ttl_days INTEGER NOT NULL DEFAULT 60,
                                expires_at REAL NOT NULL,
                                created_at REAL NOT NULL,
                                updated_at REAL NOT NULL
                            )
                            """
                        )
                        init_conn.execute("CREATE INDEX IF NOT EXISTS idx_lessons_proj_status ON lessons(project_dir, status)")
                        init_conn.commit()
                    finally:
                        init_conn.close()
                    _INITIALIZED_LESSONS_DBS.add(db_key)
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=10000")
        return conn

    def _row_to_dict(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "lesson_id": row["lesson_id"],
            "project_dir": row["project_dir"],
            "scope": row["scope"],
            "title": row["title"],
            "symptom": row["symptom"],
            "error_signature": row["error_signature"],
            "root_cause": row["root_cause"],
            "instead_do": row["instead_do"],
            "file_anchors": json.loads(row["file_anchors_json"]),
            "symbol_anchors": json.loads(row["symbol_anchors_json"]),
            "anti_pattern_regex": row["anti_pattern_regex"],
            "severity": row["severity"],
            "status": row["status"],
            "hit_count": int(row["hit_count"]),
            "ttl_days": int(row["ttl_days"]),
            "expires_at": row["expires_at"],
            "updated_at": row["updated_at"],
        }

    def record(
        self,
        *,
        project_dir: str,
        title: str,
        symptom: str,
        root_cause: str,
        instead_do: str,
        file_anchors: list[str] | None = None,
        symbol_anchors: list[str] | None = None,
        error_signature: str = "",
        anti_pattern_regex: str = "",
        bad_example: str = "",
        good_example: str = "",
        scope: str = "project",
        severity: str = "warn",
        ttl_days: int = DEFAULT_TTL_DAYS,
    ) -> dict[str, Any]:
        clean_title = redact_secrets(title.strip())[:140]
        clean_symptom = redact_secrets(symptom.strip())[:300]
        clean_root = redact_secrets(root_cause.strip())[:400]
        clean_instead = redact_secrets(instead_do.strip())[:400]
        clean_sig = redact_secrets(error_signature.strip())[:160]

        if not clean_title:
            raise ValueError("Missing required parameter: title.")
        if not clean_root:
            raise ValueError("Missing required parameter: root_cause.")
        if not clean_instead:
            raise ValueError(
                "Missing required parameter: instead_do. Deny-only lessons ('Never do X') without "
                "a concrete alternative ('Always do Y instead') are rejected."
            )

        norm_files = [
            f.strip().replace("\\", "/").lstrip("./")
            for f in (file_anchors or [])
            if isinstance(f, str) and f.strip()
        ][:10]
        norm_syms = [s.strip() for s in (symbol_anchors or []) if isinstance(s, str) and s.strip()][:10]

        if not norm_files and not norm_syms and not clean_sig:
            raise ValueError(
                "Precision-First policy requires at least one anchor: 'file_anchors', 'symbol_anchors', or 'error_signature'."
            )

        clean_regex = anti_pattern_regex.strip()
        clean_bad = redact_secrets(bad_example.strip())[:500]
        clean_good = redact_secrets(good_example.strip())[:500]
        if clean_regex:
            validate_two_sided_regex(clean_regex, clean_bad, clean_good)

        clean_scope = scope.strip().lower()
        if clean_scope not in {"project", "global"}:
            raise ValueError("scope must be 'project' or 'global'.")
        clean_sev = severity.strip().lower()
        if clean_sev not in {"warn", "block"}:
            raise ValueError("severity must be 'warn' or 'block'.")
        eff_ttl = max(7, min(int(ttl_days), 365))

        now = time.time()
        expires_at = now + eff_ttl * 86400.0
        proj_key = "__global__" if clean_scope == "global" else os.path.realpath(project_dir)
        lesson_id = f"les_{int(now)}_{secrets.token_hex(4)}"

        conn = self._connect()
        try:
            conn.execute(
                """
                INSERT INTO lessons (
                    lesson_id, project_dir, scope, title, symptom, error_signature, root_cause, instead_do,
                    file_anchors_json, symbol_anchors_json, anti_pattern_regex, bad_example, good_example,
                    severity, status, hit_count, ttl_days, expires_at, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', 0, ?, ?, ?, ?)
                """,
                (
                    lesson_id,
                    proj_key,
                    clean_scope,
                    clean_title,
                    clean_symptom,
                    clean_sig,
                    clean_root,
                    clean_instead,
                    json.dumps(norm_files),
                    json.dumps(norm_syms),
                    clean_regex,
                    clean_bad,
                    clean_good,
                    clean_sev,
                    eff_ttl,
                    expires_at,
                    now,
                    now,
                ),
            )
            conn.commit()
            row = conn.execute("SELECT * FROM lessons WHERE lesson_id = ?", (lesson_id,)).fetchone()
        finally:
            conn.close()

        return {"ok": True, "lesson": self._row_to_dict(row)}

    def _prune_stale_row(self, conn: sqlite3.Connection, row: sqlite3.Row, project_dir: str, now: float) -> bool:
        """Return True if row is stale (expired TTL or all concrete file anchors deleted) and mark it stale."""
        if float(row["expires_at"]) < now:
            conn.execute("UPDATE lessons SET status = 'stale', updated_at = ? WHERE lesson_id = ?", (now, row["lesson_id"]))
            return True

        if row["scope"] == "project":
            file_anchors = json.loads(row["file_anchors_json"])
            concrete = [a for a in file_anchors if _is_concrete_path(a)]
            if concrete:
                root = os.path.realpath(project_dir)
                if not any(os.path.exists(os.path.join(root, rel)) for rel in concrete):
                    conn.execute("UPDATE lessons SET status = 'stale', updated_at = ? WHERE lesson_id = ?", (now, row["lesson_id"]))
                    return True
        return False

    def match_for_file(
        self,
        project_dir: str,
        rel_path: str,
        *,
        limit: int = 2,
    ) -> list[dict[str, Any]]:
        """High-precision injection for read_file: return <=2 compact warnings anchored to this exact file/glob."""
        norm_dir = os.path.realpath(project_dir)
        now = time.time()
        conn = self._connect()
        matches: list[dict[str, Any]] = []
        pruned = False
        try:
            rows = conn.execute(
                "SELECT * FROM lessons WHERE status = 'active' AND project_dir IN (?, '__global__') ORDER BY hit_count DESC, updated_at DESC",
                (norm_dir,),
            ).fetchall()
            for row in rows:
                if self._prune_stale_row(conn, row, norm_dir, now):
                    pruned = True
                    continue
                anchors = json.loads(row["file_anchors_json"])
                if any(_matches_file_anchor(rel_path, a) for a in anchors):
                    matches.append(
                        {
                            "lesson_id": row["lesson_id"],
                            "title": row["title"],
                            "instead_do": row["instead_do"],
                            "hit_count": int(row["hit_count"]),
                        }
                    )
                    if len(matches) >= limit:
                        break
            if pruned:
                conn.commit()
        finally:
            conn.close()
        return matches

    def match_for_failures(
        self,
        project_dir: str,
        parsed_failures: dict[str, Any],
        *,
        limit: int = 2,
    ) -> list[dict[str, Any]]:
        """High-precision Déjà Vu Match on test/lint failure: match exact error_signature or failing file."""
        failures = parsed_failures.get("failures") or []
        if not failures:
            return []

        norm_dir = os.path.realpath(project_dir)
        now = time.time()
        conn = self._connect()
        matches: list[dict[str, Any]] = []
        mutated = False
        try:
            rows = conn.execute(
                "SELECT * FROM lessons WHERE status = 'active' AND project_dir IN (?, '__global__') ORDER BY hit_count DESC, updated_at DESC",
                (norm_dir,),
            ).fetchall()
            for row in rows:
                if self._prune_stale_row(conn, row, norm_dir, now):
                    mutated = True
                    continue
                sig = (row["error_signature"] or "").strip().lower()
                anchors = json.loads(row["file_anchors_json"])
                matched_reason = ""
                for f in failures:
                    f_file = str(f.get("file") or "")
                    f_code = str(f.get("code") or "").lower()
                    f_msg = str(f.get("message") or "").lower()
                    sig_hit = bool(sig) and (sig == f_code or sig in f_msg)
                    file_hit = bool(f_file) and any(_matches_file_anchor(f_file, a) for a in anchors)
                    if sig_hit and (not anchors or file_hit):
                        matched_reason = f"error_signature '{row['error_signature']}'"
                        break
                    if file_hit and not sig:
                        matched_reason = f"file anchor '{f_file}'"
                        break

                if matched_reason:
                    new_hits = int(row["hit_count"]) + 1
                    new_exp = now + int(row["ttl_days"]) * 86400.0
                    conn.execute(
                        "UPDATE lessons SET hit_count = ?, expires_at = ?, updated_at = ? WHERE lesson_id = ?",
                        (new_hits, new_exp, now, row["lesson_id"]),
                    )
                    mutated = True
                    matches.append(
                        {
                            "lesson_id": row["lesson_id"],
                            "matched_by": matched_reason,
                            "title": row["title"],
                            "root_cause": row["root_cause"],
                            "instead_do": row["instead_do"],
                            "hit_count": new_hits,
                        }
                    )
                    if len(matches) >= limit:
                        break
            if mutated:
                conn.commit()
        finally:
            conn.close()
        return matches

    def search(
        self,
        *,
        project_dir: str | None = None,
        query: str = "",
        include_stale: bool = False,
        limit: int = 20,
    ) -> dict[str, Any]:
        now = time.time()
        norm_dir = os.path.realpath(project_dir) if project_dir else None
        conn = self._connect()
        pruned_count = 0
        items: list[dict[str, Any]] = []
        try:
            if norm_dir:
                rows = conn.execute(
                    "SELECT * FROM lessons WHERE project_dir IN (?, '__global__') ORDER BY hit_count DESC, updated_at DESC",
                    (norm_dir,),
                ).fetchall()
            else:
                rows = conn.execute("SELECT * FROM lessons ORDER BY hit_count DESC, updated_at DESC").fetchall()

            q_low = query.strip().lower()
            for row in rows:
                st = row["status"]
                if st == "active" and norm_dir:
                    if self._prune_stale_row(conn, row, norm_dir, now):
                        st = "stale"
                        pruned_count += 1
                if not include_stale and st != "active":
                    continue
                d = self._row_to_dict(row)
                d["status"] = st
                if q_low:
                    hay = f"{d['title']} {d['symptom']} {d['root_cause']} {d['instead_do']} {d['error_signature']} {' '.join(d['file_anchors'])}".lower()
                    if q_low not in hay:
                        continue
                items.append(d)
                if len(items) >= limit:
                    break
            if pruned_count:
                conn.commit()
        finally:
            conn.close()
        return {
            "ok": True,
            "count": len(items),
            "pruned_stale": pruned_count,
            "lessons": items,
        }

    def get(self, lesson_id: str) -> dict[str, Any] | None:
        conn = self._connect()
        try:
            row = conn.execute("SELECT * FROM lessons WHERE lesson_id = ?", (lesson_id.strip(),)).fetchone()
        finally:
            conn.close()
        return self._row_to_dict(row) if row else None

    def mark_status(self, lesson_id: str, status: str) -> dict[str, Any]:
        if status not in {"active", "stale", "promoted", "resolved"}:
            raise ValueError(f"Unsupported status: {status}")
        now = time.time()
        conn = self._connect()
        try:
            cur = conn.execute(
                "UPDATE lessons SET status = ?, updated_at = ? WHERE lesson_id = ?",
                (status, now, lesson_id.strip()),
            )
            conn.commit()
            if cur.rowcount == 0:
                return {"ok": False, "error": f"Lesson not found: {lesson_id}"}
            row = conn.execute("SELECT * FROM lessons WHERE lesson_id = ?", (lesson_id.strip(),)).fetchone()
        finally:
            conn.close()
        return {"ok": True, "lesson": self._row_to_dict(row)}

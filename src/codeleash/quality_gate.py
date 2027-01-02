"""Stateful Quality Gate: tracks verified compliance & test/verify stamps per workspace fingerprint."""

from __future__ import annotations

import hashlib
import os
import sqlite3
import time
from pathlib import Path
from typing import Any

from .config import open_sqlite_wal
from .runner import CommandRunner

DEFAULT_GATE_DIR = Path.home() / ".local" / "state" / "codeleash" / "quality_gate"


_IGNORED_UNTRACKED_PARTS = frozenset({
    ".worktrees",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".build",
    "DerivedData",
    "node_modules",
    ".next",
    ".turbo",
    "htmlcov",
})
_IGNORED_UNTRACKED_NAMES = frozenset({".DS_Store", ".coverage", "coverage.xml", ".coverage.xml"})


def _is_ignorable_untracked(rel_path: str) -> bool:
    norm = rel_path.replace("\\", "/").strip("/")
    parts = norm.split("/")
    if any(p in _IGNORED_UNTRACKED_PARTS for p in parts):
        return True
    base = parts[-1] if parts else norm
    if base in _IGNORED_UNTRACKED_NAMES or base.endswith((".pyc", ".pyo")):
        return True
    return False


def compute_workspace_fingerprint(project_dir: str, runner: CommandRunner | None = None) -> dict[str, Any]:
    """Compute a fast deterministic hash of the current repo state (HEAD + staged/unstaged/untracked changes)."""
    root = os.path.realpath(project_dir)
    h = hashlib.sha256()
    is_git = (Path(root) / ".git").exists()

    if is_git and runner is not None:
        head_res = runner.run(["git", "rev-parse", "HEAD"], cwd=root, timeout_sec=10)
        head_sha = (head_res.get("stdout") or "").strip() if head_res.get("ok") else "NO_HEAD"
        status_res = runner.run(["git", "status", "--porcelain=v1", "-uall"], cwd=root, timeout_sec=10)
        raw_status = (status_res.get("stdout") or "") if status_res.get("ok") else ""
        diff_res = runner.run(["git", "diff", "HEAD"], cwd=root, timeout_sec=15)
        diff_txt = (diff_res.get("stdout") or "") if diff_res.get("ok") else ""

        filtered_status_lines: list[str] = []
        untracked_rels: list[str] = []
        for line in raw_status.splitlines():
            if line.startswith("?? "):
                rel = line[3:].strip().strip('"')
                if _is_ignorable_untracked(rel):
                    continue
                untracked_rels.append(rel)
            filtered_status_lines.append(line)

        status_txt = "\n".join(filtered_status_lines)
        h.update(f"git:{head_sha}\n".encode("utf-8"))
        h.update(status_txt.encode("utf-8", errors="replace"))
        h.update(b"\n---DIFF---\n")
        h.update(diff_txt.encode("utf-8", errors="replace"))

        # Include non-cache untracked files so edits to new files invalidate stamps
        for rel in untracked_rels:
            full = os.path.join(root, rel)
            try:
                st = os.stat(full)
                h.update(f"\n??:{rel}:{st.st_mtime_ns}:{st.st_size}".encode("utf-8"))
            except OSError:
                pass

        return {
            "fingerprint": h.hexdigest()[:24],
            "head": head_sha[:12],
            "dirty": bool(status_txt.strip()),
            "is_git": True,
        }

    # Non-git fallback: hash top-level & nested source mtimes/sizes
    count = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in {".git", ".worktrees", "node_modules", "__pycache__", ".venv", "venv", "dist", ".build"})
        for fn in sorted(filenames):
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, root)
            try:
                st = os.stat(full)
                h.update(f"{rel}:{st.st_mtime_ns}:{st.st_size}\n".encode("utf-8"))
                count += 1
                if count >= 2000:
                    break
            except OSError:
                continue
        if count >= 2000:
            break

    return {
        "fingerprint": h.hexdigest()[:24],
        "head": None,
        "dirty": False,
        "is_git": False,
    }


_GATE_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS stamps (
    project_dir TEXT NOT NULL,
    kind TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    passed INTEGER NOT NULL,
    detail TEXT NOT NULL,
    updated_at REAL NOT NULL,
    PRIMARY KEY (project_dir, kind)
);
"""


class QualityGateStore:
    """SQLite WAL store recording verified compliance & test runs tied to workspace fingerprints."""

    def __init__(self, state_dir: Path | None = None) -> None:
        base = (state_dir / "quality_gate") if state_dir is not None else DEFAULT_GATE_DIR
        base.mkdir(parents=True, exist_ok=True)
        self.db_path = base / "gate.sqlite"

    def _connect(self) -> sqlite3.Connection:
        return open_sqlite_wal(self.db_path, _GATE_SCHEMA_SQL)

    def record(
        self,
        *,
        project_dir: str,
        kind: str,
        fingerprint: str,
        passed: bool,
        detail: str = "",
    ) -> None:
        norm_dir = os.path.realpath(project_dir)
        now = time.time()
        conn = self._connect()
        try:
            conn.execute(
                """
                INSERT OR REPLACE INTO stamps (project_dir, kind, fingerprint, passed, detail, updated_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (norm_dir, kind, fingerprint, 1 if passed else 0, detail[:300], now),
            )
            conn.commit()
        finally:
            conn.close()

    def carry_forward(
        self,
        *,
        project_dir: str,
        from_fingerprint: str,
        to_fingerprint: str,
    ) -> int:
        """Carry forward passed stamps from a verified pre-commit tree to the post-commit tree."""
        if not from_fingerprint or not to_fingerprint or from_fingerprint == to_fingerprint:
            return 0
        norm_dir = os.path.realpath(project_dir)
        now = time.time()
        conn = self._connect()
        try:
            cur = conn.execute(
                """
                UPDATE stamps
                SET fingerprint = ?, updated_at = ?
                WHERE project_dir = ? AND fingerprint = ? AND passed = 1
                """,
                (to_fingerprint, now, norm_dir, from_fingerprint),
            )
            conn.commit()
            return int(cur.rowcount or 0)
        finally:
            conn.close()

    def check(
        self,
        project_dir: str,
        current_fingerprint: str,
        *,
        required_pipelines: list[str] | None = None,
        require_visual_verification: bool = False,
    ) -> dict[str, Any]:
        norm_dir = os.path.realpath(project_dir)
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT kind, fingerprint, passed, detail, updated_at FROM stamps WHERE project_dir = ?",
                (norm_dir,),
            ).fetchall()
        finally:
            conn.close()

        by_kind: dict[str, dict[str, Any]] = {}
        verified_pipelines: list[str] = []
        for r in rows:
            matches = (r["fingerprint"] == current_fingerprint) and bool(r["passed"])
            kind = str(r["kind"])
            by_kind[kind] = {
                "passed": bool(r["passed"]),
                "matches_current_tree": matches,
                "stale": r["fingerprint"] != current_fingerprint,
                "detail": r["detail"],
                "updated_at": r["updated_at"],
            }
            if matches and kind.startswith("pipeline:"):
                pname = kind[len("pipeline:") :].strip()
                if pname:
                    verified_pipelines.append(pname)

        compliance_ok = bool(by_kind.get("compliance", {}).get("matches_current_tree"))
        verify_ok = bool(by_kind.get("verify", {}).get("matches_current_tree"))
        subagent_review_ok = bool(by_kind.get("subagent_review", {}).get("matches_current_tree"))
        visual_ok = bool(by_kind.get("visual_verified", {}).get("matches_current_tree"))
        req_pipes = [str(p).strip() for p in (required_pipelines or []) if str(p).strip()]
        verified_set = set(verified_pipelines)
        missing_pipelines = [p for p in req_pipes if p not in verified_set]
        missing: list[str] = []
        if not compliance_ok:
            missing.append("check_compliance")
        if not verify_ok:
            missing.append("run_verify_or_job")
        if require_visual_verification and not visual_ok:
            missing.append("visual_verification")
        for mp in missing_pipelines:
            missing.append(f"verify_pipeline:{mp}")

        return {
            "ready_to_push": (
                compliance_ok
                and verify_ok
                and not missing_pipelines
                and (not require_visual_verification or visual_ok)
            ),
            "fingerprint": current_fingerprint,
            "compliance_verified": compliance_ok,
            "tests_verified": verify_ok,
            "subagent_review_verified": subagent_review_ok,
            "visual_verified": visual_ok,
            "visual_verification_required": bool(require_visual_verification),
            "required_pipelines": req_pipes,
            "verified_pipelines": sorted(verified_set),
            "missing_pipelines": missing_pipelines,
            "missing_checks": missing,
            "stamps": by_kind,
        }

    def list_all(self, limit: int = 20) -> list[dict[str, Any]]:
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT project_dir, kind, fingerprint, passed, detail, updated_at FROM stamps ORDER BY updated_at DESC LIMIT ?",
                (max(1, min(limit, 50)),),
            ).fetchall()
        finally:
            conn.close()
        return [dict(r) for r in rows]

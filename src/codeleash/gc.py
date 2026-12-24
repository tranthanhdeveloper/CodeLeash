"""Deterministic disk garbage collection and resource hygiene for CodeLeash state."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Iterable

DEFAULT_CHECKPOINT_TTL_DAYS = 14
DEFAULT_MAX_CHECKPOINTS_PER_PROJECT = 50
DEFAULT_JOB_TTL_DAYS = 7
DEFAULT_MAX_JOB_FILES = 200
DEFAULT_INDEX_TTL_DAYS = 30
DEFAULT_TEMP_TTL_DAYS = 3
DEFAULT_MAX_TEMP_FILES = 100

_LAZY_GC_LOCK = threading.Lock()
_LAST_LAZY_GC: dict[str, float] = {}


def path_matches_prefix(path: str, prefix: str) -> bool:
    """Return True if path equals or is inside prefix (strict directory boundary)."""
    if not path or not prefix:
        return False
    norm_p = os.path.realpath(path) if os.path.exists(path) else os.path.normpath(os.path.abspath(path))
    norm_pre = os.path.realpath(prefix) if os.path.exists(prefix) else os.path.normpath(os.path.abspath(prefix))
    return norm_p == norm_pre or norm_p.startswith(norm_pre + os.sep)


def should_run_lazy_gc(bucket: str, min_interval_sec: float = 300.0) -> bool:
    """Rate-limit opportunistic GC runs per bucket so hot paths pay ~0ms overhead."""
    now = time.monotonic()
    with _LAZY_GC_LOCK:
        prev = _LAST_LAZY_GC.get(bucket, 0.0)
        if now - prev < min_interval_sec:
            return False
        _LAST_LAZY_GC[bucket] = now
        return True


def _dir_size_bytes(path: Path) -> int:
    total = 0
    try:
        if path.is_file() or path.is_symlink():
            return path.lstat().st_size
        for root, _dirs, files in os.walk(path):
            for fname in files:
                try:
                    total += os.lstat(os.path.join(root, fname)).st_size
                except OSError:
                    pass
    except OSError:
        pass
    return total


def _safe_mtime(path: Path) -> float:
    try:
        return path.stat().st_mtime
    except OSError:
        return 0.0


def index_db_path_for(state_dir: Path, project_dir: str) -> Path:
    """Compute the canonical SQLite index path for a project/worktree directory."""
    # Preserve realpath when existing; fall back to normpath for already-deleted paths.
    norm = os.path.realpath(project_dir) if os.path.exists(project_dir) else os.path.normpath(os.path.abspath(project_dir))
    key = hashlib.sha256(norm.encode("utf-8")).hexdigest()[:16]
    return state_dir / "indexes" / f"{key}.sqlite"


def delete_project_index(state_dir: Path, project_dir: str, *, dry_run: bool = False) -> dict[str, Any]:
    """Delete the SQLite index (plus -wal/-shm sidecars) for a specific project or removed worktree."""
    db_path = index_db_path_for(state_dir, project_dir)
    candidates = [db_path, Path(f"{db_path}-wal"), Path(f"{db_path}-shm")]
    existing = [p for p in candidates if p.exists()]
    freed = sum(_dir_size_bytes(p) for p in existing)
    removed: list[str] = []
    if not dry_run:
        for p in existing:
            try:
                p.unlink()
                removed.append(p.name)
            except OSError:
                pass
        # Keep CodeIndexer's in-process _SCHEMA_READY cache coherent if imported.
        try:
            from . import indexer as _indexer_mod

            _indexer_mod._SCHEMA_READY.discard(str(db_path))
        except Exception:
            pass
    else:
        removed = [p.name for p in existing]
    return {
        "ok": True,
        "deleted": bool(removed),
        "removed_files": removed,
        "freed_bytes": freed,
        "dry_run": dry_run,
    }


def prune_checkpoints(
    state_dir: Path,
    *,
    max_per_project: int = DEFAULT_MAX_CHECKPOINTS_PER_PROJECT,
    ttl_days: float = DEFAULT_CHECKPOINT_TTL_DAYS,
    prune_missing_projects: bool = True,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Prune expired, excess, or orphaned edit checkpoints under `<state_dir>/checkpoints`."""
    cp_dir = state_dir / "checkpoints"
    if not cp_dir.exists():
        return {"scanned": 0, "deleted": 0, "kept": 0, "freed_bytes": 0, "deleted_ids": [], "dry_run": dry_run}

    now = time.time()
    ttl_sec = max(0.0, float(ttl_days)) * 86400.0
    cap = max(0, int(max_per_project))

    by_project: dict[str, list[tuple[float, Path, bool]]] = {}
    scanned = 0
    try:
        entries = list(cp_dir.iterdir())
    except OSError:
        entries = []

    for entry in entries:
        if not entry.is_dir() or not entry.name.startswith("cp_"):
            continue
        scanned += 1
        meta_file = entry / "meta.json"
        created_at = _safe_mtime(entry)
        proj = ""
        try:
            meta = json.loads(meta_file.read_text(encoding="utf-8"))
            if isinstance(meta, dict):
                created_at = float(meta.get("created_at") or created_at)
                proj = str(meta.get("project_dir") or "")
        except (OSError, json.JSONDecodeError, ValueError, TypeError):
            pass
        proj_exists = bool(proj and os.path.exists(proj))
        by_project.setdefault(proj or "__unknown__", []).append((created_at, entry, proj_exists))

    to_delete: list[Path] = []
    for proj, items in by_project.items():
        items.sort(key=lambda t: t[0], reverse=True)
        for rank, (created_at, path, proj_exists) in enumerate(items, start=1):
            expired = ttl_sec > 0 and (now - created_at) > ttl_sec
            over_cap = cap > 0 and rank > cap
            orphan_proj = prune_missing_projects and proj != "__unknown__" and not proj_exists
            if expired or over_cap or orphan_proj:
                to_delete.append(path)

    freed = 0
    deleted_ids: list[str] = []
    for path in to_delete:
        freed += _dir_size_bytes(path)
        if dry_run:
            deleted_ids.append(path.name)
            continue
        try:
            shutil.rmtree(path, ignore_errors=False)
            deleted_ids.append(path.name)
        except OSError:
            pass

    return {
        "scanned": scanned,
        "deleted": len(deleted_ids),
        "kept": max(0, scanned - len(deleted_ids)),
        "freed_bytes": freed,
        "deleted_ids": deleted_ids[:25],
        "dry_run": dry_run,
    }


def prune_jobs(
    state_dir: Path,
    *,
    active_job_ids: Iterable[str] = (),
    max_files: int = DEFAULT_MAX_JOB_FILES,
    ttl_days: float = DEFAULT_JOB_TTL_DAYS,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Prune completed background job metadata and logs under `<state_dir>/jobs`."""
    jobs_dir = state_dir / "jobs"
    if not jobs_dir.exists():
        return {"scanned": 0, "deleted": 0, "kept": 0, "freed_bytes": 0, "deleted_ids": [], "dry_run": dry_run}

    now = time.time()
    ttl_sec = max(0.0, float(ttl_days)) * 86400.0
    cap = max(0, int(max_files))
    protected = set(active_job_ids)

    finished: list[tuple[float, str, Path, Path | None]] = []
    known_ids: set[str] = set()
    scanned = 0

    try:
        meta_files = list(jobs_dir.glob("job_*.json"))
    except OSError:
        meta_files = []

    for mp in meta_files:
        scanned += 1
        jid = mp.stem
        known_ids.add(jid)
        status = "done"
        ts = _safe_mtime(mp)
        log_path: Path | None = jobs_dir / f"{jid}.log"
        try:
            meta = json.loads(mp.read_text(encoding="utf-8"))
            if isinstance(meta, dict):
                status = str(meta.get("status") or "done")
                ts = float(meta.get("finished_at") or meta.get("started_at") or ts)
                raw_log = meta.get("log_path")
                if raw_log:
                    log_path = Path(str(raw_log))
        except (OSError, json.JSONDecodeError, ValueError, TypeError):
            pass

        if jid in protected or status == "running":
            continue
        finished.append((ts, jid, mp, log_path))

    finished.sort(key=lambda t: t[0], reverse=True)
    freed = 0
    deleted_ids: list[str] = []

    for rank, (ts, jid, mp, lp) in enumerate(finished, start=1):
        expired = ttl_sec > 0 and (now - ts) > ttl_sec
        over_cap = cap > 0 and rank > cap
        if not (expired or over_cap):
            continue
        targets = [mp]
        if lp is not None and lp.exists() and lp.parent == jobs_dir:
            targets.append(lp)
        tmp_mp = mp.with_suffix(".json.tmp")
        if tmp_mp.exists():
            targets.append(tmp_mp)
        freed += sum(_dir_size_bytes(t) for t in targets)
        if dry_run:
            deleted_ids.append(jid)
            continue
        ok_any = False
        for t in targets:
            try:
                t.unlink()
                ok_any = True
            except OSError:
                pass
        if ok_any:
            deleted_ids.append(jid)

    # Also clean orphan .log files with no metadata older than 1 day
    orphan_logs_deleted = 0
    try:
        for lp in jobs_dir.glob("job_*.log"):
            if lp.stem in known_ids or lp.stem in protected:
                continue
            if (now - _safe_mtime(lp)) > 86400.0:
                freed += _dir_size_bytes(lp)
                if not dry_run:
                    try:
                        lp.unlink()
                        orphan_logs_deleted += 1
                    except OSError:
                        pass
                else:
                    orphan_logs_deleted += 1
    except OSError:
        pass

    return {
        "scanned": scanned,
        "deleted": len(deleted_ids),
        "orphan_logs_deleted": orphan_logs_deleted,
        "kept": max(0, scanned - len(deleted_ids)),
        "freed_bytes": freed,
        "deleted_ids": deleted_ids[:25],
        "dry_run": dry_run,
    }


def _read_index_project_dir(db_path: Path) -> str | None:
    try:
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=1.0)
        try:
            row = conn.execute("SELECT value FROM index_meta WHERE key = 'project_dir'").fetchone()
            return str(row[0]) if row and row[0] else None
        finally:
            conn.close()
    except sqlite3.Error:
        return None


def prune_orphan_indexes(
    state_dir: Path,
    *,
    ttl_days: float = DEFAULT_INDEX_TTL_DAYS,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Prune SQLite code indexes whose project/worktree directory no longer exists, or legacy stale indexes."""
    idx_dir = state_dir / "indexes"
    if not idx_dir.exists():
        return {"scanned": 0, "deleted": 0, "kept": 0, "freed_bytes": 0, "deleted_files": [], "dry_run": dry_run}

    now = time.time()
    ttl_sec = max(0.0, float(ttl_days)) * 86400.0
    scanned = 0
    freed = 0
    deleted_files: list[str] = []

    try:
        db_files = sorted(idx_dir.glob("*.sqlite"))
    except OSError:
        db_files = []

    for db_path in db_files:
        scanned += 1
        recorded_dir = _read_index_project_dir(db_path)
        should_delete = False
        if recorded_dir:
            if not os.path.exists(recorded_dir):
                should_delete = True
        else:
            if ttl_sec > 0 and (now - _safe_mtime(db_path)) > ttl_sec:
                should_delete = True

        if not should_delete:
            continue

        targets = [db_path, Path(f"{db_path}-wal"), Path(f"{db_path}-shm")]
        existing = [p for p in targets if p.exists()]
        freed += sum(_dir_size_bytes(p) for p in existing)
        if dry_run:
            deleted_files.append(db_path.name)
            continue
        removed_main = False
        for p in existing:
            try:
                p.unlink()
                if p == db_path:
                    removed_main = True
            except OSError:
                pass
        if removed_main:
            deleted_files.append(db_path.name)
            try:
                from . import indexer as _indexer_mod

                _indexer_mod._SCHEMA_READY.discard(str(db_path))
            except Exception:
                pass

    return {
        "scanned": scanned,
        "deleted": len(deleted_files),
        "kept": max(0, scanned - len(deleted_files)),
        "freed_bytes": freed,
        "deleted_files": deleted_files[:25],
        "dry_run": dry_run,
    }


def temp_screenshots_dir(state_dir: Path) -> Path:
    """Return the managed temporary directory for Simulator screenshots."""
    return state_dir / "tmp" / "screenshots"


def prune_temp_files(
    state_dir: Path,
    *,
    max_files: int = DEFAULT_MAX_TEMP_FILES,
    ttl_days: float = DEFAULT_TEMP_TTL_DAYS,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Prune expired or excess managed temporary files (e.g. Simulator screenshots) under `<state_dir>/tmp`."""
    tmp_dir = state_dir / "tmp"
    if not tmp_dir.exists() or tmp_dir.is_symlink():
        return {"scanned": 0, "deleted": 0, "kept": 0, "freed_bytes": 0, "deleted_files": [], "dry_run": dry_run}

    now = time.time()
    ttl_sec = max(0.0, float(ttl_days)) * 86400.0
    cap = max(0, int(max_files))
    items: list[tuple[float, Path]] = []

    for root, _dirs, files in os.walk(tmp_dir, followlinks=False):
        for fname in files:
            p = Path(root) / fname
            items.append((_safe_mtime(p), p))

    scanned = len(items)
    items.sort(key=lambda t: t[0], reverse=True)
    freed = 0
    deleted_files: list[str] = []

    for rank, (mtime, path) in enumerate(items, start=1):
        expired = ttl_sec > 0 and (now - mtime) > ttl_sec
        over_cap = cap > 0 and rank > cap
        if not (expired or over_cap):
            continue
        freed += _dir_size_bytes(path)
        rel = os.path.relpath(str(path), str(tmp_dir))
        if dry_run:
            deleted_files.append(rel)
            continue
        try:
            path.unlink()
            deleted_files.append(rel)
        except OSError:
            pass

    return {
        "scanned": scanned,
        "deleted": len(deleted_files),
        "kept": max(0, scanned - len(deleted_files)),
        "freed_bytes": freed,
        "deleted_files": deleted_files[:25],
        "dry_run": dry_run,
    }


def run_state_gc(
    state_dir: Path,
    *,
    active_job_ids: Iterable[str] = (),
    checkpoint_ttl_days: float = DEFAULT_CHECKPOINT_TTL_DAYS,
    max_checkpoints_per_project: int = DEFAULT_MAX_CHECKPOINTS_PER_PROJECT,
    job_ttl_days: float = DEFAULT_JOB_TTL_DAYS,
    max_job_files: int = DEFAULT_MAX_JOB_FILES,
    index_ttl_days: float = DEFAULT_INDEX_TTL_DAYS,
    temp_ttl_days: float = DEFAULT_TEMP_TTL_DAYS,
    max_temp_files: int = DEFAULT_MAX_TEMP_FILES,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Run deterministic garbage collection across checkpoints, job logs, orphan SQLite indexes, and temp files."""
    cp_res = prune_checkpoints(
        state_dir,
        max_per_project=max_checkpoints_per_project,
        ttl_days=checkpoint_ttl_days,
        dry_run=dry_run,
    )
    job_res = prune_jobs(
        state_dir,
        active_job_ids=active_job_ids,
        max_files=max_job_files,
        ttl_days=job_ttl_days,
        dry_run=dry_run,
    )
    idx_res = prune_orphan_indexes(
        state_dir,
        ttl_days=index_ttl_days,
        dry_run=dry_run,
    )
    tmp_res = prune_temp_files(
        state_dir,
        max_files=max_temp_files,
        ttl_days=temp_ttl_days,
        dry_run=dry_run,
    )
    total_deleted = (
        int(cp_res["deleted"])
        + int(job_res["deleted"])
        + int(job_res.get("orphan_logs_deleted", 0))
        + int(idx_res["deleted"])
        + int(tmp_res["deleted"])
    )
    total_freed = (
        int(cp_res["freed_bytes"])
        + int(job_res["freed_bytes"])
        + int(idx_res["freed_bytes"])
        + int(tmp_res["freed_bytes"])
    )
    return {
        "ok": True,
        "dry_run": dry_run,
        "total_deleted": total_deleted,
        "total_freed_bytes": total_freed,
        "checkpoints": cp_res,
        "jobs": job_res,
        "indexes": idx_res,
        "temp_files": tmp_res,
    }

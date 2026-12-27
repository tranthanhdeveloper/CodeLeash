"""Smart Tiered Lifecycle Gate and Bug Escape / Rework Telemetry Engine.

Zero-dependency SQLite WAL module sharing workflows.db so all gate checks stay
under 1ms and every metric is derived from hard execution signals (patches,
rollbacks, test outcomes, deja_vu matches, and 72h post-commit fixups).
"""

from __future__ import annotations

import json
import os
import re
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from .config import ServerConfig, canonical_repo_dir, open_sqlite_wal
from .workflow import WorkflowStore, build_next_action

_FIXUP_SUBJECT_RE = re.compile(r"^\s*(fix|hotfix|bugfix|revert)(\b|\(|:)", re.IGNORECASE)
_FIXUP_WINDOW_SEC = 72 * 3600.0
_MIN_SAMPLE_CONVERSATIONS = 5

# Thresholds for Decision Policy (keep tiered vs upgrade to strict vs strengthen tests)
THRESHOLDS = {
    "fixup_green": 0.10,
    "fixup_red": 0.15,
    "churn_green": 2.2,
    "churn_red": 3.0,
    "loops_green": 1.5,
    "loops_red": 2.5,
    "drift_green": 0.15,
    "drift_red": 0.25,
    "deja_vu_green": 0.05,
    "deja_vu_red": 0.10,
    "overhead_max_upgrade": 0.20,
    "overhead_red": 0.25,
    "theater_red": 0.20,
}


def _db_path(state_dir: Path) -> Path:
    return state_dir / "workflows" / "workflows.db"


_METRICS_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS conversation_metrics (
    conversation_id TEXT PRIMARY KEY,
    project_dir TEXT NOT NULL,
    git_branch TEXT NOT NULL DEFAULT '',
    gate_mode TEXT NOT NULL DEFAULT 'off',
    plan_validated INTEGER NOT NULL DEFAULT 0,
    planned_files_json TEXT NOT NULL DEFAULT '[]',
    edited_files_json TEXT NOT NULL DEFAULT '[]',
    unplanned_files_json TEXT NOT NULL DEFAULT '[]',
    total_patches INTEGER NOT NULL DEFAULT 0,
    same_file_reedits INTEGER NOT NULL DEFAULT 0,
    compliance_rollbacks INTEGER NOT NULL DEFAULT 0,
    checkpoint_rollbacks INTEGER NOT NULL DEFAULT 0,
    failed_test_runs INTEGER NOT NULL DEFAULT 0,
    passed_test_runs INTEGER NOT NULL DEFAULT 0,
    test_fix_loops INTEGER NOT NULL DEFAULT 0,
    last_test_failed INTEGER NOT NULL DEFAULT 0,
    deja_vu_matches INTEGER NOT NULL DEFAULT 0,
    gate_blocks INTEGER NOT NULL DEFAULT 0,
    seen_job_ids_json TEXT NOT NULL DEFAULT '[]',
    commits_json TEXT NOT NULL DEFAULT '[]',
    followup_fix_commits_72h INTEGER NOT NULL DEFAULT 0,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_conv_metrics_proj_time ON conversation_metrics(project_dir, updated_at DESC);
"""


@contextmanager
def _connect(state_dir: Path) -> Iterator[sqlite3.Connection]:
    # Share WorkflowStore's exact workflows.sqlite file and schema migrations
    store = WorkflowStore(state_dir=state_dir)
    conn = store._connect()
    try:
        conn.executescript(_METRICS_SCHEMA_SQL)
        yield conn
    finally:
        conn.close()


def _parse_json_list(raw: str | None) -> list[Any]:
    if not raw:
        return []
    try:
        val = json.loads(raw)
        return val if isinstance(val, list) else []
    except json.JSONDecodeError:
        return []


def _norm_rel(path: str) -> str:
    clean = path.replace("\\", "/").strip()
    while clean.startswith("./"):
        clean = clean[2:]
    return clean


def resolve_active_conversation(
    state_dir: Path,
    project_dir: str,
    *,
    git_branch: str = "",
    explicit_cid: str = "",
) -> dict[str, Any] | None:
    """Resolve active conversation by explicit_cid or (project_dir, git_branch) so it survives compaction."""
    norm_dir = os.path.realpath(project_dir)
    branch = (git_branch or "").strip()
    cid = (explicit_cid or "").strip()

    with _connect(state_dir) as conn:
        if cid:
            row = conn.execute(
                "SELECT * FROM conversations WHERE conversation_id = ? AND project_dir = ? AND status = 'active'",
                (cid, norm_dir),
            ).fetchone()
            if row is not None:
                return dict(row)

        if branch:
            row = conn.execute(
                """
                SELECT * FROM conversations
                WHERE project_dir = ? AND git_branch = ? AND status = 'active'
                ORDER BY updated_at DESC LIMIT 1
                """,
                (norm_dir, branch),
            ).fetchone()
            if row is not None:
                return dict(row)

        row = conn.execute(
            """
            SELECT * FROM conversations
            WHERE project_dir = ? AND status = 'active'
            ORDER BY updated_at DESC LIMIT 1
            """,
            (norm_dir,),
        ).fetchone()
        return dict(row) if row is not None else None


def _ensure_metrics_row(
    conn: sqlite3.Connection,
    *,
    conversation_id: str,
    project_dir: str,
    git_branch: str,
    gate_mode: str,
) -> dict[str, Any]:
    now = time.time()
    norm_dir = os.path.realpath(project_dir)
    row = conn.execute(
        "SELECT * FROM conversation_metrics WHERE conversation_id = ?",
        (conversation_id,),
    ).fetchone()
    if row is not None:
        return dict(row)
    conn.execute(
        """
        INSERT INTO conversation_metrics (
            conversation_id, project_dir, git_branch, gate_mode, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?)
        """,
        (conversation_id, norm_dir, git_branch, gate_mode, now, now),
    )
    row2 = conn.execute(
        "SELECT * FROM conversation_metrics WHERE conversation_id = ?",
        (conversation_id,),
    ).fetchone()
    return dict(row2)


def _increment_gate_block(
    state_dir: Path,
    *,
    conversation_id: str | None,
    project_dir: str,
    git_branch: str,
    gate_mode: str,
) -> None:
    if not conversation_id:
        return
    try:
        with _connect(state_dir) as conn:
            _ensure_metrics_row(
                conn,
                conversation_id=conversation_id,
                project_dir=project_dir,
                git_branch=git_branch,
                gate_mode=gate_mode,
            )
            conn.execute(
                "UPDATE conversation_metrics SET gate_blocks = gate_blocks + 1, updated_at = ? WHERE conversation_id = ?",
                (time.time(), conversation_id),
            )
            conn.commit()
    except sqlite3.Error:
        pass


def check_lifecycle_gate_for_edit(
    state_dir: Path,
    cfg: ServerConfig,
    project_dir: str,
    rel_paths: list[str],
    *,
    git_branch: str = "",
    explicit_cid: str = "",
    is_batch: bool = False,
    has_new_file: bool = False,
) -> dict[str, Any] | None:
    """Fail-closed Lifecycle Gate evaluated before apply_patch / apply_batch_patch.

    Returns None when allowed, or a structured error dict with next_action when blocked.
    """
    mode = cfg.lifecycle_gate_for(project_dir)
    if mode == "off":
        return None

    active = resolve_active_conversation(
        state_dir,
        project_dir,
        git_branch=git_branch,
        explicit_cid=explicit_cid,
    )
    if active is None:
        return {
            "ok": False,
            "lifecycle_gate_blocked": True,
            "gate_mode": mode,
            "project_dir": os.path.realpath(project_dir),
            "error": (
                f"Lifecycle Gate ({mode}) blocked edit: no active conversation found for "
                f"{os.path.basename(os.path.realpath(project_dir))} (branch '{git_branch or 'HEAD'}'). "
                "Start a conversation first so requirements, tasks, and telemetry are tracked."
            ),
            "next_action": build_next_action(
                action="call_tool",
                tool="conversation_upsert",
                args={
                    "project_dir": os.path.realpath(project_dir),
                    "title": "Describe the current task",
                    "status": "active",
                },
                ask_user=False,
                reason="Create/resume an active conversation via conversation_upsert before editing files.",
            ),
        }

    cid = str(active["conversation_id"])
    with _connect(state_dir) as conn:
        metrics = _ensure_metrics_row(
            conn,
            conversation_id=cid,
            project_dir=project_dir,
            git_branch=git_branch or str(active.get("git_branch") or ""),
            gate_mode=mode,
        )
        conn.commit()

    plan_validated = bool(metrics.get("plan_validated"))
    edited_files = set(_parse_json_list(metrics.get("edited_files_json")))
    incoming = {_norm_rel(p) for p in rel_paths if _norm_rel(p)}
    projected_unique = edited_files | incoming

    needs_plan = False
    plan_reason = ""
    if mode == "strict":
        needs_plan = not plan_validated
        plan_reason = "strict mode requires plan_validate before any file modification."
    elif mode == "tiered":
        if not plan_validated:
            if is_batch:
                needs_plan = True
                plan_reason = "tiered mode requires plan_validate before multi-file apply_batch_patch."
            elif has_new_file:
                needs_plan = True
                plan_reason = "tiered mode requires plan_validate before creating a new file."
            elif len(projected_unique) >= 2:
                needs_plan = True
                plan_reason = (
                    f"tiered mode requires plan_validate once changes span >= 2 files "
                    f"(projected: {sorted(projected_unique)})."
                )

    if needs_plan:
        _increment_gate_block(
            state_dir,
            conversation_id=cid,
            project_dir=project_dir,
            git_branch=git_branch,
            gate_mode=mode,
        )
        return {
            "ok": False,
            "lifecycle_gate_blocked": True,
            "gate_mode": mode,
            "conversation_id": cid,
            "project_dir": os.path.realpath(project_dir),
            "error": f"Lifecycle Gate ({mode}) blocked edit: {plan_reason}",
            "next_action": build_next_action(
                action="call_tool",
                tool="plan_validate",
                args={
                    "project_dir": os.path.realpath(project_dir),
                    "tasks": [
                        {
                            "id": "implement",
                            "title": "Apply planned changes",
                            "target_files": sorted(projected_unique),
                            "gate_level": "hard_gate",
                            "done_when": ["compliance_pass", "tests_pass"],
                        }
                    ],
                },
                ask_user=False,
                reason="Validate your implementation plan via plan_validate before applying multi-file or new-file edits.",
            ),
        }

    return None


def check_lifecycle_gate_for_commit(
    state_dir: Path,
    cfg: ServerConfig,
    project_dir: str,
    *,
    git_branch: str = "",
    explicit_cid: str = "",
) -> dict[str, Any] | None:
    """Fail-closed Lifecycle Gate evaluated before git_commit in tiered/strict modes.

    Blocks commit if the active conversation has open hard_gate tasks or unverified
    Acceptance Criteria in its spec.
    """
    mode = cfg.lifecycle_gate_for(project_dir)
    if mode == "off":
        return None

    active = resolve_active_conversation(
        state_dir,
        project_dir,
        git_branch=git_branch,
        explicit_cid=explicit_cid,
    )
    if active is None:
        return None

    cid = str(active["conversation_id"])
    wf_store = WorkflowStore(state_dir=state_dir)
    tasks_res = wf_store.list_tasks(conversation_id=cid, status="all", limit=100)
    open_hard_tasks = [
        {"task_id": t["task_id"], "title": t["title"], "status": t["status"]}
        for t in tasks_res.get("tasks", [])
        if t.get("gate_level") == "hard_gate" and t.get("status") not in {"done", "skipped"}
    ]

    lc = wf_store.get_lifecycle(conversation_id=cid).get("lifecycle", {})
    ac_total = int(lc.get("ac_total") or 0)
    ac_verified = int(lc.get("ac_verified") or 0)
    unverified_ac = max(0, ac_total - ac_verified) if ac_total > 0 else 0

    if open_hard_tasks or unverified_ac > 0:
        _increment_gate_block(
            state_dir,
            conversation_id=cid,
            project_dir=project_dir,
            git_branch=git_branch,
            gate_mode=mode,
        )
        reasons: list[str] = []
        if open_hard_tasks:
            reasons.append(f"{len(open_hard_tasks)} open hard_gate task(s)")
        if unverified_ac > 0:
            reasons.append(f"{unverified_ac}/{ac_total} unverified Acceptance Criteria")
        return {
            "ok": False,
            "lifecycle_gate_blocked": True,
            "gate_mode": mode,
            "conversation_id": cid,
            "open_hard_gate_tasks": open_hard_tasks,
            "unverified_ac_count": unverified_ac,
            "error": (
                f"Lifecycle Gate ({mode}) blocked git_commit: active conversation '{cid}' still has "
                + " and ".join(reasons)
                + "."
            ),
            "next_action": build_next_action(
                action="complete_gates",
                recommended_tools=["task_upsert", "acceptance_verify"],
                ask_user=False,
                reason="Finish all hard_gate tasks and verify Acceptance Criteria before committing.",
            ),
        }

    return None


def record_plan_validated(
    state_dir: Path,
    cfg: ServerConfig,
    project_dir: str,
    target_files: list[str],
    *,
    git_branch: str = "",
    explicit_cid: str = "",
) -> None:
    """Record a passing plan_validate call and its planned target_files for drift tracking."""
    try:
        active = resolve_active_conversation(
            state_dir,
            project_dir,
            git_branch=git_branch,
            explicit_cid=explicit_cid,
        )
        if active is None:
            return
        cid = str(active["conversation_id"])
        mode = cfg.lifecycle_gate_for(project_dir)
        norm_targets = sorted({_norm_rel(f) for f in target_files if _norm_rel(f)})
        with _connect(state_dir) as conn:
            row = _ensure_metrics_row(
                conn,
                conversation_id=cid,
                project_dir=project_dir,
                git_branch=git_branch or str(active.get("git_branch") or ""),
                gate_mode=mode,
            )
            merged_planned = sorted(set(_parse_json_list(row.get("planned_files_json"))) | set(norm_targets))
            conn.execute(
                """
                UPDATE conversation_metrics
                SET plan_validated = 1, planned_files_json = ?, gate_mode = ?, updated_at = ?
                WHERE conversation_id = ?
                """,
                (json.dumps(merged_planned), mode, time.time(), cid),
            )
            conn.commit()
    except sqlite3.Error:
        pass


def record_patch_event(
    state_dir: Path,
    cfg: ServerConfig,
    project_dir: str,
    rel_paths: list[str],
    *,
    git_branch: str = "",
    explicit_cid: str = "",
    compliance_rollback: bool = False,
) -> None:
    """Record patch churn, scope drift, compliance rollbacks, and test-fix loop transitions."""
    try:
        active = resolve_active_conversation(
            state_dir,
            project_dir,
            git_branch=git_branch,
            explicit_cid=explicit_cid,
        )
        if active is None:
            return
        cid = str(active["conversation_id"])
        mode = cfg.lifecycle_gate_for(project_dir)
        norm_paths = [_norm_rel(p) for p in rel_paths if _norm_rel(p)]
        if not norm_paths:
            return

        with _connect(state_dir) as conn:
            row = _ensure_metrics_row(
                conn,
                conversation_id=cid,
                project_dir=project_dir,
                git_branch=git_branch or str(active.get("git_branch") or ""),
                gate_mode=mode,
            )
            edited = set(_parse_json_list(row.get("edited_files_json")))
            planned = set(_parse_json_list(row.get("planned_files_json")))
            unplanned = set(_parse_json_list(row.get("unplanned_files_json")))
            plan_validated = bool(row.get("plan_validated"))

            same_file_inc = 0
            for rp in norm_paths:
                if rp in edited:
                    same_file_inc += 1
                edited.add(rp)
                if plan_validated and planned and rp not in planned:
                    unplanned.add(rp)

            loop_inc = 1 if (not compliance_rollback and int(row.get("last_test_failed") or 0) == 1) else 0
            next_last_failed = 0 if loop_inc else int(row.get("last_test_failed") or 0)

            conn.execute(
                """
                UPDATE conversation_metrics
                SET edited_files_json = ?,
                    unplanned_files_json = ?,
                    total_patches = total_patches + ?,
                    same_file_reedits = same_file_reedits + ?,
                    compliance_rollbacks = compliance_rollbacks + ?,
                    test_fix_loops = test_fix_loops + ?,
                    last_test_failed = ?,
                    updated_at = ?
                WHERE conversation_id = ?
                """,
                (
                    json.dumps(sorted(edited)),
                    json.dumps(sorted(unplanned)),
                    len(norm_paths),
                    same_file_inc,
                    1 if compliance_rollback else 0,
                    loop_inc,
                    next_last_failed,
                    time.time(),
                    cid,
                ),
            )
            conn.commit()
    except sqlite3.Error:
        pass


def record_rollback_event(
    state_dir: Path,
    cfg: ServerConfig,
    project_dir: str,
    *,
    git_branch: str = "",
    explicit_cid: str = "",
) -> None:
    try:
        active = resolve_active_conversation(
            state_dir,
            project_dir,
            git_branch=git_branch,
            explicit_cid=explicit_cid,
        )
        if active is None:
            return
        cid = str(active["conversation_id"])
        with _connect(state_dir) as conn:
            _ensure_metrics_row(
                conn,
                conversation_id=cid,
                project_dir=project_dir,
                git_branch=git_branch or str(active.get("git_branch") or ""),
                gate_mode=cfg.lifecycle_gate_for(project_dir),
            )
            conn.execute(
                "UPDATE conversation_metrics SET checkpoint_rollbacks = checkpoint_rollbacks + 1, updated_at = ? WHERE conversation_id = ?",
                (time.time(), cid),
            )
            conn.commit()
    except sqlite3.Error:
        pass


def record_job_outcome(
    state_dir: Path,
    cfg: ServerConfig,
    project_dir: str,
    job_id: str,
    *,
    failed: bool,
    deja_vu_matched: bool = False,
    git_branch: str = "",
    explicit_cid: str = "",
) -> None:
    """Idempotently record completed job pass/fail and deja_vu bug matches."""
    if not job_id or not project_dir:
        return
    try:
        active = resolve_active_conversation(
            state_dir,
            project_dir,
            git_branch=git_branch,
            explicit_cid=explicit_cid,
        )
        if active is None:
            return
        cid = str(active["conversation_id"])
        with _connect(state_dir) as conn:
            row = _ensure_metrics_row(
                conn,
                conversation_id=cid,
                project_dir=project_dir,
                git_branch=git_branch or str(active.get("git_branch") or ""),
                gate_mode=cfg.lifecycle_gate_for(project_dir),
            )
            seen_jobs = _parse_json_list(row.get("seen_job_ids_json"))
            if job_id in seen_jobs:
                return
            seen_jobs.append(job_id)
            seen_jobs = seen_jobs[-200:]

            conn.execute(
                """
                UPDATE conversation_metrics
                SET seen_job_ids_json = ?,
                    failed_test_runs = failed_test_runs + ?,
                    passed_test_runs = passed_test_runs + ?,
                    last_test_failed = ?,
                    deja_vu_matches = deja_vu_matches + ?,
                    updated_at = ?
                WHERE conversation_id = ?
                """,
                (
                    json.dumps(seen_jobs),
                    1 if failed else 0,
                    0 if failed else 1,
                    1 if failed else 0,
                    1 if deja_vu_matched else 0,
                    time.time(),
                    cid,
                ),
            )
            conn.commit()
    except sqlite3.Error:
        pass


def record_commit_event(
    state_dir: Path,
    cfg: ServerConfig,
    project_dir: str,
    *,
    sha: str,
    subject: str,
    files: list[str],
    git_branch: str = "",
    explicit_cid: str = "",
) -> None:
    """Record a commit and detect 72h Post-Commit Fixups against prior commits in the same repo."""
    try:
        now = time.time()
        norm_dir = os.path.realpath(project_dir)
        norm_files = sorted({_norm_rel(f) for f in files if _norm_rel(f)})
        is_fixup = bool(_FIXUP_SUBJECT_RE.match(subject or ""))

        active = resolve_active_conversation(
            state_dir,
            project_dir,
            git_branch=git_branch,
            explicit_cid=explicit_cid,
        )
        active_cid = str(active["conversation_id"]) if active else None

        with _connect(state_dir) as conn:
            if active_cid:
                row = _ensure_metrics_row(
                    conn,
                    conversation_id=active_cid,
                    project_dir=project_dir,
                    git_branch=git_branch or str(active.get("git_branch") or ""),
                    gate_mode=cfg.lifecycle_gate_for(project_dir),
                )
                commits = _parse_json_list(row.get("commits_json"))
                commits.append(
                    {
                        "sha": sha,
                        "subject": (subject or "")[:200],
                        "files": norm_files,
                        "committed_at": now,
                    }
                )
                conn.execute(
                    "UPDATE conversation_metrics SET commits_json = ?, updated_at = ? WHERE conversation_id = ?",
                    (json.dumps(commits[-50:]), now, active_cid),
                )

            if is_fixup and norm_files:
                cutoff = now - _FIXUP_WINDOW_SEC
                canonical_dir = canonical_repo_dir(norm_dir, cfg.allowed_roots)
                prior_rows = conn.execute(
                    """
                    SELECT conversation_id, project_dir, commits_json FROM conversation_metrics
                    WHERE updated_at >= ?
                    """,
                    (cutoff,),
                ).fetchall()
                fix_set = set(norm_files)
                for prow in prior_rows:
                    if canonical_repo_dir(str(prow["project_dir"]), cfg.allowed_roots) != canonical_dir:
                        continue
                    pcid = str(prow["conversation_id"])
                    if pcid == active_cid:
                        continue
                    pcommits = _parse_json_list(prow["commits_json"])
                    matched_prior = False
                    for pc in pcommits:
                        if not isinstance(pc, dict):
                            continue
                        ts = float(pc.get("committed_at") or 0)
                        if ts < cutoff or ts > now:
                            continue
                        pfiles = set(pc.get("files") or [])
                        if not pfiles:
                            continue
                        overlap = len(pfiles & fix_set) / float(len(pfiles))
                        if overlap >= 0.30:
                            matched_prior = True
                            break
                    if matched_prior:
                        conn.execute(
                            """
                            UPDATE conversation_metrics
                            SET followup_fix_commits_72h = followup_fix_commits_72h + 1, updated_at = ?
                            WHERE conversation_id = ?
                            """,
                            (now, pcid),
                        )
            conn.commit()
    except sqlite3.Error:
        pass


def _compute_compliance_theater_index(conn: sqlite3.Connection, conv_ids: list[str]) -> float:
    """Fraction of specs with trivially short AC (<15 chars) or verified AC without evidence."""
    if not conv_ids:
        return 0.0
    placeholders = ",".join("?" for _ in conv_ids)
    try:
        rows = conn.execute(
            f"SELECT acceptance_criteria_json FROM conversation_specs WHERE conversation_id IN ({placeholders})",
            conv_ids,
        ).fetchall()
    except sqlite3.Error:
        return 0.0
    if not rows:
        return 0.0
    suspect = 0
    for r in rows:
        acs = _parse_json_list(r["acceptance_criteria_json"])
        if not acs:
            suspect += 1
            continue
        bad = False
        for ac in acs:
            if not isinstance(ac, dict):
                continue
            desc = str(ac.get("description") or "").strip()
            status = str(ac.get("status") or "").lower()
            evidence = str(ac.get("evidence") or "").strip()
            if len(desc) < 15 or (status == "verified" and not evidence):
                bad = True
                break
        if bad:
            suspect += 1
    return round(suspect / float(len(rows)), 4)


def evaluate_gate_decision(metrics: dict[str, Any], current_mode: str) -> dict[str, Any]:
    """Deterministic Decision Policy: KEEP TIERED | UPGRADE TO STRICT | STRENGTHEN TESTS | COLLECTING DATA."""
    count = int(metrics.get("conversations_count") or 0)
    if count < _MIN_SAMPLE_CONVERSATIONS:
        return {
            "recommendation": "COLLECTING_DATA",
            "label": "Collecting Data",
            "severity": "info",
            "red_metrics": [],
            "reason": f"Need at least {_MIN_SAMPLE_CONVERSATIONS} conversations within 14 days (currently {count}).",
        }

    fixup = float(metrics.get("post_commit_fixup_rate") or 0.0)
    churn = float(metrics.get("patch_churn_ratio") or 0.0)
    loops = float(metrics.get("avg_test_fix_loops") or 0.0)
    drift = float(metrics.get("unplanned_scope_drift") or 0.0)
    deja_vu = float(metrics.get("deja_vu_rate") or 0.0)
    overhead = float(metrics.get("gate_overhead_rate") or 0.0)
    theater = float(metrics.get("compliance_theater_index") or 0.0)

    red: list[str] = []
    if fixup > THRESHOLDS["fixup_red"]:
        red.append(f"Post-Commit Fixup {fixup * 100:.1f}% > 15%")
    if churn > THRESHOLDS["churn_red"]:
        red.append(f"Patch Churn {churn:.2f}x > 3.0x")
    if loops > THRESHOLDS["loops_red"]:
        red.append(f"Test-Fix Loops {loops:.2f} > 2.5")
    if drift > THRESHOLDS["drift_red"]:
        red.append(f"Scope Drift {drift * 100:.1f}% > 25%")
    if deja_vu > THRESHOLDS["deja_vu_red"]:
        red.append(f"Repeat Bug {deja_vu * 100:.1f}% > 10%")

    if fixup > THRESHOLDS["fixup_red"] and (
        theater > THRESHOLDS["theater_red"] or overhead > THRESHOLDS["overhead_red"]
    ):
        return {
            "recommendation": "STRENGTHEN_TESTS",
            "label": "STRENGTHEN TESTS",
            "severity": "warn",
            "red_metrics": red,
            "reason": (
                "High post-commit fixup rate with elevated Compliance Theater or Gate Overhead — "
                "strengthen test coverage and verification evidence instead of tightening Lifecycle Gate."
            ),
        }

    if len(red) >= 2 and current_mode in {"off", "tiered"} and overhead <= THRESHOLDS["overhead_max_upgrade"]:
        return {
            "recommendation": "UPGRADE_TO_STRICT",
            "label": "UPGRADE TO STRICT",
            "severity": "danger",
            "red_metrics": red,
            "reason": f"{len(red)} metrics exceeded red thresholds ({', '.join(red)}) with low Gate Overhead ({overhead * 100:.1f}%).",
        }

    if current_mode == "strict":
        return {
            "recommendation": "KEEP_STRICT",
            "label": "KEEP STRICT",
            "severity": "ok",
            "red_metrics": red,
            "reason": "Operating stably in strict mode.",
        }

    return {
        "recommendation": "KEEP_TIERED",
        "label": "KEEP TIERED",
        "severity": "ok",
        "red_metrics": red,
        "reason": "Escaped-bug and rework rates are within healthy tiered mode thresholds.",
    }


def compute_gate_telemetry_summary(
    state_dir: Path,
    cfg: ServerConfig,
    *,
    window_days: int = 14,
) -> dict[str, Any]:
    """Compute per-repo rolling 14-day Bug Escape, Rework, Overhead, and Tuning Recommendations."""
    cutoff = time.time() - (max(1, int(window_days)) * 86400.0)
    repos_map: dict[str, list[dict[str, Any]]] = {}
    for root in cfg.allowed_roots:
        repos_map[canonical_repo_dir(root, cfg.allowed_roots)] = []

    with _connect(state_dir) as conn:
        rows = conn.execute(
            "SELECT * FROM conversation_metrics WHERE updated_at >= ? ORDER BY updated_at DESC",
            (cutoff,),
        ).fetchall()
        for r in rows:
            d = dict(r)
            pdir = canonical_repo_dir(str(d["project_dir"]), cfg.allowed_roots)
            repos_map.setdefault(pdir, []).append(d)

        per_repo: list[dict[str, Any]] = []
        for pdir, items in sorted(repos_map.items()):
            mode = cfg.lifecycle_gate_for(pdir)
            conv_count = len(items)
            total_patches = sum(int(i.get("total_patches") or 0) for i in items)
            total_unique_files = sum(len(_parse_json_list(i.get("edited_files_json"))) for i in items)
            total_unplanned = sum(len(_parse_json_list(i.get("unplanned_files_json"))) for i in items)
            total_planned_convs = [i for i in items if int(i.get("plan_validated") or 0) == 1]
            planned_edited_files = sum(len(_parse_json_list(i.get("edited_files_json"))) for i in total_planned_convs)
            total_loops = sum(int(i.get("test_fix_loops") or 0) for i in items)
            total_failed_tests = sum(int(i.get("failed_test_runs") or 0) for i in items)
            total_passed_tests = sum(int(i.get("passed_test_runs") or 0) for i in items)
            total_deja_vu = sum(int(i.get("deja_vu_matches") or 0) for i in items)
            total_gate_blocks = sum(int(i.get("gate_blocks") or 0) for i in items)
            total_commits = sum(len(_parse_json_list(i.get("commits_json"))) for i in items)
            total_fixups = sum(int(i.get("followup_fix_commits_72h") or 0) for i in items)
            total_rollbacks = sum(
                int(i.get("compliance_rollbacks") or 0) + int(i.get("checkpoint_rollbacks") or 0)
                for i in items
            )

            fixup_rate = round(total_fixups / float(total_commits), 4) if total_commits else 0.0
            churn_ratio = round(total_patches / float(total_unique_files), 2) if total_unique_files else 0.0
            avg_loops = round(total_loops / float(conv_count), 2) if conv_count else 0.0
            scope_drift = round(total_unplanned / float(planned_edited_files), 4) if planned_edited_files else 0.0
            deja_vu_rate = round(total_deja_vu / float(total_failed_tests), 4) if total_failed_tests else 0.0
            total_activity = total_patches + total_failed_tests + total_passed_tests + total_commits + total_gate_blocks
            overhead_rate = round(total_gate_blocks / float(total_activity), 4) if total_activity else 0.0
            theater_idx = _compute_compliance_theater_index(conn, [str(i["conversation_id"]) for i in items])

            metrics = {
                "project_dir": pdir,
                "name": os.path.basename(pdir) or pdir,
                "gate_mode": mode,
                "conversations_count": conv_count,
                "commits_count": total_commits,
                "total_patches": total_patches,
                "total_rollbacks": total_rollbacks,
                "post_commit_fixup_rate": fixup_rate,
                "patch_churn_ratio": churn_ratio,
                "avg_test_fix_loops": avg_loops,
                "unplanned_scope_drift": scope_drift,
                "deja_vu_rate": deja_vu_rate,
                "gate_overhead_rate": overhead_rate,
                "compliance_theater_index": theater_idx,
            }
            metrics["decision"] = evaluate_gate_decision(metrics, mode)
            per_repo.append(metrics)

    return {
        "ok": True,
        "window_days": int(window_days),
        "global_gate_mode": cfg.lifecycle_gate_for(None),
        "thresholds": THRESHOLDS,
        "repos": per_repo,
    }

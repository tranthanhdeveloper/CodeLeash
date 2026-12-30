"""Deterministic Post-Edit Pipeline, Retry Budget, Trace Auditor, and Policy Freshness Engine.

Implements production Harness Engineering patterns with zero external dependencies:
- P1: Post-edit auto-format / fast lint hooks (Claude Code PostToolUse + Stripe <5s local lint)
- P2: Verification retry budget & human escalation cap (Stripe Minions 2-retry cap)
- P3: Execution trace auditor for review packets (Miro) & rule precision alerts (MuleSoft >=95%)
- P4: Context & policy freshness checks (OpenAI doc-gardening)
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import sqlite3
import time
from pathlib import Path
from typing import Any, Sequence

from .config import open_sqlite_wal, redact_secrets
from .indexer import DEFAULT_REUSABLE_PATHS
from .policy import _glob_matches_rel_path
from .runner import CommandRunner

ALLOWED_POST_EDIT_BINARIES: frozenset[str] = frozenset(
    {
        "ruff",
        "black",
        "isort",
        "prettier",
        "biome",
        "eslint",
        "gofmt",
        "rustfmt",
        "swiftformat",
        "swift-format",
        "ktlint",
        "clang-format",
        "python3",
    }
)

ALLOWED_POST_EDIT_PYTHON_MODULES: frozenset[str] = frozenset({"ruff", "black", "isort", "py_compile"})

MAX_POST_EDIT_HOOK_TIMEOUT_SEC = 15
MAX_POST_EDIT_TOTAL_TIMEOUT_SEC = 20
DEFAULT_POST_EDIT_HOOK_TIMEOUT_SEC = 5
DEFAULT_MAX_VERIFY_RETRIES = 2
MAX_INSTRUCTION_FILE_LINES = 400

_CONFIG_AND_LOCKFILE_BASENAMES: frozenset[str] = frozenset(
    {
        ".mcp-policy.json",
        "package.json",
        "package-lock.json",
        "pnpm-lock.yaml",
        "yarn.lock",
        "Cargo.toml",
        "Cargo.lock",
        "pyproject.toml",
        "poetry.lock",
        "uv.lock",
        "Dockerfile",
        "docker-compose.yml",
        "docker-compose.yaml",
        "compose.yml",
        "compose.yaml",
    }
)


def _validate_post_edit_hook_cmd(
    hook: dict[str, Any],
    project_dir: str,
    matched_files: list[str],
) -> tuple[list[str] | None, str | None]:
    """Validate and materialize a post-edit hook command safely (shell=False)."""
    raw_cmd = hook.get("cmd")
    if not isinstance(raw_cmd, list) or not raw_cmd or not all(isinstance(x, str) and x.strip() for x in raw_cmd):
        return None, "Hook 'cmd' must be a non-empty list of strings."

    binary = raw_cmd[0].strip()
    if "/" in binary or "\\" in binary or binary not in ALLOWED_POST_EDIT_BINARIES:
        return None, f"Post-edit hook binary '{binary}' is not allowlisted."

    args = [str(a) for a in raw_cmd[1:]]
    if binary == "python3":
        if not args:
            return None, "python3 post-edit hook requires '-m <module>' or a project-local .py script."
        if args[0] == "-m":
            if len(args) < 2 or args[1] not in ALLOWED_POST_EDIT_PYTHON_MODULES:
                return None, f"python3 -m module '{args[1] if len(args) > 1 else ''}' not allowed in post_edit_hooks."
        elif args[0].startswith("-"):
            return None, "python3 flags like '-c' are blocked in post_edit_hooks."
        else:
            cand = os.path.realpath(os.path.join(project_dir, args[0]))
            root = os.path.realpath(project_dir)
            try:
                within_root = os.path.commonpath([root, cand]) == root
            except ValueError:
                within_root = False
            if not within_root or not cand.lower().endswith(".py"):
                return None, f"python3 post-edit script '{args[0]}' must be a .py file inside project_dir."

    safe_files = [f"./{f}" if f.startswith("-") else f for f in matched_files]
    expanded: list[str] = [binary]
    used_placeholder = False
    for tok in args:
        if tok == "{files}":
            expanded.extend(safe_files)
            used_placeholder = True
        else:
            expanded.append(tok)
    if not used_placeholder:
        expanded.extend(safe_files)
    return expanded, None


def run_post_edit_hooks(
    project_dir: str,
    touched_rel_paths: Sequence[str],
    policy: dict[str, Any],
    runner: CommandRunner,
) -> dict[str, Any]:
    """Run configured deterministic post-edit hooks (auto-format / fast lint) on touched files only."""
    hooks = policy.get("post_edit_hooks")
    if not isinstance(hooks, list) or not hooks or not touched_rel_paths:
        return {
            "ran": [],
            "modified_files": [],
            "skipped": [],
            "errors": [],
            "duration_ms": 0.0,
        }

    started = time.monotonic()
    root = os.path.realpath(project_dir)
    touched = [str(p).replace("\\", "/").lstrip("./") for p in touched_rel_paths if str(p).strip()]

    before_bytes: dict[str, bytes | None] = {}
    for rel in touched:
        full = Path(root) / rel
        try:
            before_bytes[rel] = full.read_bytes() if full.is_file() else None
        except OSError:
            before_bytes[rel] = None

    ran: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = []

    for idx, hook in enumerate(hooks):
        if not isinstance(hook, dict):
            continue
        name = str(hook.get("name") or f"hook_{idx + 1}").strip()
        globs = hook.get("globs")
        if isinstance(globs, list) and globs:
            matched = [
                rel for rel in touched if any(_glob_matches_rel_path(rel, str(g)) for g in globs if str(g).strip())
            ]
        else:
            matched = list(touched)
        if not matched:
            continue

        cmd, err = _validate_post_edit_hook_cmd(hook, root, matched)
        if err or cmd is None:
            errors.append({"hook": name, "error": err or "Invalid hook command."})
            continue

        binary = cmd[0]
        if shutil.which(binary) is None:
            if bool(hook.get("required", False)):
                errors.append({"hook": name, "error": f"Required post-edit binary '{binary}' not found on PATH."})
            else:
                skipped.append({"hook": name, "reason": f"binary '{binary}' not installed"})
            continue

        elapsed = time.monotonic() - started
        remaining = MAX_POST_EDIT_TOTAL_TIMEOUT_SEC - elapsed
        if remaining <= 0.2:
            skipped.append({"hook": name, "reason": f"cumulative hook timeout budget ({MAX_POST_EDIT_TOTAL_TIMEOUT_SEC}s) exhausted"})
            continue

        req_timeout = max(1, min(int(hook.get("timeout_sec", DEFAULT_POST_EDIT_HOOK_TIMEOUT_SEC)), MAX_POST_EDIT_HOOK_TIMEOUT_SEC))
        timeout = max(1, min(req_timeout, int(remaining)))
        res = runner.run(cmd, cwd=root, timeout_sec=timeout)
        entry = {
            "hook": name,
            "binary": binary,
            "files": matched,
            "ok": bool(res.get("ok")),
            "exit_code": res.get("exit_code"),
            "duration_sec": res.get("duration_sec"),
        }
        ran.append(entry)
        if not res.get("ok"):
            detail = redact_secrets(str(res.get("stderr") or res.get("stdout") or res.get("error") or ""))[:400]
            if bool(hook.get("required", False)):
                errors.append({"hook": name, "exit_code": res.get("exit_code"), "error": detail})
            else:
                entry["warning"] = detail

    modified_files: list[str] = []
    for rel in touched:
        full = Path(root) / rel
        try:
            after_b = full.read_bytes() if full.is_file() else None
        except OSError:
            after_b = None
        if after_b != before_bytes.get(rel):
            modified_files.append(rel)

    return {
        "ran": ran,
        "modified_files": modified_files,
        "skipped": skipped,
        "errors": errors,
        "duration_ms": round((time.monotonic() - started) * 1000.0, 2),
    }


_RETRY_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS verify_retry_budget (
    project_dir TEXT NOT NULL,
    scope_key TEXT NOT NULL,
    consecutive_failures INTEGER NOT NULL DEFAULT 0,
    last_signature TEXT NOT NULL DEFAULT '',
    last_job_id TEXT NOT NULL DEFAULT '',
    history_json TEXT NOT NULL DEFAULT '[]',
    updated_at REAL NOT NULL,
    PRIMARY KEY (project_dir, scope_key)
);
"""


def build_failure_signature(
    *,
    failed_stage: str | None = None,
    parsed_failures: dict[str, Any] | None = None,
    exit_code: int | None = None,
) -> str:
    """Create a short deterministic signature for a verification failure."""
    parts: list[str] = [f"stage:{failed_stage or ''}", f"rc:{exit_code}"]
    if isinstance(parsed_failures, dict):
        for item in (parsed_failures.get("failures") or [])[:5]:
            if isinstance(item, dict):
                parts.append(f"{item.get('file', '')}:{item.get('line', '')}:{str(item.get('message', ''))[:80]}")
    raw = "|".join(parts).encode("utf-8", errors="replace")
    return hashlib.sha256(raw).hexdigest()[:16]


class VerifyRetryBudgetStore:
    """SQLite-backed consecutive verification failure tracker (Stripe Minions retry cap)."""

    def __init__(self, state_dir: Path) -> None:
        self.db_path = Path(state_dir) / "retry_budget.db"
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = self._connect()
        conn.close()

    def _connect(self) -> sqlite3.Connection:
        conn = open_sqlite_wal(self.db_path, _RETRY_SCHEMA_SQL)
        cols = {row["name"] for row in conn.execute("PRAGMA table_info(verify_retry_budget)").fetchall()}
        if "last_job_id" not in cols:
            conn.execute("ALTER TABLE verify_retry_budget ADD COLUMN last_job_id TEXT NOT NULL DEFAULT ''")
            conn.commit()
        return conn

    def record_pass(self, project_dir: str, scope_key: str) -> dict[str, Any]:
        root = os.path.realpath(project_dir)
        now = time.time()
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                """
                INSERT INTO verify_retry_budget (project_dir, scope_key, consecutive_failures, last_signature, last_job_id, history_json, updated_at)
                VALUES (?, ?, 0, '', '', '[]', ?)
                ON CONFLICT(project_dir, scope_key) DO UPDATE SET
                    consecutive_failures = 0,
                    last_signature = '',
                    last_job_id = '',
                    history_json = '[]',
                    updated_at = excluded.updated_at
                """,
                (root, scope_key, now),
            )
            conn.commit()
        finally:
            conn.close()
        return {
            "scope_key": scope_key,
            "consecutive_failures": 0,
            "retry_budget_exhausted": False,
            "escalate_to_human": False,
        }

    def record_failure(
        self,
        project_dir: str,
        scope_key: str,
        *,
        failure_signature: str,
        detail: str = "",
        max_retries: int = DEFAULT_MAX_VERIFY_RETRIES,
        job_id: str | None = None,
    ) -> dict[str, Any]:
        root = os.path.realpath(project_dir)
        cap = max(1, int(max_retries or DEFAULT_MAX_VERIFY_RETRIES))
        norm_job_id = str(job_id or "").strip()
        now = time.time()
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT consecutive_failures, last_signature, last_job_id, history_json FROM verify_retry_budget WHERE project_dir = ? AND scope_key = ?",
                (root, scope_key),
            ).fetchone()
            prev_count = int(row["consecutive_failures"]) if row else 0
            prev_job_id = str(row["last_job_id"] or "") if row else ""
            try:
                history = json.loads(row["history_json"]) if row and row["history_json"] else []
                if not isinstance(history, list):
                    history = []
            except json.JSONDecodeError:
                history = []

            if norm_job_id and prev_job_id and norm_job_id == prev_job_id:
                conn.rollback()
                new_count = prev_count
                effective_sig = str(row["last_signature"] or failure_signature) if row else failure_signature
            else:
                new_count = prev_count + 1
                effective_sig = failure_signature
                history.append(
                    {
                        "attempt": new_count,
                        "signature": failure_signature,
                        "job_id": norm_job_id,
                        "detail": redact_secrets(str(detail or ""))[:240],
                        "timestamp": round(now, 3),
                    }
                )
                history = history[-5:]
                conn.execute(
                    """
                    INSERT INTO verify_retry_budget (project_dir, scope_key, consecutive_failures, last_signature, last_job_id, history_json, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(project_dir, scope_key) DO UPDATE SET
                        consecutive_failures = excluded.consecutive_failures,
                        last_signature = excluded.last_signature,
                        last_job_id = excluded.last_job_id,
                        history_json = excluded.history_json,
                        updated_at = excluded.updated_at
                    """,
                    (root, scope_key, new_count, failure_signature, norm_job_id, json.dumps(history), now),
                )
                conn.commit()
        finally:
            conn.close()

        exhausted = new_count >= cap
        return {
            "scope_key": scope_key,
            "consecutive_failures": new_count,
            "max_retries": cap,
            "remaining_retries": max(0, cap - new_count),
            "failure_signature": effective_sig,
            "retry_budget_exhausted": exhausted,
            "escalate_to_human": exhausted,
            "history": history,
        }


def summarize_session_trace(
    audit_log_path: Path,
    project_dir: str,
    *,
    max_entries: int = 120,
) -> dict[str, Any]:
    """Summarize recent behavioral execution trace for a project from audit.log (Miro trace auditing)."""
    root = os.path.realpath(project_dir)
    if not audit_log_path.is_file():
        return {
            "events_scanned": 0,
            "rollbacks_count": 0,
            "bypass_flags": [],
            "config_or_lockfiles_touched": [],
            "commands_executed": [],
            "anomalies": [],
            "markdown_summary": "(No audit trace recorded for this repository yet.)",
        }

    try:
        lines = audit_log_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        lines = []

    matched: list[dict[str, Any]] = []
    for raw in lines[-max_entries * 4 :]:
        raw = raw.strip()
        if not raw:
            continue
        try:
            obj = json.loads(raw)
        except json.JSONDecodeError:
            continue
        if not isinstance(obj, dict):
            continue
        cand_dir = str(obj.get("cwd") or obj.get("project_dir") or "").strip()
        if cand_dir:
            try:
                if os.path.realpath(cand_dir) != root:
                    continue
            except OSError:
                continue
        elif root not in raw:
            continue
        matched.append(obj)

    matched = matched[-max_entries:]
    rollbacks = 0
    bypass_flags: list[str] = []
    config_touched: list[str] = []
    commands: list[str] = []
    event_counts: dict[str, int] = {}

    for ev in matched:
        ev_name = str(ev.get("event") or ev.get("tool") or "event")
        event_counts[ev_name] = event_counts.get(ev_name, 0) + 1
        if "rollback" in ev_name or ev.get("compliance_rollback") or ev.get("rolled_back"):
            rollbacks += 1
        for flag in ("allow_violations", "skip_quality_gate", "force"):
            if ev.get(flag) is True:
                label = f"{ev_name}:{flag}=true"
                if label not in bypass_flags:
                    bypass_flags.append(label)
        cmd = ev.get("cmd") or ev.get("command")
        if isinstance(cmd, list) and cmd:
            cmd_str = redact_secrets(" ".join(str(x) for x in cmd[:8]))[:140]
            if cmd_str not in commands:
                commands.append(cmd_str)
        elif isinstance(cmd, str) and cmd.strip():
            cmd_str = redact_secrets(cmd.strip())[:140]
            if cmd_str not in commands:
                commands.append(cmd_str)
        files = ev.get("files") or ([ev["file"]] if ev.get("file") else [])
        if isinstance(files, list):
            for f in files:
                base = os.path.basename(str(f))
                if base in _CONFIG_AND_LOCKFILE_BASENAMES and str(f) not in config_touched:
                    config_touched.append(str(f))

    anomalies: list[str] = []
    if rollbacks >= 2:
        anomalies.append(f"Repeated rollbacks detected ({rollbacks} times) — inspect whether fixes addressed root cause.")
    if bypass_flags:
        anomalies.append(f"Guardrail bypass flag(s) used: {', '.join(bypass_flags)}.")
    if config_touched:
        anomalies.append(f"Config/lockfile(s) modified: {', '.join(config_touched[:6])}.")

    md_lines = [
        f"- Events scanned: {len(matched)} | Rollbacks: {rollbacks} | Bypass flags: {len(bypass_flags)}",
    ]
    if commands:
        md_lines.append(f"- Recent commands ({len(commands[:6])}): " + "; ".join(f"`{c}`" for c in commands[:6]))
    if anomalies:
        for a in anomalies:
            md_lines.append(f"- [ANOMALY] {a}")
    else:
        md_lines.append("- Anomalies: None detected in execution trace.")

    return {
        "events_scanned": len(matched),
        "event_counts": event_counts,
        "rollbacks_count": rollbacks,
        "bypass_flags": bypass_flags,
        "config_or_lockfiles_touched": config_touched,
        "commands_executed": commands[:10],
        "anomalies": anomalies,
        "markdown_summary": "\n".join(md_lines),
    }


def compute_rule_precision_report(
    feedback_rows: Sequence[dict[str, Any]],
    *,
    min_precision: float = 0.95,
) -> list[dict[str, Any]]:
    """Surface compliance/guard rules with recurring false-positive feedback (MuleSoft >=95% precision rule)."""
    fp_by_tool: dict[str, dict[str, Any]] = {}
    for row in feedback_rows:
        cat = str(row.get("category") or "").strip().lower()
        tool = str(row.get("tool_name") or "").strip()
        if cat != "false_positive_rule" and "false" not in str(row.get("summary") or "").lower():
            continue
        entry = fp_by_tool.setdefault(
            tool or "check_compliance",
            {
                "tool_name": tool or "check_compliance",
                "false_positive_reports": 0,
                "open_reports": 0,
                "sample_summaries": [],
            },
        )
        entry["false_positive_reports"] += 1
        if str(row.get("status") or "").lower() in {"open", "triaged"}:
            entry["open_reports"] += 1
        summary = str(row.get("summary") or "").strip()
        if summary and len(entry["sample_summaries"]) < 3:
            entry["sample_summaries"].append(summary[:120])

    alerts: list[dict[str, Any]] = []
    for entry in sorted(fp_by_tool.values(), key=lambda x: (-x["open_reports"], -x["false_positive_reports"])):
        if entry["false_positive_reports"] >= 1:
            alerts.append(
                {
                    **entry,
                    "min_precision_target": min_precision,
                    "recommendation": (
                        "Review matching compliance rule(s); demote severity from 'error' to 'warn' or tighten "
                        f"file_globs until blocking precision reaches >= {int(min_precision * 100)}%."
                    ),
                }
            )
    return alerts


def audit_policy_freshness(project_dir: str, policy: dict[str, Any]) -> dict[str, Any]:
    """Check policy paths and instruction files for staleness or bloat (OpenAI doc-gardening)."""
    root = Path(os.path.realpath(project_dir))
    stale_entries: list[dict[str, str]] = []
    oversized_docs: list[dict[str, Any]] = []

    # Check user-declared (non-default) reusable_paths when an explicit .mcp-policy.json exists
    if (root / ".mcp-policy.json").is_file():
        default_reusable = {str(p).strip().strip("/") for p in DEFAULT_REUSABLE_PATHS}
        for raw_p in policy.get("reusable_paths") or []:
            rel = str(raw_p).strip().strip("/")
            if not rel or rel in default_reusable or any(ch in rel for ch in "*?[]"):
                continue
            if not (root / rel).exists():
                stale_entries.append({"section": "reusable_paths", "path": rel, "reason": "Path does not exist"})

        og = policy.get("operational_guards") if isinstance(policy.get("operational_guards"), dict) else {}
        for item in og.get("protected_paths") or []:
            pat = str(item.get("pattern") if isinstance(item, dict) else item).strip().lstrip("./")
            if not pat or any(ch in pat for ch in "*?[]"):
                continue
            if not (root / pat).exists():
                stale_entries.append({"section": "operational_guards.protected_paths", "path": pat, "reason": "Path does not exist"})

        for chk in policy.get("repo_checks") or []:
            if not isinstance(chk, dict):
                continue
            cmd = chk.get("cmd")
            if isinstance(cmd, list) and len(cmd) >= 2 and str(cmd[0]) == "python3":
                script = str(cmd[1]).strip()
                if script and not script.startswith("-") and not (root / script).exists():
                    stale_entries.append({"section": "repo_checks", "path": script, "reason": "Check script missing"})

    for doc_name in ("AGENTS.md", "CLAUDE.md", "GEMINI.md"):
        doc_path = root / doc_name
        if doc_path.is_file():
            try:
                line_count = len(doc_path.read_text(encoding="utf-8", errors="replace").splitlines())
            except OSError:
                continue
            if line_count > MAX_INSTRUCTION_FILE_LINES:
                oversized_docs.append(
                    {
                        "file": doc_name,
                        "lines": line_count,
                        "threshold": MAX_INSTRUCTION_FILE_LINES,
                        "recommendation": "Split monolithic instruction file into a concise map + scoped docs.",
                    }
                )

    warnings = [
        f"Stale {e['section']} entry '{e['path']}': {e['reason']}." for e in stale_entries[:8]
    ] + [
        f"{d['file']} has {d['lines']} lines (> {d['threshold']}): {d['recommendation']}" for d in oversized_docs
    ]
    return {
        "ok": not stale_entries and not oversized_docs,
        "stale_entries": stale_entries,
        "oversized_instruction_files": oversized_docs,
        "warnings": warnings,
    }

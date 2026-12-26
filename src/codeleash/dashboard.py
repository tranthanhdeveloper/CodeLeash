"""Zero-dependency local Mission Control Web Dashboard for CodeLeash (127.0.0.1 only)."""

from __future__ import annotations

import json
import os
import re
import secrets
import signal
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

from . import SERVER_NAME, __version__
from .agent import call_agent_job_cancel, check_agent_health
from .config import ServerConfig, redact_secrets
from .gc import run_state_gc
from .policy import load_policy
from .quality_gate import QualityGateStore
from .repo_context import RepoMemoryStore, discover_runbooks, discover_scoped_rules
from .telemetry import compute_gate_telemetry_summary
from .workflow import WorkflowStore

DEFAULT_DASHBOARD_PORT = 47822
_SAFE_JOB_ID_RE = re.compile(r"^job_[A-Za-z0-9_-]{4,64}$")
_NO_PROXY_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))
_SLOW_CACHE_LOCK = threading.Lock()
_SLOW_CACHE: dict[str, tuple[float, Any]] = {}


def _cache_get(key: str, ttl_sec: float) -> tuple[bool, Any]:
    now = time.monotonic()
    with _SLOW_CACHE_LOCK:
        entry = _SLOW_CACHE.get(key)
        if entry is not None and (now - entry[0]) < ttl_sec:
            return True, entry[1]
    return False, None


def _cache_set(key: str, val: Any) -> None:
    with _SLOW_CACHE_LOCK:
        _SLOW_CACHE[key] = (time.monotonic(), val)


def _cache_invalidate_prefix(prefix: str) -> None:
    with _SLOW_CACHE_LOCK:
        for k in [k for k in _SLOW_CACHE if k.startswith(prefix)]:
            _SLOW_CACHE.pop(k, None)


class _ReusableThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def _read_recent_jobs(state_dir: Path, limit: int = 40) -> list[dict[str, Any]]:
    jobs_dir = state_dir / "jobs"
    if not jobs_dir.is_dir():
        return []
    entries: list[tuple[float, dict[str, Any]]] = []
    try:
        meta_files = list(jobs_dir.glob("job_*.json"))
    except OSError:
        return []
    for mp in meta_files:
        try:
            data = json.loads(mp.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                continue
            ts = float(data.get("finished_at") or data.get("started_at") or mp.stat().st_mtime)
            started = float(data.get("started_at") or ts)
            finished = data.get("finished_at")
            duration = round((float(finished) - started), 2) if finished else round(max(0.0, time.time() - started), 2)
            entries.append(
                (
                    ts,
                    {
                        "job_id": str(data.get("job_id") or mp.stem),
                        "name": str(data.get("name") or mp.stem),
                        "status": str(data.get("status") or "unknown"),
                        "exit_code": data.get("exit_code"),
                        "cwd": str(data.get("cwd") or ""),
                        "conversation_id": str(data.get("conversation_id") or ""),
                        "started_at": started,
                        "finished_at": finished,
                        "duration_sec": duration,
                        "command": data.get("cmd") or data.get("command") or [],
                    },
                )
            )
        except (OSError, json.JSONDecodeError, ValueError, TypeError):
            continue
    entries.sort(key=lambda t: t[0], reverse=True)
    return [item for _, item in entries[:limit]]


def _read_tail_lines(path: Path, *, max_bytes: int = 131072) -> tuple[list[str], bool]:
    """Read tail lines in O(1) memory/time by seeking from EOF for large log/audit files."""
    size = path.stat().st_size
    truncated = size > max_bytes
    with path.open("rb") as fh:
        if truncated:
            fh.seek(-max_bytes, os.SEEK_END)
        raw = fh.read()
    lines = raw.decode("utf-8", errors="replace").splitlines()
    if truncated and lines:
        lines = lines[1:]  # Drop potentially partial leading line
    return lines, truncated


def _read_job_log_tail(state_dir: Path, job_id: str, tail_lines: int = 80) -> dict[str, Any]:
    clean_id = (job_id or "").strip()
    if not _SAFE_JOB_ID_RE.match(clean_id):
        return {"ok": False, "error": "Invalid job_id."}
    log_path = state_dir / "jobs" / f"{clean_id}.log"
    if not log_path.is_file() or log_path.is_symlink():
        return {"ok": False, "error": f"Log file not found for {clean_id}."}
    try:
        lines, truncated = _read_tail_lines(log_path, max_bytes=262144)
    except OSError as exc:
        return {"ok": False, "error": str(exc)}
    capped = max(10, min(int(tail_lines), 300))
    return {
        "ok": True,
        "job_id": clean_id,
        "total_lines": len(lines),
        "truncated_head": truncated,
        "lines": [redact_secrets(ln) for ln in lines[-capped:]],
    }


def _cancel_dashboard_job(cfg: ServerConfig, job_id: str) -> dict[str, Any]:
    """Cancel a running background job via LaunchAgent or local job metadata + SIGTERM."""
    clean_id = (job_id or "").strip()
    if not _SAFE_JOB_ID_RE.match(clean_id):
        return {"ok": False, "error": "Invalid job_id."}

    if cfg.agent_mode != "off":
        try:
            agent_res = call_agent_job_cancel(cfg, clean_id)
            if agent_res.get("ok"):
                return agent_res
        except Exception:
            pass

    meta_path = cfg.audit_log_path.parent / "jobs" / f"{clean_id}.json"
    if not meta_path.is_file() or meta_path.is_symlink():
        return {"ok": False, "error": f"Job not found: {clean_id}"}
    try:
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return {"ok": False, "error": f"Failed to read job metadata: {exc}"}

    if str(meta.get("status") or "") != "running":
        return {"ok": True, "job_id": clean_id, "status": meta.get("status"), "already_finished": True}

    pid = meta.get("pid")
    terminated = False
    if isinstance(pid, int) and pid > 1 and pid != os.getpid():
        try:
            os.killpg(pid, signal.SIGTERM)
            terminated = True
        except ProcessLookupError:
            terminated = True
        except OSError:
            try:
                os.kill(pid, signal.SIGTERM)
                terminated = True
            except OSError:
                pass

    meta["status"] = "cancelled"
    meta["finished_at"] = time.time()
    tmp_path = meta_path.with_suffix(".json.tmp")
    try:
        tmp_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")
        os.replace(tmp_path, meta_path)
    except OSError:
        pass
    return {"ok": True, "job_id": clean_id, "status": "cancelled", "terminated": terminated}


def _read_recent_audit(audit_log_path: Path, limit: int = 30) -> list[dict[str, Any]]:
    if not audit_log_path.is_file():
        return []
    try:
        raw_lines, _ = _read_tail_lines(audit_log_path, max_bytes=65536)
    except OSError:
        return []
    out: list[dict[str, Any]] = []
    for line in reversed(raw_lines[-limit:]):
        try:
            item = json.loads(line)
            if isinstance(item, dict):
                out.append(item)
        except json.JSONDecodeError:
            continue
    return out


def _collect_repo_context_overview(cfg: ServerConfig, state_dir: Path) -> list[dict[str, Any]]:
    """Summarize Per-Repo Context Engine, Operational Guards, and Gate modes for each approved root."""
    mem_store = RepoMemoryStore(state_dir / "repo_memory")
    out: list[dict[str, Any]] = []
    for root in cfg.allowed_roots[:12]:
        if not os.path.isdir(root):
            continue
        try:
            memories = mem_store.list_memories(root)
            runbooks = discover_runbooks(root)
            scoped_rules = discover_scoped_rules(root)
            policy = load_policy(root)
            op_guards = policy.get("operational_guards") or {}
            guards_count = (
                len(op_guards.get("blocked_commands") or [])
                + len(op_guards.get("protected_paths") or [])
                + len(op_guards.get("required_preconditions") or [])
            )
            out.append(
                {
                    "repo": root,
                    "name": Path(root).name,
                    "lifecycle_gate": cfg.lifecycle_gate_for(root),
                    "subagent_review_gate": cfg.subagent_review_gate_for(root),
                    "memories_count": len(memories),
                    "runbooks_count": len(runbooks),
                    "scoped_rules_count": len(scoped_rules),
                    "guards_count": guards_count,
                }
            )
        except Exception:
            continue
    return out


def _scan_worktrees_quick(allowed_roots: list[str]) -> list[dict[str, Any]]:
    repos_out: list[dict[str, Any]] = []
    for root in allowed_roots[:8]:
        if not os.path.exists(os.path.join(root, ".git")):
            continue
        try:
            proc = subprocess.run(
                ["git", "worktree", "list", "--porcelain"],
                cwd=root,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=3,
                check=False,
            )
            if proc.returncode != 0:
                continue
        except (OSError, subprocess.SubprocessError):
            continue
        wts: list[dict[str, Any]] = []
        cur: dict[str, Any] = {}
        for line in proc.stdout.splitlines():
            if not line.strip():
                if cur:
                    wts.append(cur)
                    cur = {}
                continue
            if line.startswith("worktree "):
                cur["path"] = os.path.realpath(line[9:].strip())
            elif line.startswith("HEAD "):
                cur["head"] = line[5:].strip()[:12]
            elif line.startswith("branch "):
                ref = line[7:].strip()
                cur["branch"] = ref[11:] if ref.startswith("refs/heads/") else ref
            elif line.startswith("locked"):
                cur["locked"] = True
            elif line.startswith("prunable"):
                cur["prunable"] = True
        if cur:
            wts.append(cur)
        managed_prefix = os.path.realpath(os.path.join(root, ".worktrees")) + os.sep
        for idx, wt in enumerate(wts):
            p = str(wt.get("path") or "")
            wt["name"] = Path(p).name if p else ""
            wt["is_main"] = idx == 0
            wt["is_managed"] = p.startswith(managed_prefix)
        repos_out.append({"repo": root, "name": Path(root).name, "worktrees": wts})
    return repos_out


def build_dashboard_snapshot(cfg: ServerConfig, *, include_agent_health: bool = True) -> dict[str, Any]:
    """Assemble a complete read-only observability snapshot of CodeLeash state."""
    state_dir = cfg.audit_log_path.parent
    wf_store = WorkflowStore(state_dir=state_dir)
    qg_store = QualityGateStore(state_dir=state_dir)

    convs_res = wf_store.list_conversations(status="all", limit=50)
    conversations: list[dict[str, Any]] = []
    for conv in convs_res.get("conversations", []):
        cid = str(conv.get("conversation_id") or "")
        lc = wf_store.get_lifecycle(conversation_id=cid).get("lifecycle", {}) if cid else {}
        enriched = dict(conv)
        enriched["lifecycle_phase"] = lc.get("phase", "requirements")
        enriched["spec_approved"] = bool(lc.get("spec_approved"))
        enriched["critique_passed"] = bool(lc.get("critique_passed"))
        enriched["acceptance_passed"] = bool(lc.get("acceptance_passed"))
        enriched["code_verify_passed"] = bool(lc.get("code_verify_passed"))
        enriched["subagent_review_passed"] = bool(lc.get("subagent_review_passed"))
        enriched["open_blockers"] = int(lc.get("open_blockers", 0))
        enriched["ac_verified"] = int(lc.get("ac_verified", 0))
        enriched["ac_total"] = int(lc.get("ac_total", 0))
        conversations.append(enriched)

    wf_res = wf_store.status(include_completed=True, limit=30)
    workflows = wf_res.get("workflows", [])
    tasks_res = wf_store.list_tasks(status="all", limit=100)
    tasks = tasks_res.get("tasks", [])
    jobs = _read_recent_jobs(state_dir, limit=40)
    stamps = qg_store.list_all(limit=30)
    cache_scope = f"{state_dir}:{','.join(cfg.allowed_roots)}"
    hit_tel, gate_telemetry = _cache_get(f"tel:{cache_scope}", ttl_sec=15.0)
    if not hit_tel:
        gate_telemetry = compute_gate_telemetry_summary(state_dir, cfg, window_days=14)
        _cache_set(f"tel:{cache_scope}", gate_telemetry)

    hit_ctx, repo_contexts = _cache_get(f"rctx:{cache_scope}", ttl_sec=10.0)
    if not hit_ctx:
        repo_contexts = _collect_repo_context_overview(cfg, state_dir)
        _cache_set(f"rctx:{cache_scope}", repo_contexts)

    hit_wt, worktrees = _cache_get(f"wt:{cache_scope}", ttl_sec=10.0)
    if not hit_wt:
        worktrees = _scan_worktrees_quick(cfg.allowed_roots)
        _cache_set(f"wt:{cache_scope}", worktrees)

    audit_recent = _read_recent_audit(cfg.audit_log_path, limit=25)

    hit_gc, gc_preview = _cache_get(f"gc:{state_dir}", ttl_sec=10.0)
    if not hit_gc:
        gc_preview = run_state_gc(state_dir, dry_run=True)
        _cache_set(f"gc:{state_dir}", gc_preview)

    if include_agent_health:
        hit_ag, agent_info = _cache_get(f"ag:{cfg.agent_url}", ttl_sec=5.0)
        if not hit_ag:
            agent_info = check_agent_health(cfg, timeout_sec=0.5)
            _cache_set(f"ag:{cfg.agent_url}", agent_info)
    else:
        agent_info = {"reachable": False}

    running_jobs = sum(1 for j in jobs if j.get("status") == "running")
    active_convs = sum(1 for c in conversations if c.get("status") == "active")
    open_tasks = sum(1 for t in tasks if t.get("status") in {"pending", "in_progress", "blocked"})
    blocked_tasks = sum(1 for t in tasks if t.get("status") == "blocked")
    total_worktrees = sum(len(r.get("worktrees", [])) for r in worktrees)
    repo_memories_total = sum(int(r.get("memories_count", 0)) for r in repo_contexts)
    runbooks_total = sum(int(r.get("runbooks_count", 0)) for r in repo_contexts)

    return {
        "ok": True,
        "generated_at": time.time(),
        "server": {
            "name": SERVER_NAME,
            "version": __version__,
            "allowed_roots": cfg.allowed_roots,
            "state_dir": str(state_dir),
            "lifecycle_gate": cfg.lifecycle_gate_for(None),
            "subagent_review_gate": cfg.subagent_review_gate_for(None),
            "agent": agent_info,
        },
        "kpis": {
            "active_conversations": active_convs,
            "total_conversations": len(conversations),
            "open_tasks": open_tasks,
            "blocked_tasks": blocked_tasks,
            "total_tasks": len(tasks),
            "running_jobs": running_jobs,
            "total_jobs": len(jobs),
            "total_worktrees": total_worktrees,
            "repo_memories_total": repo_memories_total,
            "runbooks_total": runbooks_total,
            "subagent_review_gate": cfg.subagent_review_gate_for(None),
            "reclaimable_bytes": int(gc_preview.get("total_freed_bytes", 0)),
            "reclaimable_items": int(gc_preview.get("total_deleted", 0)),
        },
        "conversations": conversations,
        "workflows": workflows,
        "tasks": tasks,
        "jobs": jobs,
        "quality_stamps": stamps,
        "worktrees": worktrees,
        "repo_contexts": repo_contexts,
        "audit_recent": audit_recent,
        "gc_preview": gc_preview,
        "gate_telemetry": gate_telemetry,
    }


DASHBOARD_HTML = """<!doctype html>
<html lang="vi">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>CodeLeash Mission Control</title>
<style>
  :root {
    --bg: #0b1020; --panel: #121931; --panel-2: #182242; --border: #26335e;
    --text: #e6ecff; --muted: #8fa1d1; --accent: #6366f1; --cyan: #22d3ee;
    --green: #10b981; --amber: #f59e0b; --red: #f43f5e; --purple: #a855f7;
  }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", "Inter", sans-serif;
    background: var(--bg); color: var(--text); line-height: 1.45; }
  header { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px;
    padding: 14px 22px; background: rgba(18,25,49,0.95); border-bottom: 1px solid var(--border); position: sticky; top: 0; z-index: 20; }
  .brand { display: flex; align-items: center; gap: 10px; font-weight: 700; font-size: 16px; }
  .dot { width: 10px; height: 10px; border-radius: 50%; display: inline-block; background: var(--green); box-shadow: 0 0 10px var(--green); }
  .dot.off { background: var(--amber); box-shadow: 0 0 8px var(--amber); }
  .controls { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
  input[type=search] { background: var(--bg); color: var(--text); border: 1px solid var(--border);
    border-radius: 8px; padding: 6px 11px; font-size: 13px; width: 220px; }
  button { background: var(--panel-2); color: var(--text); border: 1px solid var(--border);
    border-radius: 8px; padding: 6px 12px; font-size: 12px; cursor: pointer; font-weight: 600; }
  button:hover { border-color: var(--accent); }
  button.active { background: var(--accent); border-color: var(--accent); }
  main { max-width: 1440px; margin: 0 auto; padding: 18px 22px 40px; }
  .kpis { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 12px; margin-bottom: 18px; }
  .kpi { background: linear-gradient(180deg, var(--panel) 0%, rgba(24,34,66,0.72) 100%);
    border: 1px solid var(--border); border-radius: 12px; padding: 12px 14px; transition: border-color .15s, transform .15s; }
  .kpi:hover { border-color: rgba(99,102,241,.65); transform: translateY(-1px); }
  .kpi-label { font-size: 11px; text-transform: uppercase; letter-spacing: .06em; color: var(--muted); }
  .kpi-val { font-size: 23px; font-weight: 700; margin-top: 4px; }
  .kpi-sub { font-size: 11px; color: var(--muted); margin-top: 2px; }
  .progress-track { height: 6px; border-radius: 999px; background: rgba(143,161,209,.16); overflow: hidden; margin: 6px 0 8px; }
  .progress-fill { height: 100%; border-radius: 999px; background: linear-gradient(90deg, var(--accent), var(--cyan), var(--green)); transition: width .25s ease; }
  .tabs { display: flex; gap: 8px; margin-bottom: 16px; border-bottom: 1px solid var(--border); padding-bottom: 10px; flex-wrap: wrap; }
  .grid-2 { display: grid; grid-template-columns: 1.05fr 1.25fr; gap: 16px; }
  @media (max-width: 980px) { .grid-2 { grid-template-columns: 1fr; } }
  .card { background: var(--panel); border: 1px solid var(--border); border-radius: 12px; padding: 14px 16px; margin-bottom: 14px; }
  .card h3 { margin: 0 0 10px; font-size: 14px; display: flex; align-items: center; justify-content: space-between; }
  .list-item { padding: 10px 12px; border-radius: 9px; border: 1px solid var(--border); background: var(--panel-2);
    margin-bottom: 8px; cursor: pointer; transition: border-color .15s; }
  .list-item:hover, .list-item.selected { border-color: var(--cyan); }
  .row { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
  .badge { font-size: 11px; font-weight: 600; padding: 2px 8px; border-radius: 999px; border: 1px solid transparent; }
  .b-green { background: rgba(16,185,129,.16); color: #34d399; border-color: rgba(16,185,129,.35); }
  .b-blue { background: rgba(99,102,241,.18); color: #a5b4fc; border-color: rgba(99,102,241,.4); }
  .b-amber { background: rgba(245,158,11,.16); color: #fbbf24; border-color: rgba(245,158,11,.4); }
  .b-red { background: rgba(244,63,94,.16); color: #fb7185; border-color: rgba(244,63,94,.4); }
  .b-slate { background: rgba(143,161,209,.12); color: var(--muted); border-color: var(--border); }
  .stepper { display: grid; grid-template-columns: repeat(4, 1fr); gap: 8px; margin: 10px 0 14px; }
  .step-box { padding: 8px 10px; border-radius: 9px; border: 1px solid var(--border); background: var(--bg); font-size: 12px; }
  .step-box.done { border-color: var(--green); background: rgba(16,185,129,.1); }
  .step-box.active { border-color: var(--cyan); background: rgba(34,211,238,.1); }
  .dag-row { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 8px; }
  .dag-node { padding: 7px 10px; border-radius: 8px; border: 1px solid var(--border); background: var(--bg); font-size: 12px; min-width: 135px; }
  .dag-node.done { border-color: var(--green); }
  .dag-node.blocked { border-color: var(--red); }
  .dag-node.in_progress, .dag-node.retrying { border-color: var(--cyan); }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 11.5px; }
  .muted { color: var(--muted); font-size: 12px; }
  pre.logbox { background: #060914; border: 1px solid var(--border); border-radius: 9px; padding: 10px 12px;
    max-height: 300px; overflow: auto; font-size: 11.5px; white-space: pre-wrap; word-break: break-word; color: #cbd5e1; }
  table { width: 100%; border-collapse: collapse; font-size: 12.5px; }
  th, td { text-align: left; padding: 7px 8px; border-bottom: 1px solid var(--border); }
  th { color: var(--muted); font-weight: 600; font-size: 11px; text-transform: uppercase; }
  .hidden { display: none; }
  .btn-danger { background: rgba(244,63,94,.18); border-color: rgba(244,63,94,.45); color: #fda4af; }
  .btn-danger:hover { background: rgba(244,63,94,.32); border-color: var(--red); }
  .btn-gc { background: rgba(16,185,129,.16); border-color: rgba(16,185,129,.45); color: #6ee7b7; }
  .btn-gc:hover { background: rgba(16,185,129,.28); border-color: var(--green); }
  .svg-wrap { overflow-x: auto; background: #070b17; border: 1px solid var(--border); border-radius: 10px; padding: 10px; margin: 8px 0 12px; }
  .toast { position: fixed; right: 20px; bottom: 20px; background: var(--panel-2); border: 1px solid var(--cyan);
    color: var(--text); padding: 10px 14px; border-radius: 10px; font-size: 13px; box-shadow: 0 8px 24px rgba(0,0,0,.45);
    z-index: 50; display: none; max-width: 380px; }
</style>
</head>
<body>
<header>
  <div class="brand">
    <span id="agentDot" class="dot" title="LaunchAgent status"></span>
    <span>CodeLeash Mission Control</span>
    <span id="verBadge" class="badge b-blue">v...</span>
    <span id="srGateBadge" class="badge b-green" title="Global Independent Subagent Code Review Gate">Review Gate: ...</span>
  </div>
  <div class="controls">
    <input id="searchBox" type="search" placeholder="Lọc conversation, task, job... (phím /)" />
    <button id="btnGc" class="btn-gc" onclick="runGcNow()">Dọn State GC</button>
    <button id="btnAuto" class="active">Auto-refresh: ON (2s)</button>
    <button id="btnNow" title="Làm mới ngay (phím r)">Làm mới</button>
    <span id="clock" class="muted mono">--:--:--</span>
  </div>
</header>
<div id="toast" class="toast"></div>
<main>
  <section class="kpis" id="kpiRow"></section>
  <nav class="tabs">
    <button class="active" data-tab="lifecycle">Vòng đời & Conversations</button>
    <button data-tab="tasks">Tasks & DAG</button>
    <button data-tab="jobs">Background Jobs & Logs</button>
    <button data-tab="infra">Guards, Telemetry &amp; Audit</button>
  </nav>

  <section id="tab-lifecycle" class="grid-2">
    <div class="card">
      <h3>Conversations <span id="convCount" class="badge b-slate">0</span></h3>
      <div id="convList"></div>
    </div>
    <div class="card">
      <h3>Chi tiết Vòng đời & Workflows <span id="selConvBadge" class="badge b-slate">Chưa chọn</span></h3>
      <div id="convDetail"><p class="muted">Chọn một conversation bên trái để xem Requirements Spec, Technical Critique, DAG Workflows và Acceptance Gate.</p></div>
    </div>
  </section>

  <section id="tab-tasks" class="hidden">
    <div class="card">
      <h3>Biểu đồ DAG Tasks <span id="dagScopeBadge" class="badge b-slate">SVG</span></h3>
      <div id="tasksDagSvg" class="svg-wrap"><span class="muted">Chưa có task nào để dựng biểu đồ DAG.</span></div>
    </div>
    <div class="card">
      <h3>Danh sách Tasks & Dependencies <span id="taskCount" class="badge b-slate">0</span></h3>
      <div id="tasksTable"></div>
    </div>
  </section>

  <section id="tab-jobs" class="grid-2 hidden">
    <div class="card">
      <h3>Background Jobs <span id="jobCount" class="badge b-slate">0</span></h3>
      <div id="jobsList"></div>
    </div>
    <div class="card">
      <h3>Live Log Tail <span><button onclick="copyJobLog()" style="margin-right:6px">Copy Log</button><span id="logJobBadge" class="badge b-slate">Chọn job</span></span></h3>
      <pre id="logOutput" class="logbox">Chọn một job bên trái để xem log trực tiếp...</pre>
    </div>
  </section>

  <section id="tab-infra" class="hidden">
    <div class="card">
      <h3>Per-Repo Context, Operational Guards &amp; Review Gate <span id="repoCtxCount" class="badge b-blue">0 repos</span></h3>
      <div id="repoContextsBox"></div>
    </div>
    <div class="card">
      <h3>Gate Telemetry &amp; Tuning (14 ngày) <span id="gateModeBadge" class="badge b-blue">tiered</span></h3>
      <div id="telemetryBox"></div>
    </div>
    <div class="grid-2">
      <div class="card">
        <h3>Git Worktrees</h3>
        <div id="worktreesBox"></div>
      </div>
      <div class="card">
        <h3>Quality Gate Stamps</h3>
        <div id="qgBox"></div>
      </div>
    </div>
    <div class="card">
      <h3>Audit Trail gần nhất</h3>
      <div id="auditBox"></div>
    </div>
  </section>
</main>
<script>
const CSRF_TOKEN = "__CODELEASH_CSRF__";
let state = null;
let selectedConvId = null;
let selectedJobId = null;
let autoRefresh = true;
let activeTab = 'lifecycle';
let toastTimer = null;
const renderCache = {};

const esc = (s) => String(s ?? '').replace(/[&<>"']/g, m => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[m]));
const fmtBytes = (b) => b > 1048576 ? (b/1048576).toFixed(1)+' MB' : b > 1024 ? (b/1024).toFixed(1)+' KB' : b+' B';
const fmtAgo = (ts) => {
  if (!ts) return '';
  const diff = Math.max(0, Math.floor(Date.now() / 1000 - Number(ts)));
  if (diff < 60) return 'vừa xong';
  if (diff < 3600) return Math.floor(diff / 60) + 'p trước';
  if (diff < 86400) return Math.floor(diff / 3600) + 'g trước';
  return Math.floor(diff / 86400) + 'n trước';
};
function setHtmlIfChanged(id, html) {
  if (renderCache[id] === html) return;
  renderCache[id] = html;
  const el = document.getElementById(id);
  if (el) el.innerHTML = html;
}
function copyJobLog() {
  const txt = document.getElementById('logOutput').textContent || '';
  if (!navigator.clipboard) { showToast('Trình duyệt không hỗ trợ clipboard.', true); return; }
  navigator.clipboard.writeText(txt).then(() => showToast('Đã copy log vào clipboard.')).catch(() => showToast('Copy thất bại.', true));
}

function showToast(msg, isErr = false) {
  const el = document.getElementById('toast');
  el.textContent = msg;
  el.style.borderColor = isErr ? 'var(--red)' : 'var(--cyan)';
  el.style.display = 'block';
  if (toastTimer) clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { el.style.display = 'none'; }, 4000);
}

async function postAction(url, body = {}) {
  const r = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-CodeLeash-CSRF': CSRF_TOKEN },
    body: JSON.stringify(body),
  });
  return r.json();
}

async function runGcNow() {
  try {
    const res = await postAction('/api/gc/run', { dry_run: false });
    if (res.ok) {
      showToast(`Đã dọn State GC: xóa ${res.total_deleted} mục, giải phóng ${fmtBytes(res.total_freed_bytes || 0)}.`);
      fetchSnapshot();
    } else {
      showToast(res.error || 'Chạy State GC thất bại.', true);
    }
  } catch (e) { showToast('Lỗi gọi /api/gc/run', true); }
}

async function cancelJob(ev, jid) {
  ev.stopPropagation();
  try {
    const res = await postAction('/api/jobs/' + encodeURIComponent(jid) + '/cancel', {});
    if (res.ok) {
      showToast(`Đã hủy job ${jid}.`);
      fetchSnapshot();
    } else {
      showToast(res.error || 'Không thể hủy job.', true);
    }
  } catch (e) { showToast('Lỗi hủy job.', true); }
}

function renderDagSvg(items, idKey, labelKey) {
  if (!items || !items.length) return '<span class="muted">Chưa có node nào.</span>';
  const byId = {};
  items.forEach(it => { byId[it[idKey]] = it; });
  const depthMemo = {};
  const calcDepth = (id, visiting = new Set()) => {
    if (depthMemo[id] !== undefined) return depthMemo[id];
    if (visiting.has(id)) return 0;
    visiting.add(id);
    const deps = (byId[id] && byId[id].depends_on) || [];
    let d = 0;
    for (const dep of deps) {
      if (byId[dep]) d = Math.max(d, calcDepth(dep, visiting) + 1);
    }
    visiting.delete(id);
    depthMemo[id] = d;
    return d;
  };
  const cols = {};
  items.forEach(it => {
    const d = calcDepth(it[idKey]);
    (cols[d] = cols[d] || []).push(it);
  });
  const colKeys = Object.keys(cols).map(Number).sort((a,b) => a - b);
  const nodeW = 166, nodeH = 54, gapX = 56, gapY = 20, pad = 16;
  const pos = {};
  let maxRows = 1;
  colKeys.forEach((ck, ci) => {
    const list = cols[ck];
    maxRows = Math.max(maxRows, list.length);
    list.forEach((it, ri) => {
      pos[it[idKey]] = { x: pad + ci * (nodeW + gapX), y: pad + ri * (nodeH + gapY) };
    });
  });
  const width = Math.max(420, pad * 2 + colKeys.length * nodeW + Math.max(0, colKeys.length - 1) * gapX);
  const height = Math.max(90, pad * 2 + maxRows * nodeH + Math.max(0, maxRows - 1) * gapY);
  const colorFor = (st) => {
    const s = String(st || '').toLowerCase();
    if (['done','skipped','completed','passed'].includes(s)) return { stroke: '#10b981', fill: 'rgba(16,185,129,0.14)' };
    if (['in_progress','running','retrying','active'].includes(s)) return { stroke: '#22d3ee', fill: 'rgba(34,211,238,0.14)' };
    if (['blocked','failed'].includes(s)) return { stroke: '#f43f5e', fill: 'rgba(244,63,94,0.15)' };
    return { stroke: '#334155', fill: '#121931' };
  };
  let edgesSvg = '';
  items.forEach(it => {
    const dst = pos[it[idKey]];
    (it.depends_on || []).forEach(dep => {
      const src = pos[dep];
      if (!src || !dst) return;
      const x1 = src.x + nodeW, y1 = src.y + nodeH / 2;
      const x2 = dst.x - 4, y2 = dst.y + nodeH / 2;
      const mx = (x1 + x2) / 2;
      edgesSvg += `<path d="M ${x1} ${y1} C ${mx} ${y1}, ${mx} ${y2}, ${x2} ${y2}" fill="none" stroke="#4f639b" stroke-width="1.8" marker-end="url(#dag-arrow)" />`;
    });
  });
  let nodesSvg = '';
  items.forEach(it => {
    const p = pos[it[idKey]];
    const c = colorFor(it.status);
    const title = String(it[labelKey] || it[idKey] || '').slice(0, 21);
    const lock = it.gate_level === 'hard_gate' ? '🔒 ' : '';
    const sub = `${it.status || 'pending'}${(it.done_when && it.done_when.length) ? ' · ' + it.done_when[0] : ''}`.slice(0, 25);
    nodesSvg += `<g>
      <rect x="${p.x}" y="${p.y}" width="${nodeW}" height="${nodeH}" rx="9" fill="${c.fill}" stroke="${c.stroke}" stroke-width="1.6" />
      <text x="${p.x + 10}" y="${p.y + 22}" fill="#e6ecff" font-size="12" font-weight="600">${esc(lock + title)}</text>
      <text x="${p.x + 10}" y="${p.y + 40}" fill="#8fa1d1" font-size="10.5">${esc(sub)}</text>
    </g>`;
  });
  return `<svg width="${width}" height="${height}" viewBox="0 0 ${width} ${height}" xmlns="http://www.w3.org/2000/svg">
    <defs><marker id="dag-arrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M 0 1 L 10 5 L 0 9 z" fill="#6366f1"/></marker></defs>
    ${edgesSvg}${nodesSvg}
  </svg>`;
}
const statusBadge = (st) => {
  const s = String(st || '').toLowerCase();
  if (['done','completed','passed','approved','verified','ok'].includes(s)) return `<span class="badge b-green">${esc(st)}</span>`;
  if (['running','in_progress','active','retrying'].includes(s)) return `<span class="badge b-blue">${esc(st)}</span>`;
  if (['blocked','failed','rejected','error'].includes(s)) return `<span class="badge b-red">${esc(st)}</span>`;
  if (['pending','draft','paused','changes_requested'].includes(s)) return `<span class="badge b-amber">${esc(st)}</span>`;
  return `<span class="badge b-slate">${esc(st)}</span>`;
};

document.querySelectorAll('nav.tabs button').forEach(btn => {
  btn.onclick = () => {
    activeTab = btn.dataset.tab;
    document.querySelectorAll('nav.tabs button').forEach(b => b.classList.toggle('active', b === btn));
    ['lifecycle','tasks','jobs','infra'].forEach(t => document.getElementById('tab-'+t).classList.toggle('hidden', t !== activeTab));
    if (activeTab === 'lifecycle' && selectedConvId) fetchConversationDetail(selectedConvId);
    if (activeTab === 'jobs' && selectedJobId) fetchJobLog(selectedJobId);
  };
});
document.getElementById('btnAuto').onclick = () => {
  autoRefresh = !autoRefresh;
  const b = document.getElementById('btnAuto');
  b.classList.toggle('active', autoRefresh);
  b.textContent = autoRefresh ? 'Auto-refresh: ON (2s)' : 'Auto-refresh: PAUSED';
};
document.getElementById('btnNow').onclick = () => fetchSnapshot();
document.getElementById('searchBox').oninput = () => render();
document.addEventListener('visibilitychange', () => {
  if (!document.hidden && autoRefresh) fetchSnapshot();
});
document.addEventListener('keydown', (ev) => {
  const tag = (ev.target && ev.target.tagName || '').toLowerCase();
  if (tag === 'input' || tag === 'textarea') {
    if (ev.key === 'Escape') ev.target.blur();
    return;
  }
  if (ev.key === '/') { ev.preventDefault(); document.getElementById('searchBox').focus(); }
  else if (ev.key === 'r' || ev.key === 'R') { fetchSnapshot(); }
  else if (['1','2','3','4'].includes(ev.key)) {
    const btns = document.querySelectorAll('nav.tabs button');
    const idx = Number(ev.key) - 1;
    if (btns[idx]) btns[idx].click();
  }
});

async function fetchSnapshot() {
  try {
    const r = await fetch('/api/snapshot');
    state = await r.json();
    document.getElementById('clock').textContent = new Date().toLocaleTimeString();
    render();
    if (selectedConvId && activeTab === 'lifecycle') fetchConversationDetail(selectedConvId);
    if (selectedJobId && activeTab === 'jobs') fetchJobLog(selectedJobId);
  } catch (e) { console.error(e); }
}

async function fetchConversationDetail(cid) {
  selectedConvId = cid;
  document.getElementById('selConvBadge').textContent = cid;
  try {
    const r = await fetch('/api/conversations/' + encodeURIComponent(cid));
    const d = await r.json();
    if (!d.ok) { document.getElementById('convDetail').innerHTML = `<p class="muted">${esc(d.error)}</p>`; return; }
    const lc = d.lifecycle || {};
    const phases = [
      { key: 'requirements', label: '1. Requirements Spec', ok: Boolean(lc.requirements_ok || lc.spec_approved) },
      { key: 'critique', label: '2. Critique & Subagent Review', ok: Boolean(lc.critique_or_review_ok || lc.critique_passed) },
      { key: 'delivery', label: '3. Code & Verify', ok: Boolean(lc.code_verify_passed || lc.acceptance_passed) },
      { key: 'accepted', label: '4. Acceptance Gate', ok: Boolean(lc.acceptance_or_done_ok || lc.acceptance_passed) }
    ];
    let html = `<div class="stepper">${phases.map(p => {
      const cls = p.ok ? 'done' : (lc.phase === p.key ? 'active' : '');
      return `<div class="step-box ${cls}"><div><strong>${p.label}</strong></div><div class="muted">${p.ok ? 'Passed' : (lc.phase === p.key ? 'In Progress' : 'Pending')}</div></div>`;
    }).join('')}</div>`;

    if (lc.spec) {
      const acs = lc.spec.acceptance_criteria || [];
      html += `<h4>Requirements Spec ${statusBadge(lc.spec.status)}</h4>
        <p class="muted">${esc(lc.spec.problem_statement || '(Chưa có mô tả)')}</p>
        ${acs.map(a => `<div class="row" style="margin:4px 0"><span><strong>${esc(a.id)}</strong>: ${esc(a.title)}</span>${statusBadge(a.status)}</div>`).join('')}`;
    }
    if (lc.critique) {
      const fs = lc.critique.findings || [];
      html += `<h4 style="margin-top:12px">Technical Critique ${statusBadge(lc.critique.decision)} <span class="muted">(${lc.open_blockers} open blockers)</span></h4>
        ${fs.map(f => `<div class="row" style="margin:4px 0"><span>[${esc(f.severity)}] <strong>${esc(f.id)}</strong>: ${esc(f.description)}</span>${statusBadge(f.status)}</div>`).join('')}`;
    }
    const wfs = d.workflows || [];
    if (wfs.length) {
      html += `<h4 style="margin-top:12px">Workflows DAG (${wfs.length})</h4>` + wfs.map(w => {
        const steps = w.steps || [];
        const doneN = steps.filter(st => ['done','skipped'].includes(String(st.status||'').toLowerCase())).length;
        const pct = steps.length ? Math.round((doneN / steps.length) * 100) : 0;
        return `<div style="margin-bottom:10px">
          <div class="row"><strong>${esc(w.goal)}</strong><span>${statusBadge(w.status)} <span class="badge b-slate">${esc(w.template)} · ${doneN}/${steps.length} (${pct}%)</span></span></div>
          <div class="progress-track"><div class="progress-fill" style="width:${pct}%"></div></div>
          <div class="svg-wrap">${renderDagSvg(steps, 'id', 'id')}</div>
        </div>`;
      }).join('');
    }
    const tasks = d.tasks || [];
    html += `<h4 style="margin-top:12px">Tasks (${tasks.length})</h4>` + (tasks.length ? tasks.map(t =>
      `<div class="row" style="margin:5px 0"><span>${esc(t.title)} ${t.gate_level==='hard_gate'?'🔒':''}</span><span>${statusBadge(t.priority)} ${statusBadge(t.status)}</span></div>`
    ).join('') : '<p class="muted">Chưa có task nào.</p>');
    setHtmlIfChanged('convDetail', html);
  } catch (e) { console.error(e); }
}

async function fetchJobLog(jid) {
  selectedJobId = jid;
  document.getElementById('logJobBadge').textContent = jid;
  try {
    const r = await fetch('/api/jobs/' + encodeURIComponent(jid) + '/logs?tail=100');
    const d = await r.json();
    document.getElementById('logOutput').textContent = d.ok ? (d.lines || []).join('\\n') || '(log trống)' : d.error;
  } catch (e) { console.error(e); }
}

function render() {
  if (!state) return;
  const q = (document.getElementById('searchBox').value || '').toLowerCase().trim();
  const s = state.server || {};
  const k = state.kpis || {};
  document.getElementById('verBadge').textContent = 'v' + (s.version || '?');
  document.getElementById('agentDot').classList.toggle('off', !(s.agent && s.agent.reachable));
  const srMode = String(s.subagent_review_gate || 'off').toUpperCase();
  const srEl = document.getElementById('srGateBadge');
  srEl.textContent = 'Subagent Review: ' + srMode;
  srEl.className = 'badge ' + (srMode === 'ON' ? 'b-green' : 'b-amber');

  setHtmlIfChanged('kpiRow', [
    ['Conversations', k.active_conversations, `tổng ${k.total_conversations}`],
    ['Open Tasks', k.open_tasks, `${k.blocked_tasks} blocked / ${k.total_tasks} tổng`],
    ['Running Jobs', k.running_jobs, `${k.total_jobs} jobs gần đây`],
    ['Repo Context', `${k.repo_memories_total || 0} mem`, `${k.runbooks_total || 0} runbooks · ${(s.allowed_roots||[]).length} roots`],
    ['Worktrees', k.total_worktrees, `Review Gate: ${srMode}`],
    ['State GC Preview', fmtBytes(k.reclaimable_bytes || 0), `${k.reclaimable_items || 0} mục hết hạn`],
  ].map(([l,v,sub]) => `<div class="kpi"><div class="kpi-label">${l}</div><div class="kpi-val">${v}</div><div class="kpi-sub">${sub}</div></div>`).join(''));

  const convs = (state.conversations || []).filter(c => !q || JSON.stringify(c).toLowerCase().includes(q));
  document.getElementById('convCount').textContent = convs.length;
  setHtmlIfChanged('convList', convs.length ? convs.map(c => `
    <div class="list-item ${selectedConvId===c.conversation_id?'selected':''}" onclick="fetchConversationDetail('${esc(c.conversation_id)}')">
      <div class="row"><strong>${esc(c.title || c.conversation_id)}</strong><span>${c.subagent_review_passed?'<span class="badge b-green" title="Subagent Review Passed">✓ review</span> ':''}${statusBadge(c.lifecycle_phase)} ${statusBadge(c.status)}</span></div>
      <div class="row muted" style="margin-top:4px"><span class="mono">${esc(c.git_branch || 'no-branch')} · ${fmtAgo(c.updated_at)}</span><span>AC: ${c.ac_verified}/${c.ac_total} · Tasks: ${(c.task_summary||{}).progress || '0/0'}</span></div>
    </div>`).join('') : '<p class="muted">Không có conversation nào.</p>');
  if (!selectedConvId && convs.length) fetchConversationDetail(convs[0].conversation_id);

  const tasks = (state.tasks || []).filter(t => !q || JSON.stringify(t).toLowerCase().includes(q));
  document.getElementById('taskCount').textContent = tasks.length;
  const scopedTasks = selectedConvId ? tasks.filter(t => t.conversation_id === selectedConvId) : tasks;
  const dagNodes = scopedTasks.length ? scopedTasks : tasks;
  document.getElementById('dagScopeBadge').textContent = selectedConvId && scopedTasks.length ? selectedConvId : `All (${dagNodes.length})`;
  setHtmlIfChanged('tasksDagSvg', renderDagSvg(dagNodes.slice(0, 30), 'task_id', 'title'));
  setHtmlIfChanged('tasksTable', tasks.length ? `<table><thead><tr><th>Task</th><th>Status</th><th>Gate</th><th>Depends On</th><th>Done When</th></tr></thead><tbody>` +
    tasks.map(t => `<tr><td><strong>${esc(t.title)}</strong><div class="muted mono">${esc(t.task_id)}</div></td><td>${statusBadge(t.status)}</td><td>${t.gate_level==='hard_gate'?'🔒 hard_gate':'soft'}</td><td class="mono">${esc((t.depends_on||[]).join(', ')||'-')}</td><td class="mono">${esc((t.done_when||[]).join(', ')||'-')}</td></tr>`).join('') + `</tbody></table>` : '<p class="muted">Không có task nào.</p>');

  const jobs = (state.jobs || []).filter(j => !q || JSON.stringify(j).toLowerCase().includes(q));
  document.getElementById('jobCount').textContent = jobs.length;
  setHtmlIfChanged('jobsList', jobs.length ? jobs.map(j => `
    <div class="list-item ${selectedJobId===j.job_id?'selected':''}" onclick="fetchJobLog('${esc(j.job_id)}')">
      <div class="row"><strong>${esc(j.name)}</strong><span>${statusBadge(j.status)} <span class="muted mono">${j.duration_sec}s</span>${j.status==='running' ? ` <button class="btn-danger" onclick="cancelJob(event, '${esc(j.job_id)}')">Hủy Job</button>` : ''}</span></div>
      <div class="muted mono" style="margin-top:3px">${esc(j.job_id)} · exit=${j.exit_code ?? '...'} · ${fmtAgo(j.finished_at || j.started_at)}</div>
    </div>`).join('') : '<p class="muted">Chưa có background job nào.</p>');

  const rctxs = state.repo_contexts || [];
  document.getElementById('repoCtxCount').textContent = rctxs.length + ' repos';
  setHtmlIfChanged('repoContextsBox', rctxs.length ? `<table><thead><tr><th>Repo</th><th>Lifecycle Gate</th><th>Subagent Review</th><th>Memories</th><th>Runbooks</th><th>Scoped Rules</th><th>Op Guards</th></tr></thead><tbody>` +
    rctxs.map(r => `<tr><td><strong>${esc(r.name)}</strong></td><td class="mono">${esc(r.lifecycle_gate)}</td><td>${statusBadge(r.subagent_review_gate==='on'?'ok':'paused').replace('>ok<','>ON<').replace('>paused<','>OFF<')}</td><td class="mono">${r.memories_count}</td><td class="mono">${r.runbooks_count}</td><td class="mono">${r.scoped_rules_count}</td><td class="mono">${r.guards_count}</td></tr>`).join('') + `</tbody></table>` : '<p class="muted">Chưa có repo nào được cấu hình.</p>');

  const tel = state.gate_telemetry || {};
  document.getElementById('gateModeBadge').textContent = 'global: ' + (tel.global_gate_mode || 'off');
  const telRepos = tel.repos || [];
  const recBadge = (dec) => {
    if (!dec) return '<span class="badge b-slate">-</span>';
    const cls = dec.severity === 'danger' ? 'b-red' : dec.severity === 'warn' ? 'b-amber' : dec.severity === 'ok' ? 'b-green' : 'b-slate';
    return `<span class="badge ${cls}" title="${esc(dec.reason || '')}">${esc(dec.label || dec.recommendation)}</span>`;
  };
  setHtmlIfChanged('telemetryBox', telRepos.length ? `<table><thead><tr><th>Repo</th><th>Mode</th><th>Convs</th><th>Fixup 72h</th><th>Churn</th><th>Loops</th><th>Scope Drift</th><th>Overhead</th><th>Khuyến nghị</th></tr></thead><tbody>` +
    telRepos.map(r => `<tr><td><strong>${esc(r.name)}</strong></td><td class="mono">${esc(r.gate_mode)}</td><td class="mono">${r.conversations_count}</td><td class="mono">${(r.post_commit_fixup_rate*100).toFixed(1)}%</td><td class="mono">${r.patch_churn_ratio}x</td><td class="mono">${r.avg_test_fix_loops}</td><td class="mono">${(r.unplanned_scope_drift*100).toFixed(1)}%</td><td class="mono">${(r.gate_overhead_rate*100).toFixed(1)}%</td><td>${recBadge(r.decision)}<div class="muted" style="font-size:11px;margin-top:2px">${esc((r.decision||{}).reason || '')}</div></td></tr>`).join('') + `</tbody></table>` : '<p class="muted">Chưa có dữ liệu telemetry.</p>');

  setHtmlIfChanged('worktreesBox', (state.worktrees || []).map(r => `
    <div style="margin-bottom:10px"><strong>${esc(r.name)}</strong>
    ${(r.worktrees||[]).map(w => `<div class="row muted mono" style="margin:3px 0"><span>${w.is_main?'[main]':w.is_managed?'[managed]':'[linked]'} ${esc(w.name)}</span><span>${esc(w.branch || w.head || '')}</span></div>`).join('')}</div>`
  ).join('') || '<p class="muted">Không phát hiện git repo.</p>');

  setHtmlIfChanged('qgBox', (state.quality_stamps || []).length ? `<table><thead><tr><th>Project</th><th>Kind</th><th>Passed</th><th>Detail</th></tr></thead><tbody>` +
    state.quality_stamps.map(st => `<tr><td class="mono">${esc(st.project_dir.split('/').pop())}</td><td>${esc(st.kind)}</td><td>${statusBadge(st.passed?'passed':'failed')}</td><td class="muted">${esc(st.detail)}</td></tr>`).join('') + `</tbody></table>` : '<p class="muted">Chưa có Quality Gate stamp.</p>');

  setHtmlIfChanged('auditBox', (state.audit_recent || []).length ? `<table><thead><tr><th>Tool / Cmd</th><th>Exit</th><th>Duration</th></tr></thead><tbody>` +
    state.audit_recent.slice(0, 15).map(a => `<tr><td class="mono">${esc((a.cmd||[]).slice(0,4).join(' ') || a.tool || '-')}</td><td>${statusBadge(a.exit_code===0?'ok':'error')}</td><td class="mono">${a.duration_sec ?? '-'}s</td></tr>`).join('') + `</tbody></table>` : '<p class="muted">Chưa có audit log.</p>');
}

fetchSnapshot();
setInterval(() => { if (autoRefresh && !document.hidden) fetchSnapshot(); }, 2000);
</script>
</body>
</html>
"""


class DashboardServer:
    """Loopback-only HTTP server serving the CodeLeash Mission Control Dashboard."""

    def __init__(self, cfg: ServerConfig, *, port: int = DEFAULT_DASHBOARD_PORT) -> None:
        self.cfg = cfg
        self.port = int(port)
        self.csrf_token = secrets.token_urlsafe(24)
        self._httpd: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    def _make_handler(self) -> type[BaseHTTPRequestHandler]:
        cfg = self.cfg
        csrf_token = self.csrf_token

        class _Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _send_json(self, code: int, payload: dict[str, Any]) -> None:
                body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                try:
                    self.send_response(code)
                    self.send_header("Content-Type", "application/json; charset=utf-8")
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                except (BrokenPipeError, ConnectionResetError):
                    return

            def _send_html(self, html: str) -> None:
                body = html.encode("utf-8")
                try:
                    self.send_response(HTTPStatus.OK)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                except (BrokenPipeError, ConnectionResetError):
                    return

            def _verify_csrf(self) -> bool:
                provided = str(self.headers.get("X-CodeLeash-CSRF") or "")
                return bool(provided) and secrets.compare_digest(provided, csrf_token)

            def _read_json_body(self) -> dict[str, Any]:
                try:
                    length = int(self.headers.get("Content-Length") or "0")
                except ValueError:
                    return {}
                if length <= 0 or length > 65536:
                    return {}
                try:
                    data = json.loads(self.rfile.read(length).decode("utf-8"))
                    return data if isinstance(data, dict) else {}
                except (OSError, json.JSONDecodeError, UnicodeDecodeError):
                    return {}

            def do_GET(self) -> None:  # noqa: N802
                parsed = urlparse(self.path)
                path = parsed.path
                if path == "/api/health":
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "ok": True,
                            "server": SERVER_NAME,
                            "version": __version__,
                            "pid": os.getpid(),
                            "port": int(self.server.server_address[1]),
                        },
                    )
                    return
                if path in {"/", "/index.html"}:
                    self._send_html(DASHBOARD_HTML.replace("__CODELEASH_CSRF__", csrf_token))
                    return
                if path == "/api/snapshot":
                    self._send_json(HTTPStatus.OK, build_dashboard_snapshot(cfg))
                    return
                if path.startswith("/api/conversations/"):
                    cid = unquote(path[len("/api/conversations/") :]).strip()
                    store = WorkflowStore(state_dir=cfg.audit_log_path.parent)
                    res = store.get_conversation(conversation_id=cid) if cid else {"ok": False, "error": "Missing conversation_id"}
                    self._send_json(HTTPStatus.OK if res.get("ok") else HTTPStatus.NOT_FOUND, res)
                    return
                if path.startswith("/api/jobs/") and path.endswith("/logs"):
                    jid = unquote(path[len("/api/jobs/") : -len("/logs")]).strip()
                    qs = parse_qs(parsed.query)
                    try:
                        tail = int((qs.get("tail") or ["80"])[0])
                    except (ValueError, TypeError):
                        tail = 80
                    res = _read_job_log_tail(cfg.audit_log_path.parent, jid, tail_lines=tail)
                    self._send_json(HTTPStatus.OK if res.get("ok") else HTTPStatus.NOT_FOUND, res)
                    return
                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": f"Unknown route: {path}"})

            def do_POST(self) -> None:  # noqa: N802
                if not self._verify_csrf():
                    self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "error": "Invalid or missing CSRF token."})
                    return
                parsed = urlparse(self.path)
                path = parsed.path
                if path == "/api/gc/run":
                    body = self._read_json_body()
                    dry_run = bool(body.get("dry_run", False))
                    state_dir = cfg.audit_log_path.parent
                    running_ids = [j["job_id"] for j in _read_recent_jobs(state_dir, limit=100) if j.get("status") == "running"]
                    res = run_state_gc(state_dir, active_job_ids=running_ids, dry_run=dry_run)
                    _cache_invalidate_prefix(f"gc:{state_dir}")
                    self._send_json(HTTPStatus.OK, res)
                    return
                if path.startswith("/api/jobs/") and path.endswith("/cancel"):
                    jid = unquote(path[len("/api/jobs/") : -len("/cancel")]).strip()
                    res = _cancel_dashboard_job(cfg, jid)
                    self._send_json(HTTPStatus.OK if res.get("ok") else HTTPStatus.NOT_FOUND, res)
                    return
                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": f"Unknown POST route: {path}"})

        return _Handler

    def start_background(self) -> tuple[str, int]:
        self._httpd = _ReusableThreadingHTTPServer(("127.0.0.1", self.port), self._make_handler())
        actual_port = int(self._httpd.server_address[1])
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True, name="codeleash-dashboard")
        self._thread.start()
        return f"http://127.0.0.1:{actual_port}", actual_port

    def stop(self) -> None:
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None


def _dashboard_state_path(cfg: ServerConfig) -> Path:
    return cfg.audit_log_path.parent / "dashboard.json"


def _dashboard_log_path(cfg: ServerConfig) -> Path:
    return cfg.audit_log_path.parent / "dashboard.log"


_SPAWNED_DAEMON_PROCS: dict[int, subprocess.Popen[Any]] = {}


def _is_pid_running(pid: int | None) -> bool:
    if not isinstance(pid, int) or pid <= 1:
        return False
    # Reap direct child daemons spawned in-process (prevents zombie false-positives & ResourceWarning)
    proc = _SPAWNED_DAEMON_PROCS.get(pid)
    if proc is not None:
        if proc.poll() is not None:
            _SPAWNED_DAEMON_PROCS.pop(pid, None)
            return False
        return True
    try:
        waited_pid, _ = os.waitpid(pid, os.WNOHANG)
        if waited_pid == pid:
            return False
    except (ChildProcessError, OSError):
        pass
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


def _probe_dashboard_health(port: int, timeout_sec: float = 0.8) -> dict[str, Any] | None:
    url = f"http://127.0.0.1:{int(port)}/api/health"
    try:
        with _NO_PROXY_OPENER.open(url, timeout=timeout_sec) as resp:
            if resp.status != 200:
                return None
            data = json.loads(resp.read().decode("utf-8"))
            if isinstance(data, dict) and data.get("ok") and data.get("server") == SERVER_NAME:
                return data
    except (OSError, urllib.error.URLError, json.JSONDecodeError, ValueError):
        return None
    return None


def _write_dashboard_state(cfg: ServerConfig, payload: dict[str, Any]) -> None:
    sp = _dashboard_state_path(cfg)
    sp.parent.mkdir(parents=True, exist_ok=True)
    tmp = sp.with_suffix(".json.tmp")
    try:
        tmp.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        os.replace(tmp, sp)
    except OSError:
        pass


def _read_dashboard_state(cfg: ServerConfig) -> dict[str, Any] | None:
    sp = _dashboard_state_path(cfg)
    if not sp.is_file():
        return None
    try:
        data = json.loads(sp.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except (OSError, json.JSONDecodeError):
        return None


def _clear_dashboard_state(cfg: ServerConfig, *, expected_pid: int | None = None) -> None:
    sp = _dashboard_state_path(cfg)
    if not sp.is_file():
        return
    if expected_pid is not None:
        cur = _read_dashboard_state(cfg)
        if cur and cur.get("pid") != expected_pid:
            return
    try:
        sp.unlink()
    except OSError:
        pass


def dashboard_status(cfg: ServerConfig, *, port: int = DEFAULT_DASHBOARD_PORT) -> dict[str, Any]:
    """Return running status of the background Mission Control dashboard daemon."""
    state = _read_dashboard_state(cfg)
    target_port = int(state.get("port") or port) if state else int(port)
    pid = state.get("pid") if state else None
    health = _probe_dashboard_health(target_port)

    if health is not None:
        live_pid = int(health.get("pid") or pid or 0)
        return {
            "ok": True,
            "running": True,
            "pid": live_pid,
            "port": int(health.get("port") or target_port),
            "url": f"http://127.0.0.1:{int(health.get('port') or target_port)}",
            "version": health.get("version"),
            "log_path": str(_dashboard_log_path(cfg)),
        }

    # Clean up stale state file if the recorded process is dead
    if state is not None and not _is_pid_running(pid):
        _clear_dashboard_state(cfg, expected_pid=pid)

    return {
        "ok": True,
        "running": False,
        "pid": None,
        "port": int(port),
        "url": f"http://127.0.0.1:{int(port)}",
        "log_path": str(_dashboard_log_path(cfg)),
    }


def stop_dashboard_daemon(cfg: ServerConfig, *, port: int = DEFAULT_DASHBOARD_PORT) -> dict[str, Any]:
    """Gracefully stop the background Mission Control dashboard via SIGTERM."""
    st = dashboard_status(cfg, port=port)
    pid = st.get("pid")
    if not st.get("running") or not isinstance(pid, int) or pid <= 1:
        _clear_dashboard_state(cfg)
        return {"ok": True, "stopped": False, "was_running": False, "message": "Dashboard is not running."}

    if pid == os.getpid():
        return {"ok": False, "stopped": False, "error": "Refusing to stop current process."}

    try:
        os.kill(pid, signal.SIGTERM)
    except ProcessLookupError:
        _clear_dashboard_state(cfg, expected_pid=pid)
        return {"ok": True, "stopped": True, "was_running": True, "pid": pid}
    except OSError as exc:
        return {"ok": False, "stopped": False, "pid": pid, "error": str(exc)}

    deadline = time.monotonic() + 3.0
    while time.monotonic() < deadline:
        if not _is_pid_running(pid):
            break
        time.sleep(0.1)

    still_alive = _is_pid_running(pid)
    if not still_alive:
        _clear_dashboard_state(cfg, expected_pid=pid)
    return {
        "ok": not still_alive,
        "stopped": not still_alive,
        "was_running": True,
        "pid": pid,
        "port": st.get("port"),
    }


def start_dashboard_daemon(
    cfg: ServerConfig,
    *,
    port: int = DEFAULT_DASHBOARD_PORT,
    open_browser: bool = True,
    config_path: str | None = None,
    startup_timeout_sec: float = 12.0,
) -> dict[str, Any]:
    """Start the Mission Control dashboard detached in the background (idempotent if already running)."""
    existing = dashboard_status(cfg, port=port)
    if existing.get("running") and int(existing.get("port") or 0) == int(port):
        url = str(existing["url"])
        if open_browser:
            try:
                webbrowser.open(url)
            except Exception:
                pass
        return {
            **existing,
            "already_running": True,
            "stop_command": "codeleash --dashboard-stop",
        }

    log_path = _dashboard_log_path(cfg)
    log_path.parent.mkdir(parents=True, exist_ok=True)
    cmd = [
        sys.executable,
        "-m",
        "codeleash",
        "--dashboard",
        "--foreground",
        "--no-open",
        "--dashboard-port",
        str(int(port)),
    ]
    if config_path:
        cmd.extend(["--config", str(config_path)])
    elif cfg.config_path.is_file():
        cmd.extend(["--config", str(cfg.config_path)])

    env = os.environ.copy()
    src_dir = str(Path(__file__).resolve().parent.parent)
    existing_pp = env.get("PYTHONPATH", "")
    if src_dir not in existing_pp.split(os.pathsep):
        env["PYTHONPATH"] = f"{src_dir}{os.pathsep}{existing_pp}" if existing_pp else src_dir

    with open(log_path, "a", encoding="utf-8") as log_f:
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=log_f,
            stderr=subprocess.STDOUT,
            env=env,
            start_new_session=True,
            close_fds=True,
        )
    _SPAWNED_DAEMON_PROCS[proc.pid] = proc

    timeout = max(1.0, float(startup_timeout_sec))
    deadline = time.monotonic() + timeout
    health: dict[str, Any] | None = None
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            break
        health = _probe_dashboard_health(port, timeout_sec=0.4)
        if health is not None:
            break
        time.sleep(0.1)

    if health is None:
        tail = ""
        try:
            tail = "\n".join(log_path.read_text(encoding="utf-8", errors="replace").splitlines()[-15:])
        except OSError:
            pass
        return {
            "ok": False,
            "running": False,
            "pid": proc.pid,
            "exit_code": proc.poll(),
            "port": int(port),
            "log_path": str(log_path),
            "error": f"Dashboard failed to become healthy on port {port} within {timeout:g}s.",
            "log_tail": tail,
        }

    actual_port = int(health.get("port") or port)
    url = f"http://127.0.0.1:{actual_port}"
    if open_browser:
        try:
            webbrowser.open(url)
        except Exception:
            pass
    return {
        "ok": True,
        "running": True,
        "already_running": False,
        "pid": int(health.get("pid") or proc.pid),
        "port": actual_port,
        "url": url,
        "log_path": str(log_path),
        "stop_command": "codeleash --dashboard-stop",
    }


def serve_dashboard(cfg: ServerConfig, *, port: int = DEFAULT_DASHBOARD_PORT, open_browser: bool = True) -> int:
    srv = DashboardServer(cfg, port=port)
    url, actual_port = srv.start_background()
    stop_event = threading.Event()

    def _handle_stop(signum: int, _frame: Any) -> None:
        stop_event.set()

    prev_term = signal.signal(signal.SIGTERM, _handle_stop)
    prev_int = signal.signal(signal.SIGINT, _handle_stop)

    _write_dashboard_state(
        cfg,
        {
            "pid": os.getpid(),
            "port": actual_port,
            "url": url,
            "version": __version__,
            "log_path": str(_dashboard_log_path(cfg)),
            "started_at": time.time(),
        },
    )
    print(f"CodeLeash Mission Control running at {url} (PID {os.getpid()})", flush=True)
    if open_browser:
        try:
            webbrowser.open(url)
        except Exception:
            pass
    try:
        while not stop_event.is_set():
            stop_event.wait(timeout=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        print(f"Stopping dashboard on port {actual_port}...", flush=True)
        srv.stop()
        _clear_dashboard_state(cfg, expected_pid=os.getpid())
        signal.signal(signal.SIGTERM, prev_term)
        signal.signal(signal.SIGINT, prev_int)
    return 0

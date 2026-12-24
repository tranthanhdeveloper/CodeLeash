"""Zero-dependency local Mission Control Web Dashboard for CodeLeash (127.0.0.1 only)."""

from __future__ import annotations

import json
import os
import re
import subprocess
import threading
import time
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

from . import SERVER_NAME, __version__
from .agent import check_agent_health
from .config import ServerConfig, redact_secrets
from .gc import run_state_gc
from .quality_gate import QualityGateStore
from .workflow import WorkflowStore

DEFAULT_DASHBOARD_PORT = 47822
_SAFE_JOB_ID_RE = re.compile(r"^job_[A-Za-z0-9_-]{4,64}$")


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
                        "command": data.get("command") or [],
                    },
                )
            )
        except (OSError, json.JSONDecodeError, ValueError, TypeError):
            continue
    entries.sort(key=lambda t: t[0], reverse=True)
    return [item for _, item in entries[:limit]]


def _read_job_log_tail(state_dir: Path, job_id: str, tail_lines: int = 80) -> dict[str, Any]:
    clean_id = (job_id or "").strip()
    if not _SAFE_JOB_ID_RE.match(clean_id):
        return {"ok": False, "error": "Invalid job_id."}
    log_path = state_dir / "jobs" / f"{clean_id}.log"
    if not log_path.is_file() or log_path.is_symlink():
        return {"ok": False, "error": f"Log file not found for {clean_id}."}
    try:
        lines = log_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as exc:
        return {"ok": False, "error": str(exc)}
    capped = max(10, min(int(tail_lines), 300))
    return {
        "ok": True,
        "job_id": clean_id,
        "total_lines": len(lines),
        "lines": [redact_secrets(ln) for ln in lines[-capped:]],
    }


def _read_recent_audit(audit_log_path: Path, limit: int = 30) -> list[dict[str, Any]]:
    if not audit_log_path.is_file():
        return []
    try:
        raw_lines = audit_log_path.read_text(encoding="utf-8", errors="replace").splitlines()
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
    worktrees = _scan_worktrees_quick(cfg.allowed_roots)
    audit_recent = _read_recent_audit(cfg.audit_log_path, limit=25)
    gc_preview = run_state_gc(state_dir, dry_run=True)
    agent_info = check_agent_health(cfg, timeout_sec=0.5) if include_agent_health else {"reachable": False}

    running_jobs = sum(1 for j in jobs if j.get("status") == "running")
    active_convs = sum(1 for c in conversations if c.get("status") == "active")
    open_tasks = sum(1 for t in tasks if t.get("status") in {"pending", "in_progress", "blocked"})
    blocked_tasks = sum(1 for t in tasks if t.get("status") == "blocked")
    total_worktrees = sum(len(r.get("worktrees", [])) for r in worktrees)

    return {
        "ok": True,
        "generated_at": time.time(),
        "server": {
            "name": SERVER_NAME,
            "version": __version__,
            "allowed_roots": cfg.allowed_roots,
            "state_dir": str(state_dir),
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
            "reclaimable_bytes": int(gc_preview.get("total_freed_bytes", 0)),
            "reclaimable_items": int(gc_preview.get("total_deleted", 0)),
        },
        "conversations": conversations,
        "workflows": workflows,
        "tasks": tasks,
        "jobs": jobs,
        "quality_stamps": stamps,
        "worktrees": worktrees,
        "audit_recent": audit_recent,
        "gc_preview": gc_preview,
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
  .kpi { background: var(--panel); border: 1px solid var(--border); border-radius: 12px; padding: 12px 14px; }
  .kpi-label { font-size: 11px; text-transform: uppercase; letter-spacing: .06em; color: var(--muted); }
  .kpi-val { font-size: 24px; font-weight: 700; margin-top: 4px; }
  .kpi-sub { font-size: 11px; color: var(--muted); margin-top: 2px; }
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
</style>
</head>
<body>
<header>
  <div class="brand">
    <span id="agentDot" class="dot"></span>
    <span>CodeLeash Mission Control</span>
    <span id="verBadge" class="badge b-blue">v...</span>
  </div>
  <div class="controls">
    <input id="searchBox" type="search" placeholder="Lọc conversation, task, job..." />
    <button id="btnAuto" class="active">Auto-refresh: ON (2s)</button>
    <button id="btnNow">Làm mới</button>
    <span id="clock" class="muted mono">--:--:--</span>
  </div>
</header>
<main>
  <section class="kpis" id="kpiRow"></section>
  <nav class="tabs">
    <button class="active" data-tab="lifecycle">Vòng đời & Conversations</button>
    <button data-tab="tasks">Tasks & DAG</button>
    <button data-tab="jobs">Background Jobs & Logs</button>
    <button data-tab="infra">Worktrees, Quality Gate & Audit</button>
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
      <h3>Live Log Tail <span id="logJobBadge" class="badge b-slate">Chọn job</span></h3>
      <pre id="logOutput" class="logbox">Chọn một job bên trái để xem log trực tiếp...</pre>
    </div>
  </section>

  <section id="tab-infra" class="hidden">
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
let state = null;
let selectedConvId = null;
let selectedJobId = null;
let autoRefresh = true;
let activeTab = 'lifecycle';

const esc = (s) => String(s ?? '').replace(/[&<>"']/g, m => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[m]));
const fmtBytes = (b) => b > 1048576 ? (b/1048576).toFixed(1)+' MB' : b > 1024 ? (b/1024).toFixed(1)+' KB' : b+' B';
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

async function fetchSnapshot() {
  try {
    const r = await fetch('/api/snapshot');
    state = await r.json();
    document.getElementById('clock').textContent = new Date().toLocaleTimeString();
    render();
    if (selectedConvId) fetchConversationDetail(selectedConvId);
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
      { key: 'requirements', label: '1. Requirements Spec', ok: lc.spec_approved },
      { key: 'critique', label: '2. Technical Critique', ok: lc.critique_passed },
      { key: 'delivery', label: '3. Code & Verify', ok: lc.acceptance_passed },
      { key: 'accepted', label: '4. Acceptance Gate', ok: lc.acceptance_passed }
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
      html += `<h4 style="margin-top:12px">Workflows (${wfs.length})</h4>` + wfs.map(w => `
        <div style="margin-bottom:10px">
          <div class="row"><strong>${esc(w.goal)}</strong><span>${statusBadge(w.status)} <span class="badge b-slate">${esc(w.template)} / ${esc(w.mode)}</span></span></div>
          <div class="dag-row">${(w.steps||[]).map(s => `<div class="dag-node ${esc(s.status)}"><div><strong>${esc(s.id)}</strong></div><div class="muted">${esc(s.status)} ${s.gate_level==='hard_gate'?'🔒':''}</div></div>`).join('')}</div>
        </div>`).join('');
    }
    const tasks = d.tasks || [];
    html += `<h4 style="margin-top:12px">Tasks (${tasks.length})</h4>` + (tasks.length ? tasks.map(t =>
      `<div class="row" style="margin:5px 0"><span>${esc(t.title)} ${t.gate_level==='hard_gate'?'🔒':''}</span><span>${statusBadge(t.priority)} ${statusBadge(t.status)}</span></div>`
    ).join('') : '<p class="muted">Chưa có task nào.</p>');
    document.getElementById('convDetail').innerHTML = html;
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

  document.getElementById('kpiRow').innerHTML = [
    ['Conversations', k.active_conversations, `tổng ${k.total_conversations}`],
    ['Open Tasks', k.open_tasks, `${k.blocked_tasks} blocked / ${k.total_tasks} tổng`],
    ['Running Jobs', k.running_jobs, `${k.total_jobs} jobs gần đây`],
    ['Worktrees', k.total_worktrees, `${(s.allowed_roots||[]).length} roots`],
    ['State GC Preview', fmtBytes(k.reclaimable_bytes || 0), `${k.reclaimable_items || 0} mục hết hạn`],
  ].map(([l,v,sub]) => `<div class="kpi"><div class="kpi-label">${l}</div><div class="kpi-val">${v}</div><div class="kpi-sub">${sub}</div></div>`).join('');

  const convs = (state.conversations || []).filter(c => !q || JSON.stringify(c).toLowerCase().includes(q));
  document.getElementById('convCount').textContent = convs.length;
  document.getElementById('convList').innerHTML = convs.length ? convs.map(c => `
    <div class="list-item ${selectedConvId===c.conversation_id?'selected':''}" onclick="fetchConversationDetail('${esc(c.conversation_id)}')">
      <div class="row"><strong>${esc(c.title || c.conversation_id)}</strong><span>${statusBadge(c.lifecycle_phase)} ${statusBadge(c.status)}</span></div>
      <div class="row muted" style="margin-top:4px"><span class="mono">${esc(c.git_branch || 'no-branch')}</span><span>AC: ${c.ac_verified}/${c.ac_total} · Tasks: ${(c.task_summary||{}).progress || '0/0'}</span></div>
    </div>`).join('') : '<p class="muted">Không có conversation nào.</p>';
  if (!selectedConvId && convs.length) fetchConversationDetail(convs[0].conversation_id);

  const tasks = (state.tasks || []).filter(t => !q || JSON.stringify(t).toLowerCase().includes(q));
  document.getElementById('taskCount').textContent = tasks.length;
  document.getElementById('tasksTable').innerHTML = tasks.length ? `<table><thead><tr><th>Task</th><th>Status</th><th>Gate</th><th>Depends On</th><th>Done When</th></tr></thead><tbody>` +
    tasks.map(t => `<tr><td><strong>${esc(t.title)}</strong><div class="muted mono">${esc(t.task_id)}</div></td><td>${statusBadge(t.status)}</td><td>${t.gate_level==='hard_gate'?'🔒 hard_gate':'soft'}</td><td class="mono">${esc((t.depends_on||[]).join(', ')||'-')}</td><td class="mono">${esc((t.done_when||[]).join(', ')||'-')}</td></tr>`).join('') + `</tbody></table>` : '<p class="muted">Không có task nào.</p>';

  const jobs = (state.jobs || []).filter(j => !q || JSON.stringify(j).toLowerCase().includes(q));
  document.getElementById('jobCount').textContent = jobs.length;
  document.getElementById('jobsList').innerHTML = jobs.length ? jobs.map(j => `
    <div class="list-item ${selectedJobId===j.job_id?'selected':''}" onclick="fetchJobLog('${esc(j.job_id)}')">
      <div class="row"><strong>${esc(j.name)}</strong><span>${statusBadge(j.status)} <span class="muted mono">${j.duration_sec}s</span></span></div>
      <div class="muted mono" style="margin-top:3px">${esc(j.job_id)} · exit=${j.exit_code ?? '...'}</div>
    </div>`).join('') : '<p class="muted">Chưa có background job nào.</p>';

  document.getElementById('worktreesBox').innerHTML = (state.worktrees || []).map(r => `
    <div style="margin-bottom:10px"><strong>${esc(r.name)}</strong>
    ${(r.worktrees||[]).map(w => `<div class="row muted mono" style="margin:3px 0"><span>${w.is_main?'[main]':w.is_managed?'[managed]':'[linked]'} ${esc(w.name)}</span><span>${esc(w.branch || w.head || '')}</span></div>`).join('')}</div>`
  ).join('') || '<p class="muted">Không phát hiện git repo.</p>';

  document.getElementById('qgBox').innerHTML = (state.quality_stamps || []).length ? `<table><thead><tr><th>Project</th><th>Kind</th><th>Passed</th><th>Detail</th></tr></thead><tbody>` +
    state.quality_stamps.map(st => `<tr><td class="mono">${esc(st.project_dir.split('/').pop())}</td><td>${esc(st.kind)}</td><td>${statusBadge(st.passed?'passed':'failed')}</td><td class="muted">${esc(st.detail)}</td></tr>`).join('') + `</tbody></table>` : '<p class="muted">Chưa có Quality Gate stamp.</p>';

  document.getElementById('auditBox').innerHTML = (state.audit_recent || []).length ? `<table><thead><tr><th>Tool / Cmd</th><th>Exit</th><th>Duration</th></tr></thead><tbody>` +
    state.audit_recent.slice(0, 15).map(a => `<tr><td class="mono">${esc((a.cmd||[]).slice(0,4).join(' ') || a.tool || '-')}</td><td>${statusBadge(a.exit_code===0?'ok':'error')}</td><td class="mono">${a.duration_sec ?? '-'}s</td></tr>`).join('') + `</tbody></table>` : '<p class="muted">Chưa có audit log.</p>';
}

fetchSnapshot();
setInterval(() => { if (autoRefresh) fetchSnapshot(); }, 2000);
</script>
</body>
</html>
"""


class DashboardServer:
    """Loopback-only HTTP server serving the CodeLeash Mission Control Dashboard."""

    def __init__(self, cfg: ServerConfig, *, port: int = DEFAULT_DASHBOARD_PORT) -> None:
        self.cfg = cfg
        self.port = int(port)
        self._httpd: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    def _make_handler(self) -> type[BaseHTTPRequestHandler]:
        cfg = self.cfg

        class _Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _send_json(self, code: int, payload: dict[str, Any]) -> None:
                body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _send_html(self, html: str) -> None:
                body = html.encode("utf-8")
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:  # noqa: N802
                parsed = urlparse(self.path)
                path = parsed.path
                if path in {"/", "/index.html"}:
                    self._send_html(DASHBOARD_HTML)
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
                    tail = int((qs.get("tail") or ["80"])[0])
                    res = _read_job_log_tail(cfg.audit_log_path.parent, jid, tail_lines=tail)
                    self._send_json(HTTPStatus.OK if res.get("ok") else HTTPStatus.NOT_FOUND, res)
                    return
                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "error": f"Unknown route: {path}"})

        return _Handler

    def start_background(self) -> tuple[str, int]:
        self._httpd = ThreadingHTTPServer(("127.0.0.1", self.port), self._make_handler())
        actual_port = int(self._httpd.server_address[1])
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True, name="codeleash-dashboard")
        self._thread.start()
        return f"http://127.0.0.1:{actual_port}", actual_port

    def stop(self) -> None:
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None


def serve_dashboard(cfg: ServerConfig, *, port: int = DEFAULT_DASHBOARD_PORT, open_browser: bool = True) -> int:
    srv = DashboardServer(cfg, port=port)
    url, actual_port = srv.start_background()
    print(f"CodeLeash Mission Control running at {url} (Ctrl+C to stop)")
    if open_browser:
        try:
            webbrowser.open(url)
        except Exception:
            pass
    try:
        while True:
            time.sleep(0.5)
    except KeyboardInterrupt:
        print(f"\nStopping dashboard on port {actual_port}...")
        srv.stop()
        return 0

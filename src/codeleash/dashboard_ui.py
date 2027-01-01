"""Self-contained zero-CDN Mission Control Web UI for CodeLeash (English)."""

from __future__ import annotations

DASHBOARD_HTML = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>CodeLeash Mission Control</title>
<style>
  :root {
    --bg: #080c17;
    --bg-glow: radial-gradient(ellipse 80% 45% at 50% -10%, rgba(99, 102, 241, 0.16), transparent 70%);
    --panel: #0f1629;
    --panel-2: #151f38;
    --panel-hover: #1b2847;
    --border: rgba(148, 163, 184, 0.16);
    --border-strong: rgba(148, 163, 184, 0.30);
    --text: #eef2ff;
    --text-soft: #cbd5e1;
    --muted: #8b9dc3;
    --accent: #6366f1;
    --accent-soft: rgba(99, 102, 241, 0.18);
    --cyan: #22d3ee;
    --green: #10b981;
    --amber: #f59e0b;
    --red: #f43f5e;
    --radius: 12px;
    --radius-sm: 8px;
  }
  * { box-sizing: border-box; }
  html, body { height: 100%; }
  body {
    margin: 0;
    font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", "Inter", system-ui, sans-serif;
    background: var(--bg);
    background-image: var(--bg-glow);
    background-attachment: fixed;
    color: var(--text);
    line-height: 1.48;
    -webkit-font-smoothing: antialiased;
  }
  a { color: #7dd3fc; text-decoration: none; }
  a:hover { text-decoration: underline; }
  header {
    display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px;
    padding: 12px 24px;
    background: rgba(11, 16, 32, 0.88);
    backdrop-filter: blur(12px);
    -webkit-backdrop-filter: blur(12px);
    border-bottom: 1px solid var(--border);
    position: sticky; top: 0; z-index: 30;
  }
  .brand { display: flex; align-items: center; gap: 10px; font-weight: 700; font-size: 15px; letter-spacing: -0.01em; }
  .brand-title { color: #fff; }
  .dot {
    width: 9px; height: 9px; border-radius: 50%; display: inline-block;
    background: var(--green); box-shadow: 0 0 10px rgba(16, 185, 129, 0.85);
    flex-shrink: 0;
  }
  .dot.off { background: var(--amber); box-shadow: 0 0 8px rgba(245, 158, 11, 0.8); }
  .dot-sm { width: 6px; height: 6px; border-radius: 50%; display: inline-block; background: var(--cyan); }
  .controls { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
  .search-wrap { position: relative; display: flex; align-items: center; }
  input[type=search] {
    background: rgba(8, 12, 23, 0.85); color: var(--text);
    border: 1px solid var(--border); border-radius: var(--radius-sm);
    padding: 6px 28px 6px 11px; font-size: 12.5px; width: 230px;
    transition: border-color .15s, width .15s;
  }
  input[type=search]:focus { outline: none; border-color: var(--accent); width: 270px; }
  .kbd {
    position: absolute; right: 8px; font-size: 10px; color: var(--muted);
    border: 1px solid var(--border); border-radius: 4px; padding: 0 4px;
    pointer-events: none; font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  }
  button {
    background: var(--panel-2); color: var(--text); border: 1px solid var(--border);
    border-radius: var(--radius-sm); padding: 6px 11px; font-size: 12px;
    cursor: pointer; font-weight: 600; transition: all .15s ease;
    display: inline-flex; align-items: center; gap: 5px;
  }
  button:hover { border-color: var(--accent); background: var(--panel-hover); }
  button.active { background: var(--accent); border-color: var(--accent); color: #fff; }
  button.btn-sm { padding: 3px 8px; font-size: 11px; border-radius: 6px; }
  .root-bar {
    display: flex; align-items: center; gap: 8px; flex-wrap: wrap;
    padding: 9px 24px;
    background: rgba(10, 15, 29, 0.78);
    border-bottom: 1px solid var(--border);
  }
  .root-bar-label {
    font-size: 10.5px; font-weight: 700; text-transform: uppercase; letter-spacing: .08em;
    color: var(--muted); margin-right: 4px;
  }
  .root-pill {
    padding: 5px 11px; border-radius: 999px; font-size: 12px; font-weight: 600;
    background: rgba(148, 163, 184, 0.08); border: 1px solid var(--border); color: var(--text-soft);
    cursor: pointer; display: inline-flex; align-items: center; gap: 6px;
  }
  .root-pill:hover { border-color: rgba(34, 211, 238, 0.5); color: #fff; }
  .root-pill.active {
    background: rgba(34, 211, 238, 0.16); border-color: rgba(34, 211, 238, 0.65); color: #cffafe;
  }
  .root-pill.global.active {
    background: var(--accent-soft); border-color: rgba(99, 102, 241, 0.65); color: #e0e7ff;
  }
  .pill-cnt {
    font-size: 10.5px; padding: 1px 6px; border-radius: 999px;
    background: rgba(8, 12, 23, 0.55); color: var(--muted); font-variant-numeric: tabular-nums;
  }
  .root-pill.active .pill-cnt { color: inherit; background: rgba(8, 12, 23, 0.45); }
  main { max-width: 1480px; margin: 0 auto; padding: 16px 24px 48px; }
  .kpis {
    display: grid; grid-template-columns: repeat(auto-fit, minmax(185px, 1fr));
    gap: 12px; margin-bottom: 16px;
  }
  .kpi {
    background: linear-gradient(180deg, rgba(21, 31, 56, 0.9) 0%, rgba(15, 22, 41, 0.92) 100%);
    border: 1px solid var(--border); border-radius: var(--radius);
    padding: 13px 15px; transition: border-color .15s, transform .15s;
    font-variant-numeric: tabular-nums;
  }
  .kpi:hover { border-color: rgba(99, 102, 241, 0.55); transform: translateY(-1px); }
  .kpi-label { font-size: 10.5px; text-transform: uppercase; letter-spacing: .07em; color: var(--muted); font-weight: 600; }
  .kpi-val { font-size: 22px; font-weight: 700; margin-top: 4px; letter-spacing: -0.02em; color: #fff; }
  .kpi-sub { font-size: 11.5px; color: var(--muted); margin-top: 2px; }
  .tabs {
    display: flex; gap: 6px; margin-bottom: 16px;
    border-bottom: 1px solid var(--border); padding-bottom: 10px; flex-wrap: wrap;
  }
  .tabs button { background: transparent; border-color: transparent; color: var(--muted); padding: 7px 13px; }
  .tabs button:hover { color: var(--text); background: rgba(255, 255, 255, 0.04); border-color: var(--border); }
  .tabs button.active { background: var(--accent-soft); border-color: rgba(99, 102, 241, 0.5); color: #c7d2fe; }
  .grid-2 { display: grid; grid-template-columns: minmax(340px, 0.95fr) minmax(420px, 1.35fr); gap: 16px; align-items: start; }
  .grid-even { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 16px; align-items: start; }
  .std-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 10px; }
  .std-box {
    background: rgba(8, 12, 23, 0.6); border: 1px solid var(--border);
    border-radius: 10px; padding: 11px 13px;
  }
  .std-label { font-size: 10.5px; text-transform: uppercase; letter-spacing: .06em; color: var(--muted); font-weight: 600; }
  .std-val { font-size: 14px; font-weight: 700; color: #fff; margin-top: 5px; display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
  .std-sub { font-size: 11.5px; color: var(--muted); margin-top: 4px; }
  @media (max-width: 1024px) { .grid-2, .grid-even { grid-template-columns: 1fr; } }
  .card {
    background: var(--panel); border: 1px solid var(--border);
    border-radius: var(--radius); padding: 15px 17px; margin-bottom: 14px;
    box-shadow: 0 4px 20px rgba(0, 0, 0, 0.22);
  }
  .card-sticky { position: sticky; top: 72px; }
  .card h3 {
    margin: 0 0 12px; font-size: 13.5px; font-weight: 700; letter-spacing: -0.01em;
    display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap;
  }
  .card h4 { margin: 14px 0 8px; font-size: 12px; text-transform: uppercase; letter-spacing: .05em; color: var(--muted); display: flex; align-items: center; gap: 8px; }
  .filter-bar { display: flex; gap: 6px; margin-bottom: 10px; flex-wrap: wrap; }
  .filter-pill {
    padding: 3px 9px; border-radius: 999px; font-size: 11px; font-weight: 600;
    background: rgba(148, 163, 184, 0.08); border: 1px solid var(--border); color: var(--muted);
    cursor: pointer;
  }
  .filter-pill:hover { color: var(--text); border-color: var(--border-strong); }
  .filter-pill.active { background: var(--accent-soft); border-color: rgba(99, 102, 241, 0.55); color: #c7d2fe; }
  .scroll-list { max-height: 70vh; overflow-y: auto; padding-right: 2px; }
  .list-item {
    padding: 11px 13px; border-radius: 10px; border: 1px solid var(--border);
    background: var(--panel-2); margin-bottom: 8px; cursor: pointer;
    transition: border-color .15s, background .15s;
  }
  .list-item:hover { border-color: rgba(34, 211, 238, 0.45); background: var(--panel-hover); }
  .list-item.selected { border-color: var(--cyan); background: rgba(34, 211, 238, 0.08); }
  .item-title { font-size: 13px; font-weight: 600; color: #f8fafc; line-height: 1.35; }
  .row { display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap; }
  .badges { display: inline-flex; align-items: center; gap: 5px; flex-wrap: wrap; }
  .badge {
    font-size: 10.5px; font-weight: 600; padding: 2px 8px; border-radius: 999px;
    border: 1px solid transparent; letter-spacing: .01em; white-space: nowrap;
  }
  .badge-click { cursor: pointer; }
  .badge-click:hover { filter: brightness(1.18); }
  .b-green { background: rgba(16, 185, 129, 0.16); color: #34d399; border-color: rgba(16, 185, 129, 0.35); }
  .b-blue { background: rgba(99, 102, 241, 0.18); color: #a5b4fc; border-color: rgba(99, 102, 241, 0.42); }
  .b-cyan { background: rgba(34, 211, 238, 0.14); color: #67e8f9; border-color: rgba(34, 211, 238, 0.35); }
  .b-amber { background: rgba(245, 158, 11, 0.16); color: #fbbf24; border-color: rgba(245, 158, 11, 0.4); }
  .b-red { background: rgba(244, 63, 94, 0.16); color: #fb7185; border-color: rgba(244, 63, 94, 0.4); }
  .b-slate { background: rgba(148, 163, 184, 0.12); color: var(--muted); border-color: var(--border); }
  .detail-meta {
    background: rgba(8, 12, 23, 0.6); border: 1px solid var(--border);
    border-radius: 10px; padding: 11px 13px; margin-bottom: 12px;
  }
  .detail-summary { font-size: 12.5px; color: var(--text-soft); margin: 6px 0 0; }
  .stepper { display: grid; grid-template-columns: repeat(4, 1fr); gap: 8px; margin: 10px 0 14px; }
  @media (max-width: 720px) { .stepper { grid-template-columns: repeat(2, 1fr); } }
  .step-box {
    padding: 10px 11px; border-radius: 10px; border: 1px solid var(--border);
    background: rgba(8, 12, 23, 0.72); font-size: 12px;
  }
  .step-box.done { border-color: rgba(16, 185, 129, 0.55); background: rgba(16, 185, 129, 0.09); }
  .step-box.active { border-color: rgba(34, 211, 238, 0.65); background: rgba(34, 211, 238, 0.09); }
  .step-head { display: flex; align-items: center; justify-content: space-between; gap: 6px; font-weight: 600; font-size: 12px; }
  .step-state { font-size: 11px; margin-top: 4px; color: var(--muted); }
  .step-box.done .step-state { color: #34d399; }
  .step-box.active .step-state { color: #67e8f9; }
  .task-board { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 10px; margin-top: 6px; }
  .task-col {
    background: rgba(8, 12, 23, 0.55); border: 1px solid var(--border);
    border-radius: 10px; padding: 10px;
  }
  .task-col-head {
    font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: .05em;
    color: var(--muted); display: flex; justify-content: space-between; margin-bottom: 8px;
  }
  .task-card {
    background: var(--panel-2); border: 1px solid var(--border); border-radius: 8px;
    padding: 8px 10px; margin-bottom: 6px; font-size: 12px;
  }
  .task-card:last-child { margin-bottom: 0; }
  .progress-track { height: 6px; border-radius: 999px; background: rgba(148, 163, 184, 0.16); overflow: hidden; margin: 6px 0 8px; }
  .progress-fill { height: 100%; border-radius: 999px; background: linear-gradient(90deg, var(--accent), var(--cyan), var(--green)); transition: width .25s ease; }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 11.5px; font-variant-numeric: tabular-nums; }
  .muted { color: var(--muted); font-size: 12px; }
  pre.logbox {
    background: #050811; border: 1px solid var(--border); border-radius: 10px; padding: 12px 14px;
    max-height: 62vh; min-height: 220px; overflow: auto; font-size: 11.5px; line-height: 1.5;
    white-space: pre-wrap; word-break: break-word; color: #cbd5e1; margin: 0;
  }
  .table-wrap { width: 100%; overflow-x: auto; }
  table { width: 100%; border-collapse: collapse; font-size: 12.5px; font-variant-numeric: tabular-nums; }
  th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }
  th { color: var(--muted); font-weight: 600; font-size: 10.5px; text-transform: uppercase; letter-spacing: .05em; white-space: nowrap; }
  tbody tr:hover { background: rgba(255, 255, 255, 0.025); }
  .clickable-row { cursor: pointer; }
  .hidden { display: none !important; }
  .btn-danger { background: rgba(244, 63, 94, 0.16); border-color: rgba(244, 63, 94, 0.42); color: #fda4af; }
  .btn-danger:hover { background: rgba(244, 63, 94, 0.30); border-color: var(--red); }
  .btn-gc { background: rgba(16, 185, 129, 0.14); border-color: rgba(16, 185, 129, 0.42); color: #6ee7b7; }
  .btn-gc:hover { background: rgba(16, 185, 129, 0.26); border-color: var(--green); }
  .svg-wrap { overflow-x: auto; background: #060a15; border: 1px solid var(--border); border-radius: 10px; padding: 10px; margin: 8px 0 12px; }
  .empty-state { padding: 18px 12px; text-align: center; color: var(--muted); font-size: 12.5px; }
  .toast {
    position: fixed; right: 20px; bottom: 20px; background: var(--panel-2); border: 1px solid var(--cyan);
    color: var(--text); padding: 10px 14px; border-radius: 10px; font-size: 12.5px;
    box-shadow: 0 10px 28px rgba(0, 0, 0, 0.5); z-index: 60; display: none; max-width: 400px;
  }
</style>
</head>
<body>
<header>
  <div class="brand">
    <span id="agentDot" class="dot" title="LaunchAgent connectivity"></span>
    <span class="brand-title">CodeLeash Mission Control</span>
    <span id="verBadge" class="badge b-blue">v...</span>
    <span id="srGateBadge" class="badge b-green" title="Global default Independent Subagent Review Gate">Global Review: ...</span>
  </div>
  <div class="controls">
    <div class="search-wrap">
      <input id="searchBox" type="search" placeholder="Filter conversations, jobs, standards..." aria-label="Filter dashboard" />
      <span class="kbd">/</span>
    </div>
    <button id="btnGc" class="btn-gc" onclick="runGcNow()" title="Reclaim expired checkpoints, job logs, and temp files">Clean State GC</button>
    <button id="btnAuto" class="active">Auto-refresh: ON (2s)</button>
    <button id="btnNow" title="Refresh now (shortcut: R)">Refresh</button>
    <span id="clock" class="muted mono">--:--:--</span>
  </div>
</header>
<div id="rootSwitcherBar" class="root-bar" role="navigation" aria-label="Repository scope switcher"></div>
<div id="toast" class="toast" role="status" aria-live="polite"></div>
<main>
  <section class="kpis" id="kpiRow"></section>
  <nav class="tabs" aria-label="Dashboard sections">
    <button class="active" data-tab="lifecycle">Work &amp; Lifecycle</button>
    <button id="tabStandardsBtn" data-tab="standards">System &amp; Repo Standards</button>
    <button data-tab="jobs">Jobs &amp; Logs</button>
  </nav>

  <section id="tab-lifecycle" class="grid-2">
    <div class="card">
      <h3>
        <span id="convHeading">Conversations</span>
        <span id="convCount" class="badge b-slate">0</span>
      </h3>
      <div id="convFilterBar" class="filter-bar">
        <button class="filter-pill active" data-status="all" onclick="setConvStatusFilter('all')">All</button>
        <button class="filter-pill" data-status="active" onclick="setConvStatusFilter('active')">Active</button>
        <button class="filter-pill" data-status="completed" onclick="setConvStatusFilter('completed')">Completed</button>
        <button class="filter-pill" data-status="archived" onclick="setConvStatusFilter('archived')">Archived</button>
      </div>
      <div id="convList" class="scroll-list"></div>
    </div>
    <div class="card card-sticky">
      <h3>
        <span>Lifecycle &amp; Workflow Inspector</span>
        <span id="selConvBadge" class="badge b-slate mono">None selected</span>
      </h3>
      <div id="convDetail"><div class="empty-state">Select a conversation on the left to inspect its lifecycle phases, Requirements Spec, Critique, Workflows DAG, and Tasks.</div></div>
    </div>
  </section>

  <section id="tab-standards" class="hidden">
    <div id="globalDefaultsCard" class="card">
      <h3><span>Global CodeLeash Defaults</span><span class="badge b-blue">System-wide</span></h3>
      <div id="globalDefaultsBox"></div>
    </div>
    <div class="card">
      <h3>
        <span id="repoCtxHeading">Per-Repo Standards &amp; Operational Guards</span>
        <span id="repoCtxCount" class="badge b-blue">0 repos</span>
      </h3>
      <div id="repoContextsBox" class="table-wrap"></div>
    </div>
    <div class="card">
      <h3>
        <span>Gate Telemetry &amp; Tuning (14d)</span>
        <span id="gateModeBadge" class="badge b-blue">global: tiered</span>
      </h3>
      <div id="telemetryBox" class="table-wrap"></div>
    </div>
    <div class="card">
      <h3>
        <span>Token ROI &amp; Savings (14d)</span>
        <span id="tokenSavingsBadge" class="badge b-green">0 saved</span>
      </h3>
      <div id="tokenSavingsBox" class="table-wrap"></div>
    </div>
    <div class="grid-even">
      <div class="card">
        <h3><span>Git Worktrees</span></h3>
        <div id="worktreesBox"></div>
      </div>
      <div class="card">
        <h3><span>Quality Gate Stamps</span></h3>
        <div id="qgBox" class="table-wrap"></div>
      </div>
    </div>
    <div class="card">
      <h3>
        <span id="auditHeading">Global Audit Trail</span>
        <span id="auditScopeBadge" class="badge b-slate">System</span>
      </h3>
      <div id="auditBox" class="table-wrap"></div>
    </div>
  </section>

  <section id="tab-jobs" class="grid-2 hidden">
    <div class="card">
      <h3>
        <span id="jobsHeading">Background Jobs</span>
        <span id="jobCount" class="badge b-slate">0</span>
      </h3>
      <div id="jobsList" class="scroll-list"></div>
    </div>
    <div class="card card-sticky">
      <h3>
        <span>Live Log Tail</span>
        <span class="badges">
          <button class="btn-sm" onclick="copyJobLog()">Copy Log</button>
          <span id="logJobBadge" class="badge b-slate mono">Select a job</span>
        </span>
      </h3>
      <pre id="logOutput" class="logbox">Select a background job on the left to stream its latest log lines...</pre>
    </div>
  </section>
</main>
<script>
const CSRF_TOKEN = "__CODELEASH_CSRF__";
let state = null;
let selectedRoot = 'all';
try { selectedRoot = localStorage.getItem('codeleash_selected_root') || 'all'; } catch (e) {}
let selectedConvId = null;
let selectedJobId = null;
let convStatusFilter = 'all';
let autoRefresh = true;
let activeTab = 'lifecycle';
let toastTimer = null;
const renderCache = {};

const esc = (s) => String(s ?? '').replace(/[&<>"']/g, m => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[m]));
const fmtBytes = (b) => b > 1048576 ? (b / 1048576).toFixed(1) + ' MB' : b > 1024 ? (b / 1024).toFixed(1) + ' KB' : b + ' B';
const fmtAgo = (ts) => {
  if (!ts) return '';
  const diff = Math.max(0, Math.floor(Date.now() / 1000 - Number(ts)));
  if (diff < 60) return 'just now';
  if (diff < 3600) return Math.floor(diff / 60) + 'm ago';
  if (diff < 86400) return Math.floor(diff / 3600) + 'h ago';
  return Math.floor(diff / 86400) + 'd ago';
};
const normPath = (p) => {
  const raw = String(p || '').replace(/\\/g, '/').replace(/\/+$/, '');
  const wtIdx = raw.indexOf('/.worktrees/');
  return wtIdx >= 0 ? raw.slice(0, wtIdx) : raw;
};
const repoLabel = (projDir) => {
  const base = normPath(projDir);
  if (!base) return '';
  const parts = base.split('/').filter(Boolean);
  return parts.length ? parts[parts.length - 1] : base;
};
const matchesRoot = (pathVal, rootPath) => {
  if (rootPath === 'all') return true;
  const p = normPath(pathVal);
  const r = normPath(rootPath);
  if (!p || !r) return false;
  return p === r || p.startsWith(r + '/');
};
const safeHttpsUrl = (url) => {
  const s = String(url || '').trim();
  if (!s) return '';
  try {
    const u = new URL(s);
    return u.protocol === 'https:' && Boolean(u.hostname) ? u.href : '';
  } catch (e) {
    return '';
  }
};

function setHtmlIfChanged(id, html) {
  if (renderCache[id] === html) return;
  renderCache[id] = html;
  const el = document.getElementById(id);
  if (el) el.innerHTML = html;
}

function selectRoot(rootPath) {
  selectedRoot = rootPath || 'all';
  try { localStorage.setItem('codeleash_selected_root', selectedRoot); } catch (e) {}
  selectedConvId = null;
  renderCache['convDetail'] = null;
  render();
}

function setConvStatusFilter(status) {
  convStatusFilter = status;
  document.querySelectorAll('#convFilterBar .filter-pill').forEach(btn => {
    btn.classList.toggle('active', btn.dataset.status === status);
  });
  render();
}

function copyJobLog() {
  const txt = document.getElementById('logOutput').textContent || '';
  if (!navigator.clipboard) { showToast('Clipboard API is unavailable in this browser.', true); return; }
  navigator.clipboard.writeText(txt)
    .then(() => showToast('Copied job log to clipboard.'))
    .catch(() => showToast('Failed to copy job log.', true));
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
      showToast(`State GC complete: removed ${res.total_deleted} item(s), freed ${fmtBytes(res.total_freed_bytes || 0)}.`);
      fetchSnapshot();
    } else {
      showToast(res.error || 'State GC failed.', true);
    }
  } catch (e) { showToast('Request to /api/gc/run failed.', true); }
}

async function cancelJob(ev, jid) {
  ev.stopPropagation();
  try {
    const res = await postAction('/api/jobs/' + encodeURIComponent(jid) + '/cancel', {});
    if (res.ok) {
      showToast(`Cancelled job ${jid}.`);
      fetchSnapshot();
    } else {
      showToast(res.error || 'Unable to cancel job.', true);
    }
  } catch (e) { showToast('Failed to cancel job.', true); }
}

function renderDagSvg(items, idKey, labelKey) {
  if (!items || !items.length) return '<div class="empty-state">No DAG nodes available.</div>';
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
  const colKeys = Object.keys(cols).map(Number).sort((a, b) => a - b);
  const nodeW = 176, nodeH = 54, gapX = 56, gapY = 18, pad = 16;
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
    if (['done', 'skipped', 'completed', 'passed'].includes(s)) return { stroke: '#10b981', fill: 'rgba(16,185,129,0.14)' };
    if (['in_progress', 'running', 'retrying', 'active'].includes(s)) return { stroke: '#22d3ee', fill: 'rgba(34,211,238,0.14)' };
    if (s === 'in_review') return { stroke: '#a78bfa', fill: 'rgba(167,139,250,0.16)' };
    if (['blocked', 'failed'].includes(s)) return { stroke: '#f43f5e', fill: 'rgba(244,63,94,0.15)' };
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
    const fullTitle = String(it[labelKey] || it[idKey] || '');
    const title = fullTitle.length > 22 ? fullTitle.slice(0, 21) + '...' : fullTitle;
    const lock = it.gate_level === 'hard_gate' ? '[G] ' : '';
    const sub = `${it.status || 'pending'}${(it.done_when && it.done_when.length) ? ' · ' + it.done_when[0] : ''}`.slice(0, 26);
    nodesSvg += `<g>
      <title>${esc(fullTitle)}</title>
      <rect x="${p.x}" y="${p.y}" width="${nodeW}" height="${nodeH}" rx="9" fill="${c.fill}" stroke="${c.stroke}" stroke-width="1.6" />
      <text x="${p.x + 10}" y="${p.y + 22}" fill="#e6ecff" font-size="12" font-weight="600">${esc(lock + title)}</text>
      <text x="${p.x + 10}" y="${p.y + 40}" fill="#8b9dc3" font-size="10.5">${esc(sub)}</text>
    </g>`;
  });
  return `<svg width="${width}" height="${height}" viewBox="0 0 ${width} ${height}" xmlns="http://www.w3.org/2000/svg">
    <defs><marker id="dag-arrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M 0 1 L 10 5 L 0 9 z" fill="#6366f1"/></marker></defs>
    ${edgesSvg}${nodesSvg}
  </svg>`;
}

function renderTasksSection(tasks) {
  if (!tasks || !tasks.length) {
    return '<p class="muted">No tasks recorded for this conversation.</p>';
  }
  const idSet = new Set(tasks.map(t => t.task_id));
  const hasEdges = tasks.some(t => (t.depends_on || []).some(dep => idSet.has(dep)));
  let out = '';
  if (hasEdges) {
    out += `<div class="svg-wrap">${renderDagSvg(tasks, 'task_id', 'title')}</div>`;
  }
  const groups = [
    { key: 'active', label: 'In Progress', match: s => ['in_progress', 'running', 'active'].includes(s) },
    { key: 'review', label: 'In Review', match: s => s === 'in_review' },
    { key: 'blocked', label: 'Blocked', match: s => ['blocked', 'failed'].includes(s) },
    { key: 'pending', label: 'Pending', match: s => !['in_progress', 'in_review', 'running', 'active', 'blocked', 'failed', 'done', 'completed', 'skipped'].includes(s) },
    { key: 'done', label: 'Done', match: s => ['done', 'completed', 'skipped'].includes(s) },
  ];
  const nonEmpty = groups
    .map(g => ({ ...g, items: tasks.filter(t => g.match(String(t.status || '').toLowerCase())) }))
    .filter(g => g.items.length > 0);
  out += `<div class="task-board">${nonEmpty.map(g => `
    <div class="task-col">
      <div class="task-col-head"><span>${g.label}</span><span>${g.items.length}</span></div>
      ${g.items.map(t => `<div class="task-card">
        <div style="font-weight:600;color:#f8fafc;line-height:1.35">${esc(t.title)}</div>
        <div class="badges" style="margin-top:6px">
          ${t.gate_level === 'hard_gate' ? '<span class="badge b-amber">hard_gate</span>' : ''}
          ${t.claimed_by && t.lease_active ? `<span class="badge b-blue">lease:${esc(t.claimed_by)}</span>` : (t.assigned_to ? `<span class="badge b-slate">@${esc(t.assigned_to)}</span>` : '')}
          ${t.priority ? statusBadge(t.priority) : ''}
          ${(t.done_when || []).map(dw => `<span class="badge b-slate">${esc(dw)}</span>`).join('')}
        </div>
      </div>`).join('')}
    </div>`).join('')}</div>`;
  return out;
}

const statusBadge = (st) => {
  const s = String(st || '').toLowerCase();
  if (['done', 'completed', 'passed', 'approved', 'verified', 'ok', 'accepted', 'on'].includes(s)) return `<span class="badge b-green">${esc(st)}</span>`;
  if (['running', 'in_progress', 'active', 'retrying', 'tiered', 'autonomous'].includes(s)) return `<span class="badge b-blue">${esc(st)}</span>`;
  if (['in_review', 'pending', 'draft', 'paused', 'changes_requested', 'critique', 'off', 'high'].includes(s)) return `<span class="badge b-amber">${esc(st)}</span>`;
  if (['blocked', 'failed', 'rejected', 'error', 'strict'].includes(s)) return `<span class="badge b-red">${esc(st)}</span>`;
  return `<span class="badge b-slate">${esc(st)}</span>`;
};

document.querySelectorAll('nav.tabs button').forEach(btn => {
  btn.onclick = () => {
    activeTab = btn.dataset.tab;
    document.querySelectorAll('nav.tabs button').forEach(b => b.classList.toggle('active', b === btn));
    ['lifecycle', 'standards', 'jobs'].forEach(t => document.getElementById('tab-' + t).classList.toggle('hidden', t !== activeTab));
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
document.addEventListener('click', (ev) => {
  const cancelBtn = ev.target.closest('[data-cancel-job]');
  if (cancelBtn) {
    cancelJob(ev, cancelBtn.dataset.cancelJob);
    return;
  }
  const rootEl = ev.target.closest('[data-root]');
  if (rootEl) {
    ev.stopPropagation();
    selectRoot(rootEl.dataset.root);
    return;
  }
  const convEl = ev.target.closest('[data-conv-id]');
  if (convEl) {
    fetchConversationDetail(convEl.dataset.convId);
    return;
  }
  const jobEl = ev.target.closest('[data-job-id]');
  if (jobEl) {
    fetchJobLog(jobEl.dataset.jobId);
  }
});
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
  else if (ev.key === '0') { selectRoot('all'); }
  else if (['1', '2', '3'].includes(ev.key)) {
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
    if (!d.ok) { document.getElementById('convDetail').innerHTML = `<div class="empty-state">${esc(d.error)}</div>`; return; }
    const conv = d.conversation || {};
    const meta = conv.metadata || {};
    const lc = d.lifecycle || {};
    const prUrl = safeHttpsUrl(meta.pr_url);
    const rName = repoLabel(conv.project_dir);

    let html = `<div class="detail-meta">
      <div class="row">
        <strong style="font-size:14px;color:#fff">${esc(conv.title || cid)}</strong>
        <span class="badges">
          ${rName ? `<span class="badge b-cyan badge-click" data-root="${esc(normPath(conv.project_dir))}" title="Switch dashboard scope to ${esc(rName)}">${esc(rName)}</span>` : ''}
          ${statusBadge(lc.phase || 'requirements')}
          ${statusBadge(conv.status || 'active')}
        </span>
      </div>
      <div class="row muted mono" style="margin-top:6px">
        <span>${esc(conv.git_branch || 'no-branch')} · Updated ${fmtAgo(conv.updated_at)}</span>
        ${prUrl ? `<a href="${esc(prUrl)}" target="_blank" rel="noopener noreferrer">PR #${esc(meta.pr_number || '')} ↗</a>` : ''}
      </div>
      ${conv.summary ? `<p class="detail-summary">${esc(conv.summary)}</p>` : ''}
    </div>`;

    const phases = [
      { num: '1', key: 'requirements', label: 'Requirements Spec', ok: Boolean(lc.requirements_ok || lc.spec_approved) },
      { num: '2', key: 'critique', label: 'Critique & Review', ok: Boolean(lc.critique_or_review_ok || lc.critique_passed) },
      { num: '3', key: 'delivery', label: 'Code & Verify', ok: Boolean(lc.code_verify_passed || lc.acceptance_passed) },
      { num: '4', key: 'accepted', label: 'Acceptance Gate', ok: Boolean(lc.acceptance_or_done_ok || lc.acceptance_passed) }
    ];
    html += `<div class="stepper">${phases.map(p => {
      const cls = p.ok ? 'done' : (lc.phase === p.key ? 'active' : '');
      const stateLabel = p.ok ? 'Passed' : (lc.phase === p.key ? 'In Progress' : 'Pending');
      const icon = p.ok ? '✓' : p.num;
      return `<div class="step-box ${cls}">
        <div class="step-head"><span>${p.num}. ${p.label}</span><span>${icon}</span></div>
        <div class="step-state">${stateLabel}</div>
      </div>`;
    }).join('')}</div>`;

    if (lc.spec) {
      const acs = lc.spec.acceptance_criteria || [];
      html += `<h4>Requirements Spec ${statusBadge(lc.spec.status)}</h4>
        <p class="muted">${esc(lc.spec.problem_statement || '(No problem statement recorded)')}</p>
        ${acs.map(a => `<div class="row" style="margin:5px 0"><span><strong>${esc(a.id)}</strong>: ${esc(a.title)}</span>${statusBadge(a.status)}</div>`).join('')}`;
    }
    if (lc.critique) {
      const fs = lc.critique.findings || [];
      html += `<h4>Technical Critique ${statusBadge(lc.critique.decision)} <span class="muted">(${lc.open_blockers} open blockers)</span></h4>
        ${fs.map(f => `<div class="row" style="margin:5px 0"><span>[${esc(f.severity)}] <strong>${esc(f.id)}</strong>: ${esc(f.description)}</span>${statusBadge(f.status)}</div>`).join('')}`;
    }
    const wfs = d.workflows || [];
    if (wfs.length) {
      html += `<h4>Workflows DAG (${wfs.length})</h4>` + wfs.map(w => {
        const steps = w.steps || [];
        const doneN = steps.filter(st => ['done', 'skipped'].includes(String(st.status || '').toLowerCase())).length;
        const pct = steps.length ? Math.round((doneN / steps.length) * 100) : 0;
        return `<div style="margin-bottom:10px">
          <div class="row"><strong>${esc(w.goal)}</strong><span class="badges">${statusBadge(w.status)} <span class="badge b-slate">${esc(w.template)} · ${doneN}/${steps.length} (${pct}%)</span></span></div>
          <div class="progress-track"><div class="progress-fill" style="width:${pct}%"></div></div>
          <div class="svg-wrap">${renderDagSvg(steps, 'id', 'id')}</div>
        </div>`;
      }).join('');
    }
    const tasks = d.tasks || [];
    html += `<h4>Tasks (${tasks.length})</h4>${renderTasksSection(tasks)}`;
    setHtmlIfChanged('convDetail', html);
  } catch (e) { console.error(e); }
}

async function fetchJobLog(jid) {
  selectedJobId = jid;
  document.getElementById('logJobBadge').textContent = jid;
  try {
    const r = await fetch('/api/jobs/' + encodeURIComponent(jid) + '/logs?tail=120');
    const d = await r.json();
    document.getElementById('logOutput').textContent = d.ok ? (d.lines || []).join('\n') || '(empty log)' : d.error;
  } catch (e) { console.error(e); }
}

function render() {
  if (!state) return;
  const q = (document.getElementById('searchBox').value || '').toLowerCase().trim();
  const s = state.server || {};
  const k = state.kpis || {};
  const roots = s.allowed_roots || [];
  if (selectedRoot !== 'all' && !roots.some(r => normPath(r) === normPath(selectedRoot))) {
    selectedRoot = 'all';
  }
  const isGlobal = selectedRoot === 'all';
  const curRootName = isGlobal ? 'All Roots' : repoLabel(selectedRoot);

  document.getElementById('verBadge').textContent = 'v' + (s.version || '?');
  document.getElementById('agentDot').classList.toggle('off', !(s.agent && s.agent.reachable));
  const srMode = String(s.subagent_review_gate || 'off').toUpperCase();
  const srEl = document.getElementById('srGateBadge');
  srEl.textContent = 'Global Review: ' + srMode;
  srEl.className = 'badge ' + (srMode === 'ON' ? 'b-green' : 'b-amber');

  const allConvs = state.conversations || [];
  const allTasks = state.tasks || [];
  const allJobs = state.jobs || [];
  const allRctxs = state.repo_contexts || [];
  const allWts = state.worktrees || [];
  const allStamps = state.quality_stamps || [];

  // Root Switcher Bar
  const rootPills = [
    `<span class="root-bar-label">Scope</span>`,
    `<button class="root-pill global ${isGlobal ? 'active' : ''}" data-root="all" title="System-wide CodeLeash overview (shortcut: 0)">All Roots (System) <span class="pill-cnt">${roots.length}</span></button>`
  ].concat(roots.map(r => {
    const name = repoLabel(r);
    const activeC = allConvs.filter(c => matchesRoot(c.project_dir, r) && c.status === 'active').length;
    const runningJ = allJobs.filter(j => matchesRoot(j.project_dir || j.cwd, r) && j.status === 'running').length;
    const isAct = !isGlobal && normPath(r) === normPath(selectedRoot);
    return `<button class="root-pill ${isAct ? 'active' : ''}" data-root="${esc(r)}" title="${esc(r)}">
      ${(activeC > 0 || runningJ > 0) ? '<span class="dot-sm"></span>' : ''}${esc(name)}
      <span class="pill-cnt">${activeC}</span>
    </button>`;
  })).join('');
  setHtmlIfChanged('rootSwitcherBar', rootPills);

  // Scoped datasets
  const rootConvs = allConvs.filter(c => matchesRoot(c.project_dir, selectedRoot));
  const convIdSet = new Set(rootConvs.map(c => c.conversation_id));
  const rootTasks = isGlobal ? allTasks : allTasks.filter(t => convIdSet.has(t.conversation_id));
  const rootJobs = allJobs.filter(j => matchesRoot(j.project_dir || j.cwd, selectedRoot));
  const rootRctxs = allRctxs.filter(r => matchesRoot(r.repo, selectedRoot));
  const rootWts = allWts.filter(r => matchesRoot(r.repo, selectedRoot));
  const rootStamps = allStamps.filter(st => matchesRoot(st.project_dir, selectedRoot));

  const activeConvsN = rootConvs.filter(c => c.status === 'active').length;
  const openTasksN = rootTasks.filter(t => ['pending', 'in_progress', 'in_review', 'blocked'].includes(t.status)).length;
  const inReviewTasksN = rootTasks.filter(t => t.status === 'in_review').length;
  const blockedTasksN = rootTasks.filter(t => t.status === 'blocked').length;
  const runningJobsN = rootJobs.filter(j => j.status === 'running').length;
  const wtCountN = rootWts.reduce((acc, r) => acc + (r.worktrees || []).length, 0);

  // Context-Aware KPIs
  if (isGlobal) {
    setHtmlIfChanged('kpiRow', [
      ['Configured Roots', roots.length, `${k.repo_memories_total || 0} memories · ${k.runbooks_total || 0} runbooks`],
      ['Active Conversations', activeConvsN, `${rootConvs.length} total across roots`],
      ['Open Tasks', openTasksN, `${inReviewTasksN} in review · ${blockedTasksN} blocked · ${rootTasks.length} total`],
      ['Running Jobs', runningJobsN, `${rootJobs.length} recent on this Mac`],
      ['Git Worktrees', wtCountN, `Global Gate: ${String(s.lifecycle_gate || 'off').toUpperCase()}`],
      ['State GC Preview', fmtBytes(k.reclaimable_bytes || 0), `${k.reclaimable_items || 0} expired items`],
    ].map(([l, v, sub]) => `<div class="kpi"><div class="kpi-label">${l}</div><div class="kpi-val">${v}</div><div class="kpi-sub">${sub}</div></div>`).join(''));
  } else {
    const rc = rootRctxs[0] || {};
    const lgMode = String(rc.lifecycle_gate || s.lifecycle_gate || 'off').toUpperCase();
    const rgMode = String(rc.subagent_review_gate || s.subagent_review_gate || 'off').toUpperCase();
    setHtmlIfChanged('kpiRow', [
      ['Active Conversations', activeConvsN, `${rootConvs.length} total in ${curRootName}`],
      ['Open Tasks', openTasksN, `${inReviewTasksN} in review · ${blockedTasksN} blocked · ${rootTasks.length} total`],
      ['Running Jobs', runningJobsN, `${rootJobs.length} recent in ${curRootName}`],
      ['Lifecycle Gate', lgMode, rc.lifecycle_gate_override ? 'Repo-specific override' : 'Inherited global default'],
      ['Review Gate', rgMode, rc.review_gate_override ? 'Repo-specific override' : 'Inherited global default'],
      ['Repo Standards', `${rc.guards_count || 0} guards`, `${rc.scoped_rules_count || 0} rules · ${rc.memories_count || 0} mem · ${rc.runbooks_count || 0} runbooks`],
    ].map(([l, v, sub]) => `<div class="kpi"><div class="kpi-label">${l}</div><div class="kpi-val">${v}</div><div class="kpi-sub">${sub}</div></div>`).join(''));
  }

  // Dynamic headings for Global vs Per-Root clarity
  document.getElementById('tabStandardsBtn').textContent = isGlobal ? 'System & Repo Standards' : `${curRootName} Standards & Gates`;
  document.getElementById('convHeading').textContent = isGlobal ? 'Conversations (All Roots)' : `Conversations · ${curRootName}`;
  document.getElementById('jobsHeading').textContent = isGlobal ? 'Background Jobs (All Roots)' : `Background Jobs · ${curRootName}`;
  document.getElementById('repoCtxHeading').textContent = isGlobal ? 'Per-Repo Standards & Operational Guards' : `${curRootName} Standards Profile`;
  document.getElementById('globalDefaultsCard').classList.toggle('hidden', !isGlobal);

  // Conversations list
  const convs = rootConvs.filter(c => {
    if (convStatusFilter !== 'all' && String(c.status || '').toLowerCase() !== convStatusFilter) return false;
    return !q || JSON.stringify(c).toLowerCase().includes(q);
  });
  document.getElementById('convCount').textContent = `${convs.length}/${rootConvs.length}`;
  setHtmlIfChanged('convList', convs.length ? convs.map(c => {
    const rName = repoLabel(c.project_dir);
    return `<div class="list-item ${selectedConvId === c.conversation_id ? 'selected' : ''}" data-conv-id="${esc(c.conversation_id)}">
      <div class="row">
        <span class="item-title">${esc(c.title || c.conversation_id)}</span>
        <span class="badges">
          ${c.subagent_review_passed ? '<span class="badge b-green" title="Subagent Review Passed">✓ review</span>' : ''}
          ${statusBadge(c.lifecycle_phase)}
          ${statusBadge(c.status)}
        </span>
      </div>
      <div class="row muted" style="margin-top:6px">
        <span class="mono">${(isGlobal && rName) ? `<span class="badge b-cyan" style="margin-right:5px">${esc(rName)}</span>` : ''}${esc(c.git_branch || 'no-branch')} · ${fmtAgo(c.updated_at)}</span>
        <span class="mono">AC ${c.ac_verified}/${c.ac_total} · Tasks ${(c.task_summary || {}).progress || '0/0'}</span>
      </div>
    </div>`;
  }).join('') : '<div class="empty-state">No matching conversations in this scope.</div>');
  if (!selectedConvId && convs.length) {
    fetchConversationDetail(convs[0].conversation_id);
  } else if (!convs.length) {
    document.getElementById('selConvBadge').textContent = 'None selected';
    setHtmlIfChanged('convDetail', '<div class="empty-state">No conversations in this scope.</div>');
  }

  // Tab 2: Global Defaults + Repo Standards
  const tel = state.gate_telemetry || {};
  if (isGlobal) {
    setHtmlIfChanged('globalDefaultsBox', `<div class="std-grid">
      <div class="std-box"><div class="std-label">MCP Server</div><div class="std-val">v${esc(s.version || '?')} ${statusBadge((s.agent && s.agent.reachable) ? 'ok' : 'paused')}</div><div class="std-sub">LaunchAgent ${(s.agent && s.agent.reachable) ? 'connected' : 'offline / direct mode'}</div></div>
      <div class="std-box"><div class="std-label">Default Lifecycle Gate</div><div class="std-val">${statusBadge(s.lifecycle_gate || 'off')}</div><div class="std-sub">Applied when repo has no override</div></div>
      <div class="std-box"><div class="std-label">Default Review Gate</div><div class="std-val">${statusBadge(s.subagent_review_gate || 'off')}</div><div class="std-sub">Independent subagent review before commit</div></div>
      <div class="std-box"><div class="std-label">Telemetry Mode (14d)</div><div class="std-val">${statusBadge(tel.global_gate_mode || 'off')}</div><div class="std-sub">State dir: <span class="mono">${esc(repoLabel(s.state_dir || ''))}</span></div></div>
    </div>`);
    document.getElementById('repoCtxCount').textContent = `${rootRctxs.length} repos`;
    setHtmlIfChanged('repoContextsBox', rootRctxs.length ? `<table><thead><tr><th>Repository</th><th>Policy</th><th>Lifecycle Gate</th><th>Review Gate</th><th>Autonomy</th><th>Sandbox</th><th>Pipelines</th><th>Memories</th><th>Runbooks</th><th>Rules</th><th>Op Guards</th></tr></thead><tbody>` +
      rootRctxs.map(r => `<tr class="clickable-row" data-root="${esc(r.repo)}" title="Click to focus ${esc(r.name)}">
        <td><strong>${esc(r.name)}</strong></td>
        <td>${r.policy_exists ? '<span class="badge b-green">policy.json</span>' : '<span class="badge b-slate">default</span>'}</td>
        <td>${statusBadge(r.lifecycle_gate)}${r.lifecycle_gate_override ? ' <span class="muted">custom</span>' : ''}</td>
        <td>${statusBadge(r.subagent_review_gate)}${r.review_gate_override ? ' <span class="muted">custom</span>' : ''}</td>
        <td class="mono">${esc(r.autonomy_mode || 'default')}</td>
        <td class="mono">${esc(r.sandbox_mode || 'off')}</td>
        <td class="mono">${r.required_pipelines_count ?? 0}</td>
        <td class="mono">${r.memories_count}</td>
        <td class="mono">${r.runbooks_count}</td>
        <td class="mono">${r.scoped_rules_count}</td>
        <td class="mono">${r.guards_count}</td>
      </tr>`).join('') + `</tbody></table>` : '<div class="empty-state">No repositories configured.</div>');
  } else {
    const rc = rootRctxs[0];
    document.getElementById('repoCtxCount').textContent = rc && rc.policy_exists ? '.codeleash/policy.json' : 'Default Policy';
    setHtmlIfChanged('repoContextsBox', rc ? `<div class="std-grid">
      <div class="std-box"><div class="std-label">Lifecycle Gate</div><div class="std-val">${statusBadge(rc.lifecycle_gate)} ${rc.lifecycle_gate_override ? '<span class="badge b-cyan">custom override</span>' : '<span class="badge b-slate">inherited</span>'}</div><div class="std-sub">Spec, critique, verify &amp; acceptance discipline</div></div>
      <div class="std-box"><div class="std-label">Subagent Review Gate</div><div class="std-val">${statusBadge(rc.subagent_review_gate)} ${rc.review_gate_override ? '<span class="badge b-cyan">custom override</span>' : '<span class="badge b-slate">inherited</span>'}</div><div class="std-sub">Independent code review before git commit</div></div>
      <div class="std-box"><div class="std-label">Operational Guards (${rc.guards_count})</div><div class="std-val">${rc.blocked_commands_count || 0} blocked · ${rc.protected_paths_count || 0} protected</div><div class="std-sub">${rc.preconditions_count || 0} preconditions · Sandbox: ${esc(rc.sandbox_mode || 'off')}</div></div>
      <div class="std-box"><div class="std-label">Autonomy &amp; Pipelines</div><div class="std-val">${statusBadge(rc.autonomy_mode || 'default')} <span class="badge b-slate">${rc.required_pipelines_count || 0} pipelines</span></div><div class="std-sub">Scoped compliance rules: ${rc.scoped_rules_count || 0}</div></div>
      <div class="std-box"><div class="std-label">Repo Knowledge</div><div class="std-val">${rc.memories_count || 0} memories · ${rc.runbooks_count || 0} runbooks</div><div class="std-sub">${(rc.runbook_names && rc.runbook_names.length) ? 'Runbooks: ' + esc(rc.runbook_names.join(', ')) : 'No runbooks in .codeleash/runbooks/'}</div></div>
    </div>` : '<div class="empty-state">No standards metadata found for this repository.</div>');
  }

  // Telemetry (scoped)
  document.getElementById('gateModeBadge').textContent = isGlobal ? ('global: ' + (tel.global_gate_mode || 'off')) : `${curRootName} · 14d`;
  const telRepos = (tel.repos || []).filter(r => isGlobal || matchesRoot(r.repo, selectedRoot) || r.name === curRootName);
  const recBadge = (dec) => {
    if (!dec) return '<span class="badge b-slate">-</span>';
    const cls = dec.severity === 'danger' ? 'b-red' : dec.severity === 'warn' ? 'b-amber' : dec.severity === 'ok' ? 'b-green' : 'b-slate';
    return `<span class="badge ${cls}" title="${esc(dec.reason || '')}">${esc(dec.label || dec.recommendation)}</span>`;
  };
  setHtmlIfChanged('telemetryBox', telRepos.length ? `<table><thead><tr><th>Repository</th><th>Mode</th><th>Convs</th><th>Fixup 72h</th><th>Churn</th><th>Loops</th><th>Scope Drift</th><th>Overhead</th><th>Recommendation</th></tr></thead><tbody>` +
    telRepos.map(r => `<tr><td><strong>${esc(r.name)}</strong></td><td class="mono">${esc(r.gate_mode)}</td><td class="mono">${r.conversations_count}</td><td class="mono">${(r.post_commit_fixup_rate * 100).toFixed(1)}%</td><td class="mono">${r.patch_churn_ratio}x</td><td class="mono">${r.avg_test_fix_loops}</td><td class="mono">${(r.unplanned_scope_drift * 100).toFixed(1)}%</td><td class="mono">${(r.gate_overhead_rate * 100).toFixed(1)}%</td><td>${recBadge(r.decision)}<div class="muted" style="font-size:11px;margin-top:3px">${esc((r.decision || {}).reason || '')}</div></td></tr>`).join('') + `</tbody></table>` : '<div class="empty-state">No telemetry data available for this scope yet.</div>');

  // Token ROI & Savings (14d)
  const tok = state.token_savings || {};
  const dm = tok.direct_measured || {};
  const rw = tok.estimated_avoided_rework || {};
  const dup = tok.duplicate_code_prevention || {};
  const totalSavedTok = Number(dm.total_direct_plus_schema_saved_tokens || 0);
  const tokBadgeEl = document.getElementById('tokenSavingsBadge');
  if (tokBadgeEl) tokBadgeEl.textContent = `${totalSavedTok.toLocaleString()} tok saved (${Number(dm.direct_savings_pct || 0).toFixed(1)}%)`;
  const catEntries = Object.entries(dm.by_category || {});
  setHtmlIfChanged('tokenSavingsBox', dm.metered_tool_calls ? `
    <div class="std-grid" style="margin-bottom:10px">
      <div class="std-box"><div class="std-label">Direct Payload Saved</div><div class="std-val mono">${Number(dm.direct_saved_tokens || 0).toLocaleString()} tok</div><div class="std-sub">${Number(dm.direct_savings_pct || 0).toFixed(1)}% vs full-file/raw baseline (${dm.metered_tool_calls} calls)</div></div>
      <div class="std-box"><div class="std-label">Schema Profile Saved</div><div class="std-val mono">${Number(dm.schema_saved_tokens || 0).toLocaleString()} tok</div><div class="std-sub">Lean <code>--profile auto</code> toolset envelope</div></div>
      <div class="std-box"><div class="std-label">Avoided Rework (Est.)</div><div class="std-val mono">${Number(rw.events_count || 0)} events</div><div class="std-sub">~${Number(rw.estimated_saved_tokens || 0).toLocaleString()} est. tokens (separate)</div></div>
      <div class="std-box"><div class="std-label">Duplicates Caught</div><div class="std-val mono">${Number(dup.total_duplicates_caught || 0)}</div><div class="std-sub">${Number(dup.duplicate_warnings || 0)} warns · ${Number(dup.duplicate_blocks || 0)} blocks · ${Number(dup.reusable_lookups || 0)} find_reusable</div></div>
    </div>` + (catEntries.length ? `<table><thead><tr><th>Category</th><th>Calls</th><th>Baseline Tok</th><th>Actual Tok</th><th>Saved Tok</th></tr></thead><tbody>` +
      catEntries.map(([cat, v]) => `<tr><td class="mono">${esc(cat)}</td><td class="mono">${v.calls || 0}</td><td class="mono">${Number(v.baseline_tokens || 0).toLocaleString()}</td><td class="mono">${Number(v.actual_tokens || 0).toLocaleString()}</td><td class="mono"><strong>${Number(v.saved_tokens || 0).toLocaleString()}</strong></td></tr>`).join('') + `</tbody></table>` : '')
    : '<div class="empty-state">No metered tool calls recorded in audit.jsonl yet.</div>');

  // Worktrees & Quality Stamps (scoped)
  setHtmlIfChanged('worktreesBox', rootWts.map(r => `
    <div style="margin-bottom:10px"><strong>${esc(r.name)}</strong>
    ${(r.worktrees || []).map(w => `<div class="row muted mono" style="margin:4px 0"><span>${w.is_main ? '[main]' : w.is_managed ? '[managed]' : '[linked]'} ${esc(w.name)}</span><span>${esc(w.branch || w.head || '')}</span></div>`).join('')}</div>`
  ).join('') || '<div class="empty-state">No Git worktrees detected in this scope.</div>');

  setHtmlIfChanged('qgBox', rootStamps.length ? `<table><thead><tr><th>Project</th><th>Kind</th><th>Status</th><th>Detail</th></tr></thead><tbody>` +
    rootStamps.map(st => `<tr><td class="mono">${esc(repoLabel(st.project_dir))}</td><td>${esc(st.kind)}</td><td>${statusBadge(st.passed ? 'passed' : 'failed')}</td><td class="muted">${esc(st.detail)}</td></tr>`).join('') + `</tbody></table>` : '<div class="empty-state">No Quality Gate stamps recorded in this scope yet.</div>');

  // Audit Trail (global or repo-filtered)
  const rawAudit = state.audit_recent || [];
  const auditItems = isGlobal ? rawAudit : rawAudit.filter(a => {
    const blob = JSON.stringify(a).toLowerCase();
    return blob.includes(curRootName.toLowerCase()) || blob.includes(normPath(selectedRoot).toLowerCase());
  });
  document.getElementById('auditHeading').textContent = isGlobal ? 'Global Audit Trail' : `Audit Trail · ${curRootName}`;
  document.getElementById('auditScopeBadge').textContent = isGlobal ? 'System' : `${auditItems.length} matched`;
  setHtmlIfChanged('auditBox', auditItems.length ? `<table><thead><tr><th>Tool / Command</th><th>Status</th><th>Duration</th></tr></thead><tbody>` +
    auditItems.slice(0, 15).map(a => `<tr><td class="mono">${esc((a.cmd || []).slice(0, 4).join(' ') || a.tool || '-')}</td><td>${statusBadge(a.exit_code === 0 ? 'ok' : 'error')}</td><td class="mono">${a.duration_sec ?? '-'}s</td></tr>`).join('') + `</tbody></table>` : '<div class="empty-state">No audit entries matched this scope.</div>');

  // Jobs (scoped)
  const jobs = rootJobs.filter(j => !q || JSON.stringify(j).toLowerCase().includes(q));
  document.getElementById('jobCount').textContent = jobs.length;
  setHtmlIfChanged('jobsList', jobs.length ? jobs.map(j => {
    const rName = repoLabel(j.project_dir || j.cwd);
    return `<div class="list-item ${selectedJobId === j.job_id ? 'selected' : ''}" data-job-id="${esc(j.job_id)}">
      <div class="row">
        <span class="item-title">${esc(j.name)}</span>
        <span class="badges">
          ${(isGlobal && rName) ? `<span class="badge b-cyan badge-click" data-root="${esc(normPath(j.project_dir || j.cwd))}">${esc(rName)}</span>` : ''}
          ${statusBadge(j.status)}
          <span class="muted mono">${j.duration_sec}s</span>
          ${j.status === 'running' ? `<button class="btn-danger btn-sm" data-cancel-job="${esc(j.job_id)}">Cancel</button>` : ''}
        </span>
      </div>
      <div class="muted mono" style="margin-top:4px">${esc(j.job_id)} · exit=${j.exit_code ?? '...'} · ${fmtAgo(j.finished_at || j.started_at)}</div>
    </div>`;
  }).join('') : '<div class="empty-state">No background jobs recorded in this scope yet.</div>');
}

fetchSnapshot();
setInterval(() => { if (autoRefresh && !document.hidden) fetchSnapshot(); }, 2000);
</script>
</body>
</html>
"""

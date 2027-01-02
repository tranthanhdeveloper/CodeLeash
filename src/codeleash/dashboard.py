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
from .dashboard_ui import DASHBOARD_HTML
from .gc import run_state_gc
from .policy import POLICY_FILENAME, load_policy
from .quality_gate import QualityGateStore
from .repo_context import RepoMemoryStore, discover_runbooks, discover_scoped_rules
from .sandbox import resolve_sandbox_settings
from .telemetry import compute_gate_telemetry_summary
from .workflow import WorkflowStore

DEFAULT_DASHBOARD_PORT = 47822
_SAFE_JOB_ID_RE = re.compile(r"^job_[A-Za-z0-9_-]{4,64}$")
_LOOPBACK_IPV6_HOST_RE = re.compile(r"^\[::1\](?::(\d{1,5}))?$")
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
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
                        "project_dir": str(data.get("project_dir") or data.get("cwd") or ""),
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


def _is_loopback_host(raw_host: str | None) -> bool:
    """Validate HTTP Host header strictly against loopback hosts (anti-DNS-Rebinding)."""
    if not isinstance(raw_host, str):
        return False
    host = raw_host.strip().lower()
    if not host or any(ch.isspace() or ch in "/@" for ch in host):
        return False
    if host.startswith("["):
        match = _LOOPBACK_IPV6_HOST_RE.match(host)
        if not match:
            return False
        port_s = match.group(1)
        return port_s is None or (1 <= int(port_s) <= 65535)
    parts = host.split(":")
    if len(parts) > 2:
        return False
    hostname = parts[0]
    if hostname not in {"127.0.0.1", "localhost"}:
        return False
    if len(parts) == 2:
        if not parts[1].isdigit():
            return False
        port_val = int(parts[1])
        if not (1 <= port_val <= 65535):
            return False
    return True


def _is_loopback_origin(raw_origin: str | None) -> bool:
    """Validate HTTP Origin header strictly against loopback http/https origins."""
    if not isinstance(raw_origin, str):
        return False
    origin = raw_origin.strip()
    if not origin or origin.lower() == "null":
        return False
    parsed = urlparse(origin)
    if parsed.scheme not in {"http", "https"}:
        return False
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        return False
    if parsed.path not in {"", "/"}:
        return False
    hostname = (parsed.hostname or "").lower()
    return hostname in _LOOPBACK_HOSTS


def _count_unique_required_pipelines(req_pipes: Any) -> int:
    """Count unique pipeline names declared across policy required_pipelines rules."""
    if isinstance(req_pipes, dict):
        return len(req_pipes)
    if not isinstance(req_pipes, list):
        return 0
    unique_names: set[str] = set()
    for rule in req_pipes:
        if isinstance(rule, dict):
            raw = rule.get("pipelines")
            if isinstance(raw, str) and raw.strip():
                unique_names.add(raw.strip())
            elif isinstance(raw, list):
                for item in raw:
                    pname = str(item or "").strip()
                    if pname:
                        unique_names.add(pname)
            else:
                single = str(rule.get("pipeline") or rule.get("id") or "").strip()
                if single:
                    unique_names.add(single)
        elif isinstance(rule, str) and rule.strip():
            unique_names.add(rule.strip())
    return len(unique_names)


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
            raw_blocked = op_guards.get("blocked_commands")
            raw_protected = op_guards.get("protected_paths")
            raw_preconds = op_guards.get("required_preconditions")
            blocked_cmds = raw_blocked if isinstance(raw_blocked, list) else []
            protected_paths = raw_protected if isinstance(raw_protected, list) else []
            preconditions = raw_preconds if isinstance(raw_preconds, list) else []
            guards_count = len(blocked_cmds) + len(protected_paths) + len(preconditions)
            pipelines_count = _count_unique_required_pipelines(policy.get("required_pipelines"))
            autonomy = policy.get("autonomy_policy") or {}
            lg_repo = cfg.lifecycle_gate_for(root)
            sr_repo = cfg.subagent_review_gate_for(root)
            sandbox_enabled, _sb_allow_net, _sb_extra = resolve_sandbox_settings(root, cfg, policy)
            out.append(
                {
                    "repo": root,
                    "name": Path(root).name,
                    "policy_exists": os.path.isfile(os.path.join(root, POLICY_FILENAME)),
                    "lifecycle_gate": lg_repo,
                    "lifecycle_gate_override": lg_repo != cfg.lifecycle_gate_for(None),
                    "subagent_review_gate": sr_repo,
                    "review_gate_override": sr_repo != cfg.subagent_review_gate_for(None),
                    "autonomy_mode": str(autonomy.get("mode") or "default"),
                    "sandbox_mode": "on" if sandbox_enabled else "off",
                    "required_pipelines_count": pipelines_count,
                    "memories_count": len(memories),
                    "runbooks_count": len(runbooks),
                    "runbook_names": [str(rb.get("name") or "") for rb in runbooks[:8] if isinstance(rb, dict) and rb.get("name")],
                    "scoped_rules_count": len(scoped_rules),
                    "guards_count": guards_count,
                    "blocked_commands_count": len(blocked_cmds),
                    "protected_paths_count": len(protected_paths),
                    "preconditions_count": len(preconditions),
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

    hit_tok, token_savings = _cache_get(f"tok:{cfg.audit_log_path}", ttl_sec=15.0)
    if not hit_tok:
        from .token_meter import compute_token_savings_report

        token_savings = compute_token_savings_report(cfg.audit_log_path, window_days=14)
        _cache_set(f"tok:{cfg.audit_log_path}", token_savings)

    if include_agent_health:
        hit_ag, agent_info = _cache_get(f"ag:{cfg.agent_url}", ttl_sec=5.0)
        if not hit_ag:
            agent_info = check_agent_health(cfg, timeout_sec=0.5)
            _cache_set(f"ag:{cfg.agent_url}", agent_info)
    else:
        agent_info = {"reachable": False}

    running_jobs = sum(1 for j in jobs if j.get("status") == "running")
    active_convs = sum(1 for c in conversations if c.get("status") == "active")
    open_tasks = sum(1 for t in tasks if t.get("status") in {"pending", "in_progress", "in_review", "blocked"})
    in_review_tasks = sum(1 for t in tasks if t.get("status") == "in_review")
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
            "in_review_tasks": in_review_tasks,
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
        "token_savings": token_savings,
    }


# DASHBOARD_HTML is defined in src/codeleash/dashboard_ui.py and re-exported above.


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
                if not _is_loopback_host(self.headers.get("Host")):
                    self._send_json(
                        HTTPStatus.FORBIDDEN,
                        {"ok": False, "error": "Forbidden host header (loopback only)."},
                    )
                    return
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
                if not _is_loopback_host(self.headers.get("Host")):
                    self._send_json(
                        HTTPStatus.FORBIDDEN,
                        {"ok": False, "error": "Forbidden host header (loopback only)."},
                    )
                    return
                raw_origin = self.headers.get("Origin")
                if raw_origin is not None and not _is_loopback_origin(raw_origin):
                    self._send_json(
                        HTTPStatus.FORBIDDEN,
                        {"ok": False, "error": "Forbidden origin header (loopback only)."},
                    )
                    return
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

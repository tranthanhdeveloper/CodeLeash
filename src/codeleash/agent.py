"""Local LaunchAgent HTTP daemon running outside Gemini's Seatbelt sandbox.

Provides full macOS Mach XPC access (CoreSimulatorService, simdiskimaged, Xcode,
Docker, Node.js) strictly on 127.0.0.1 with bearer-token auth and RootGuard enforcement.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import signal
import sys
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Optional

from . import AGENT_NAME, __version__
from .config import (
    DEFAULT_TIMEOUT_SEC,
    RootGuard,
    ServerConfig,
    get_or_create_agent_token,
    load_config,
    read_agent_token,
    sanitize_extra_env,
)
from .jobs import DEFAULT_POLL_WAIT_SEC, JobManager, MAX_INITIAL_WAIT_SEC, MAX_JOB_TIMEOUT_SEC, MAX_POLL_WAIT_SEC
from .runner import CommandRunner, log_stderr

AGENT_ALLOWED_BINARIES = frozenset({
    "git",
    "gh",
    "xcodebuild",
    "xcrun",
    "swift",
    "swiftc",
    "docker",
    "node",
    "npm",
    "pnpm",
    "yarn",
    "bun",
    "npx",
    "pytest",
    "mypy",
    "make",
    "python3",
    "go",
    "cargo",
    "ruff",
    "rg",
    "swiftlint",
    "golangci-lint",
    "ktlint",
    "gradle",
    "gradlew",
    "mvn",
    "mvnw",
    "javac",
    "dotnet",
})

# Binaries permitted to run with cwd == $HOME (for system probes like simctl list / docker ps)
SYSTEM_CWD_BINARIES = frozenset({"xcrun", "docker", "gh"})
MAX_REQUEST_BYTES = 1024 * 1024  # 1 MB
# Bypass macOS _scproxy (CoreFoundation SystemConfiguration is not thread-safe in CPython).
# Localhost 127.0.0.1 requests never need system proxy lookup.
_NO_PROXY_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))
_AGENT_RUNTIME_FILES = ("__init__.py", "agent.py", "runner.py", "jobs.py", "config.py", "gc.py")


def preflight_agent_syntax(pkg_dir: Optional[Path] = None) -> tuple[bool, Optional[str]]:
    """Verify all LaunchAgent runtime Python files compile cleanly (read-only, zero disk writes)."""
    root = pkg_dir or Path(__file__).resolve().parent
    for fname in _AGENT_RUNTIME_FILES:
        fpath = root / fname
        try:
            src = fpath.read_text(encoding="utf-8")
            compile(src, str(fpath), "exec")
        except (OSError, SyntaxError, ValueError) as exc:
            return False, f"{fname}: {exc}"
    return True, None


def compute_agent_code_fingerprint(pkg_dir: Optional[Path] = None) -> str:
    """Compute a deterministic SHA-256 prefix over the LaunchAgent runtime Python files."""
    root = pkg_dir or Path(__file__).resolve().parent
    h = hashlib.sha256()
    for fname in _AGENT_RUNTIME_FILES:
        fpath = root / fname
        h.update(fname.encode("utf-8"))
        h.update(b"\x00")
        try:
            h.update(fpath.read_bytes())
        except OSError:
            h.update(b"<missing>")
        h.update(b"\x00")
    return h.hexdigest()[:16]


_BOOT_CODE_FINGERPRINT = compute_agent_code_fingerprint()


def detect_agent_drift(
    config: ServerConfig,
    health: Optional[dict[str, Any]] = None,
    *,
    pkg_dir: Optional[Path] = None,
) -> dict[str, Any]:
    """Compare live LaunchAgent daemon state against on-disk code fingerprint, version, and allowed_roots."""
    probe = health if isinstance(health, dict) else check_agent_health(config, timeout_sec=1.5)
    reachable = bool(probe.get("reachable") and probe.get("ok"))
    disk_fp = compute_agent_code_fingerprint(pkg_dir)
    running_fp = str(probe.get("code_fingerprint") or "").strip() or None
    running_ver = str(probe.get("version") or "").strip() or None
    version_mismatch = bool(reachable and running_ver and running_ver != __version__)
    code_fp_mismatch = bool(reachable and running_fp is not None and running_fp != disk_fp)
    missing_fp = bool(reachable and running_fp is None)
    agent_roots = probe.get("allowed_roots")
    supports_auto_restart = bool(reachable and probe.get("supports_auto_restart") is True)
    missing_roots = (
        sorted(set(config.allowed_roots) - set(agent_roots))
        if (reachable and isinstance(agent_roots, list))
        else []
    )
    roots_mismatch = bool(
        reachable and isinstance(agent_roots, list) and set(config.allowed_roots) != set(agent_roots)
    )
    reasons: list[str] = []
    if version_mismatch:
        reasons.append(f"LaunchAgent version ({running_ver}) != server version ({__version__})")
    if code_fp_mismatch:
        reasons.append(f"LaunchAgent runtime code fingerprint ({running_fp}) != on-disk ({disk_fp})")
    elif missing_fp:
        reasons.append("LaunchAgent predates code_fingerprint reporting (needs restart to enable drift sync)")
    if roots_mismatch:
        reasons.append(f"LaunchAgent allowed_roots differs from config (missing: {len(missing_roots)})")
    drift_detected = bool(version_mismatch or code_fp_mismatch or missing_fp or roots_mismatch)
    remediation = (
        "Run `bash scripts/install_mac.sh` to restart com.codeleash.agent with the updated daemon code."
        if (version_mismatch or code_fp_mismatch or missing_fp)
        else (
            "Call reload_server(reload_config=True) or restart LaunchAgent so allowed_roots match."
            if roots_mismatch
            else "LaunchAgent is in sync with on-disk runtime."
        )
    )
    return {
        "reachable": reachable,
        "drift_detected": drift_detected,
        "version_mismatch": version_mismatch,
        "code_fingerprint_mismatch": code_fp_mismatch or missing_fp,
        "roots_mismatch": roots_mismatch,
        "missing_roots": missing_roots,
        "running_version": running_ver,
        "disk_version": __version__,
        "running_fingerprint": running_fp,
        "disk_fingerprint": disk_fp,
        "supports_auto_restart": supports_auto_restart,
        "reasons": reasons,
        "remediation": remediation,
    }


def check_agent_health(config: ServerConfig, timeout_sec: float = 1.0) -> dict[str, Any]:
    """Probe the local LaunchAgent `/health` endpoint."""
    url = f"{config.agent_url}/health"
    try:
        with _NO_PROXY_OPENER.open(url, timeout=timeout_sec) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            return {"reachable": True, **data}
    except Exception as exc:
        return {"reachable": False, "url": url, "error": str(exc)}


def _call_agent_json(
    config: ServerConfig,
    method: str,
    path: str,
    payload: Optional[dict[str, Any]],
    timeout_sec: int,
) -> dict[str, Any]:
    token = read_agent_token(config.agent_token_path)
    if not token:
        raise RuntimeError(f"Agent token not found at {config.agent_token_path}")
    body = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Authorization": f"Bearer {token}", "Connection": "close"}
    if body is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(
        f"{config.agent_url}{path}",
        data=body,
        method=method,
        headers=headers,
    )
    try:
        with _NO_PROXY_OPENER.open(req, timeout=max(5, int(timeout_sec))) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        try:
            raw = exc.read().decode("utf-8", errors="replace")
        finally:
            exc.close()
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            data = {"ok": False, "exit_code": -1, "error": raw or f"HTTP {exc.code}"}
        data.setdefault("ok", False)
        data["http_status"] = exc.code
        return data


def call_agent_run(
    config: ServerConfig,
    payload: dict[str, Any],
    timeout_sec: int,
) -> dict[str, Any]:
    """Execute a command via the LaunchAgent HTTP API."""
    data = _call_agent_json(config, "POST", "/run", payload, timeout_sec=max(10, int(timeout_sec) + 20))
    if not data.get("ok"):
        data.setdefault("exit_code", -1)
    return data


def call_agent_cancel(config: ServerConfig, req_id: str | int) -> bool:
    """Ask the LaunchAgent to cancel an in-flight command by request ID."""
    try:
        data = _call_agent_json(config, "POST", "/cancel", {"req_id": req_id}, timeout_sec=5)
        return bool(data.get("cancelled", False))
    except Exception:
        return False


def call_agent_job_start(
    config: ServerConfig,
    payload: dict[str, Any],
    timeout_sec: int = 60,
) -> dict[str, Any]:
    """Start a persistent async background job inside the LaunchAgent daemon."""
    wait_hint = max(0, min(int(payload.get("initial_wait_sec", 5)), MAX_INITIAL_WAIT_SEC))
    return _call_agent_json(
        config,
        "POST",
        "/jobs/start",
        payload,
        timeout_sec=max(timeout_sec, wait_hint + 20),
    )


def call_agent_job_status(
    config: ServerConfig,
    job_id: str,
    *,
    wait_sec: int = DEFAULT_POLL_WAIT_SEC,
    tail_lines: int = 80,
) -> dict[str, Any]:
    """Poll status of an async background job managed by the LaunchAgent daemon."""
    eff_wait = max(0, min(int(wait_sec), MAX_POLL_WAIT_SEC))
    return _call_agent_json(
        config,
        "POST",
        "/jobs/status",
        {"job_id": job_id, "wait_sec": eff_wait, "tail_lines": int(tail_lines)},
        timeout_sec=max(15, eff_wait + 15),
    )


def call_agent_job_cancel(config: ServerConfig, job_id: str) -> dict[str, Any]:
    """Cancel an async background job managed by the LaunchAgent daemon."""
    return _call_agent_json(config, "POST", "/jobs/cancel", {"job_id": job_id}, timeout_sec=10)


def call_agent_restart(config: ServerConfig, timeout_sec: float = 5.0) -> dict[str, Any]:
    """Request a graceful self-restart on the local LaunchAgent daemon."""
    token = read_agent_token(config.agent_token_path)
    if not token:
        return {"ok": False, "error": "Agent token not found."}
    url = f"{config.agent_url}/admin/restart"
    req = urllib.request.Request(
        url,
        data=b"{}",
        method="POST",
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
    )
    try:
        with _NO_PROXY_OPENER.open(req, timeout=timeout_sec) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raw = ""
        try:
            raw = exc.read().decode("utf-8", errors="replace")
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                parsed.setdefault("ok", False)
                parsed.setdefault("http_status", exc.code)
                return parsed
        except Exception:
            pass
        return {"ok": False, "http_status": exc.code, "error": raw or f"HTTP {exc.code}"}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


def call_agent_job_list(config: ServerConfig) -> list[dict[str, Any]]:
    """List async background jobs managed by the LaunchAgent daemon."""
    try:
        data = _call_agent_json(config, "GET", "/jobs/list", None, timeout_sec=5)
        if data.get("ok") and isinstance(data.get("jobs"), list):
            return data["jobs"]
    except Exception:
        pass
    return []


class _AgentState:
    def __init__(self, config: ServerConfig, token: str) -> None:
        self.config = config
        self.token = token
        self._config_lock = threading.RLock()
        self._config_mtime_ns = self._stat_config_mtime_ns(config.config_path)
        self.guard = RootGuard(config)
        self._restart_lock = threading.Lock()
        self._active_runs = 0
        self.restart_requested = threading.Event()
        # Agent always runs commands directly on macOS, never recursively delegating.
        self.runner = CommandRunner(config, allow_agent_delegate=False)
        self.jobs = JobManager(config, allow_agent_delegate=False, default_backend="launch_agent")

    @staticmethod
    def _stat_config_mtime_ns(path: Optional[Path]) -> Optional[int]:
        if not path:
            return None
        try:
            return os.stat(path).st_mtime_ns
        except OSError:
            return None

    def maybe_reload_config(self, *, force: bool = False) -> bool:
        """Reload allowed_roots and developer_dir from config.json when mtime changes (fail-safe)."""
        cfg_path = self.config.config_path
        current_mtime = self._stat_config_mtime_ns(cfg_path)
        if not force:
            if current_mtime is None or current_mtime == self._config_mtime_ns:
                return False
        with self._config_lock:
            current_mtime = self._stat_config_mtime_ns(cfg_path)
            if not force and (current_mtime is None or current_mtime == self._config_mtime_ns):
                return False
            if current_mtime is None:
                return False
            try:
                parsed_raw = json.loads(cfg_path.read_text(encoding="utf-8"))
                if not isinstance(parsed_raw, dict):
                    raise ValueError("config.json root must be a JSON object")
                reloaded = load_config(config_path_override=str(cfg_path))
            except Exception as exc:
                self._config_mtime_ns = current_mtime
                log_stderr(f"[{AGENT_NAME}] Failed to auto-reload {cfg_path}: {exc} (keeping previous config)")
                return False
            self.config.allowed_roots = list(reloaded.allowed_roots)
            self.config.developer_dir = reloaded.developer_dir
            self.guard = RootGuard(self.config)
            self._config_mtime_ns = current_mtime
            log_stderr(
                f"[{AGENT_NAME}] Auto-reloaded {cfg_path} | "
                f"roots={self.config.allowed_roots} | developer_dir={self.config.developer_dir}"
            )
            return True

    def authorize(self, auth_header: Optional[str]) -> bool:
        if not auth_header or not auth_header.startswith("Bearer "):
            return False
        provided = auth_header[7:].strip()
        return hmac.compare_digest(provided, self.token)

    def validate_cwd(self, cmd: list[str], cwd: str) -> str:
        self.maybe_reload_config()
        real_cwd = os.path.realpath(os.path.expanduser(cwd))
        real_home = os.path.realpath(os.path.expanduser("~"))
        exe = os.path.basename(cmd[0])
        if exe in SYSTEM_CWD_BINARIES and real_cwd == real_home:
            return real_cwd
        with self._config_lock:
            guard = self.guard
        return guard.resolve_dir(real_cwd)


def create_agent_server(
    config: ServerConfig,
    *,
    token: Optional[str] = None,
    on_restart: Optional[Any] = None,
    pkg_dir: Optional[Path] = None,
) -> ThreadingHTTPServer:
    resolved_token = token or get_or_create_agent_token(config.agent_token_path)
    state = _AgentState(config, resolved_token)

    class Handler(BaseHTTPRequestHandler):
        timeout = 30

        def log_message(self, fmt: str, *args: Any) -> None:
            log_stderr(f"[agent] {fmt % args}")

        def _send_json(self, status: int, data: dict[str, Any]) -> None:
            raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
            try:
                self.send_response(status)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(raw)
            except (BrokenPipeError, ConnectionResetError, OSError):
                pass

        def _read_json(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length") or "0")
            if length <= 0 or length > MAX_REQUEST_BYTES:
                raise ValueError("Invalid request body size.")
            raw = self.rfile.read(length).decode("utf-8")
            parsed = json.loads(raw)
            if not isinstance(parsed, dict):
                raise ValueError("JSON body must be an object.")
            return parsed

        def _validate_cmd_and_cwd(self, body: dict[str, Any]) -> tuple[list[str], str] | None:
            cmd = body.get("cmd")
            cwd = body.get("cwd")
            if not isinstance(cmd, list) or not cmd or not all(isinstance(c, str) and "\x00" not in c for c in cmd):
                self._send_json(400, {"ok": False, "error": "'cmd' must be a non-empty string array."})
                return None
            exe = os.path.basename(cmd[0])
            if exe not in AGENT_ALLOWED_BINARIES:
                self._send_json(403, {"ok": False, "error": f"Binary '{exe}' is not permitted by agent."})
                return None
            if not isinstance(cwd, str) or not cwd:
                self._send_json(400, {"ok": False, "error": "'cwd' is required."})
                return None
            try:
                safe_cwd = state.validate_cwd(cmd, cwd)
            except PermissionError as exc:
                self._send_json(403, {"ok": False, "error": str(exc)})
                return None
            except ValueError as exc:
                self._send_json(400, {"ok": False, "error": str(exc)})
                return None
            return cmd, safe_cwd

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/health":
                state.maybe_reload_config()
                with state._config_lock:
                    roots_snapshot = list(state.config.allowed_roots)
                    dev_dir = state.config.developer_dir
                self._send_json(200, {
                    "ok": True,
                    "agent": AGENT_NAME,
                    "version": __version__,
                    "code_fingerprint": _BOOT_CODE_FINGERPRINT,
                    "pid": os.getpid(),
                    "developer_dir": dev_dir,
                    "allowed_roots": roots_snapshot,
                    "supports_async_jobs": True,
                    "supports_auto_restart": True,
                })
                return
            if self.path == "/jobs/list":
                if not state.authorize(self.headers.get("Authorization")):
                    self._send_json(401, {"ok": False, "error": "Unauthorized"})
                    return
                jobs = state.jobs.list_jobs()
                for j in jobs:
                    j["execution_backend"] = "launch_agent"
                self._send_json(200, {"ok": True, "count": len(jobs), "jobs": jobs})
                return
            self._send_json(404, {"ok": False, "error": "Not found"})

        def do_POST(self) -> None:  # noqa: N802
            if not state.authorize(self.headers.get("Authorization")):
                self._send_json(401, {"ok": False, "error": "Unauthorized"})
                return

            try:
                body = self._read_json()
            except Exception as exc:
                self._send_json(400, {"ok": False, "error": f"Bad request: {exc}"})
                return

            if self.path == "/cancel":
                req_id = body.get("req_id")
                cancelled = state.runner.cancel(req_id) if req_id is not None else False
                self._send_json(200, {"ok": True, "cancelled": cancelled})
                return

            if self.path == "/reload-config":
                reloaded = state.maybe_reload_config(force=True)
                with state._config_lock:
                    roots_snapshot = list(state.config.allowed_roots)
                    dev_dir = state.config.developer_dir
                self._send_json(200, {
                    "ok": True,
                    "reloaded": reloaded,
                    "allowed_roots": roots_snapshot,
                    "developer_dir": dev_dir,
                })
                return

            if self.path == "/admin/restart":
                with state._restart_lock:
                    if state.restart_requested.is_set():
                        self._send_json(409, {
                            "ok": False,
                            "error": "LaunchAgent restart is already in progress.",
                        })
                        return
                    active_jobs = list(state.jobs.active_job_ids())
                    if active_jobs:
                        self._send_json(409, {
                            "ok": False,
                            "error": f"Cannot restart while {len(active_jobs)} background job(s) are running.",
                            "active_jobs": active_jobs,
                        })
                        return
                    if state._active_runs > 0:
                        self._send_json(409, {
                            "ok": False,
                            "error": f"Cannot restart while {state._active_runs} active command(s) are running.",
                        })
                        return
                    ok_syntax, syntax_err = preflight_agent_syntax(pkg_dir)
                    if not ok_syntax:
                        self._send_json(422, {
                            "ok": False,
                            "error": f"Pre-flight syntax check failed: {syntax_err}",
                        })
                        return
                    state.restart_requested.set()
                self._send_json(200, {
                    "ok": True,
                    "restarting": True,
                    "pid": os.getpid(),
                    "disk_fingerprint": compute_agent_code_fingerprint(pkg_dir),
                })
                cb = on_restart if callable(on_restart) else server.shutdown
                timer = threading.Timer(0.15, cb)
                timer.daemon = True
                timer.start()
                return

            if self.path == "/jobs/start":
                validated = self._validate_cmd_and_cwd(body)
                if validated is None:
                    return
                cmd, safe_cwd = validated
                env_status, extra_env, env_err = _parse_and_sanitize_agent_extra_env(
                    body.get("extra_env"), state.guard, safe_cwd
                )
                if env_status != 200:
                    self._send_json(env_status, {"ok": False, "error": env_err})
                    return
                sb_dir: str | None = None
                raw_sb_dir = body.get("sandbox_project_dir")
                if raw_sb_dir is not None:
                    try:
                        sb_dir = state.guard.resolve_dir(str(raw_sb_dir))
                    except (PermissionError, ValueError) as exc:
                        self._send_json(403, {"ok": False, "error": str(exc)})
                        return
                raw_sb_extra = body.get("sandbox_extra_write_paths")
                sb_extra = [str(p) for p in raw_sb_extra if isinstance(p, str)] if isinstance(raw_sb_extra, list) else None
                with state._restart_lock:
                    if state.restart_requested.is_set():
                        self._send_json(503, {"ok": False, "error": "LaunchAgent is restarting; retry shortly."})
                        return
                    state._active_runs += 1
                try:
                    res = state.jobs.start(
                        name=str(body.get("name") or cmd[0]),
                        cmd=cmd,
                        cwd=safe_cwd,
                        timeout_sec=min(int(body.get("timeout_sec", 900)), MAX_JOB_TIMEOUT_SEC),
                        use_xcode_env=bool(body.get("use_xcode_env", False)),
                        extra_env=extra_env,
                        initial_wait_sec=max(0, min(int(body.get("initial_wait_sec", 5)), MAX_INITIAL_WAIT_SEC)),
                        tail_lines=int(body.get("tail_lines", 60)),
                        sandbox_project_dir=sb_dir,
                        sandbox_allow_network=body.get("sandbox_allow_network") is True,
                        sandbox_extra_write_paths=sb_extra,
                    )
                    res["execution_backend"] = "launch_agent"
                    self._send_json(200, res)
                except Exception as exc:
                    self._send_json(500, {"ok": False, "error": str(exc)})
                finally:
                    with state._restart_lock:
                        state._active_runs = max(0, state._active_runs - 1)
                return

            if self.path == "/jobs/status":
                job_id = str(body.get("job_id") or "").strip()
                if not job_id:
                    self._send_json(400, {"ok": False, "error": "'job_id' is required."})
                    return
                try:
                    res = state.jobs.status(
                        job_id,
                        wait_sec=max(0, min(int(body.get("wait_sec", DEFAULT_POLL_WAIT_SEC)), MAX_POLL_WAIT_SEC)),
                        tail_lines=int(body.get("tail_lines", 80)),
                    )
                    res["execution_backend"] = "launch_agent"
                    self._send_json(200, res)
                except ValueError as exc:
                    self._send_json(404, {"ok": False, "error": str(exc)})
                except Exception as exc:
                    self._send_json(500, {"ok": False, "error": str(exc)})
                return

            if self.path == "/jobs/cancel":
                job_id = str(body.get("job_id") or "").strip()
                if not job_id:
                    self._send_json(400, {"ok": False, "error": "'job_id' is required."})
                    return
                try:
                    res = state.jobs.cancel(job_id)
                    res["execution_backend"] = "launch_agent"
                    self._send_json(200, res)
                except ValueError as exc:
                    self._send_json(404, {"ok": False, "error": str(exc)})
                except Exception as exc:
                    self._send_json(500, {"ok": False, "error": str(exc)})
                return

            if self.path == "/run":
                validated = self._validate_cmd_and_cwd(body)
                if validated is None:
                    return
                cmd, safe_cwd = validated

                env_status, extra_env, env_err = _parse_and_sanitize_agent_extra_env(
                    body.get("extra_env"), state.guard, safe_cwd
                )
                if env_status != 200:
                    self._send_json(env_status, {"ok": False, "error": env_err})
                    return

                sb_dir_run: str | None = None
                raw_sb_dir_run = body.get("sandbox_project_dir")
                if raw_sb_dir_run is not None:
                    try:
                        sb_dir_run = state.guard.resolve_dir(str(raw_sb_dir_run))
                    except (PermissionError, ValueError) as exc:
                        self._send_json(403, {"ok": False, "error": str(exc)})
                        return
                raw_sb_extra_run = body.get("sandbox_extra_write_paths")
                sb_extra_run = [str(p) for p in raw_sb_extra_run if isinstance(p, str)] if isinstance(raw_sb_extra_run, list) else None

                timeout_sec = int(body.get("timeout_sec", DEFAULT_TIMEOUT_SEC))
                with state._restart_lock:
                    if state.restart_requested.is_set():
                        self._send_json(503, {"ok": False, "error": "LaunchAgent is restarting; retry shortly."})
                        return
                    state._active_runs += 1
                try:
                    res = state.runner.run(
                        cmd,
                        cwd=safe_cwd,
                        timeout_sec=timeout_sec,
                        use_xcode_env=bool(body.get("use_xcode_env", False)),
                        extra_env=extra_env,
                        req_id=body.get("req_id"),
                        serialize_dir=bool(body.get("serialize_dir", False)),
                        sandbox_project_dir=sb_dir_run,
                        sandbox_allow_network=body.get("sandbox_allow_network") is True,
                        sandbox_extra_write_paths=sb_extra_run,
                    )
                    res["execution_backend"] = "launch_agent"
                    self._send_json(200, res)
                finally:
                    with state._restart_lock:
                        state._active_runs = max(0, state._active_runs - 1)
                return

            self._send_json(404, {"ok": False, "error": "Not found"})

    class _HardenedThreadingHTTPServer(ThreadingHTTPServer):
        allow_reuse_address = True
        daemon_threads = True
        request_queue_size = 64

    server = _HardenedThreadingHTTPServer((config.agent_host, config.agent_port), Handler)
    server.agent_state = state  # type: ignore[attr-defined]
    return server


def _parse_and_sanitize_agent_extra_env(
    raw_extra_env: Any,
    guard: RootGuard,
    safe_cwd: str,
) -> tuple[int, Optional[dict[str, str]], str]:
    """Validate and sanitize LaunchAgent request extra_env, returning (http_status, clean_env, error)."""
    if raw_extra_env is None:
        return 200, None, ""
    if not (
        isinstance(raw_extra_env, dict)
        and all(isinstance(k, str) and isinstance(v, str) for k, v in raw_extra_env.items())
    ):
        return 400, None, "'extra_env' must be a string dict."
    try:
        clean = sanitize_extra_env(raw_extra_env, guard=guard, cwd=safe_cwd)
    except PermissionError as exc:
        return 403, None, str(exc)
    except ValueError as exc:
        return 400, None, str(exc)
    return 200, (clean or None), ""


def _raise_nofile_limit(target: int = 4096) -> None:
    """Raise macOS LaunchAgent soft RLIMIT_NOFILE (default 256) so long-running sessions never hit EMFILE."""
    try:
        import resource

        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        new_soft = min(target, hard) if hard > 0 else target
        if soft < new_soft:
            resource.setrlimit(resource.RLIMIT_NOFILE, (new_soft, hard))
    except Exception:
        pass


def _build_restart_argv() -> list[str]:
    """Preserve `-m <package>` invocation on os.execv so package-relative imports keep working."""
    main_mod = sys.modules.get("__main__")
    spec = getattr(main_mod, "__spec__", None)
    spec_name = getattr(spec, "name", None)
    if isinstance(spec_name, str) and spec_name:
        mod_name = spec_name[:-9] if spec_name.endswith(".__main__") else spec_name
        return [sys.executable, "-m", mod_name, *sys.argv[1:]]
    return [sys.executable, *sys.argv]


def _flush_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.flush()
        except Exception:
            pass


def serve_agent(config: ServerConfig) -> int:
    _raise_nofile_limit(4096)
    server = create_agent_server(config)
    state: _AgentState = server.agent_state  # type: ignore[attr-defined]

    def _on_signal(signum: int, _frame: Any) -> None:
        log_stderr(f"[{AGENT_NAME}] Received signal {signum}, shutting down...")
        state.runner.cancel_all()
        state.jobs.cancel_all()
        server.shutdown()

    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            signal.signal(sig, _on_signal)
        except Exception:
            pass

    log_stderr(
        f"[{AGENT_NAME}] v{__version__} listening on {config.agent_url} | "
        f"roots={config.allowed_roots} | developer_dir={config.developer_dir}"
    )
    try:
        server.serve_forever()
    finally:
        state.runner.cancel_all()
        state.jobs.cancel_all()
        server.server_close()
    if state.restart_requested.is_set():
        argv = _build_restart_argv()
        log_stderr(f"[{AGENT_NAME}] Graceful self-restart requested; execv={argv}")
        _flush_stdio()
        os.execv(sys.executable, argv)
    return 0

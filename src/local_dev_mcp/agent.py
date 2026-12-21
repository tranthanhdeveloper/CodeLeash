"""Local LaunchAgent HTTP daemon running outside Gemini's Seatbelt sandbox.

Provides full macOS Mach XPC access (CoreSimulatorService, simdiskimaged, Xcode,
Docker, Node.js) strictly on 127.0.0.1 with bearer-token auth and RootGuard enforcement.
"""

from __future__ import annotations

import hmac
import json
import os
import signal
import sys
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Optional

from . import AGENT_NAME, __version__
from .config import (
    DEFAULT_TIMEOUT_SEC,
    RootGuard,
    ServerConfig,
    get_or_create_agent_token,
    read_agent_token,
)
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
})

# Binaries permitted to run with cwd == $HOME (for system probes like simctl list / docker ps)
SYSTEM_CWD_BINARIES = frozenset({"xcrun", "docker", "gh"})
MAX_REQUEST_BYTES = 1024 * 1024  # 1 MB


def check_agent_health(config: ServerConfig, timeout_sec: float = 1.0) -> dict[str, Any]:
    """Probe the local LaunchAgent `/health` endpoint."""
    url = f"{config.agent_url}/health"
    try:
        with urllib.request.urlopen(url, timeout=timeout_sec) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            return {"reachable": True, **data}
    except Exception as exc:
        return {"reachable": False, "url": url, "error": str(exc)}


def call_agent_run(
    config: ServerConfig,
    payload: dict[str, Any],
    timeout_sec: int,
) -> dict[str, Any]:
    """Execute a command via the LaunchAgent HTTP API."""
    token = read_agent_token(config.agent_token_path)
    if not token:
        raise RuntimeError(f"Agent token not found at {config.agent_token_path}")
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        f"{config.agent_url}/run",
        data=body,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {token}",
        },
    )
    http_timeout = max(10, int(timeout_sec) + 20)
    try:
        with urllib.request.urlopen(req, timeout=http_timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            data = {"ok": False, "exit_code": -1, "error": raw or f"HTTP {exc.code}"}
        data.setdefault("ok", False)
        data.setdefault("exit_code", -1)
        data["http_status"] = exc.code
        return data


def call_agent_cancel(config: ServerConfig, req_id: str | int) -> bool:
    """Ask the LaunchAgent to cancel an in-flight job by request ID."""
    token = read_agent_token(config.agent_token_path)
    if not token:
        return False
    body = json.dumps({"req_id": req_id}).encode("utf-8")
    req = urllib.request.Request(
        f"{config.agent_url}/cancel",
        data=body,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {token}",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            return bool(data.get("cancelled", False))
    except Exception:
        return False


class _AgentState:
    def __init__(self, config: ServerConfig, token: str) -> None:
        self.config = config
        self.token = token
        self.guard = RootGuard(config)
        # Agent always runs commands directly on macOS, never recursively delegating.
        self.runner = CommandRunner(config, allow_agent_delegate=False)

    def authorize(self, auth_header: Optional[str]) -> bool:
        if not auth_header or not auth_header.startswith("Bearer "):
            return False
        provided = auth_header[7:].strip()
        return hmac.compare_digest(provided, self.token)

    def validate_cwd(self, cmd: list[str], cwd: str) -> str:
        real_cwd = os.path.realpath(os.path.expanduser(cwd))
        real_home = os.path.realpath(os.path.expanduser("~"))
        exe = os.path.basename(cmd[0])
        if exe in SYSTEM_CWD_BINARIES and real_cwd == real_home:
            return real_cwd
        return self.guard.resolve_dir(real_cwd)


def create_agent_server(config: ServerConfig, *, token: Optional[str] = None) -> ThreadingHTTPServer:
    resolved_token = token or get_or_create_agent_token(config.agent_token_path)
    state = _AgentState(config, resolved_token)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            log_stderr(f"[agent] {fmt % args}")

        def _send_json(self, status: int, data: dict[str, Any]) -> None:
            raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _read_json(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length") or "0")
            if length <= 0 or length > MAX_REQUEST_BYTES:
                raise ValueError("Invalid request body size.")
            raw = self.rfile.read(length).decode("utf-8")
            parsed = json.loads(raw)
            if not isinstance(parsed, dict):
                raise ValueError("JSON body must be an object.")
            return parsed

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/health":
                self._send_json(200, {
                    "ok": True,
                    "agent": AGENT_NAME,
                    "version": __version__,
                    "pid": os.getpid(),
                    "developer_dir": state.config.developer_dir,
                    "allowed_roots": state.config.allowed_roots,
                })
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

            if self.path == "/run":
                cmd = body.get("cmd")
                cwd = body.get("cwd")
                if not isinstance(cmd, list) or not cmd or not all(isinstance(c, str) and "\x00" not in c for c in cmd):
                    self._send_json(400, {"ok": False, "error": "'cmd' must be a non-empty string array."})
                    return
                exe = os.path.basename(cmd[0])
                if exe not in AGENT_ALLOWED_BINARIES:
                    self._send_json(403, {"ok": False, "error": f"Binary '{exe}' is not permitted by agent."})
                    return
                if not isinstance(cwd, str) or not cwd:
                    self._send_json(400, {"ok": False, "error": "'cwd' is required."})
                    return
                try:
                    safe_cwd = state.validate_cwd(cmd, cwd)
                except PermissionError as exc:
                    self._send_json(403, {"ok": False, "error": str(exc)})
                    return
                except ValueError as exc:
                    self._send_json(400, {"ok": False, "error": str(exc)})
                    return

                extra_env = body.get("extra_env")
                if extra_env is not None and not (
                    isinstance(extra_env, dict)
                    and all(isinstance(k, str) and isinstance(v, str) for k, v in extra_env.items())
                ):
                    self._send_json(400, {"ok": False, "error": "'extra_env' must be a string dict."})
                    return

                timeout_sec = int(body.get("timeout_sec", DEFAULT_TIMEOUT_SEC))
                res = state.runner.run(
                    cmd,
                    cwd=safe_cwd,
                    timeout_sec=timeout_sec,
                    use_xcode_env=bool(body.get("use_xcode_env", False)),
                    extra_env=extra_env,
                    req_id=body.get("req_id"),
                    serialize_dir=bool(body.get("serialize_dir", False)),
                )
                res["execution_backend"] = "launch_agent"
                self._send_json(200, res)
                return

            self._send_json(404, {"ok": False, "error": "Not found"})

    server = ThreadingHTTPServer((config.agent_host, config.agent_port), Handler)
    server.agent_state = state  # type: ignore[attr-defined]
    return server


def serve_agent(config: ServerConfig) -> int:
    server = create_agent_server(config)
    state: _AgentState = server.agent_state  # type: ignore[attr-defined]

    def _on_signal(signum: int, _frame: Any) -> None:
        log_stderr(f"[{AGENT_NAME}] Received signal {signum}, shutting down...")
        state.runner.cancel_all()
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
        server.server_close()
    return 0

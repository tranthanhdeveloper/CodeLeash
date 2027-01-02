"""Safe subprocess runner with LaunchAgent delegation, cancellation, progress, dir locks, and audit log."""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable, Optional

from . import SERVER_NAME
from .config import (
    DEFAULT_TIMEOUT_SEC,
    RootGuard,
    ServerConfig,
    build_runtime_env,
    build_runtime_env_overrides,
    sanitize_extra_env,
    truncate_output,
)

ProgressFn = Callable[[float, str, Optional[float]], None]
_STDERR_LOCK = threading.Lock()
_SERVER_LOG_LOCK = threading.Lock()
_MAX_SERVER_LOG_BYTES = 1024 * 1024  # 1 MB
_AGENT_HEALTH_TTL_SEC = 3.0


def log_stderr(msg: str) -> None:
    with _STDERR_LOCK:
        try:
            sys.stderr.write(f"[{SERVER_NAME}] {msg}\n")
            sys.stderr.flush()
        except OSError:
            pass


def log_server_event(msg: str, log_path: Optional[Path] = None) -> None:
    """Append a thread-safe timestamped diagnostic line to server.log with lightweight rotation."""
    target = log_path or (Path.home() / ".local" / "state" / SERVER_NAME / "server.log")
    ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    line = f"[{ts}] [pid={os.getpid()}] {msg}\n"
    with _SERVER_LOG_LOCK:
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            if target.is_file() and target.stat().st_size > _MAX_SERVER_LOG_BYTES:
                backup = target.with_suffix(".log.1")
                try:
                    os.replace(target, backup)
                except OSError:
                    pass
            with target.open("a", encoding="utf-8") as fh:
                fh.write(line)
        except OSError:
            pass


class CommandRunner:
    """Executes allowlisted commands via LaunchAgent (when active) or local subprocess."""

    def __init__(self, config: ServerConfig, *, allow_agent_delegate: bool = True) -> None:
        self.config = config
        self.allow_agent_delegate = allow_agent_delegate
        self._active_lock = threading.Lock()
        self._active_procs: dict[str | int, subprocess.Popen[str]] = {}
        self._cancelled_ids: set[str | int] = set()
        self._dir_locks_guard = threading.Lock()
        self._dir_locks: dict[str, threading.Lock] = {}
        self._audit_lock = threading.Lock()
        self._agent_health_lock = threading.Lock()
        self._agent_health_ok: Optional[bool] = None
        self._agent_health_ts: float = 0.0

    def get_dir_lock(self, cwd: str) -> threading.Lock:
        with self._dir_locks_guard:
            if cwd not in self._dir_locks:
                self._dir_locks[cwd] = threading.Lock()
            return self._dir_locks[cwd]

    def write_audit(self, entry: dict[str, Any]) -> None:
        with self._audit_lock:
            try:
                self.config.audit_log_path.parent.mkdir(parents=True, exist_ok=True)
                record = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), **entry}
                with self.config.audit_log_path.open("a", encoding="utf-8") as f:
                    f.write(json.dumps(record, ensure_ascii=False) + "\n")
            except Exception as exc:
                log_stderr(f"Audit log write failed: {exc}")

    def read_recent_audit(self, limit: int = 30) -> list[dict[str, Any]]:
        if not self.config.audit_log_path.is_file():
            return []
        try:
            lines = self.config.audit_log_path.read_text(encoding="utf-8").splitlines()
            return [json.loads(line) for line in lines[-limit:] if line.strip()]
        except Exception:
            return []

    def _invalidate_agent_health_cache(self) -> None:
        with self._agent_health_lock:
            self._agent_health_ok = None
            self._agent_health_ts = 0.0

    def _should_use_agent(self) -> bool:
        if not self.allow_agent_delegate or self.config.agent_mode == "off":
            return False
        if self.config.agent_mode == "always":
            return True
        now = time.monotonic()
        with self._agent_health_lock:
            if self._agent_health_ok is not None and (now - self._agent_health_ts) < _AGENT_HEALTH_TTL_SEC:
                return self._agent_health_ok
            from .agent import check_agent_health

            health = check_agent_health(self.config, timeout_sec=0.5)
            ok = bool(health.get("reachable") and health.get("ok"))
            self._agent_health_ok = ok
            self._agent_health_ts = time.monotonic()
            return ok

    def cancel(self, req_id: str | int) -> bool:
        with self._active_lock:
            self._cancelled_ids.add(req_id)
            proc = self._active_procs.get(req_id)
        if proc is not None:
            kill_process_group(proc)
            return True
        if self.allow_agent_delegate and self.config.agent_mode != "off":
            from .agent import call_agent_cancel

            return call_agent_cancel(self.config, req_id)
        return False

    def cancel_all(self) -> None:
        """Terminate all in-flight subprocesses cleanly on server shutdown."""
        with self._active_lock:
            procs = list(self._active_procs.values())
            self._active_procs.clear()
        for proc in procs:
            if proc.poll() is None:
                kill_process_group(proc)

    def run(
        self,
        cmd: list[str],
        cwd: str,
        *,
        timeout_sec: int = DEFAULT_TIMEOUT_SEC,
        use_xcode_env: bool = False,
        extra_env: Optional[dict[str, str]] = None,
        req_id: Optional[str | int] = None,
        on_progress: Optional[ProgressFn] = None,
        progress_label: str = "Running command",
        serialize_dir: bool = False,
        sandbox_project_dir: Optional[str] = None,
        sandbox_allow_network: bool = False,
        sandbox_extra_write_paths: Optional[list[str]] = None,
    ) -> dict[str, Any]:
        guard = RootGuard(self.config) if self.config.allowed_roots else None
        safe_extra_env = sanitize_extra_env(extra_env, guard=guard, cwd=cwd) or None
        # Delegate to LaunchAgent when available (including Seatbelt sandbox runs, since macOS forbids nested sandbox_apply inside an App-Sandboxed host).
        if self._should_use_agent():
            from .agent import call_agent_run

            stop_hb = threading.Event()
            started = time.monotonic()

            def heartbeat() -> None:
                tick = 0
                while not stop_hb.wait(5.0):
                    tick += 1
                    elapsed = int(time.monotonic() - started)
                    if on_progress:
                        on_progress(float(tick), f"{progress_label} via LaunchAgent ({elapsed}s elapsed)...", None)

            if on_progress:
                on_progress(0.0, f"{progress_label} via LaunchAgent...", None)
                threading.Thread(target=heartbeat, daemon=True).start()

            try:
                merged_extra_env = build_runtime_env_overrides()
                if safe_extra_env:
                    merged_extra_env.update(safe_extra_env)
                payload: dict[str, Any] = {
                    "cmd": cmd,
                    "cwd": cwd,
                    "timeout_sec": timeout_sec,
                    "use_xcode_env": use_xcode_env,
                    "extra_env": merged_extra_env or None,
                    "req_id": req_id,
                    "serialize_dir": serialize_dir,
                }
                if sandbox_project_dir:
                    payload["sandbox_project_dir"] = sandbox_project_dir
                    payload["sandbox_allow_network"] = bool(sandbox_allow_network)
                    if sandbox_extra_write_paths:
                        payload["sandbox_extra_write_paths"] = list(sandbox_extra_write_paths)
                return call_agent_run(
                    self.config,
                    payload,
                    timeout_sec=timeout_sec,
                )
            except Exception as exc:
                self._invalidate_agent_health_cache()
                if self.config.agent_mode == "always":
                    return {
                        "ok": False,
                        "exit_code": -1,
                        "command": cmd,
                        "cwd": cwd,
                        "execution_backend": "launch_agent",
                        "error": f"LaunchAgent request failed: {exc}",
                    }
                log_stderr(f"LaunchAgent unavailable ({exc}); falling back to local subprocess.")
            finally:
                stop_hb.set()

        if serialize_dir:
            with self.get_dir_lock(cwd):
                return self._run_impl(
                    cmd,
                    cwd,
                    timeout_sec=timeout_sec,
                    use_xcode_env=use_xcode_env,
                    extra_env=safe_extra_env,
                    req_id=req_id,
                    on_progress=on_progress,
                    progress_label=progress_label,
                    sandbox_project_dir=sandbox_project_dir,
                    sandbox_allow_network=sandbox_allow_network,
                    sandbox_extra_write_paths=sandbox_extra_write_paths,
                )
        return self._run_impl(
            cmd,
            cwd,
            timeout_sec=timeout_sec,
            use_xcode_env=use_xcode_env,
            extra_env=safe_extra_env,
            req_id=req_id,
            on_progress=on_progress,
            progress_label=progress_label,
            sandbox_project_dir=sandbox_project_dir,
            sandbox_allow_network=sandbox_allow_network,
            sandbox_extra_write_paths=sandbox_extra_write_paths,
        )

    def _run_impl(
        self,
        cmd: list[str],
        cwd: str,
        *,
        timeout_sec: int,
        use_xcode_env: bool,
        extra_env: Optional[dict[str, str]],
        req_id: Optional[str | int],
        on_progress: Optional[ProgressFn],
        progress_label: str,
        sandbox_project_dir: Optional[str] = None,
        sandbox_allow_network: bool = False,
        sandbox_extra_write_paths: Optional[list[str]] = None,
    ) -> dict[str, Any]:
        timeout_sec = max(5, min(int(timeout_sec), self.config.max_timeout_sec))
        env = build_runtime_env(self.config, use_xcode_env=use_xcode_env, extra_env=extra_env)

        exec_cmd = cmd
        is_sandboxed = False
        if sandbox_project_dir:
            from .sandbox import wrap_command_with_seatbelt

            exec_cmd, is_sandboxed = wrap_command_with_seatbelt(
                cmd,
                project_dir=sandbox_project_dir,
                enabled=True,
                allow_network=sandbox_allow_network,
                extra_write_paths=sandbox_extra_write_paths,
            )

        started = time.monotonic()
        try:
            proc = subprocess.Popen(
                exec_cmd,
                cwd=cwd,
                env=env,
                shell=False,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                errors="replace",
                start_new_session=True,
            )
        except FileNotFoundError:
            return {
                "ok": False,
                "exit_code": -1,
                "command": cmd,
                "cwd": cwd,
                "execution_backend": "local",
                "error": f"Executable not found: {cmd[0]} (PATH={env['PATH']})",
            }

        if req_id is not None:
            with self._active_lock:
                if req_id in self._cancelled_ids:
                    kill_process_group(proc)
                    return {
                        "ok": False,
                        "exit_code": -1,
                        "cancelled": True,
                        "command": cmd,
                        "cwd": cwd,
                        "execution_backend": "local",
                    }
                self._active_procs[req_id] = proc

        stop_hb = threading.Event()

        def heartbeat() -> None:
            tick = 0
            while not stop_hb.wait(5.0):
                tick += 1
                elapsed = int(time.monotonic() - started)
                if on_progress:
                    on_progress(float(tick), f"{progress_label} ({elapsed}s elapsed)...", None)

        if on_progress:
            on_progress(0.0, f"{progress_label}...", None)
            threading.Thread(target=heartbeat, daemon=True).start()

        timed_out = False
        try:
            stdout, stderr = proc.communicate(timeout=timeout_sec)
        except subprocess.TimeoutExpired:
            timed_out = True
            kill_process_group(proc)
            try:
                stdout, stderr = proc.communicate(timeout=5)
            except Exception:
                stdout, stderr = "", ""
        finally:
            stop_hb.set()
            was_cancelled = False
            if req_id is not None:
                with self._active_lock:
                    self._active_procs.pop(req_id, None)
                    was_cancelled = req_id in self._cancelled_ids
                    self._cancelled_ids.discard(req_id)

        duration = round(time.monotonic() - started, 2)
        if timed_out:
            result: dict[str, Any] = {
                "ok": False,
                "exit_code": -1,
                "timed_out": True,
                "duration_sec": duration,
                "command": cmd,
                "cwd": cwd,
                "execution_backend": "local",
                "error": f"Command timed out after {timeout_sec}s",
                "stdout": truncate_output(stdout or ""),
                "stderr": truncate_output(stderr or ""),
            }
        elif was_cancelled:
            result = {
                "ok": False,
                "exit_code": -1,
                "cancelled": True,
                "duration_sec": duration,
                "command": cmd,
                "cwd": cwd,
                "execution_backend": "local",
                "stdout": truncate_output(stdout or ""),
                "stderr": truncate_output(stderr or ""),
            }
        else:
            result = {
                "ok": proc.returncode == 0,
                "exit_code": proc.returncode,
                "duration_sec": duration,
                "command": cmd,
                "cwd": cwd,
                "execution_backend": "local",
                "stdout": truncate_output(stdout or ""),
                "stderr": truncate_output(stderr or ""),
            }

        self.write_audit({
            "cmd": cmd,
            "cwd": cwd,
            "ok": result["ok"],
            "exit_code": result["exit_code"],
            "duration_sec": duration,
            "timed_out": timed_out,
            "cancelled": was_cancelled,
            "backend": "local" if self.allow_agent_delegate else "launch_agent",
        })
        if is_sandboxed:
            result["sandboxed"] = True
        return result


def kill_process_group(proc: subprocess.Popen[str]) -> None:
    try:
        pgid = os.getpgid(proc.pid)
        os.killpg(pgid, signal.SIGTERM)
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            os.killpg(pgid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass

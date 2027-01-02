"""Background service manager for dev servers (Node.js, Docker watch, etc.)."""

from __future__ import annotations

import atexit
import os
import subprocess
import threading
import time
import urllib.error
import urllib.request
from collections import deque
from dataclasses import dataclass, field
from typing import Any

from .config import RootGuard, ServerConfig, build_macos_path, redact_secrets, sanitize_extra_env
from .gc import path_matches_prefix
from .runner import kill_process_group

LOG_RING_SIZE = 500
LOCALHOST_PREFIXES = ("http://127.0.0.1", "http://localhost", "http://[::1]")


@dataclass
class ManagedService:
    service_id: str
    name: str
    cmd: list[str]
    cwd: str
    proc: subprocess.Popen[str]
    started_at: float = field(default_factory=time.time)
    logs: deque[str] = field(default_factory=lambda: deque(maxlen=LOG_RING_SIZE))
    lock: threading.Lock = field(default_factory=threading.Lock)
    health_url: str | None = None
    conversation_id: str = ""

    def is_running(self) -> bool:
        return self.proc.poll() is None

    def append_log(self, line: str) -> None:
        with self.lock:
            self.logs.append(redact_secrets(line.rstrip("\r\n")))

    def tail_logs(self, lines: int = 80) -> list[str]:
        with self.lock:
            items = list(self.logs)
        return items[-max(1, min(lines, LOG_RING_SIZE)) :]

    def to_dict(self) -> dict[str, Any]:
        running = self.is_running()
        return {
            "service_id": self.service_id,
            "name": self.name,
            "pid": self.proc.pid,
            "running": running,
            "exit_code": None if running else self.proc.returncode,
            "uptime_sec": round(time.time() - self.started_at, 1),
            "cwd": self.cwd,
            "command": self.cmd,
            "health_url": self.health_url,
            "conversation_id": self.conversation_id or None,
            "log_lines_buffered": len(self.logs),
        }


class ServiceManager:
    """Manages bounded background processes with automatic cleanup on server exit."""

    def __init__(self, config: ServerConfig) -> None:
        self.config = config
        self._lock = threading.Lock()
        self._services: dict[str, ManagedService] = {}
        self._counter = 0
        atexit.register(self.stop_all)

    def start(
        self,
        *,
        name: str,
        cmd: list[str],
        cwd: str,
        extra_env: dict[str, str] | None = None,
        health_url: str | None = None,
        wait_ready_sec: int = 0,
        conversation_id: str = "",
    ) -> dict[str, Any]:
        if health_url and not health_url.startswith(LOCALHOST_PREFIXES):
            raise ValueError(
                "health_url must target localhost (http://127.0.0.1, http://localhost, or http://[::1])."
            )

        with self._lock:
            running_count = sum(1 for s in self._services.values() if s.is_running())
            if running_count >= self.config.max_concurrent_services:
                raise RuntimeError(
                    f"Max concurrent managed services ({self.config.max_concurrent_services}) reached. "
                    "Stop an existing service first."
                )

        env = os.environ.copy()
        env["PATH"] = build_macos_path(self.config.extra_paths)
        if extra_env:
            guard = RootGuard(self.config) if self.config.allowed_roots else None
            env.update(sanitize_extra_env(extra_env, guard=guard, cwd=cwd))

        proc = subprocess.Popen(
            cmd,
            cwd=cwd,
            env=env,
            shell=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            errors="replace",
            start_new_session=True,
        )

        with self._lock:
            self._counter += 1
            sid = f"svc-{self._counter}"
            svc = ManagedService(
                service_id=sid,
                name=name or cmd[0],
                cmd=cmd,
                cwd=cwd,
                proc=proc,
                health_url=health_url,
                conversation_id=(conversation_id or "").strip()[:128],
            )
            self._services[sid] = svc

        threading.Thread(target=self._pump_logs, args=(svc,), daemon=True).start()

        ready = False
        if health_url and wait_ready_sec > 0:
            deadline = time.monotonic() + min(wait_ready_sec, 60)
            while time.monotonic() < deadline and svc.is_running():
                if _probe_health(health_url):
                    ready = True
                    break
                time.sleep(0.5)
        elif wait_ready_sec > 0:
            time.sleep(min(wait_ready_sec, 5))
            ready = svc.is_running()

        info = svc.to_dict()
        info["ready"] = ready if wait_ready_sec > 0 else None
        info["recent_logs"] = svc.tail_logs(30)
        return info

    def _pump_logs(self, svc: ManagedService) -> None:
        stream = svc.proc.stdout
        if stream is None:
            return
        try:
            for line in stream:
                svc.append_log(line)
        except Exception:
            pass

    def list_services(self) -> list[dict[str, Any]]:
        with self._lock:
            return [svc.to_dict() for svc in self._services.values()]

    def get_logs(self, service_id: str, lines: int = 80) -> dict[str, Any]:
        svc = self._get(service_id)
        return {
            **svc.to_dict(),
            "logs": svc.tail_logs(lines),
        }

    def stop(self, service_id: str) -> dict[str, Any]:
        svc = self._get(service_id)
        if svc.is_running():
            kill_process_group(svc.proc)
        return svc.to_dict()

    def stop_all(self) -> None:
        with self._lock:
            services = list(self._services.values())
        for svc in services:
            if svc.is_running():
                kill_process_group(svc.proc)

    def find_matching(
        self,
        *,
        cwd_prefix: str | None = None,
        conversation_id: str | None = None,
        running_only: bool = True,
    ) -> list[dict[str, Any]]:
        clean_cid = (conversation_id or "").strip()
        if not cwd_prefix and not clean_cid:
            return []
        with self._lock:
            services = list(self._services.values())
        matched: list[dict[str, Any]] = []
        for svc in services:
            if running_only and not svc.is_running():
                continue
            by_cwd = bool(cwd_prefix and path_matches_prefix(svc.cwd, cwd_prefix))
            by_cid = bool(clean_cid and svc.conversation_id == clean_cid)
            if by_cwd or by_cid:
                matched.append(svc.to_dict())
        return matched

    def stop_matching(
        self,
        *,
        cwd_prefix: str | None = None,
        conversation_id: str | None = None,
    ) -> list[dict[str, Any]]:
        targets = self.find_matching(cwd_prefix=cwd_prefix, conversation_id=conversation_id, running_only=True)
        stopped: list[dict[str, Any]] = []
        for item in targets:
            try:
                stopped.append(self.stop(str(item["service_id"])))
            except Exception:
                pass
        return stopped

    def _get(self, service_id: str) -> ManagedService:
        with self._lock:
            svc = self._services.get(service_id)
        if svc is None:
            raise ValueError(f"Unknown service_id: {service_id}")
        return svc


def _probe_health(url: str) -> bool:
    if not url.startswith(LOCALHOST_PREFIXES):
        return False
    try:
        with urllib.request.urlopen(url, timeout=1.5) as resp:
            return 200 <= resp.status < 500
    except Exception:
        return False

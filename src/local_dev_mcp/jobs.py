"""Asynchronous long-running job manager (builds, Docker test stages, full test suites) to bypass ~60s MCP client timeouts."""

from __future__ import annotations

import atexit
import os
import re
import secrets
import subprocess
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .config import ServerConfig, build_macos_path, redact_secrets
from .runner import kill_process_group

JOB_LOG_RING_SIZE = 500
MAX_POLL_WAIT_SEC = 45  # Always stays safely under ~60s MCP client timeouts
MAX_JOB_TIMEOUT_SEC = 1800
MAX_CONCURRENT_JOBS = 4

# Binaries that require macOS GUI Aqua session (Keychain credentials, CoreSimulatorService, Xcode XPC)
# and should delegate to the unsandboxed LaunchAgent whenever available.
_AQUA_DELEGATE_BINARIES = frozenset({"docker", "xcodebuild", "xcrun", "swift"})

_HIGHLIGHT_RE = re.compile(
    r"(?:^|\b)(?:FAIL(?:ED)?|ERROR|AssertionError|Traceback|Exception|fatal:|error:|✗|❌|\d+\s+failed)\b",
    re.IGNORECASE,
)


@dataclass
class BackgroundJob:
    job_id: str
    name: str
    cmd: list[str]
    cwd: str
    timeout_sec: int
    log_path: Path
    proc: subprocess.Popen[str] | None = None
    execution_backend: str = "local"  # "local" | "launch_agent"
    started_at: float = field(default_factory=time.time)
    finished_at: float | None = None
    status: str = "running"  # "running" | "done" | "timed_out" | "cancelled"
    exit_code: int | None = None
    hint: str | None = None
    total_lines: int = 0
    logs: deque[str] = field(default_factory=lambda: deque(maxlen=JOB_LOG_RING_SIZE))
    highlights: deque[str] = field(default_factory=lambda: deque(maxlen=60))
    lock: threading.Lock = field(default_factory=threading.Lock)
    done_event: threading.Event = field(default_factory=threading.Event)

    def duration_sec(self) -> float:
        end = self.finished_at if self.finished_at is not None else time.time()
        return round(end - self.started_at, 2)

    def append_line(self, raw_line: str) -> None:
        clean = redact_secrets(raw_line.rstrip("\r\n"))
        with self.lock:
            self.total_lines += 1
            self.logs.append(clean)
            if _HIGHLIGHT_RE.search(clean):
                self.highlights.append(f"L{self.total_lines}: {clean[:220]}")

    def tail(self, lines: int = 80) -> list[str]:
        with self.lock:
            items = list(self.logs)
        return items[-max(1, min(lines, JOB_LOG_RING_SIZE)) :]

    def summary_dict(self, *, tail_lines: int = 60, include_highlights: bool = True) -> dict[str, Any]:
        with self.lock:
            st = self.status
            rc = self.exit_code
            total = self.total_lines
            hl = list(self.highlights) if include_highlights else []
            tail_items = list(self.logs)[-max(1, min(tail_lines, JOB_LOG_RING_SIZE)) :]
            hint = self.hint
            backend = self.execution_backend
        ok = st == "running" or (st == "done" and rc == 0)
        out: dict[str, Any] = {
            "ok": ok,
            "job_id": self.job_id,
            "name": self.name,
            "status": st,
            "execution_backend": backend,
            "pid": self.proc.pid if self.proc is not None else None,
            "exit_code": rc,
            "duration_sec": self.duration_sec(),
            "timeout_sec": self.timeout_sec,
            "cwd": self.cwd,
            "command": self.cmd,
            "total_log_lines": total,
            "log_path": str(self.log_path),
            "error_highlights": hl,
            "tail_logs": tail_items,
        }
        if hint:
            out["hint"] = hint
        return out


class JobManager:
    """Runs finite long-running build/test commands asynchronously so MCP clients can poll in <45s chunks."""

    def __init__(self, config: ServerConfig) -> None:
        self.config = config
        self._lock = threading.Lock()
        self._jobs: dict[str, BackgroundJob] = {}
        self._jobs_dir = config.audit_log_path.parent / "jobs"
        self._jobs_dir.mkdir(parents=True, exist_ok=True)
        atexit.register(self.cancel_all)

    def _should_use_agent(self, cmd: list[str]) -> bool:
        if not cmd or self.config.agent_mode == "off":
            return False
        exe = os.path.basename(cmd[0])
        if exe not in _AQUA_DELEGATE_BINARIES:
            return False
        if self.config.agent_mode == "always":
            return True
        from .agent import check_agent_health

        health = check_agent_health(self.config, timeout_sec=0.5)
        return bool(health.get("reachable") and health.get("ok"))

    def start(
        self,
        *,
        name: str,
        cmd: list[str],
        cwd: str,
        timeout_sec: int = 900,
        use_xcode_env: bool = False,
        initial_wait_sec: int = 5,
        tail_lines: int = 60,
    ) -> dict[str, Any]:
        eff_timeout = max(10, min(int(timeout_sec), MAX_JOB_TIMEOUT_SEC))
        eff_wait = max(0, min(int(initial_wait_sec), MAX_POLL_WAIT_SEC))

        with self._lock:
            running = sum(1 for j in self._jobs.values() if j.status == "running")
            if running >= MAX_CONCURRENT_JOBS:
                raise RuntimeError(
                    f"Max concurrent background jobs ({MAX_CONCURRENT_JOBS}) reached. "
                    "Wait for or cancel an existing job first."
                )

        job_id = f"job_{int(time.time())}_{secrets.token_hex(3)}"
        log_path = self._jobs_dir / f"{job_id}.log"

        if self._should_use_agent(cmd):
            job = BackgroundJob(
                job_id=job_id,
                name=name or cmd[0],
                cmd=cmd,
                cwd=cwd,
                timeout_sec=eff_timeout,
                log_path=log_path,
                proc=None,
                execution_backend="launch_agent",
            )
            with self._lock:
                self._jobs[job_id] = job
            threading.Thread(
                target=self._monitor_agent_job,
                args=(job, use_xcode_env),
                daemon=True,
            ).start()
        else:
            env = os.environ.copy()
            env["PATH"] = build_macos_path(self.config.extra_paths)
            if use_xcode_env and self.config.developer_dir:
                env["DEVELOPER_DIR"] = self.config.developer_dir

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

            job = BackgroundJob(
                job_id=job_id,
                name=name or cmd[0],
                cmd=cmd,
                cwd=cwd,
                timeout_sec=eff_timeout,
                log_path=log_path,
                proc=proc,
                execution_backend="local",
            )
            with self._lock:
                self._jobs[job_id] = job
            threading.Thread(target=self._monitor_job, args=(job,), daemon=True).start()

        if eff_wait > 0:
            job.done_event.wait(timeout=eff_wait)

        res = job.summary_dict(tail_lines=tail_lines)
        if res["status"] == "running":
            res["next_step"] = (
                f"Job is still running. Call job_status(job_id='{job_id}', wait_sec=25) "
                "repeatedly until status != 'running'."
            )
        return res

    def _monitor_agent_job(self, job: BackgroundJob, use_xcode_env: bool) -> None:
        from .agent import call_agent_run

        res: dict[str, Any]
        try:
            res = call_agent_run(
                self.config,
                {
                    "cmd": job.cmd,
                    "cwd": job.cwd,
                    "timeout_sec": job.timeout_sec,
                    "use_xcode_env": use_xcode_env,
                    "req_id": job.job_id,
                    "serialize_dir": False,
                },
                timeout_sec=job.timeout_sec,
            )
        except Exception as exc:
            res = {"ok": False, "exit_code": -1, "error": f"LaunchAgent job execution failed: {exc}"}

        combined_parts = [
            p for p in (res.get("stdout") or "", res.get("stderr") or "", res.get("error") or "") if p
        ]
        combined = "\n".join(combined_parts)
        try:
            job.log_path.parent.mkdir(parents=True, exist_ok=True)
            redacted = redact_secrets(combined)
            job.log_path.write_text(redacted, encoding="utf-8")
            for line in redacted.splitlines():
                job.append_line(line)
        except Exception:
            pass

        with job.lock:
            if job.status == "running":
                if res.get("cancelled"):
                    job.status = "cancelled"
                elif res.get("timed_out"):
                    job.status = "timed_out"
                else:
                    job.status = "done"
            rc = res.get("exit_code")
            job.exit_code = int(rc) if isinstance(rc, int) else (0 if res.get("ok") else -1)
            job.finished_at = time.time()
        job.done_event.set()

    def _monitor_job(self, job: BackgroundJob) -> None:
        assert job.proc is not None
        deadline = time.monotonic() + job.timeout_sec
        timed_out = False

        def _watchdog() -> None:
            nonlocal timed_out
            remaining = deadline - time.monotonic()
            if remaining > 0:
                finished = job.done_event.wait(timeout=remaining)
                if finished:
                    return
            if job.proc is not None and job.proc.poll() is None:
                timed_out = True
                kill_process_group(job.proc)

        wd = threading.Thread(target=_watchdog, daemon=True)
        wd.start()

        try:
            job.log_path.parent.mkdir(parents=True, exist_ok=True)
            with open(job.log_path, "w", encoding="utf-8") as log_f:
                stream = job.proc.stdout
                if stream is not None:
                    for line in stream:
                        job.append_line(line)
                        log_f.write(redact_secrets(line))
                        log_f.flush()
        except Exception:
            pass

        rc = job.proc.wait()
        keychain_hint: str | None = None
        if rc != 0 and job.cmd and os.path.basename(job.cmd[0]) == "docker":
            with job.lock:
                recent = "\n".join(job.logs).lower()
            if "(-50)" in recent or "error getting credentials" in recent:
                keychain_hint = (
                    "Docker failed on macOS Keychain lookup (-50) inside sandbox. "
                    "Start the CodeLeash GUI LaunchAgent (`./scripts/install_mac.sh`) so `job_start` "
                    "delegates `docker` builds through the Aqua session with full Keychain access."
                )
        with job.lock:
            if job.status == "running":
                if timed_out:
                    job.status = "timed_out"
                else:
                    job.status = "done"
            job.exit_code = rc
            if keychain_hint:
                job.hint = keychain_hint
            job.finished_at = time.time()
        job.done_event.set()

    def status(self, job_id: str, *, wait_sec: int = 25, tail_lines: int = 80) -> dict[str, Any]:
        job = self._get(job_id)
        eff_wait = max(0, min(int(wait_sec), MAX_POLL_WAIT_SEC))
        if eff_wait > 0 and not job.done_event.is_set():
            job.done_event.wait(timeout=eff_wait)
        res = job.summary_dict(tail_lines=tail_lines)
        if res["status"] == "running":
            res["next_step"] = (
                f"Still running ({res['duration_sec']}s elapsed). "
                f"Call job_status(job_id='{job_id}', wait_sec=25) to continue waiting."
            )
        return res

    def cancel(self, job_id: str) -> dict[str, Any]:
        job = self._get(job_id)
        with job.lock:
            was_running = job.status == "running"
            if was_running:
                job.status = "cancelled"
        if was_running:
            if job.execution_backend == "launch_agent":
                from .agent import call_agent_cancel

                call_agent_cancel(self.config, job_id)
                job.done_event.wait(timeout=5)
            elif job.proc is not None and job.proc.poll() is None:
                kill_process_group(job.proc)
                job.done_event.wait(timeout=5)
        return job.summary_dict(tail_lines=40)

    def list_jobs(self) -> list[dict[str, Any]]:
        with self._lock:
            jobs = list(self._jobs.values())
        jobs.sort(key=lambda j: j.started_at, reverse=True)
        return [
            {
                "job_id": j.job_id,
                "name": j.name,
                "status": j.status,
                "execution_backend": j.execution_backend,
                "exit_code": j.exit_code,
                "duration_sec": j.duration_sec(),
                "cwd": j.cwd,
                "total_log_lines": j.total_lines,
            }
            for j in jobs[:30]
        ]

    def cancel_all(self) -> None:
        with self._lock:
            jobs = list(self._jobs.values())
        for job in jobs:
            if job.status == "running":
                with job.lock:
                    job.status = "cancelled"
                if job.execution_backend == "launch_agent":
                    try:
                        from .agent import call_agent_cancel

                        call_agent_cancel(self.config, job.job_id)
                    except Exception:
                        pass
                elif job.proc is not None and job.proc.poll() is None:
                    kill_process_group(job.proc)

    def _get(self, job_id: str) -> BackgroundJob:
        with self._lock:
            job = self._jobs.get(job_id)
        if job is None:
            raise ValueError(f"Unknown job_id: {job_id}")
        return job

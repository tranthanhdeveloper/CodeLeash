"""Asynchronous long-running job manager (builds, Docker test stages, full test suites) to bypass ~60s MCP client timeouts."""

from __future__ import annotations

import atexit
import json
import os
import re
import secrets
import signal
import subprocess
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .config import RootGuard, ServerConfig, build_runtime_env, build_runtime_env_overrides, redact_secrets, sanitize_extra_env
from .gc import path_matches_prefix, prune_jobs, should_run_lazy_gc
from .runner import kill_process_group

JOB_LOG_RING_SIZE = 500
DEFAULT_POLL_WAIT_SEC = 12  # Safely under ~15-20s desktop MCP client RPC timeouts
MAX_INITIAL_WAIT_SEC = 12  # Hard cap for job_start/verify_pipeline so job_id is never lost to CLIENT_TIMEOUT
MAX_POLL_WAIT_SEC = 15  # Hard cap for job_status polling under desktop MCP client RPC timeouts
MAX_JOB_TIMEOUT_SEC = 1800
MAX_CONCURRENT_JOBS = 4

# Binaries that require macOS GUI Aqua session (Keychain credentials, CoreSimulatorService, Xcode XPC)
# and should delegate to the unsandboxed LaunchAgent whenever available.
_AQUA_DELEGATE_BINARIES = frozenset({"docker", "xcodebuild", "xcrun", "swift"})
_SAFE_JOB_ID_RE = re.compile(r"^job_[A-Za-z0-9_-]{4,64}$")

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_PASS_LINE_RE = re.compile(r"^\s*(?:✓|✔|PASS\b|ok\b)")
_NOISE_HIGHLIGHT_RE = re.compile(r"HTMLCanvasElement\.prototype\.getContext", re.IGNORECASE)
_HIGHLIGHT_RE = re.compile(
    r"(?:^|\b)(?:FAIL(?:ED)?|ERROR|AssertionError|Traceback|Exception|fatal:|error:|✗|❌|\d+\s+failed)\b",
    re.IGNORECASE,
)


def _clean_highlight_line(raw_line: str) -> str | None:
    clean = _ANSI_RE.sub("", raw_line).strip()
    if not clean or _PASS_LINE_RE.match(clean) or _NOISE_HIGHLIGHT_RE.search(clean):
        return None
    if _HIGHLIGHT_RE.search(clean):
        return clean[:220]
    return None


def _is_pid_alive(pid: int | None) -> bool:
    if not isinstance(pid, int) or pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


def _read_log_tail_and_highlights(log_path: Path, tail_lines: int = 80) -> tuple[list[str], list[str], int]:
    if not log_path.is_file():
        return [], [], 0
    try:
        raw_lines = log_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return [], [], 0
    total = len(raw_lines)
    highlights: list[str] = []
    for idx, ln in enumerate(raw_lines, start=1):
        hl = _clean_highlight_line(ln)
        if hl:
            highlights.append(f"L{idx}: {hl}")
            if len(highlights) >= 60:
                break
    tail_n = max(1, min(int(tail_lines), JOB_LOG_RING_SIZE))
    return raw_lines[-tail_n:], highlights, total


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
    sandboxed: bool = False
    conversation_id: str = ""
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
            hl = _clean_highlight_line(clean)
            if hl:
                self.highlights.append(f"L{self.total_lines}: {hl}")

    def tail(self, lines: int = 80) -> list[str]:
        with self.lock:
            items = list(self.logs)
        return items[-max(1, min(lines, JOB_LOG_RING_SIZE)) :]

    def meta_dict(self) -> dict[str, Any]:
        with self.lock:
            return {
                "job_id": self.job_id,
                "name": self.name,
                "cmd": self.cmd,
                "cwd": self.cwd,
                "timeout_sec": self.timeout_sec,
                "log_path": str(self.log_path),
                "execution_backend": self.execution_backend,
                "sandboxed": self.sandboxed,
                "conversation_id": self.conversation_id or None,
                "pid": self.proc.pid if self.proc is not None else None,
                "started_at": self.started_at,
                "finished_at": self.finished_at,
                "status": self.status,
                "exit_code": self.exit_code,
                "hint": self.hint,
                "total_log_lines": self.total_lines,
            }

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
            "sandboxed": self.sandboxed,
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
        if self.conversation_id:
            out["conversation_id"] = self.conversation_id
        if hint:
            out["hint"] = hint
        return out


class JobManager:
    """Runs finite long-running build/test commands asynchronously with disk persistence & LaunchAgent delegation."""

    def __init__(
        self,
        config: ServerConfig,
        *,
        allow_agent_delegate: bool = True,
        default_backend: str = "local",
    ) -> None:
        self.config = config
        self.allow_agent_delegate = allow_agent_delegate
        self.default_backend = default_backend
        self._lock = threading.Lock()
        self._jobs: dict[str, BackgroundJob] = {}
        self._jobs_dir = config.audit_log_path.parent / "jobs"
        self._jobs_dir.mkdir(parents=True, exist_ok=True)
        atexit.register(self.cancel_all)

    def _meta_path(self, job_id: str) -> Path | None:
        if not _SAFE_JOB_ID_RE.match(job_id):
            return None
        return self._jobs_dir / f"{job_id}.json"

    def _write_meta_dict(self, meta: dict[str, Any]) -> None:
        job_id = str(meta.get("job_id") or "")
        mp = self._meta_path(job_id)
        if mp is None:
            return
        try:
            mp.parent.mkdir(parents=True, exist_ok=True)
            tmp = mp.with_suffix(".json.tmp")
            tmp.write_text(json.dumps(meta, indent=2, ensure_ascii=False), encoding="utf-8")
            os.replace(tmp, mp)
        except OSError:
            pass

    def _persist_job(self, job: BackgroundJob) -> None:
        self._write_meta_dict(job.meta_dict())

    def _read_meta_dict(self, job_id: str) -> dict[str, Any] | None:
        mp = self._meta_path(job_id)
        if mp is None or not mp.is_file():
            return None
        try:
            data = json.loads(mp.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else None
        except (OSError, json.JSONDecodeError):
            return None

    def _should_use_agent(
        self,
        cmd: list[str],
        *,
        cwd: str | None = None,
        force_sandbox: bool = False,
    ) -> bool:
        if not self.allow_agent_delegate or not cmd or self.config.agent_mode == "off":
            return False
        exe = os.path.basename(cmd[0])
        from .agent import AGENT_ALLOWED_BINARIES, check_agent_health

        if not force_sandbox and exe not in AGENT_ALLOWED_BINARIES:
            return False
        if self.config.agent_mode == "always":
            return True
        health = check_agent_health(self.config, timeout_sec=0.5)
        if not (health.get("reachable") and health.get("ok")):
            return False
        # Ensure the LaunchAgent's approved roots cover cwd before delegating (prevents 403 on temp/unlisted paths)
        if cwd:
            agent_roots = health.get("allowed_roots")
            if isinstance(agent_roots, list) and agent_roots:
                real_cwd = os.path.realpath(cwd)
                covered = any(
                    real_cwd == os.path.realpath(str(r))
                    or real_cwd.startswith(os.path.realpath(str(r)) + os.sep)
                    for r in agent_roots
                    if r
                )
                if not covered:
                    return False
        return True

    def _agent_reachable(self) -> bool:
        if not self.allow_agent_delegate or self.config.agent_mode == "off":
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
        extra_env: dict[str, str] | None = None,
        initial_wait_sec: int = 5,
        tail_lines: int = 60,
        conversation_id: str = "",
        sandbox_project_dir: str | None = None,
        sandbox_allow_network: bool = False,
        sandbox_extra_write_paths: list[str] | None = None,
    ) -> dict[str, Any]:
        eff_timeout = max(10, min(int(timeout_sec), MAX_JOB_TIMEOUT_SEC))
        eff_wait = max(0, min(int(initial_wait_sec), MAX_INITIAL_WAIT_SEC))
        clean_cid = (conversation_id or "").strip()[:128]
        if should_run_lazy_gc(f"jobs:{self._jobs_dir}", min_interval_sec=600.0):
            try:
                prune_jobs(self.config.audit_log_path.parent, active_job_ids=self.active_job_ids())
            except Exception:
                pass

        guard = RootGuard(self.config) if self.config.allowed_roots else None
        safe_extra_env = sanitize_extra_env(extra_env, guard=guard, cwd=cwd) or None
        if self._should_use_agent(cmd, cwd=cwd, force_sandbox=bool(sandbox_project_dir)):
            from .agent import call_agent_job_start

            job_payload: dict[str, Any] = {
                "name": name or cmd[0],
                "cmd": cmd,
                "cwd": cwd,
                "timeout_sec": eff_timeout,
                "use_xcode_env": use_xcode_env,
                "initial_wait_sec": eff_wait,
                "tail_lines": tail_lines,
            }
            merged_extra_env = build_runtime_env_overrides()
            if safe_extra_env:
                merged_extra_env.update(safe_extra_env)
            if merged_extra_env:
                job_payload["extra_env"] = merged_extra_env
            if sandbox_project_dir:
                job_payload["sandbox_project_dir"] = sandbox_project_dir
                job_payload["sandbox_allow_network"] = bool(sandbox_allow_network)
                if sandbox_extra_write_paths:
                    job_payload["sandbox_extra_write_paths"] = list(sandbox_extra_write_paths)
            agent_res = call_agent_job_start(
                self.config,
                job_payload,
                timeout_sec=max(30, eff_wait + 20),
            )
            # Native persistent LaunchAgent async job succeeded
            if agent_res.get("job_id"):
                agent_res["execution_backend"] = "launch_agent"
                self._write_meta_dict(
                    {
                        "job_id": agent_res["job_id"],
                        "name": agent_res.get("name", name or cmd[0]),
                        "cmd": agent_res.get("command", cmd),
                        "cwd": agent_res.get("cwd", cwd),
                        "timeout_sec": eff_timeout,
                        "log_path": agent_res.get("log_path", ""),
                        "execution_backend": "launch_agent",
                        "conversation_id": clean_cid or None,
                        "pid": agent_res.get("pid"),
                        "started_at": time.time(),
                        "finished_at": None if agent_res.get("status") == "running" else time.time(),
                        "status": agent_res.get("status", "running"),
                        "exit_code": agent_res.get("exit_code"),
                        "total_log_lines": agent_res.get("total_log_lines", 0),
                    }
                )
                return agent_res

            # Backward-compatible fallback if an older LaunchAgent (<v4.1.2) returns 404 on /jobs/start,
            # rejects a newly allowlisted binary with 403, or hits transient FD exhaustion (EMFILE) before restart.
            http_st = agent_res.get("http_status")
            err_low = str(agent_res.get("error") or "").lower()
            can_fallback_local = not sandbox_project_dir and self.config.agent_mode == "auto"
            if can_fallback_local and (
                (http_st == 403 and "not permitted by agent" in err_low)
                or (http_st == 500 and "too many open files" in err_low)
            ):
                pass  # Fall through cleanly to local execution
            elif http_st != 404:
                return agent_res
            else:
                return self._start_legacy_agent_run_job(
                    name=name,
                    cmd=cmd,
                    cwd=cwd,
                    eff_timeout=eff_timeout,
                    use_xcode_env=use_xcode_env,
                    eff_wait=eff_wait,
                    tail_lines=tail_lines,
                )

        with self._lock:
            running = sum(1 for j in self._jobs.values() if j.status == "running")
            if running >= MAX_CONCURRENT_JOBS:
                raise RuntimeError(
                    f"Max concurrent background jobs ({MAX_CONCURRENT_JOBS}) reached. "
                    "Wait for or cancel an existing job first."
                )

        job_id = f"job_{int(time.time())}_{secrets.token_hex(3)}"
        log_path = self._jobs_dir / f"{job_id}.log"

        env = build_runtime_env(self.config, use_xcode_env=use_xcode_env, extra_env=safe_extra_env)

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

        proc = subprocess.Popen(
            exec_cmd,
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
            execution_backend=self.default_backend,
            sandboxed=is_sandboxed,
            conversation_id=clean_cid,
        )
        with self._lock:
            self._jobs[job_id] = job
        self._persist_job(job)
        threading.Thread(target=self._monitor_job, args=(job,), daemon=True).start()

        if eff_wait > 0:
            job.done_event.wait(timeout=eff_wait)

        res = job.summary_dict(tail_lines=tail_lines)
        if res["status"] == "running":
            res["next_step"] = (
                f"Job is still running. Call job_status(job_id='{job_id}', wait_sec={DEFAULT_POLL_WAIT_SEC}) "
                "repeatedly until status != 'running'."
            )
        return res

    def _start_legacy_agent_run_job(
        self,
        *,
        name: str,
        cmd: list[str],
        cwd: str,
        eff_timeout: int,
        use_xcode_env: bool,
        eff_wait: int,
        tail_lines: int,
    ) -> dict[str, Any]:
        with self._lock:
            running = sum(1 for j in self._jobs.values() if j.status == "running")
            if running >= MAX_CONCURRENT_JOBS:
                raise RuntimeError(
                    f"Max concurrent background jobs ({MAX_CONCURRENT_JOBS}) reached. "
                    "Wait for or cancel an existing job first."
                )
        job_id = f"job_{int(time.time())}_{secrets.token_hex(3)}"
        log_path = self._jobs_dir / f"{job_id}.log"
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
        self._persist_job(job)
        threading.Thread(target=self._monitor_agent_job, args=(job, use_xcode_env), daemon=True).start()
        if eff_wait > 0:
            job.done_event.wait(timeout=eff_wait)
        res = job.summary_dict(tail_lines=tail_lines)
        if res["status"] == "running":
            res["next_step"] = (
                f"Job is still running. Call job_status(job_id='{job_id}', wait_sec={DEFAULT_POLL_WAIT_SEC}) "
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
        self._persist_job(job)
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

        stream = job.proc.stdout
        try:
            job.log_path.parent.mkdir(parents=True, exist_ok=True)
            with open(job.log_path, "w", encoding="utf-8") as log_f:
                if stream is not None:
                    for line in stream:
                        job.append_line(line)
                        log_f.write(redact_secrets(line))
                        log_f.flush()
        except Exception:
            pass
        finally:
            if stream is not None:
                try:
                    stream.close()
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
            job.proc = None
            if job.status == "running":
                if timed_out:
                    job.status = "timed_out"
                else:
                    job.status = "done"
            job.exit_code = rc
            if keychain_hint:
                job.hint = keychain_hint
            job.finished_at = time.time()
        self._persist_job(job)
        job.done_event.set()

    def _summary_from_meta(self, meta: dict[str, Any], *, tail_lines: int = 80) -> dict[str, Any]:
        log_path = Path(str(meta.get("log_path") or (self._jobs_dir / f"{meta['job_id']}.log")))
        tail_items, highlights, total = _read_log_tail_and_highlights(log_path, tail_lines=tail_lines)
        st = str(meta.get("status") or "done")
        rc = meta.get("exit_code")
        pid = meta.get("pid")
        backend = str(meta.get("execution_backend") or "local")

        if st == "running" and backend == "local" and not _is_pid_alive(pid):
            st = "cancelled"
            if rc is None:
                rc = -1
            meta["status"] = st
            meta["exit_code"] = rc
            meta["finished_at"] = meta.get("finished_at") or time.time()
            if not meta.get("hint"):
                meta["hint"] = (
                    "Local job process exited before recording a final exit code (likely MCP server restart). "
                    "Ensure the persistent CodeLeash LaunchAgent is running so long jobs survive MCP restarts."
                )
            self._write_meta_dict(meta)

        started = float(meta.get("started_at") or time.time())
        finished = meta.get("finished_at")
        end_t = float(finished) if finished is not None else time.time()
        ok = st == "running" or (st == "done" and rc == 0)
        out: dict[str, Any] = {
            "ok": ok,
            "job_id": meta["job_id"],
            "name": meta.get("name", ""),
            "status": st,
            "execution_backend": backend,
            "pid": pid,
            "exit_code": rc,
            "duration_sec": round(max(0.0, end_t - started), 2),
            "timeout_sec": meta.get("timeout_sec", 900),
            "cwd": meta.get("cwd", ""),
            "command": meta.get("cmd", []),
            "total_log_lines": total or int(meta.get("total_log_lines") or 0),
            "log_path": str(log_path),
            "error_highlights": highlights,
            "tail_logs": tail_items,
            "restored_from_disk": True,
        }
        if meta.get("hint"):
            out["hint"] = meta["hint"]
        if st == "running":
            out["next_step"] = (
                f"Still running ({out['duration_sec']}s elapsed). "
                f"Call job_status(job_id='{meta['job_id']}', wait_sec={DEFAULT_POLL_WAIT_SEC}) to continue waiting."
            )
        return out

    def status(self, job_id: str, *, wait_sec: int = DEFAULT_POLL_WAIT_SEC, tail_lines: int = 80) -> dict[str, Any]:
        eff_wait = max(0, min(int(wait_sec), MAX_POLL_WAIT_SEC))
        with self._lock:
            job = self._jobs.get(job_id)

        if job is not None:
            if eff_wait > 0 and not job.done_event.is_set():
                job.done_event.wait(timeout=eff_wait)
            res = job.summary_dict(tail_lines=tail_lines)
            if res["status"] == "running":
                res["next_step"] = (
                    f"Still running ({res['duration_sec']}s elapsed). "
                    f"Call job_status(job_id='{job_id}', wait_sec={DEFAULT_POLL_WAIT_SEC}) to continue waiting."
                )
            return res

        meta = self._read_meta_dict(job_id)
        if meta is not None:
            if meta.get("execution_backend") == "launch_agent" and self._agent_reachable():
                from .agent import call_agent_job_status

                agent_res = call_agent_job_status(
                    self.config,
                    job_id,
                    wait_sec=eff_wait,
                    tail_lines=tail_lines,
                )
                if agent_res.get("job_id"):
                    agent_res["execution_backend"] = "launch_agent"
                    meta["status"] = agent_res.get("status", meta.get("status"))
                    meta["exit_code"] = agent_res.get("exit_code")
                    if meta["status"] != "running":
                        meta["finished_at"] = time.time()
                    self._write_meta_dict(meta)
                    return agent_res
            return self._summary_from_meta(meta, tail_lines=tail_lines)

        # Cross-process / cross-session fallback: query persistent LaunchAgent directly
        if self._agent_reachable():
            from .agent import call_agent_job_status

            agent_res = call_agent_job_status(
                self.config,
                job_id,
                wait_sec=eff_wait,
                tail_lines=tail_lines,
            )
            if agent_res.get("job_id"):
                agent_res["execution_backend"] = "launch_agent"
                return agent_res

        raise ValueError(f"Unknown job_id: {job_id}")

    def status_multi(
        self,
        job_ids: list[str],
        *,
        wait_sec: int = DEFAULT_POLL_WAIT_SEC,
        tail_lines: int = 80,
    ) -> dict[str, Any]:
        """Poll multiple background jobs in a single bounded RPC, returning early as soon as ANY job finishes."""
        clean_ids: list[str] = []
        seen: set[str] = set()
        for raw in job_ids:
            jid = str(raw or "").strip()
            if jid and jid not in seen:
                seen.add(jid)
                clean_ids.append(jid)
        if not clean_ids:
            raise ValueError("job_ids must contain at least one non-empty job_id.")
        if len(clean_ids) > 16:
            raise ValueError("job_ids supports at most 16 jobs per poll.")

        eff_wait = max(0, min(int(wait_sec), MAX_POLL_WAIT_SEC))
        deadline = time.monotonic() + eff_wait

        while True:
            results: list[dict[str, Any]] = []
            any_done = False
            for jid in clean_ids:
                try:
                    st = self.status(jid, wait_sec=0, tail_lines=tail_lines)
                except ValueError as exc:
                    st = {"ok": False, "job_id": jid, "status": "not_found", "error": str(exc)}
                results.append(st)
                if st.get("status") != "running":
                    any_done = True

            if any_done or eff_wait <= 0:
                break
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break

            # Wake immediately if a local job finishes; otherwise bound poll slice to 0.2s
            slice_sec = min(0.2, remaining)
            first_local: BackgroundJob | None = None
            with self._lock:
                for jid in clean_ids:
                    j = self._jobs.get(jid)
                    if j is not None and not j.done_event.is_set():
                        first_local = j
                        break
            if first_local is not None:
                first_local.done_event.wait(timeout=slice_sec)
            else:
                time.sleep(slice_sec)

        running_ids = [r["job_id"] for r in results if r.get("status") == "running"]
        completed_ids = [r["job_id"] for r in results if r.get("status") != "running"]
        return {
            "ok": all(bool(r.get("ok")) for r in results),
            "job_ids": clean_ids,
            "count": len(results),
            "all_done": len(running_ids) == 0,
            "any_done": len(completed_ids) > 0,
            "running_job_ids": running_ids,
            "completed_job_ids": completed_ids,
            "jobs": results,
        }

    def cancel(self, job_id: str) -> dict[str, Any]:
        with self._lock:
            job = self._jobs.get(job_id)

        if job is not None:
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
            self._persist_job(job)
            res = job.summary_dict(tail_lines=40)
            res["ok"] = True
            res["cancelled"] = res.get("status") == "cancelled"
            return res

        meta = self._read_meta_dict(job_id)
        if meta is not None:
            was_running = meta.get("status") == "running"
            if meta.get("execution_backend") == "launch_agent" and self._agent_reachable():
                from .agent import call_agent_job_cancel

                agent_res = call_agent_job_cancel(self.config, job_id)
                if agent_res.get("job_id"):
                    agent_res["execution_backend"] = "launch_agent"
                    agent_res["ok"] = True
                    agent_status = str(agent_res.get("status") or meta.get("status") or "cancelled")
                    agent_res["cancelled"] = agent_status == "cancelled"
                    meta["status"] = agent_status
                    if agent_status != "running":
                        meta["finished_at"] = meta.get("finished_at") or time.time()
                    self._write_meta_dict(meta)
                    return agent_res
            if not was_running:
                res = self._summary_from_meta(meta, tail_lines=40)
                res["ok"] = True
                res["cancelled"] = res.get("status") == "cancelled"
                return res
            pid = meta.get("pid")
            if _is_pid_alive(pid):
                try:
                    os.killpg(os.getpgid(int(pid)), signal.SIGTERM)
                except OSError:
                    pass
            meta["status"] = "cancelled"
            meta["finished_at"] = time.time()
            self._write_meta_dict(meta)
            res = self._summary_from_meta(meta, tail_lines=40)
            res["ok"] = True
            res["cancelled"] = True
            return res

        if self._agent_reachable():
            from .agent import call_agent_job_cancel

            agent_res = call_agent_job_cancel(self.config, job_id)
            if agent_res.get("job_id"):
                agent_res["execution_backend"] = "launch_agent"
                agent_res["ok"] = True
                agent_res["cancelled"] = agent_res.get("status") == "cancelled"
                return agent_res

        raise ValueError(f"Unknown job_id: {job_id}")

    def list_jobs(self) -> list[dict[str, Any]]:
        merged: dict[str, tuple[float, dict[str, Any]]] = {}

        # 1. Disk persisted metadata (survives restarts)
        try:
            for mp in self._jobs_dir.glob("job_*.json"):
                try:
                    meta = json.loads(mp.read_text(encoding="utf-8"))
                    if not isinstance(meta, dict) or not meta.get("job_id"):
                        continue
                    started = float(meta.get("started_at") or 0.0)
                    end_t = float(meta["finished_at"]) if meta.get("finished_at") is not None else time.time()
                    merged[meta["job_id"]] = (
                        started,
                        {
                            "job_id": meta["job_id"],
                            "name": meta.get("name", ""),
                            "status": meta.get("status", "done"),
                            "execution_backend": meta.get("execution_backend", "local"),
                            "exit_code": meta.get("exit_code"),
                            "duration_sec": round(max(0.0, end_t - started), 2),
                            "cwd": meta.get("cwd", ""),
                            "total_log_lines": meta.get("total_log_lines", 0),
                        },
                    )
                except (OSError, json.JSONDecodeError):
                    continue
        except OSError:
            pass

        # 2. LaunchAgent live jobs (overrides stale disk status)
        if self._agent_reachable():
            from .agent import call_agent_job_list

            for item in call_agent_job_list(self.config):
                jid = item.get("job_id")
                if jid:
                    prev_ts = merged[jid][0] if jid in merged else time.time()
                    merged[jid] = (prev_ts, item)

        # 3. Local in-memory jobs (most authoritative for current process)
        with self._lock:
            jobs = list(self._jobs.values())
        for j in jobs:
            merged[j.job_id] = (
                j.started_at,
                {
                    "job_id": j.job_id,
                    "name": j.name,
                    "status": j.status,
                    "execution_backend": j.execution_backend,
                    "exit_code": j.exit_code,
                    "duration_sec": j.duration_sec(),
                    "cwd": j.cwd,
                    "total_log_lines": j.total_lines,
                },
            )

        ordered = sorted(merged.values(), key=lambda pair: pair[0], reverse=True)
        return [item for _, item in ordered[:30]]

    def active_job_ids(self) -> set[str]:
        with self._lock:
            return {j.job_id for j in self._jobs.values() if j.status == "running"}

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
        matched: dict[str, dict[str, Any]] = {}
        with self._lock:
            local_jobs = list(self._jobs.values())
        for j in local_jobs:
            if running_only and j.status != "running":
                continue
            by_cwd = bool(cwd_prefix and path_matches_prefix(j.cwd, cwd_prefix))
            by_cid = bool(clean_cid and j.conversation_id == clean_cid)
            if by_cwd or by_cid:
                matched[j.job_id] = {
                    "job_id": j.job_id,
                    "name": j.name,
                    "status": j.status,
                    "cwd": j.cwd,
                    "conversation_id": j.conversation_id or None,
                    "execution_backend": j.execution_backend,
                }
        # Also inspect persisted/LaunchAgent running jobs not in current memory
        try:
            for mp in self._jobs_dir.glob("job_*.json"):
                if mp.stem in matched:
                    continue
                try:
                    meta = json.loads(mp.read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError):
                    continue
                if not isinstance(meta, dict):
                    continue
                st = str(meta.get("status") or "")
                if running_only and st != "running":
                    continue
                # Verify local PID isn't already dead before reporting as active
                if meta.get("execution_backend", "local") == "local":
                    pid = meta.get("pid")
                    if not (isinstance(pid, int) and _is_pid_alive(pid)):
                        continue
                mcwd = str(meta.get("cwd") or "")
                mcid = str(meta.get("conversation_id") or "")
                by_cwd = bool(cwd_prefix and path_matches_prefix(mcwd, cwd_prefix))
                by_cid = bool(clean_cid and mcid == clean_cid)
                if by_cwd or by_cid:
                    matched[mp.stem] = {
                        "job_id": mp.stem,
                        "name": meta.get("name", ""),
                        "status": st,
                        "cwd": mcwd,
                        "conversation_id": mcid or None,
                        "execution_backend": meta.get("execution_backend", "local"),
                    }
        except OSError:
            pass
        return list(matched.values())

    def cancel_matching(
        self,
        *,
        cwd_prefix: str | None = None,
        conversation_id: str | None = None,
    ) -> list[dict[str, Any]]:
        targets = self.find_matching(cwd_prefix=cwd_prefix, conversation_id=conversation_id, running_only=True)
        cancelled: list[dict[str, Any]] = []
        for item in targets:
            try:
                cancelled.append(self.cancel(str(item["job_id"])))
            except Exception:
                pass
        return cancelled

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
                self._persist_job(job)

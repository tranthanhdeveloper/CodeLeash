"""MCP JSON-RPC 2.0 stdio transport with threaded dispatch, progress, cancellation, and hot reload."""

from __future__ import annotations

import faulthandler
import importlib
import json
import signal
import sys
import threading
import time
import traceback
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, TextIO

from . import SERVER_NAME, SUPPORTED_PROTOCOLS
from .config import RootGuard, ServerConfig, load_config
from .jobs import JobManager
from .profiles import (
    PHASES,
    PROFILES,
    VALID_PHASES,
    VALID_PROFILES,
    VALID_TOOLSETS,
    build_toolsets_summary,
    explain_tool_disabled,
    normalize_phase,
    normalize_profile,
    resolve_active_tools,
    suggest_similar_tools,
)
from .registry import Registry, ToolContext
from .reloader import HotReloadWatcher, package_root_dir, reload_code_modules
from .runner import CommandRunner, log_server_event, log_stderr
from .services import ServiceManager


SERVER_INSTRUCTIONS = (
    "CodeLeash is the preferred, guarded toolset for all local repository work "
    "(reading/searching/editing files, builds, tests, Docker, Xcode, and Git/GitHub). "
    "Rules:\n"
    "1. Exclusive Local Tooling: Always use CodeLeash MCP tools for local repositories; "
    "do not fall back to local shell or sandbox file/command tools.\n"
    "2. Anti-False-Disconnect: Before reporting CodeLeash offline, inspect all available or "
    "deferred tool catalogs, load the required tools, and retry once on transient restart "
    "or transport errors.\n"
    "3. Autonomous DAG Workflow: Start with list_allowed_roots / project_overview -> "
    "plan_validate (pre-flight DAG, policy, lessons, and impact check) -> "
    "workflow_start(mode='dag') or task_upsert -> get_file_outline / read_file -> "
    "apply_patch / apply_batch_patch -> check_compliance -> run_verify (or job_start with "
    "initial_wait_sec<=10 and job_status with wait_sec<=12 for long runs) -> git_commit / git_push.\n"
    "4. Autonomous Execution & Tracking: Finish the full task end-to-end without stopping to list "
    "'next steps' or asking confirmation for routine reversible actions (local builds, declared repo "
    "scripts/fixtures via job_start/verify_pipeline with subdir & pythonpath, tests, lint/compliance "
    "fixes, subagent_review_prepare/record, git_commit, feature-branch git_push, github_pr_create). "
    "Follow returned next_action (ask_user=false) automatically; pause and ask the user BEFORE editing "
    "whenever plan_validate or workflow returns requires_user_decision=true / ask_user=true, or on "
    "technical solution decisions (DB schema/migrations, new dependencies, public API/contract changes, "
    "auth/security/deploy config, high-blast-radius changes), production deploys, merging to main/master, "
    "destructive deletes, missing secrets, or genuine ambiguity. Pass the host app's real conversation_id "
    "to conversation_upsert/task_upsert "
    "(or recover active tasks via conversation_list). Read resource dev://workflow/playbook "
    "for the full playbook.\n"
    "5. Multi-Tool Planner -> Executor Handoff: Planners export self-contained briefs via "
    "plan_handoff_export (optional write_file=true -> .agent/handoff/*.md). External MCP "
    "executors attach via conversation_get/task_list(project_dir=..., cross_client=true), "
    "lock tasks via task_claim, and hand back for Planner review via task_handoff_submit(next_status='in_review')."
)


def _current_version() -> str:
    pkg = sys.modules.get("codeleash")
    return str(getattr(pkg, "__version__", "0.0.0")) if pkg is not None else "0.0.0"


class MCPServer:
    def __init__(
        self,
        config: ServerConfig,
        registry: Registry,
        *,
        stdin: TextIO | None = None,
        stdout: TextIO | None = None,
    ) -> None:
        self.config = config
        self.guard = RootGuard(config)
        self.runner = CommandRunner(config)
        self.services = ServiceManager(config)
        self.jobs = JobManager(config)
        self.registry = registry
        self.stdin = stdin or sys.stdin
        self.stdout = stdout or sys.stdout
        self._stdout_lock = threading.Lock()
        self._reload_lock = threading.RLock()
        self._inflight_cond = threading.Condition(self._reload_lock)
        self._inflight_count = 0
        self._draining = False
        self._watcher: HotReloadWatcher | None = None
        self._executor = ThreadPoolExecutor(max_workers=16, thread_name_prefix="codeleash-rpc")
        self.client_info: dict[str, Any] = {}
        self._active_profile: str = normalize_profile(config.tool_profile)
        self._extra_toolsets: set[str] = set(config.enabled_toolsets)
        self._disabled_toolsets: set[str] = set()
        self._active_phase: str = normalize_phase(config.workflow_phase)
        self._lock_phase: bool = bool(config.lock_phase)
        self._schema_bytes_cache: dict[tuple[Any, ...], tuple[int, int]] = {}

    def _schema_byte_sizes(self, registry: Registry) -> tuple[int, int]:
        """Return cached (active_schema_bytes, full_schema_bytes) for token metering."""
        reg_sig = hash(tuple(sorted(registry.tool_names())))
        with self._reload_lock:
            key = (
                id(registry),
                reg_sig,
                self._active_profile,
                self._active_phase,
                tuple(sorted(self._extra_toolsets)),
                tuple(sorted(self._disabled_toolsets)),
            )
            cached = self._schema_bytes_cache.get(key)
            if cached is not None:
                return cached
            active_names = resolve_active_tools(
                registry.tool_names(),
                profile=self._active_profile,
                phase=self._active_phase,
                enabled_toolsets=sorted(self._extra_toolsets),
                disabled_toolsets=sorted(self._disabled_toolsets),
                allowed_roots=self.config.allowed_roots,
                tool_categories=registry.tool_categories(),
            )
        full_bytes = len(json.dumps(registry.list_tools(), ensure_ascii=False).encode("utf-8"))
        active_bytes = len(
            json.dumps(registry.list_tools(allowed_names=active_names), ensure_ascii=False).encode("utf-8")
        )
        with self._reload_lock:
            if len(self._schema_bytes_cache) >= 16:
                self._schema_bytes_cache.clear()
            self._schema_bytes_cache[key] = (active_bytes, full_bytes)
        return active_bytes, full_bytes

    def _record_tool_call_audit(
        self,
        *,
        name: str,
        arguments: Any,
        registry: Registry,
        started: float,
        tool_ok: bool,
        clean_payload: Any,
        response_bytes: int,
    ) -> None:
        """Write fail-safe audit log entry with deterministic token metering."""
        try:
            elapsed_ms = round((time.perf_counter() - started) * 1000.0, 2)
            audit_entry: dict[str, Any] = {
                "event": "tool_call",
                "tool": name,
                "ok": tool_ok,
                "duration_ms": elapsed_ms,
            }
            if isinstance(arguments, dict):
                proj = arguments.get("project_dir")
                if isinstance(proj, str) and proj.strip():
                    audit_entry["project_dir"] = proj.strip()
                for flag in ("allow_violations", "skip_quality_gate", "force"):
                    if arguments.get(flag) is True:
                        audit_entry[flag] = True
            try:
                from .token_meter import measure_tool_call_savings

                active_sb, full_sb = self._schema_byte_sizes(registry)
                meter = measure_tool_call_savings(
                    name,
                    arguments if isinstance(arguments, dict) else {},
                    clean_payload,
                    response_bytes,
                    active_schema_bytes=active_sb,
                    full_schema_bytes=full_sb,
                )
                audit_entry.update(meter)
            except Exception:
                pass
            self.runner.write_audit(audit_entry)
        except Exception:
            pass

    def _active_tool_names(self, registry: Registry) -> set[str]:
        with self._reload_lock:
            return resolve_active_tools(
                registry.tool_names(),
                profile=self._active_profile,
                phase=self._active_phase,
                enabled_toolsets=sorted(self._extra_toolsets),
                disabled_toolsets=sorted(self._disabled_toolsets),
                allowed_roots=self.config.allowed_roots,
                tool_categories=registry.tool_categories(),
            )

    def sync_phase_from_workflow(self, target_phase: str) -> dict[str, Any] | None:
        """Auto-transition workflow phase when phase gating is active and unlocked."""
        req_phase = str(target_phase or "").strip().lower()
        if req_phase not in VALID_PHASES or req_phase == "all":
            return None
        with self._reload_lock:
            if self._active_phase == "all" or self._lock_phase or self._active_phase == req_phase:
                return None
            prev_phase = self._active_phase
            self._active_phase = req_phase
        self.send_notification("notifications/tools/list_changed")
        return {
            "phase_before": prev_phase,
            "phase": req_phase,
            "notified": True,
        }

    def manage_toolsets(
        self,
        *,
        action: str = "list",
        profile: str | None = None,
        phase: str | None = None,
        toolsets: list[str] | None = None,
        notify_client: bool = True,
    ) -> dict[str, Any]:
        """Inspect or dynamically change stack profile/toolsets or workflow phase for this session."""
        act = str(action or "list").strip().lower()
        if act not in {"list", "enable", "disable", "set_profile", "set_phase"}:
            return {
                "ok": False,
                "error": f"Invalid action '{act}'. Expected one of: list, enable, disable, set_profile, set_phase.",
            }

        changed = False
        with self._reload_lock:
            if act == "set_phase":
                if self._lock_phase:
                    return {
                        "ok": False,
                        "error": (
                            f"Phase is hard-locked to '{self._active_phase}' for this session "
                            "(--lock-phase / lock_phase=true)."
                        ),
                        "phase": self._active_phase,
                        "lock_phase": True,
                    }
                req_phase = str(phase or "").strip().lower()
                if req_phase not in VALID_PHASES:
                    return {
                        "ok": False,
                        "error": f"Unknown phase '{req_phase}'. Valid phases: {sorted(VALID_PHASES)}.",
                    }
                changed = self._active_phase != req_phase
                self._active_phase = req_phase
            elif act == "set_profile":
                req_prof = str(profile or "").strip().lower()
                if req_prof not in VALID_PROFILES:
                    return {
                        "ok": False,
                        "error": f"Unknown profile '{req_prof}'. Valid profiles: {sorted(VALID_PROFILES)}.",
                    }
                changed = (
                    self._active_profile != req_prof
                    or bool(self._extra_toolsets)
                    or bool(self._disabled_toolsets)
                )
                self._active_profile = req_prof
                self._extra_toolsets.clear()
                self._disabled_toolsets.clear()
            elif act in {"enable", "disable"}:
                raw_ts = [str(t).strip().lower() for t in (toolsets or []) if str(t).strip()]
                if not raw_ts:
                    return {
                        "ok": False,
                        "error": f"action='{act}' requires a non-empty 'toolsets' list. Valid toolsets: {sorted(VALID_TOOLSETS)}.",
                    }
                invalid = [t for t in raw_ts if t not in VALID_TOOLSETS]
                if invalid:
                    return {
                        "ok": False,
                        "error": f"Unknown toolset(s): {invalid}. Valid toolsets: {sorted(VALID_TOOLSETS)}.",
                    }
                for ts in raw_ts:
                    if act == "enable":
                        if ts in self._disabled_toolsets:
                            self._disabled_toolsets.discard(ts)
                            changed = True
                        if ts not in self._extra_toolsets:
                            self._extra_toolsets.add(ts)
                            changed = True
                    else:
                        if ts in self._extra_toolsets:
                            self._extra_toolsets.discard(ts)
                            changed = True
                        if ts not in self._disabled_toolsets:
                            self._disabled_toolsets.add(ts)
                            changed = True

            registry = self.registry
            active_names = self._active_tool_names(registry)
            all_names = registry.tool_names()
            summary = build_toolsets_summary(all_names, active_names, registry.tool_categories())
            active_profile = self._active_profile
            active_phase = self._active_phase
            lock_phase = self._lock_phase
            extra_list = sorted(self._extra_toolsets)
            disabled_list = sorted(self._disabled_toolsets)

        notified = False
        if changed and notify_client:
            self.send_notification("notifications/tools/list_changed")
            notified = True

        return {
            "ok": True,
            "action": act,
            "changed": changed,
            "notified": notified,
            "profile": active_profile,
            "phase": active_phase,
            "lock_phase": lock_phase,
            "available_profiles": {k: v["description"] for k, v in PROFILES.items()},
            "available_phases": {k: v["description"] for k, v in PHASES.items()},
            "enabled_toolsets": extra_list,
            "disabled_toolsets": disabled_list,
            "active_tools_count": len(active_names),
            "total_tools_count": len(all_names),
            "toolsets": summary,
        }

    def _snapshot_state(self) -> tuple[Registry, ServerConfig, RootGuard]:
        with self._reload_lock:
            return self.registry, self.config, self.guard

    def _server_log_path(self) -> Path:
        return self.config.audit_log_path.parent / "server.log"

    def send_json(self, msg: dict[str, Any]) -> None:
        line = json.dumps(msg, ensure_ascii=False) + "\n"
        with self._stdout_lock:
            try:
                self.stdout.write(line)
                self.stdout.flush()
            except (BrokenPipeError, OSError) as exc:
                log_server_event(f"stdout write failed ({type(exc).__name__}: {exc})", self._server_log_path())
                log_stderr(f"stdout write failed ({type(exc).__name__}: {exc})")

    def send_result(self, req_id: Any, result: Any) -> None:
        self.send_json({"jsonrpc": "2.0", "id": req_id, "result": result})

    def send_error(self, req_id: Any, code: int, message: str) -> None:
        self.send_json({"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}})

    def send_notification(self, method: str, params: dict[str, Any] | None = None) -> None:
        msg: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = params
        self.send_json(msg)

    def send_progress(
        self,
        token: str | int | None,
        progress: float,
        message: str,
        total: float | None = None,
    ) -> None:
        if token is None:
            return
        params: dict[str, Any] = {
            "progressToken": token,
            "progress": progress,
            "message": message,
        }
        if total is not None:
            params["total"] = total
        self.send_notification("notifications/progress", params)

    def hot_reload(
        self,
        *,
        reload_code: bool = True,
        reload_config: bool = True,
        notify_client: bool = True,
        drain_timeout_sec: float = 3.0,
    ) -> dict[str, Any]:
        """Atomically hot-reload modules, registry, and/or config.json without dropping stdio or running jobs."""
        t0 = time.perf_counter()
        with self._inflight_cond:
            self._draining = True
            try:
                deadline = time.monotonic() + max(0.0, float(drain_timeout_sec))
                while self._inflight_count > 0:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        break
                    self._inflight_cond.wait(timeout=remaining)
                inflight_remaining = self._inflight_count

                old_version = _current_version()
                old_tools = {t["name"] for t in self.registry.list_tools()}
                old_resources = {r["uri"] for r in self.registry.list_resources()}
                old_prompts = {p["name"] for p in self.registry.list_prompts()}

                reloaded_modules: list[str] = []
                new_registry = self.registry
                new_config = self.config

                try:
                    if reload_code:
                        reloaded_modules, new_registry = reload_code_modules()

                    if reload_config:
                        cfg_mod = importlib.import_module("codeleash.config")
                        loader = getattr(cfg_mod, "load_config", load_config)
                        cfg_path_arg = str(self.config.config_path) if self.config.config_path.is_file() else None
                        new_config = loader(
                            config_path_override=cfg_path_arg,
                            cli_roots=list(self.config.cli_roots) or None,
                        )
                        # Preserve runtime watch setting if enabled via --watch
                        if self.config.hot_reload and not new_config.hot_reload:
                            new_config.hot_reload = True
                        # If config file didn't exist (e.g. in-memory test config), preserve allowed_roots & audit_log_path
                        if cfg_path_arg is None:
                            new_config.allowed_roots = list(self.config.allowed_roots)
                            new_config.audit_log_path = self.config.audit_log_path
                except Exception as exc:
                    log_stderr(f"Hot reload failed (kept previous state): {exc}")
                    return {
                        "ok": False,
                        "error": f"{type(exc).__name__}: {exc}",
                        "rolled_back": True,
                        "version": old_version,
                        "tools_count": len(old_tools),
                    }

                # Atomic state swap — running services and async jobs remain untouched
                self.registry = new_registry
                if reload_config:
                    cfg_mod = importlib.import_module("codeleash.config")
                    guard_cls = getattr(cfg_mod, "RootGuard", RootGuard)
                    self.config = new_config
                    self.guard = guard_cls(new_config)
                    self.runner.config = new_config
                    self.services.config = new_config
                    self.jobs.config = new_config

                new_version = _current_version()
                new_tools = {t["name"] for t in self.registry.list_tools()}
                new_resources = {r["uri"] for r in self.registry.list_resources()}
                new_prompts = {p["name"] for p in self.registry.list_prompts()}

                notified: list[str] = []
                if notify_client:
                    for method in (
                        "notifications/tools/list_changed",
                        "notifications/resources/list_changed",
                        "notifications/prompts/list_changed",
                    ):
                        self.send_notification(method)
                        notified.append(method)

                duration_ms = round((time.perf_counter() - t0) * 1000, 1)
                log_stderr(
                    f"Hot reload OK ({duration_ms}ms) | v{old_version} -> v{new_version} | "
                    f"modules={len(reloaded_modules)} tools={len(new_tools)}"
                )
                return {
                    "ok": True,
                    "version_before": old_version,
                    "version": new_version,
                    "reloaded_code": reload_code,
                    "reloaded_config": reload_config,
                    "reloaded_modules_count": len(reloaded_modules),
                    "tools_count": len(new_tools),
                    "tools_added": sorted(new_tools - old_tools),
                    "tools_removed": sorted(old_tools - new_tools),
                    "resources_count": len(new_resources),
                    "resources_added": sorted(new_resources - old_resources),
                    "prompts_count": len(new_prompts),
                    "prompts_added": sorted(new_prompts - old_prompts),
                    "allowed_roots": list(self.config.allowed_roots),
                    "notified": notified,
                    "inflight_drained": inflight_remaining == 0,
                    "inflight_remaining": inflight_remaining,
                    "duration_ms": duration_ms,
                }
            finally:
                self._draining = False
                self._inflight_cond.notify_all()

    def start_watcher(self, poll_interval: float = 1.5) -> None:
        if self._watcher is not None:
            return
        self._watcher = HotReloadWatcher(
            package_dir=package_root_dir(),
            config_path=self.config.config_path,
            on_change=lambda code_changed, cfg_changed: self.hot_reload(
                reload_code=code_changed,
                reload_config=cfg_changed,
                notify_client=True,
            ),
            poll_interval=poll_interval,
        )
        self._watcher.start()
        log_stderr(f"Auto hot-reload watcher enabled (poll={poll_interval}s)")

    def stop_watcher(self) -> None:
        if self._watcher is not None:
            self._watcher.stop()
            self._watcher = None

    def handle_message(self, msg: dict[str, Any], *, threaded: bool = True) -> None:
        method = msg.get("method")
        req_id = msg.get("id")
        params = msg.get("params") or {}

        if method == "server/discover":
            raw_client_info = params.get("clientInfo")
            if isinstance(raw_client_info, dict):
                self.client_info = dict(raw_client_info)
            client_proto = params.get("protocolVersion")
            negotiated = (
                client_proto if client_proto in SUPPORTED_PROTOCOLS else SUPPORTED_PROTOCOLS[0]
            )
            self.send_result(
                req_id,
                {
                    "protocolVersion": negotiated,
                    "supportedProtocolVersions": list(SUPPORTED_PROTOCOLS),
                    "capabilities": {
                        "tools": {"listChanged": True},
                        "resources": {"subscribe": False, "listChanged": True},
                        "prompts": {"listChanged": True},
                    },
                    "serverInfo": {"name": SERVER_NAME, "version": _current_version()},
                    "instructions": SERVER_INSTRUCTIONS,
                },
            )
            return

        if method == "initialize":
            raw_client_info = params.get("clientInfo")
            if isinstance(raw_client_info, dict):
                self.client_info = dict(raw_client_info)
            client_proto = params.get("protocolVersion")
            negotiated = (
                client_proto if client_proto in SUPPORTED_PROTOCOLS else "2025-11-25"
            )
            self.send_result(
                req_id,
                {
                    "protocolVersion": negotiated,
                    "capabilities": {
                        "tools": {"listChanged": True},
                        "resources": {"subscribe": False, "listChanged": True},
                        "prompts": {"listChanged": True},
                    },
                    "serverInfo": {"name": SERVER_NAME, "version": _current_version()},
                    "instructions": SERVER_INSTRUCTIONS,
                },
            )
            return

        if method == "notifications/initialized":
            return

        if method == "notifications/cancelled":
            target_id = params.get("requestId")
            if target_id is not None:
                self.runner.cancel(target_id)
            return

        if method == "ping":
            self.send_result(req_id, {})
            return

        if method == "tools/list":
            registry, _, _ = self._snapshot_state()
            active_names = self._active_tool_names(registry)
            self.send_result(req_id, {"tools": registry.list_tools(allowed_names=active_names)})
            return

        if method == "prompts/list":
            registry, _, _ = self._snapshot_state()
            self.send_result(req_id, {"prompts": registry.list_prompts()})
            return

        if method == "prompts/get":
            name = params.get("name", "")
            registry, _, _ = self._snapshot_state()
            spec = registry.get_prompt(name)
            if spec is None:
                self.send_error(req_id, -32602, f"Unknown prompt: {name}")
                return
            try:
                messages = spec.handler(params.get("arguments") or {})
                self.send_result(
                    req_id,
                    {"description": spec.description, "messages": messages},
                )
            except Exception as exc:
                self.send_error(req_id, -32000, f"Prompt render failed: {exc}")
            return

        if method == "resources/list":
            registry, _, _ = self._snapshot_state()
            self.send_result(req_id, {"resources": registry.list_resources()})
            return

        if method == "resources/read":
            if threaded:
                self._executor.submit(self._dispatch_resource_read, req_id, params)
            else:
                self._dispatch_resource_read(req_id, params)
            return

        if method == "tools/call":
            if threaded:
                self._executor.submit(self._dispatch_tool_call, req_id, params)
            else:
                self._dispatch_tool_call(req_id, params)
            return

        if req_id is not None:
            self.send_error(req_id, -32601, f"Method not found: {method}")

    def _dispatch_resource_read(self, req_id: Any, params: dict[str, Any]) -> None:
        uri = params.get("uri", "")
        with self._inflight_cond:
            while self._draining:
                self._inflight_cond.wait()
            registry = self.registry
            config = self.config
            guard = self.guard
            spec = registry.get_resource(uri)
            if spec is not None:
                self._inflight_count += 1
        if spec is None:
            self.send_error(req_id, -32602, f"Unknown resource URI: {uri}")
            return
        try:
            ctx = ToolContext(
                config=config,
                guard=guard,
                runner=self.runner,
                services=self.services,
                jobs=self.jobs,
                req_id=req_id,
                on_reload=self.hot_reload,
                client_name=str(self.client_info.get("name") or ""),
                meta=params.get("_meta") if isinstance(params.get("_meta"), dict) else {},
            )
            payload = spec.handler(ctx)
            self.send_result(
                req_id,
                {
                    "contents": [
                        {
                            "uri": spec.uri,
                            "mimeType": spec.mime_type,
                            "text": json.dumps(payload, indent=2, ensure_ascii=False),
                        }
                    ]
                },
            )
        except Exception as exc:
            log_server_event(
                f"Resource '{uri}' (req_id={req_id}) raised {type(exc).__name__}: {exc}\n{traceback.format_exc()}",
                self._server_log_path(),
            )
            self.send_error(req_id, -32000, f"Resource read failed: {exc}")
        finally:
            with self._inflight_cond:
                self._inflight_count = max(0, self._inflight_count - 1)
                if self._inflight_count == 0:
                    self._inflight_cond.notify_all()

    def _dispatch_tool_call(self, req_id: Any, params: dict[str, Any]) -> None:
        name = params.get("name", "")
        arguments = params.get("arguments") or {}
        meta = params.get("_meta") or {}
        progress_token = meta.get("progressToken")
        track_inflight = name != "reload_server"

        with self._inflight_cond:
            if track_inflight:
                while self._draining:
                    self._inflight_cond.wait()
            registry = self.registry
            config = self.config
            guard = self.guard
            spec = registry.get_tool(name)
            active_names = self._active_tool_names(registry)
            active_profile = self._active_profile
            active_phase = self._active_phase
            lock_phase = self._lock_phase
            extra_toolsets = sorted(self._extra_toolsets)
            disabled_toolsets = sorted(self._disabled_toolsets)
            if spec is not None and name in active_names and track_inflight:
                self._inflight_count += 1

        if spec is None:
            suggestions = suggest_similar_tools(name, sorted(active_names))
            hint = f" Did you mean: {', '.join(suggestions)}?" if suggestions else ""
            self.send_error(req_id, -32602, f"Unknown tool: {name}.{hint}")
            return

        if name not in active_names:
            disabled_payload = explain_tool_disabled(
                name,
                explicit_category=spec.category,
                profile=active_profile,
                phase=active_phase,
                lock_phase=lock_phase,
                enabled_toolsets=extra_toolsets,
                disabled_toolsets=disabled_toolsets,
                allowed_roots=config.allowed_roots,
            )
            self.send_result(
                req_id,
                {
                    "content": [
                        {"type": "text", "text": json.dumps(disabled_payload, indent=2, ensure_ascii=False)}
                    ],
                    "structuredContent": disabled_payload,
                    "isError": True,
                },
            )
            return

        started = time.perf_counter()
        tool_ok = False
        clean_payload: Any = None
        response_bytes = 0
        try:
            ctx = ToolContext(
                config=config,
                guard=guard,
                runner=self.runner,
                services=self.services,
                jobs=self.jobs,
                req_id=req_id,
                on_progress=lambda p, m, t=None: self.send_progress(progress_token, p, m, t),
                on_reload=self.hot_reload,
                on_toolsets_change=self.manage_toolsets,
                on_phase_event=self.sync_phase_from_workflow,
                client_name=str(self.client_info.get("name") or ""),
                meta=meta if isinstance(meta, dict) else {},
            )
            payload = spec.handler(arguments, ctx)
            is_err = not bool(payload.get("ok", True))
            tool_ok = not is_err
            extra_blocks: list[dict[str, Any]] = []
            clean_payload = payload
            if isinstance(payload, dict) and "_mcp_content" in payload:
                clean_payload = {k: v for k, v in payload.items() if k != "_mcp_content"}
                raw_blocks = payload.get("_mcp_content")
                if isinstance(raw_blocks, list):
                    extra_blocks = [b for b in raw_blocks if isinstance(b, dict)]
            response_text = json.dumps(clean_payload, indent=2, ensure_ascii=False)
            response_bytes = len(response_text.encode("utf-8"))
            content_blocks: list[dict[str, Any]] = [
                {"type": "text", "text": response_text}
            ]
            content_blocks.extend(extra_blocks)
            self.send_result(
                req_id,
                {
                    "content": content_blocks,
                    "structuredContent": clean_payload,
                    "isError": is_err,
                },
            )
        except Exception as exc:
            log_server_event(
                f"Tool '{name}' (req_id={req_id}) raised {type(exc).__name__}: {exc}\n{traceback.format_exc()}",
                self._server_log_path(),
            )
            err_payload: dict[str, Any] = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
            if isinstance(exc, ValueError):
                req_fields = spec.input_schema.get("required") or []
                if req_fields:
                    err_payload["recovery_hint"] = (
                        f"Check parameter types and required fields for '{name}': {', '.join(req_fields)}."
                    )
            elif isinstance(exc, FileNotFoundError):
                err_payload["recovery_hint"] = (
                    "Verify the relative path with find_files or project_overview before retrying."
                )
            self.send_result(
                req_id,
                {
                    "content": [
                        {"type": "text", "text": json.dumps(err_payload, indent=2, ensure_ascii=False)}
                    ],
                    "structuredContent": err_payload,
                    "isError": True,
                },
            )
        finally:
            self._record_tool_call_audit(
                name=name,
                arguments=arguments,
                registry=registry,
                started=started,
                tool_ok=tool_ok,
                clean_payload=clean_payload,
                response_bytes=response_bytes,
            )
            if track_inflight:
                with self._inflight_cond:
                    self._inflight_count = max(0, self._inflight_count - 1)
                    if self._inflight_count == 0:
                        self._inflight_cond.notify_all()

    def shutdown(self) -> None:
        self.stop_watcher()
        self.runner.cancel_all()
        self.services.stop_all()
        self.jobs.cancel_all()
        self._executor.shutdown(wait=False, cancel_futures=True)

    def serve_forever(self) -> None:
        log_path = self._server_log_path()
        crash_log_path = log_path.parent / "crash.log"

        def _on_signal(signum: int, _frame: Any) -> None:
            msg = f"Received signal {signum}, shutting down child processes..."
            log_stderr(msg)
            log_server_event(msg, log_path)
            self.shutdown()
            raise SystemExit(0)

        def _on_sighup(_signum: int, _frame: Any) -> None:
            log_stderr("Received SIGHUP, triggering hot reload...")
            threading.Thread(target=self.hot_reload, daemon=True).start()

        for sig in (signal.SIGTERM, signal.SIGINT):
            try:
                signal.signal(sig, _on_signal)
            except Exception:
                pass
        if hasattr(signal, "SIGHUP"):
            try:
                signal.signal(signal.SIGHUP, _on_sighup)
            except Exception:
                pass

        if self.config.hot_reload:
            self.start_watcher()

        fault_fh = None
        try:
            crash_log_path.parent.mkdir(parents=True, exist_ok=True)
            fault_fh = crash_log_path.open("a", encoding="utf-8")
            faulthandler.enable(file=fault_fh, all_threads=True)
        except Exception:
            if fault_fh is not None:
                try:
                    fault_fh.close()
                except Exception:
                    pass
                fault_fh = None

        startup_msg = (
            f"v{_current_version()} started | roots={self.config.allowed_roots} | "
            f"developer_dir={self.config.developer_dir} | hot_reload={self.config.hot_reload}"
        )
        log_stderr(startup_msg)
        log_server_event(startup_msg, log_path)
        try:
            while True:
                raw_line = self.stdin.readline()
                if not raw_line:
                    log_server_event("stdin reached EOF; shutting down cleanly.", log_path)
                    break
                line = raw_line.strip()
                if not line:
                    continue
                try:
                    msg = json.loads(line)
                except json.JSONDecodeError as exc:
                    self.send_error(None, -32700, f"Parse error: {exc}")
                    continue
                if not isinstance(msg, dict):
                    self.send_error(None, -32600, "Invalid Request: JSON-RPC message must be an object.")
                    continue
                try:
                    self.handle_message(msg, threaded=True)
                except Exception as exc:
                    log_server_event(
                        f"Unhandled error in handle_message(method={msg.get('method')!r}): {exc}\n{traceback.format_exc()}",
                        log_path,
                    )
                    req_id = msg.get("id")
                    if req_id is not None:
                        self.send_error(req_id, -32603, f"Internal error: {type(exc).__name__}: {exc}")
        except BaseException as exc:
            if not isinstance(exc, SystemExit):
                log_server_event(
                    f"Fatal error in serve_forever loop: {type(exc).__name__}: {exc}\n{traceback.format_exc()}",
                    log_path,
                )
            raise
        finally:
            self.shutdown()
            if fault_fh is not None:
                try:
                    faulthandler.disable()
                    fault_fh.close()
                except Exception:
                    pass

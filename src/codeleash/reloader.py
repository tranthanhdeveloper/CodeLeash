"""Atomic, fail-safe hot reloader and lightweight file watcher for CodeLeash."""

from __future__ import annotations

import importlib
import os
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable

from .registry import Registry

# Stateful transport / runtime manager modules MUST NOT be reloaded in place so
# active stdio locks, running background services, and active async jobs stay intact.
_STATEFUL_SKIP_MODULES = frozenset({
    "codeleash.protocol",
    "codeleash.registry",
    "codeleash.runner",
    "codeleash.services",
    "codeleash.jobs",
    "codeleash.reloader",
    "codeleash.agent",
    "codeleash.cli",
    "codeleash.__main__",
})

# Explicit dependency-first reload order for core non-stateful modules
_ORDERED_CORE_MODULES = (
    "codeleash",
    "codeleash.stacks",
    "codeleash.stacks.builtin",
    "codeleash.stacks.java",
    "codeleash.stacks.dotnet",
    "codeleash.lexer",
    "codeleash.profiles",
    "codeleash.config",
    "codeleash.gc",
    "codeleash.failure_parser",
    "codeleash.quality_gate",
    "codeleash.lessons",
    "codeleash.feedback",
    "codeleash.token_meter",
    "codeleash.workflow_schema",
    "codeleash.workflow_conversations",
    "codeleash.workflow_tasks",
    "codeleash.workflow_governance",
    "codeleash.workflow",
    "codeleash.handoff",
    "codeleash.indexer",
    "codeleash.policy",
    "codeleash.repo_context_compiler",
    "codeleash.repo_context_guards",
    "codeleash.repo_context",
    "codeleash.prompts",
    "codeleash.resources",
)


def package_root_dir() -> Path:
    return Path(__file__).resolve().parent


def preflight_syntax_check(pkg_dir: Path | None = None) -> list[dict[str, Any]]:
    """Compile every .py file under codeleash before touching sys.modules."""
    root = pkg_dir or package_root_dir()
    errors: list[dict[str, Any]] = []
    for path in sorted(root.rglob("*.py")):
        if "__pycache__" in path.parts:
            continue
        try:
            source = path.read_text(encoding="utf-8")
            compile(source, str(path), "exec")
        except SyntaxError as exc:
            errors.append(
                {
                    "file": str(path),
                    "line": exc.lineno or 1,
                    "error": f"SyntaxError: {exc.msg}",
                }
            )
        except OSError as exc:
            errors.append({"file": str(path), "line": 1, "error": str(exc)})
    return errors


def _discover_tool_submodules(pkg_dir: Path) -> list[str]:
    tools_dir = pkg_dir / "tools"
    if not tools_dir.is_dir():
        return []
    private_helpers: list[str] = []
    public_tools: list[str] = []
    for path in sorted(tools_dir.glob("*.py")):
        if path.name == "__init__.py":
            continue
        if path.name.startswith("_"):
            private_helpers.append(f"codeleash.tools.{path.stem}")
        else:
            public_tools.append(f"codeleash.tools.{path.stem}")
    return private_helpers + public_tools


def reload_code_modules(pkg_dir: Path | None = None) -> tuple[list[str], Registry]:
    """Reload stateless codeleash modules in dependency order and build a fresh Registry."""
    root = pkg_dir or package_root_dir()
    syntax_errors = preflight_syntax_check(root)
    if syntax_errors:
        first = syntax_errors[0]
        raise SyntaxError(
            f"Hot reload aborted before applying changes: {first['file']}:{first['line']} - {first['error']}"
        )

    importlib.invalidate_caches()
    reloaded: list[str] = []

    ordered_targets: list[str] = list(_ORDERED_CORE_MODULES)
    for path in sorted(root.glob("*.py")):
        if path.name == "__init__.py" or path.name.startswith("_"):
            continue
        mod_name = f"codeleash.{path.stem}"
        if mod_name not in ordered_targets and mod_name not in _STATEFUL_SKIP_MODULES:
            ordered_targets.append(mod_name)
    ordered_targets.extend(_discover_tool_submodules(root))
    ordered_targets.append("codeleash.tools")

    seen: set[str] = set()
    for mod_name in ordered_targets:
        if mod_name in seen or mod_name in _STATEFUL_SKIP_MODULES:
            continue
        seen.add(mod_name)
        mod = sys.modules.get(mod_name)
        if mod is not None:
            importlib.reload(mod)
            reloaded.append(mod_name)
        else:
            importlib.import_module(mod_name)
            reloaded.append(mod_name)

    tools_mod = importlib.import_module("codeleash.tools")
    resources_mod = importlib.import_module("codeleash.resources")
    prompts_mod = importlib.import_module("codeleash.prompts")

    new_registry = Registry()
    tools_mod.register_all_tools(new_registry)
    resources_mod.register_all_resources(new_registry)
    prompts_mod.register_all_prompts(new_registry)
    return reloaded, new_registry


class HotReloadWatcher:
    """Zero-dependency polling watcher for package .py files and config.json."""

    def __init__(
        self,
        *,
        package_dir: Path,
        config_path: Path | None,
        on_change: Callable[[bool, bool], Any],
        poll_interval: float = 1.5,
        debounce_sec: float = 0.25,
    ) -> None:
        self.package_dir = package_dir
        self.config_path = config_path
        self.on_change = on_change
        self.poll_interval = max(0.1, poll_interval)
        self.debounce_sec = max(0.05, debounce_sec)
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._code_snapshot: dict[str, tuple[int, int]] = {}
        self._config_mtime: tuple[int, int] | None = None

    def _scan_code(self) -> dict[str, tuple[int, int]]:
        snap: dict[str, tuple[int, int]] = {}
        stack = [str(self.package_dir)]
        while stack:
            cur = stack.pop()
            try:
                with os.scandir(cur) as it:
                    for entry in it:
                        if entry.is_dir(follow_symlinks=False):
                            if entry.name != "__pycache__":
                                stack.append(entry.path)
                        elif entry.name.endswith(".py"):
                            try:
                                st = entry.stat(follow_symlinks=False)
                                snap[entry.path] = (st.st_mtime_ns, st.st_size)
                            except OSError:
                                pass
            except OSError:
                continue
        return snap

    def _scan_config(self) -> tuple[int, int] | None:
        if not self.config_path:
            return None
        try:
            st = os.stat(self.config_path)
            return (st.st_mtime_ns, st.st_size)
        except OSError:
            return None

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._code_snapshot = self._scan_code()
        self._config_mtime = self._scan_config()
        self._thread = threading.Thread(target=self._run, name="codeleash-watcher", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=2.0)

    def _run(self) -> None:
        while not self._stop_event.wait(self.poll_interval):
            new_code = self._scan_code()
            new_cfg = self._scan_config()
            code_changed = new_code != self._code_snapshot
            cfg_changed = new_cfg != self._config_mtime
            if not code_changed and not cfg_changed:
                continue
            # Brief debounce so multi-file saves settle before reloading
            if self._stop_event.wait(self.debounce_sec):
                break
            self._code_snapshot = self._scan_code()
            self._config_mtime = self._scan_config()
            try:
                self.on_change(code_changed, cfg_changed)
            except Exception:
                pass

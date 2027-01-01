"""Pluggable StackPack registry for multi-language project detection, verification allowlists, and failure parsing."""

from __future__ import annotations

import fnmatch
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

FailureParserFn = Callable[[list[str]], list[dict[str, Any]]]
StarterPolicyFn = Callable[[], dict[str, Any]]
StackDetectorFn = Callable[[Path, list[str]], dict[str, Any] | None]


@dataclass(frozen=True)
class StackPack:
    """Declarative bundle of conventions, allowlists, parsers, and policies for one language/stack."""

    name: str
    extensions: tuple[str, ...] = ()
    manifest_patterns: tuple[str, ...] = ()
    ignored_dirs: tuple[str, ...] = ()
    verifiers: dict[str, list[str] | None] = field(default_factory=dict)
    job_binaries: dict[str, list[str] | None] = field(default_factory=dict)
    repo_check_binaries: dict[str, list[str] | None] = field(default_factory=dict)
    service_binaries: tuple[str, ...] = ()
    local_wrappers: dict[str, list[str] | None] = field(default_factory=dict)
    failure_parser: FailureParserFn | None = None
    policy_preset: str | None = None
    starter_policy: StarterPolicyFn | None = None
    detector: StackDetectorFn | None = None


_REGISTRY: dict[str, StackPack] = globals().get("_REGISTRY", {})
_BUILTINS_LOADED = False


def register_stack_pack(pack: StackPack) -> None:
    """Register or override a StackPack by its canonical name."""
    _REGISTRY[pack.name] = pack


def _ensure_builtins_loaded() -> None:
    global _BUILTINS_LOADED
    if _BUILTINS_LOADED:
        return
    _BUILTINS_LOADED = True
    from . import builtin, dotnet, java

    for pack in (*builtin.BUILTIN_PACKS, java.JAVA_PACK, dotnet.DOTNET_PACK):
        register_stack_pack(pack)


def list_stack_packs() -> list[StackPack]:
    _ensure_builtins_loaded()
    return list(_REGISTRY.values())


def get_stack_pack(name: str) -> StackPack | None:
    _ensure_builtins_loaded()
    return _REGISTRY.get(name)


def _merge_binary_maps(maps: list[dict[str, list[str] | None]]) -> dict[str, list[str] | None]:
    merged: dict[str, list[str] | None] = {}
    for mapping in maps:
        for binary, subs in mapping.items():
            if binary not in merged:
                merged[binary] = list(subs) if subs is not None else None
            elif merged[binary] is None or subs is None:
                merged[binary] = None
            else:
                merged[binary] = list(dict.fromkeys([*merged[binary], *subs]))
    return merged


def merged_ignored_dirs() -> frozenset[str]:
    dirs: set[str] = set()
    for pack in list_stack_packs():
        dirs.update(pack.ignored_dirs)
    return frozenset(dirs)


def merged_verifiers() -> dict[str, list[str] | None]:
    return _merge_binary_maps([p.verifiers for p in list_stack_packs()])


def merged_job_binaries() -> dict[str, list[str] | None]:
    return _merge_binary_maps([p.job_binaries for p in list_stack_packs()])


def merged_repo_check_binaries() -> dict[str, list[str] | None]:
    return _merge_binary_maps([p.repo_check_binaries for p in list_stack_packs()])


def merged_service_binaries() -> frozenset[str]:
    bins: set[str] = set()
    for pack in list_stack_packs():
        bins.update(pack.service_binaries)
    return frozenset(bins)


def merged_local_wrappers() -> dict[str, list[str] | None]:
    return _merge_binary_maps([p.local_wrappers for p in list_stack_packs()])


def merged_manifest_patterns() -> tuple[str, ...]:
    seen: list[str] = []
    for pack in list_stack_packs():
        for pat in pack.manifest_patterns:
            if pat not in seen:
                seen.append(pat)
    return tuple(seen)


def stack_policy_presets() -> dict[str, StarterPolicyFn]:
    presets: dict[str, StarterPolicyFn] = {}
    for pack in list_stack_packs():
        if pack.policy_preset and pack.starter_policy is not None:
            presets[pack.policy_preset] = pack.starter_policy
    return presets


def resolve_safe_local_wrapper(
    binary: str,
    run_cwd: str,
    project_dir: str,
    guard: Any,
) -> str:
    """Validate and resolve a repo-local wrapper script (e.g. ./mvnw, ./gradlew) strictly inside project_dir."""
    wrappers = merged_local_wrappers()
    if binary not in wrappers:
        raise PermissionError(f"Local wrapper '{binary}' is not allowlisted.")
    rel_name = binary.removeprefix("./")
    if "/" in rel_name or "\\" in rel_name or ".." in rel_name:
        raise PermissionError(f"Local wrapper '{binary}' must be a direct filename in the project directory.")

    # Search run_cwd first, then fallback to project_dir root (for multi-module Maven/Gradle repos)
    candidates = [os.path.join(run_cwd, rel_name)]
    if os.path.realpath(project_dir) != os.path.realpath(run_cwd):
        candidates.append(os.path.join(project_dir, rel_name))

    for cand in candidates:
        if os.path.islink(cand):
            raise PermissionError(f"Local wrapper '{binary}' must not be a symlink.")
        if os.path.isfile(cand):
            resolved = guard.resolve_file(cand, base_dir=project_dir)
            real_proj = os.path.realpath(project_dir)
            if not (resolved == real_proj or resolved.startswith(real_proj + os.sep)):
                raise PermissionError(f"Wrapper '{binary}' escapes approved project directory.")
            if not os.access(resolved, os.X_OK):
                raise PermissionError(f"Local wrapper '{binary}' is not executable.")
            return resolved
    raise FileNotFoundError(
        f"Local wrapper '{binary}' not found in '{run_cwd}' or '{project_dir}'."
    )


_MVN_BLOCKED_FLAGS = frozenset({
    "-s", "--settings", "-gs", "--global-settings",
    "-f", "--file", "-t", "--toolchains", "-gt", "--global-toolchains",
})
_GRADLE_BLOCKED_FLAGS = frozenset({
    "-I", "--init-script", "-b", "--build-file",
    "-c", "--settings-file", "-p", "--project-dir",
    "-g", "--gradle-user-home", "--include-build",
})
_GRADLE_MODULE_TASK_RE = re.compile(r"^(?:(?::[A-Za-z0-9_-]+)*:)?(?P<task>[A-Za-z0-9_-]+)$")
_GRADLE_SAFE_TASK_PREFIX_RE = re.compile(
    r"^(?:test|check|build|compile|clean|spotless|ktlint|detekt)[A-Za-z0-9]*$"
)
_GRADLE_DENY_TASK_KEYWORDS = (
    "publish",
    "deploy",
    "upload",
    "release",
    "push",
    "install",
    "exec",
    "sign",
)
_DOTNET_BLOCKED_PROP_TOKENS = (
    "customafter", "custombefore", "prebuildevent", "postbuildevent",
    "msbuildprojectextensionspath", "import", "exec",
)


def is_allowed_gradle_task(arg: str, allowed_subs: set[str] | list[str] | None) -> bool:
    """Allow safe root or module-scoped Gradle verification tasks while blocking flags and deploy/publish tasks."""
    if not arg or arg.startswith("-"):
        return False
    allowed_set = set(allowed_subs or [])
    if arg in allowed_set:
        return True
    match = _GRADLE_MODULE_TASK_RE.match(arg)
    if not match:
        return False
    leaf_task = match.group("task")
    if allowed_set and leaf_task in allowed_set:
        return True
    low_leaf = leaf_task.lower()
    if any(kw in low_leaf for kw in _GRADLE_DENY_TASK_KEYWORDS):
        return False
    return bool(_GRADLE_SAFE_TASK_PREFIX_RE.match(leaf_task))


def is_allowed_stack_subcommand(binary: str, first_arg: str, allowed_subs: list[str] | None) -> bool:
    """Validate the primary subcommand/task for allowlisted binaries and local wrappers."""
    if allowed_subs is None:
        return True
    if first_arg in allowed_subs:
        return True
    if binary.removeprefix("./") in {"gradle", "gradlew"}:
        return is_allowed_gradle_task(first_arg, allowed_subs)
    return False


def validate_stack_command_args(binary: str, cmd_args: list[str], allowed_subs: list[str] | None) -> None:
    """Reject flag/option injection and unallowlisted secondary goals for Maven, Gradle, and .NET commands."""
    base = binary.removeprefix("./")
    if base in {"mvn", "mvnw"}:
        allowed_set = set(allowed_subs or [])
        for arg in cmd_args:
            flag_name = arg.split("=", 1)[0]
            if flag_name in _MVN_BLOCKED_FLAGS:
                raise PermissionError(f"Blocked Maven flag '{arg}' (arbitrary settings/POM/toolchain override).")
            if arg.startswith("-D") and any(bad in arg.lower() for bad in ("exec.", "maven.ext.", "maven.multi")):
                raise PermissionError(f"Blocked Maven property override '{arg}'.")
            if not arg.startswith("-") and ":" in arg and arg not in allowed_set:
                raise PermissionError(f"Unallowlisted Maven plugin goal '{arg}'.")
    elif base in {"gradle", "gradlew"}:
        allowed_set = set(allowed_subs or [])
        for arg in cmd_args:
            flag_name = arg.split("=", 1)[0]
            if flag_name in _GRADLE_BLOCKED_FLAGS:
                raise PermissionError(f"Blocked Gradle flag '{arg}' (arbitrary script/project override).")
            if not arg.startswith("-"):
                if not is_allowed_gradle_task(arg, allowed_set):
                    raise PermissionError(f"Unallowlisted Gradle task '{arg}'.")
    elif base == "dotnet":
        for arg in cmd_args:
            low = arg.lower()
            flag_name = low.split("=", 1)[0].split(":", 1)[0]
            if flag_name in {"--configfile", "-t", "/t", "-target", "/target", "--target"}:
                raise PermissionError(f"Blocked dotnet flag '{arg}'.")
            if low.startswith(("-p:", "/p:", "--property:")):
                if any(tok in low for tok in _DOTNET_BLOCKED_PROP_TOKENS):
                    raise PermissionError(f"Blocked MSBuild property override '{arg}'.")


def match_manifest_files(root: Path, entries: list[str]) -> list[str]:
    """Return top-level manifest filenames matching any registered StackPack manifest pattern."""
    matched: list[str] = []
    for pat in merged_manifest_patterns():
        for entry in entries:
            if fnmatch.fnmatch(entry, pat) and (root / entry).is_file() and entry not in matched:
                matched.append(entry)
    return matched


def detect_plugin_stacks(root: Path, entries: list[str]) -> dict[str, dict[str, Any]]:
    """Run custom StackPack detectors (e.g. Java/Maven/Gradle, C#/.NET) for a directory."""
    detected: dict[str, dict[str, Any]] = {}
    for pack in list_stack_packs():
        if pack.detector is None:
            continue
        info = pack.detector(root, entries)
        if info is not None:
            detected[pack.name] = info
    return detected


def run_stack_failure_parsers(lines: list[str]) -> list[dict[str, Any]]:
    """Run all registered StackPack failure parsers against ANSI-cleaned log lines."""
    results: list[dict[str, Any]] = []
    for pack in list_stack_packs():
        if pack.failure_parser is not None:
            results.extend(pack.failure_parser(lines))
    return results

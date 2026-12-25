"""Zero-dependency execution safety helpers: safe subdir/PYTHONPATH validation and macOS Seatbelt sandbox."""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path
from typing import Any

from .config import RootGuard, ServerConfig, is_blocked_sensitive_path

# Pure local build/test/lint binaries safe to confine with macOS Seatbelt (sandbox-exec).
# Excludes Aqua/GUI/socket/network-auth binaries (docker, xcodebuild, xcrun, swift, git, gh).
SANDBOX_ELIGIBLE_BINARIES = frozenset({
    "pytest",
    "python3",
    "cargo",
    "npm",
    "pnpm",
    "yarn",
    "bun",
    "npx",
    "go",
    "ruff",
    "mypy",
    "swiftlint",
    "golangci-lint",
    "ktlint",
    "make",
})

_SAFE_PY_MODULE_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*\Z")

_SENSITIVE_HOME_SUBPATHS = (
    ".ssh",
    ".aws",
    ".gnupg",
    ".kube",
    ".config/gh",
    ".config/gcloud",
)
_SENSITIVE_HOME_FILES = (
    ".netrc",
    ".git-credentials",
    ".npmrc",
    ".pypirc",
)
_CACHE_HOME_SUBPATHS = (
    ".cargo",
    ".rustup",
    ".cache",
    ".npm",
    ".pnpm-store",
    "Library/Caches",
)


def is_seatbelt_available() -> bool:
    """Return True if macOS built-in /usr/bin/sandbox-exec is available."""
    return sys.platform == "darwin" and os.path.isfile("/usr/bin/sandbox-exec")


def _sbpl_quote(path: str) -> str:
    """Escape a path string for safe inclusion inside a Seatbelt SBPL double-quoted literal."""
    if any(ch in path for ch in ("\x00", "\n", "\r")):
        raise ValueError("Control characters are not allowed in Seatbelt paths.")
    return path.replace("\\", "\\\\").replace('"', '\\"')


def build_seatbelt_profile(
    project_dir: str,
    *,
    allow_network: bool = False,
    extra_write_paths: list[str] | None = None,
) -> str:
    """Generate a macOS Seatbelt (SBPL v1) profile confining writes, secrets, and outbound network."""
    real_root = os.path.realpath(project_dir)
    home = os.path.realpath(str(Path.home()))

    lines: list[str] = [
        "(version 1)",
        "(allow default)",
    ]

    # 1. Mandatory deny reads on sensitive credential files/dirs and .env files
    deny_read_clauses: list[str] = []
    for sub in _SENSITIVE_HOME_SUBPATHS:
        deny_read_clauses.append(f'    (subpath "{_sbpl_quote(os.path.join(home, sub))}")')
    for fname in _SENSITIVE_HOME_FILES:
        deny_read_clauses.append(f'    (literal "{_sbpl_quote(os.path.join(home, fname))}")')
    deny_read_clauses.append('    (regex #"/\\.env(\\..+)?$")')
    lines.append("(deny file-read*\n" + "\n".join(deny_read_clauses) + "\n)")

    # 2. Deny writes everywhere by default, then allow only project_dir + temp + build caches
    lines.append("(deny file-write*)")
    allow_write_clauses: list[str] = [
        f'    (subpath "{_sbpl_quote(real_root)}")',
        '    (subpath "/tmp")',
        '    (subpath "/private/tmp")',
        '    (subpath "/private/var/folders")',
        '    (literal "/dev/null")',
        '    (literal "/dev/tty")',
    ]
    for sub in _CACHE_HOME_SUBPATHS:
        cand = os.path.join(home, sub)
        if os.path.isdir(cand):
            allow_write_clauses.append(f'    (subpath "{_sbpl_quote(os.path.realpath(cand))}")')
    for raw_extra in extra_write_paths or []:
        if not isinstance(raw_extra, str) or not raw_extra.strip():
            continue
        expanded = os.path.realpath(os.path.expanduser(raw_extra.strip()))
        if expanded in ("/", home) or is_blocked_sensitive_path(expanded):
            continue
        allow_write_clauses.append(f'    (subpath "{_sbpl_quote(expanded)}")')
    lines.append("(allow file-write*\n" + "\n".join(allow_write_clauses) + "\n)")

    # 3. Mandatory deny writes inside project_dir for git hooks/config and any .mcp-policy.json
    lines.append(
        "(deny file-write*\n"
        f'    (subpath "{_sbpl_quote(os.path.join(real_root, ".git", "hooks"))}")\n'
        f'    (literal "{_sbpl_quote(os.path.join(real_root, ".git", "config"))}")\n'
        f'    (literal "{_sbpl_quote(os.path.join(real_root, ".mcp-policy.json"))}")\n'
        '    (regex #"/\\.mcp-policy\\.json$")\n'
        ")"
    )

    # 4. Network isolation: default-deny outbound except localhost IPC
    if not allow_network:
        lines.append("(deny network-outbound)")
        lines.append('(allow network-outbound (remote ip "localhost:*"))')

    return "\n".join(lines) + "\n"


def wrap_command_with_seatbelt(
    cmd: list[str],
    *,
    project_dir: str,
    enabled: bool,
    allow_network: bool = False,
    extra_write_paths: list[str] | None = None,
) -> tuple[list[str], bool]:
    """Wrap an eligible local command with /usr/bin/sandbox-exec when Seatbelt sandboxing is enabled."""
    if not enabled or not cmd or not is_seatbelt_available():
        return cmd, False
    exe = os.path.basename(cmd[0])
    if exe not in SANDBOX_ELIGIBLE_BINARIES:
        return cmd, False
    profile = build_seatbelt_profile(
        project_dir,
        allow_network=allow_network,
        extra_write_paths=extra_write_paths,
    )
    return ["/usr/bin/sandbox-exec", "-p", profile, *cmd], True


def resolve_sandbox_settings(
    project_dir: str,
    config: ServerConfig,
    policy: dict[str, Any] | None = None,
) -> tuple[bool, bool, list[str]]:
    """Resolve effective (enabled, allow_network, extra_write_paths) from config + .mcp-policy.json."""
    pol_sb = policy.get("sandbox") if isinstance(policy, dict) and isinstance(policy.get("sandbox"), dict) else {}
    cfg_enabled = config.sandbox_mode_for(project_dir) == "on"
    pol_enabled = pol_sb.get("enabled") is True
    enabled = cfg_enabled or pol_enabled
    allow_network = pol_sb.get("allow_network") is True
    raw_extra = pol_sb.get("extra_write_paths")
    extra_write_paths = [str(p).strip() for p in raw_extra if isinstance(p, str) and p.strip()] if isinstance(raw_extra, list) else []
    return enabled, allow_network, extra_write_paths


def resolve_safe_subdir(project_dir: str, subdir: Any, guard: RootGuard) -> str:
    """Resolve an optional relative subdir strictly within project_dir."""
    real_root = os.path.realpath(project_dir)
    if subdir is None:
        return real_root
    if not isinstance(subdir, str):
        raise ValueError("'subdir' must be a relative path string.")
    raw = subdir.strip()
    if not raw:
        return real_root
    if any(ch in raw for ch in ("\x00", "\n", "\r")):
        raise ValueError("Invalid subdir: control characters are not allowed.")
    candidate = raw if os.path.isabs(raw) else os.path.join(real_root, raw)
    resolved = guard.resolve_dir(candidate)
    real_sub = os.path.realpath(resolved)
    if os.path.commonpath([real_sub, real_root]) != real_root:
        raise PermissionError(f"subdir '{raw}' must stay inside project_dir '{real_root}'.")
    return real_sub


def resolve_safe_pythonpath(
    raw_paths: Any,
    *,
    base_dir: str,
    project_dir: str,
    guard: RootGuard,
) -> dict[str, str] | None:
    """Validate relative PYTHONPATH entries strictly inside project_dir and return {'PYTHONPATH': ...}."""
    if raw_paths is None:
        return None
    if isinstance(raw_paths, str):
        items = [p.strip() for p in raw_paths.split(os.pathsep) if p.strip()]
    elif isinstance(raw_paths, list):
        items = [str(p).strip() for p in raw_paths if isinstance(p, str) and p.strip()]
    else:
        raise ValueError("'pythonpath' must be a relative path string or an array of relative path strings.")
    if not items:
        return None

    real_root = os.path.realpath(project_dir)
    resolved_entries: list[str] = []
    for item in items:
        if any(ch in item for ch in ("\x00", "\n", "\r")):
            raise ValueError("Invalid pythonpath entry: control characters are not allowed.")
        candidate = item if os.path.isabs(item) else os.path.join(base_dir, item)
        resolved = guard.resolve_dir(candidate)
        real_entry = os.path.realpath(resolved)
        if os.path.commonpath([real_entry, real_root]) != real_root:
            raise PermissionError(f"pythonpath entry '{item}' escapes project_dir '{real_root}'.")
        if real_entry not in resolved_entries:
            resolved_entries.append(real_entry)

    return {"PYTHONPATH": os.pathsep.join(resolved_entries)} if resolved_entries else None


def extract_policy_python_modules(policy: dict[str, Any] | None) -> frozenset[str]:
    """Return validated repo-declared allowed_python_modules from .mcp-policy.json."""
    if not isinstance(policy, dict):
        return frozenset()
    raw = policy.get("allowed_python_modules")
    if not isinstance(raw, list):
        return frozenset()
    valid: set[str] = set()
    for item in raw:
        if isinstance(item, str):
            name = item.strip()
            if name and _SAFE_PY_MODULE_RE.match(name):
                valid.add(name)
    return frozenset(valid)

"""Cross-platform onboarding (--setup) and headless CI compliance gate (--ci-check).

Zero-dependency helpers that lower adoption friction across macOS, Linux, WSL2,
and CI pipelines while defaulting MCP clients to `--profile auto` to avoid
context-window bloat.
"""

from __future__ import annotations

import json
import os
import shlex
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Sequence

from .config import BLOCKED_FILE_PATTERNS, IGNORED_DIRS
from .indexer import detect_language
from .policy import evaluate_file_compliance, load_policy
from .post_edit_pipeline import audit_policy_freshness

SUPPORTED_CLIENTS = ("claude-code", "cursor", "codex", "gemini", "vscode")
VALID_PROFILES = ("auto", "minimal", "web", "apple", "backend", "full")
MAX_CI_FILE_BYTES = 1024 * 1024  # 1 MB per source file
MAX_CI_FILES = 1000


def resolve_codeleash_binary(override: str | None = None) -> str:
    """Resolve the best CodeLeash MCP executable path for generated configs."""
    if override and override.strip():
        return override.strip()
    local_bin = Path.home() / ".local" / "bin" / "codeleash-mcp"
    if local_bin.is_file():
        return str(local_bin)
    found = shutil.which("codeleash-mcp") or shutil.which("codeleash")
    if found:
        return found
    return str(local_bin)


def _build_mcp_args(profile: str, roots: Sequence[str] | None) -> list[str]:
    args: list[str] = ["--profile", profile]
    for root in roots or ():
        cleaned = str(root or "").strip()
        if cleaned:
            args.extend(["--root", os.path.realpath(os.path.expanduser(cleaned))])
    return args


def _format_toml_array(values: Sequence[str]) -> str:
    return "[" + ", ".join(json.dumps(v) for v in values) + "]"


def _build_single_client_setup(
    client: str,
    binary: str,
    args: list[str],
) -> dict[str, Any]:
    cmd_parts = [binary, *args]
    quoted_cmd = " ".join(shlex.quote(p) for p in cmd_parts)

    if client == "claude-code":
        cli_cmd = f"claude mcp add codeleash -- {quoted_cmd}"
        snippet = json.dumps(
            {"mcpServers": {"codeleash": {"command": binary, "args": args}}},
            indent=2,
        )
        return {
            "client": client,
            "title": "Claude Code",
            "config_path": "~/.claude.json (or project .mcp.json)",
            "cli_command": cli_cmd,
            "snippet_format": "json",
            "snippet": snippet,
        }

    if client == "cursor":
        snippet = json.dumps(
            {"mcpServers": {"codeleash": {"command": binary, "args": args}}},
            indent=2,
        )
        return {
            "client": client,
            "title": "Cursor",
            "config_path": "~/.cursor/mcp.json (or project .cursor/mcp.json)",
            "cli_command": None,
            "snippet_format": "json",
            "snippet": snippet,
        }

    if client == "codex":
        cli_cmd = f"codex mcp add codeleash -- {quoted_cmd}"
        snippet = (
            "[mcp_servers.codeleash]\n"
            f"command = {json.dumps(binary)}\n"
            f"args = {_format_toml_array(args)}\n"
        )
        return {
            "client": client,
            "title": "OpenAI Codex CLI",
            "config_path": "~/.codex/config.toml",
            "cli_command": cli_cmd,
            "snippet_format": "toml",
            "snippet": snippet,
        }

    if client == "gemini":
        snippet = json.dumps(
            {"mcpServers": {"codeleash": {"command": binary, "args": args}}},
            indent=2,
        )
        return {
            "client": client,
            "title": "Gemini CLI / Desktop",
            "config_path": "~/.gemini/settings.json",
            "cli_command": None,
            "snippet_format": "json",
            "snippet": snippet,
        }

    if client == "vscode":
        snippet = json.dumps(
            {"servers": {"codeleash": {"type": "stdio", "command": binary, "args": args}}},
            indent=2,
        )
        return {
            "client": client,
            "title": "VS Code / GitHub Copilot",
            "config_path": ".vscode/mcp.json",
            "cli_command": None,
            "snippet_format": "json",
            "snippet": snippet,
        }

    raise ValueError(f"Unsupported client '{client}'. Choose one of: {', '.join(SUPPORTED_CLIENTS)}, all.")


def generate_client_setup(
    client: str,
    *,
    binary_path: str | None = None,
    profile: str = "auto",
    roots: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Generate ready-to-paste MCP client configuration snippets."""
    norm_client = str(client or "all").strip().lower()
    if norm_client != "all" and norm_client not in SUPPORTED_CLIENTS:
        raise ValueError(
            f"Unsupported client '{client}'. Supported: {', '.join(SUPPORTED_CLIENTS)}, all."
        )
    norm_profile = str(profile or "auto").strip().lower()
    if norm_profile not in VALID_PROFILES:
        raise ValueError(
            f"Unsupported profile '{profile}'. Supported: {', '.join(VALID_PROFILES)}."
        )

    binary = resolve_codeleash_binary(binary_path)
    args = _build_mcp_args(norm_profile, roots)
    targets = list(SUPPORTED_CLIENTS) if norm_client == "all" else [norm_client]
    configs = [_build_single_client_setup(name, binary, args) for name in targets]

    return {
        "ok": True,
        "platform": sys.platform,
        "binary": binary,
        "profile": norm_profile,
        "args": args,
        "clients": configs,
    }


def render_setup_text(payload: dict[str, Any]) -> str:
    """Format client setup payload into clean copy-pasteable terminal output."""
    lines = [
        f"CodeLeash MCP Setup (profile: {payload['profile']}, platform: {payload['platform']})",
        f"Binary: {payload['binary']}",
        "",
    ]
    for item in payload.get("clients", []):
        lines.append(f"=== {item['title']} ===")
        lines.append(f"Config path: {item['config_path']}")
        if item.get("cli_command"):
            lines.append(f"One-line CLI: {item['cli_command']}")
        lines.append(f"Config ({item['snippet_format']}):")
        lines.append(item["snippet"].rstrip())
        lines.append("")
    lines.append("Tip: --profile auto loads only tools relevant to your repo stack to keep agent context lean.")
    return "\n".join(lines)


def _is_blocked_rel_path(rel_path: str) -> bool:
    norm = rel_path.replace("\\", "/")
    return any(pat.search(norm) for pat in BLOCKED_FILE_PATTERNS)


def _discover_ci_files(project_dir: str, explicit_files: Sequence[str] | None) -> list[str]:
    root = Path(project_dir)
    if explicit_files:
        resolved: list[str] = []
        for raw in explicit_files:
            candidate = Path(raw)
            full = candidate if candidate.is_absolute() else (root / candidate)
            if full.is_file():
                try:
                    rel = full.resolve().relative_to(root.resolve()).as_posix()
                except ValueError:
                    continue
                if not _is_blocked_rel_path(rel):
                    resolved.append(rel)
        return sorted(set(resolved))

    # Prefer `git ls-files` when inside a git repo so untracked build artifacts are skipped
    git_bin = shutil.which("git")
    if git_bin and (root / ".git").exists():
        try:
            proc = subprocess.run(
                [git_bin, "ls-files", "-z"],
                cwd=project_dir,
                capture_output=True,
                timeout=15,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout:
                tracked = [
                    p for p in proc.stdout.decode("utf-8", errors="ignore").split("\x00")
                    if p
                ]
                selected: list[str] = []
                for rel in tracked:
                    if _is_blocked_rel_path(rel):
                        continue
                    parts = set(Path(rel).parts[:-1])
                    if parts & IGNORED_DIRS:
                        continue
                    if detect_language(rel) != "unknown" or rel.endswith(".mcp-policy.json"):
                        selected.append(rel)
                    if len(selected) >= MAX_CI_FILES:
                        break
                return sorted(selected)
        except Exception:
            pass

    discovered: list[str] = []
    for dirpath, dirnames, filenames in os.walk(project_dir):
        dirnames[:] = sorted(d for d in dirnames if d not in IGNORED_DIRS)
        for fname in sorted(filenames):
            full = Path(dirpath) / fname
            rel = full.relative_to(root).as_posix()
            if _is_blocked_rel_path(rel):
                continue
            if detect_language(rel) != "unknown" or fname == ".mcp-policy.json":
                discovered.append(rel)
            if len(discovered) >= MAX_CI_FILES:
                return discovered
    return discovered


def run_ci_check(
    project_dir: str,
    *,
    files: Sequence[str] | None = None,
    check_duplicates: bool = False,
    check_freshness: bool = True,
    fail_on_stale_policy: bool = False,
) -> tuple[dict[str, Any], int]:
    """Run headless deterministic compliance + policy freshness checks for CI/Linux/macOS."""
    resolved_dir = os.path.realpath(os.path.expanduser(project_dir or "."))
    if not os.path.isdir(resolved_dir):
        return (
            {
                "ok": False,
                "error": f"Directory does not exist: {resolved_dir}",
                "project_dir": resolved_dir,
            },
            1,
        )

    root_policy = load_policy(resolved_dir)
    target_files = _discover_ci_files(resolved_dir, files)

    errors: list[dict[str, Any]] = []
    warnings: list[dict[str, Any]] = []
    files_checked = 0
    files_skipped = 0

    for rel_path in target_files:
        full_path = Path(resolved_dir) / rel_path
        try:
            real_full = os.path.realpath(str(full_path))
            if real_full != resolved_dir and not real_full.startswith(resolved_dir + os.sep):
                files_skipped += 1
                continue
            if not full_path.is_file() or full_path.stat().st_size > MAX_CI_FILE_BYTES:
                files_skipped += 1
                continue
            source = full_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            files_skipped += 1
            continue

        file_policy = load_policy(resolved_dir, rel_path=rel_path)
        res = evaluate_file_compliance(
            resolved_dir,
            rel_path,
            source,
            policy=file_policy,
            run_duplicate_check=check_duplicates,
            skip_sync=True,
        )
        files_checked += 1
        errors.extend(res.get("errors", []))
        warnings.extend(res.get("warnings", []))

    freshness: dict[str, Any] | None = None
    if check_freshness:
        freshness = audit_policy_freshness(resolved_dir, root_policy)

    freshness_failed = bool(
        fail_on_stale_policy and freshness is not None and not freshness.get("ok", True)
    )
    ok = len(errors) == 0 and not freshness_failed

    report: dict[str, Any] = {
        "ok": ok,
        "platform": sys.platform,
        "project_dir": resolved_dir,
        "files_checked": files_checked,
        "files_skipped": files_skipped,
        "truncated": len(target_files) >= MAX_CI_FILES,
        "error_count": len(errors),
        "warning_count": len(warnings),
        "errors": errors,
        "warnings": warnings,
        "freshness": freshness,
    }
    return report, (0 if ok else 1)


def render_ci_check_text(report: dict[str, Any]) -> str:
    """Format CI check results into concise terminal/GitHub Actions output."""
    if report.get("error"):
        return f"[CodeLeash CI] FAIL: {report['error']}"

    status = "PASS" if report.get("ok") else "FAIL"
    lines = [
        f"[CodeLeash CI] {status} — {report.get('project_dir')}",
        (
            f"Files checked: {report.get('files_checked', 0)} "
            f"(skipped: {report.get('files_skipped', 0)}) | "
            f"Errors: {report.get('error_count', 0)} | "
            f"Warnings: {report.get('warning_count', 0)}"
        ),
    ]
    for err in report.get("errors", [])[:30]:
        lines.append(
            f"  ERROR [{err.get('rule_id', 'rule')}] {err.get('file', '?')}:{err.get('line', 1)} — {err.get('message', '')}"
        )
    for warn in report.get("warnings", [])[:15]:
        lines.append(
            f"  WARN  [{warn.get('rule_id', 'rule')}] {warn.get('file', '?')}:{warn.get('line', 1)} — {warn.get('message', '')}"
        )
    freshness = report.get("freshness")
    if isinstance(freshness, dict):
        f_issues = freshness.get("issues", [])
        lines.append(f"Policy freshness: {'OK' if freshness.get('ok', True) else f'{len(f_issues)} issue(s)'}")
        for issue in f_issues[:10]:
            lines.append(f"  STALE [{issue.get('kind', 'policy')}] {issue.get('detail', '')}")
    return "\n".join(lines)

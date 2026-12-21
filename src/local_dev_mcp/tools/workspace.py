"""Workspace inspection, multi-stack project detection, file reading, search, and general verifier."""

from __future__ import annotations

import fnmatch
import itertools
import json
import os
import re
import shutil
from pathlib import Path
from typing import Any

from ..config import (
    IGNORED_DIRS,
    MAX_READ_FILE_BYTES,
    MAX_READ_FILE_LINES,
    build_macos_path,
    is_blocked_sensitive_path,
    redact_secrets,
)
from ..failure_parser import parse_test_failures
from ..lessons import LessonStore
from ..quality_gate import QualityGateStore, compute_workspace_fingerprint
from ..registry import Registry, ToolContext
from ..workflow import build_next_action

# Note: docker compose mutations are intentionally excluded here so they always go through docker.py guardrails.
ALLOWED_VERIFIERS: dict[str, list[str] | None] = {
    "pytest": None,
    "python3": ["-m"],
    "swift": ["test", "build", "package"],
    "swiftc": None,
    "npm": ["test", "run"],
    "pnpm": ["test", "run"],
    "yarn": ["test", "run"],
    "bun": ["test", "run"],
    "npx": ["vitest", "jest", "tsc", "eslint", "biome", "next", "vite"],
    "go": ["test", "vet", "build"],
    "cargo": ["test", "check", "clippy", "build"],
    "ruff": ["check"],
    "docker": ["ps", "images", "version", "info"],
}

ALLOWED_PYTHON_MODULES = frozenset({"unittest", "pytest", "py_compile", "mypy", "ruff"})

COMPOSE_FILENAMES = ("compose.yaml", "compose.yml", "docker-compose.yaml", "docker-compose.yml")
MONOREPO_CONTAINER_DIRS = ("services", "apps", "packages", "libs", "backend", "frontend", "mobile", "ios")
_MAX_SUBPROJECTS = 24


def _detect_subproject_entry(sub_dir: Path, root: Path) -> dict[str, Any] | None:
    """Lightweight per-service stack & Dockerfile detector for monorepo subdirectories."""
    if not sub_dir.is_dir():
        return None
    try:
        sub_entries = sorted(p.name for p in sub_dir.iterdir())
    except OSError:
        return None

    sub_stacks: list[str] = []
    sub_dockerfiles = [e for e in sub_entries if e == "Dockerfile" or e.startswith("Dockerfile.")]
    sub_compose = [f for f in COMPOSE_FILENAMES if (sub_dir / f).is_file()]
    if sub_dockerfiles or sub_compose:
        sub_stacks.append("docker")

    has_xcode = any(e.endswith((".xcworkspace", ".xcodeproj")) for e in sub_entries) or (sub_dir / "Package.swift").is_file()
    if has_xcode:
        sub_stacks.append("xcode/swift")

    sub_pm: str | None = None
    if (sub_dir / "package.json").is_file():
        sub_stacks.append("nodejs")
        if (sub_dir / "pnpm-lock.yaml").is_file():
            sub_pm = "pnpm"
        elif (sub_dir / "yarn.lock").is_file():
            sub_pm = "yarn"
        elif (sub_dir / "bun.lockb").is_file() or (sub_dir / "bun.lock").is_file():
            sub_pm = "bun"
        else:
            sub_pm = "npm"

    if (sub_dir / "pyproject.toml").is_file() or (sub_dir / "requirements.txt").is_file() or (sub_dir / "setup.py").is_file():
        sub_stacks.append("python")
    if (sub_dir / "go.mod").is_file():
        sub_stacks.append("go")
    if (sub_dir / "Cargo.toml").is_file():
        sub_stacks.append("rust")

    if not sub_stacks:
        return None

    rel = os.path.relpath(str(sub_dir), str(root)).replace(os.sep, "/")
    info: dict[str, Any] = {
        "path": rel,
        "stacks": sub_stacks,
    }
    if sub_dockerfiles:
        info["dockerfiles"] = sub_dockerfiles
    if sub_compose:
        info["compose_files"] = sub_compose
    if sub_pm:
        info["package_manager"] = sub_pm
    return info


def _scan_monorepo_subprojects(root: Path) -> list[dict[str, Any]]:
    """Scan common monorepo container directories (services/*, apps/*, packages/*, etc.) up to 2 levels deep."""
    found: list[dict[str, Any]] = []
    seen_paths: set[str] = set()

    for container_name in MONOREPO_CONTAINER_DIRS:
        container = root / container_name
        if not container.is_dir():
            continue
        direct = _detect_subproject_entry(container, root)
        if direct is not None and direct["path"] not in seen_paths:
            seen_paths.add(direct["path"])
            found.append(direct)
            if len(found) >= _MAX_SUBPROJECTS:
                break
        try:
            children = sorted(p for p in container.iterdir() if p.is_dir() and p.name not in IGNORED_DIRS and not p.name.startswith("."))
        except OSError:
            children = []
        for child in children:
            entry = _detect_subproject_entry(child, root)
            if entry is not None and entry["path"] not in seen_paths:
                seen_paths.add(entry["path"])
                found.append(entry)
                if len(found) >= _MAX_SUBPROJECTS:
                    return found
    return found


def detect_project_stacks(project_dir: str) -> dict[str, Any]:
    """Detect Xcode/Swift, Node.js, Docker, Python, Go, Rust stacks in a project directory and monorepo subprojects."""
    root = Path(project_dir)
    entries = sorted(p.name for p in root.iterdir()) if root.is_dir() else []

    workspaces = [e for e in entries if e.endswith(".xcworkspace")]
    xcodeproj = [e for e in entries if e.endswith(".xcodeproj")]
    has_swift_pm = (root / "Package.swift").is_file()

    pkg_json_path = root / "package.json"
    node_info: dict[str, Any] | None = None
    if pkg_json_path.is_file():
        pm = "npm"
        if (root / "pnpm-lock.yaml").is_file():
            pm = "pnpm"
        elif (root / "yarn.lock").is_file():
            pm = "yarn"
        elif (root / "bun.lockb").is_file() or (root / "bun.lock").is_file():
            pm = "bun"
        try:
            pkg = json.loads(pkg_json_path.read_text(encoding="utf-8"))
        except Exception:
            pkg = {}
        deps = {**pkg.get("dependencies", {}), **pkg.get("devDependencies", {})}
        frameworks = [
            fw
            for fw, dep in (
                ("next.js", "next"),
                ("react", "react"),
                ("vue", "vue"),
                ("nuxt", "nuxt"),
                ("vite", "vite"),
                ("nestjs", "@nestjs/core"),
                ("express", "express"),
                ("fastify", "fastify"),
                ("typescript", "typescript"),
                ("vitest", "vitest"),
                ("jest", "jest"),
                ("playwright", "@playwright/test"),
                ("prisma", "prisma"),
                ("tailwindcss", "tailwindcss"),
            )
            if dep in deps
        ]
        node_info = {
            "name": pkg.get("name"),
            "package_manager": pm,
            "frameworks": frameworks,
            "scripts": list((pkg.get("scripts") or {}).keys()),
            "workspaces": pkg.get("workspaces"),
        }

    compose_files = [f for f in COMPOSE_FILENAMES if (root / f).is_file()]
    dockerfiles = [e for e in entries if e == "Dockerfile" or e.startswith("Dockerfile.")]
    docker_info: dict[str, Any] | None = None
    if compose_files or dockerfiles:
        docker_info = {
            "compose_files": compose_files,
            "dockerfiles": dockerfiles,
        }

    other_stacks: list[str] = []
    if (root / "pyproject.toml").is_file() or (root / "requirements.txt").is_file():
        other_stacks.append("python")
    if (root / "go.mod").is_file():
        other_stacks.append("go")
    if (root / "Cargo.toml").is_file():
        other_stacks.append("rust")

    stacks: list[str] = []
    if workspaces or xcodeproj or has_swift_pm:
        stacks.append("xcode/swift")
    if node_info is not None:
        stacks.append("nodejs")
    if docker_info is not None:
        stacks.append("docker")
    stacks.extend(other_stacks)

    subprojects = _scan_monorepo_subprojects(root) if root.is_dir() else []
    service_dockerfiles: list[str] = []
    for sub in subprojects:
        for st in sub["stacks"]:
            if st not in stacks:
                stacks.append(st)
        for df in sub.get("dockerfiles") or []:
            service_dockerfiles.append(f"{sub['path']}/{df}")

    if service_dockerfiles:
        if docker_info is None:
            docker_info = {"compose_files": [], "dockerfiles": [], "service_dockerfiles": service_dockerfiles}
        else:
            docker_info["service_dockerfiles"] = service_dockerfiles

    return {
        "project_dir": project_dir,
        "stacks": stacks,
        "xcode": {
            "workspaces": workspaces,
            "projects": xcodeproj,
            "has_package_swift": has_swift_pm,
        }
        if (workspaces or xcodeproj or has_swift_pm)
        else None,
        "nodejs": node_info,
        "docker": docker_info,
        "subprojects": subprojects,
        "top_level_entries": [e for e in entries if e not in IGNORED_DIRS][:60],
    }


def _handle_list_allowed_roots(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    roots = ctx.guard.roots()
    root_summaries = []
    for r in roots:
        info = detect_project_stacks(r)
        root_summaries.append({"path": r, "stacks": info["stacks"]})
    return {
        "ok": True,
        "allowed_roots": roots,
        "root_details": root_summaries,
        "developer_dir": ctx.config.developer_dir,
        "config_path": str(ctx.config.config_path),
        "audit_log_path": str(ctx.config.audit_log_path),
    }


def _handle_detect_project(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    project_dir = ctx.guard.resolve_dir(args.get("project_dir", ""))
    return {"ok": True, **detect_project_stacks(project_dir)}


def _handle_project_overview(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    project_dir = ctx.guard.resolve_dir(args.get("project_dir", ""))
    detected = detect_project_stacks(project_dir)
    root = Path(project_dir)

    manifest_names = [
        "AGENTS.md",
        "CLAUDE.md",
        "ARCHITECTURE.md",
        ".agent/rules/README.md",
        "README.md",
        "package.json",
        "compose.yaml",
        "compose.yml",
        "docker-compose.yaml",
        "docker-compose.yml",
        "Dockerfile",
        "Package.swift",
        "pyproject.toml",
        "Cargo.toml",
        "go.mod",
    ]
    manifests: dict[str, str] = {}
    max_chars_per_file = int(args.get("max_chars_per_file", 4000))
    for name in manifest_names:
        p = root / name
        if p.is_file():
            try:
                text = redact_secrets(p.read_text(encoding="utf-8", errors="replace"))
                if len(text) > max_chars_per_file:
                    text = text[:max_chars_per_file] + "\n... [truncated]"
                manifests[name] = text
            except Exception as exc:
                manifests[name] = f"<read error: {exc}>"

    return {
        "ok": True,
        "detection": detected,
        "manifests": manifests,
    }


def _handle_find_files(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    project_dir = ctx.guard.resolve_dir(args.get("project_dir", ""))
    pattern = args.get("pattern", "*")
    max_results = max(1, min(int(args.get("max_results", 100)), 500))
    max_depth = max(1, min(int(args.get("max_depth", 8)), 15))

    matches: list[str] = []
    base_depth = project_dir.rstrip(os.sep).count(os.sep)

    for dirpath, dirnames, filenames in os.walk(project_dir):
        depth = dirpath.rstrip(os.sep).count(os.sep) - base_depth
        dirnames[:] = sorted(d for d in dirnames if d not in IGNORED_DIRS)
        if depth >= max_depth:
            dirnames[:] = []
        for fn in sorted(filenames):
            rel = os.path.relpath(os.path.join(dirpath, fn), project_dir)
            if fnmatch.fnmatch(fn, pattern) or fnmatch.fnmatch(rel, pattern):
                matches.append(rel)
                if len(matches) >= max_results:
                    return {
                        "ok": True,
                        "project_dir": project_dir,
                        "pattern": pattern,
                        "count": len(matches),
                        "truncated": True,
                        "files": matches,
                    }

    return {
        "ok": True,
        "project_dir": project_dir,
        "pattern": pattern,
        "count": len(matches),
        "truncated": False,
        "files": matches,
    }


def _handle_read_file(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    base_dir = ctx.guard.resolve_dir(args["project_dir"]) if args.get("project_dir") else None
    file_path = ctx.guard.resolve_file(args.get("file_path", ""), base_dir=base_dir)
    start_line = max(1, int(args.get("start_line", 1)))
    end_line = int(args.get("end_line", start_line + 199))
    if end_line < start_line:
        raise ValueError("end_line must be >= start_line")
    if end_line - start_line + 1 > MAX_READ_FILE_LINES:
        end_line = start_line + MAX_READ_FILE_LINES - 1

    size = os.path.getsize(file_path)
    if size > MAX_READ_FILE_BYTES:
        raise ValueError(f"File too large to read ({size} bytes > {MAX_READ_FILE_BYTES} bytes limit).")

    with open(file_path, "rb") as bf:
        sample = bf.read(4096)
        if b"\x00" in sample:
            raise ValueError("Refusing to read binary file.")

    numbered: list[str] = []
    actual_end = start_line - 1
    with open(file_path, "r", encoding="utf-8", errors="replace") as f:
        for idx, line in enumerate(itertools.islice(f, start_line - 1, end_line), start=start_line):
            numbered.append(f"{idx}: {redact_secrets(line.rstrip(chr(10)))}")
            actual_end = idx

    result: dict[str, Any] = {
        "ok": True,
        "file_path": file_path,
        "start_line": start_line,
        "end_line": max(start_line, actual_end) if numbered else 0,
        "lines_returned": len(numbered),
        "file_size_bytes": size,
        "content": "\n".join(numbered),
    }

    # Pre-flight guidance: attach scoped compliance rules if project has a policy
    policy_root = base_dir
    if policy_root is None:
        for root in ctx.guard.roots():
            try:
                if os.path.commonpath([file_path, root]) == root:
                    policy_root = root
                    break
            except ValueError:
                continue
    if policy_root:
        from ..policy import get_scoped_rules_for_file, load_policy

        rel_path = os.path.relpath(file_path, policy_root).replace(os.sep, "/")
        scoped = get_scoped_rules_for_file(rel_path, load_policy(policy_root, rel_path=rel_path))
        if scoped:
            result["scoped_rules"] = scoped
        past_bugs = LessonStore(state_dir=ctx.config.audit_log_path.parent).match_for_file(policy_root, rel_path, limit=2)
        if past_bugs:
            result["past_bug_warnings"] = past_bugs

    return result


def _handle_grep_code(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    project_dir = ctx.guard.resolve_dir(args.get("project_dir", ""))
    query = args.get("query", "")
    if not query or not isinstance(query, str):
        raise ValueError("Missing required parameter: query.")
    is_regex = bool(args.get("is_regex", False))
    case_insensitive = bool(args.get("case_insensitive", True))
    file_glob = args.get("file_glob")
    max_matches = max(1, min(int(args.get("max_matches", 80)), 250))

    enriched_path = build_macos_path(ctx.config.extra_paths)
    rg_bin = shutil.which("rg", path=enriched_path)
    if rg_bin:
        cmd = [rg_bin, "--line-number", "--no-heading", "--color", "never", "--max-count", "20"]
        if case_insensitive:
            cmd.append("-i")
        if not is_regex:
            cmd.append("-F")
        if file_glob:
            cmd.extend(["--glob", str(file_glob)])
        for ig in ("node_modules", ".git", ".build", "DerivedData", "dist", ".next"):
            cmd.extend(["--glob", f"!{ig}/**"])
        if not ctx.config.allow_dotenv_read:
            for sensitive_glob in ("!.env*", "!*.pem", "!*.key", "!*.p12", "!*.pfx", "!secrets.*"):
                cmd.extend(["--glob", sensitive_glob])
        cmd.extend(["--", query, "."])
        res = ctx.runner.run(cmd, cwd=project_dir, timeout_sec=30, req_id=ctx.req_id)
        if res.get("exit_code") not in (0, 1):
            return {
                "ok": False,
                "engine": "rg",
                "error": res.get("stderr") or res.get("error") or "ripgrep search failed",
            }
        lines = [ln for ln in (res.get("stdout") or "").splitlines() if ln.strip()][:max_matches]
        return {
            "ok": True,
            "engine": "rg",
            "project_dir": project_dir,
            "query": query,
            "match_count": len(lines),
            "matches": lines,
        }

    # Pure-Python fallback
    flags = re.IGNORECASE if case_insensitive else 0
    pattern = re.compile(query if is_regex else re.escape(query), flags)
    matches: list[str] = []
    for dirpath, dirnames, filenames in os.walk(project_dir):
        dirnames[:] = sorted(d for d in dirnames if d not in IGNORED_DIRS)
        for fn in sorted(filenames):
            if file_glob and not fnmatch.fnmatch(fn, file_glob):
                continue
            full = os.path.join(dirpath, fn)
            if not ctx.config.allow_dotenv_read and is_blocked_sensitive_path(full):
                continue
            rel = os.path.relpath(full, project_dir)
            try:
                if os.path.getsize(full) > 512_000:
                    continue
                with open(full, "r", encoding="utf-8", errors="ignore") as f:
                    for lineno, line in enumerate(f, start=1):
                        if pattern.search(line):
                            matches.append(f"{rel}:{lineno}:{redact_secrets(line.rstrip())}")
                            if len(matches) >= max_matches:
                                return {
                                    "ok": True,
                                    "engine": "python",
                                    "project_dir": project_dir,
                                    "query": query,
                                    "match_count": len(matches),
                                    "truncated": True,
                                    "matches": matches,
                                }
            except Exception:
                continue

    return {
        "ok": True,
        "engine": "python",
        "project_dir": project_dir,
        "query": query,
        "match_count": len(matches),
        "truncated": False,
        "matches": matches,
    }


def _handle_run_verify(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    project_dir = ctx.guard.resolve_dir(args.get("project_dir", ""))
    binary = args.get("binary", "")
    cmd_args = args.get("args") or []
    if binary not in ALLOWED_VERIFIERS:
        raise PermissionError(
            f"Binary '{binary}' is not allowlisted. Allowed: {sorted(ALLOWED_VERIFIERS.keys())}"
        )
    if not isinstance(cmd_args, list) or not all(isinstance(a, str) for a in cmd_args):
        raise ValueError("'args' must be an array of strings.")

    allowed_subs = ALLOWED_VERIFIERS[binary]
    if allowed_subs is not None:
        if not cmd_args or cmd_args[0] not in allowed_subs:
            raise PermissionError(
                f"Subcommand for '{binary}' must be one of {allowed_subs}."
            )
    if binary == "python3":
        if len(cmd_args) < 2 or cmd_args[1] not in ALLOWED_PYTHON_MODULES:
            raise PermissionError(
                f"python3 -m module must be one of {sorted(ALLOWED_PYTHON_MODULES)}."
            )

    safe_args = ctx.guard.validate_args(cmd_args, project_dir)
    res = ctx.runner.run(
        [binary, *safe_args],
        cwd=project_dir,
        timeout_sec=int(args.get("timeout_sec", 180)),
        use_xcode_env=binary in {"swift", "swiftc"},
        req_id=ctx.req_id,
        on_progress=ctx.on_progress,
        progress_label=f"Running {binary}",
    )
    fp = compute_workspace_fingerprint(project_dir, ctx.runner)
    gate = QualityGateStore(state_dir=ctx.config.audit_log_path.parent)
    if res.get("ok"):
        gate.record(
            project_dir=project_dir,
            kind="verify",
            fingerprint=fp["fingerprint"],
            passed=True,
            detail=f"{binary} {' '.join(safe_args[:4])}".strip(),
        )
    else:
        combined = f"{res.get('stdout') or ''}\n{res.get('stderr') or ''}"
        parsed = parse_test_failures(combined)
        res["parsed_failures"] = parsed
        known = LessonStore(state_dir=ctx.config.audit_log_path.parent).match_for_failures(project_dir, parsed, limit=2)
        if known:
            res["known_bug_matches"] = known
        first = parsed["failures"][0] if parsed["failures"] else None
        if first and first.get("file"):
            ln = int(first.get("line") or 1)
            res["next_action"] = build_next_action(
                action="call_tool",
                tool="read_file",
                args={
                    "project_dir": project_dir,
                    "file_path": first["file"],
                    "start_line": max(1, ln - 15),
                    "end_line": ln + 25,
                },
                ask_user=False,
                reason="Read the first failing location from parsed_failures, fix the bug with apply_patch, and re-run verification without asking the user.",
            )
        else:
            res["next_action"] = build_next_action(
                action="fix_and_retry",
                recommended_tools=["read_file", "apply_patch", "run_verify"],
                ask_user=False,
                reason="Inspect the error output, fix the root cause, and re-run verification automatically.",
            )
    return res


def register(registry: Registry) -> None:
    registry.register_tool(
        name="list_allowed_roots",
        description="List approved local folders, detected stacks, and Xcode DEVELOPER_DIR configuration.",
        input_schema={"type": "object", "properties": {}, "additionalProperties": False},
        annotations={"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        handler=_handle_list_allowed_roots,
    )
    registry.register_tool(
        name="detect_project",
        description="Auto-detect stacks (Xcode/Swift, Node.js, Docker/Compose, Python, Go, Rust) in an approved folder, including per-service subprojects and Dockerfiles under services/*, apps/*, and packages/*.",
        input_schema={
            "type": "object",
            "properties": {"project_dir": {"type": "string"}},
            "required": ["project_dir"],
        },
        annotations={"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        handler=_handle_detect_project,
    )
    registry.register_tool(
        name="project_overview",
        description="Read key project manifests and agent guardrails (AGENTS.md, CLAUDE.md, ARCHITECTURE.md, .agent/rules/README.md, README.md, package.json, docker-compose.yml, Dockerfile, Package.swift, pyproject.toml, Cargo.toml, go.mod) in one call.",
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "max_chars_per_file": {"type": "integer", "default": 4000},
            },
            "required": ["project_dir"],
        },
        annotations={"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        handler=_handle_project_overview,
    )
    registry.register_tool(
        name="find_files",
        description="Find files matching a glob pattern inside an approved project folder (skips node_modules, .git, DerivedData, .build).",
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "pattern": {"type": "string", "default": "*"},
                "max_depth": {"type": "integer", "default": 8},
                "max_results": {"type": "integer", "default": 100},
            },
            "required": ["project_dir"],
        },
        annotations={"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        handler=_handle_find_files,
    )
    registry.register_tool(
        name="read_file",
        description="Read a line range from a source/config file inside an approved folder (blocks .env, binary, >5MB, and private keys).",
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string", "description": "Optional base approved folder for relative file_path."},
                "file_path": {"type": "string"},
                "start_line": {"type": "integer", "default": 1},
                "end_line": {"type": "integer", "default": 200},
            },
            "required": ["file_path"],
        },
        annotations={"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        handler=_handle_read_file,
    )
    registry.register_tool(
        name="grep_code",
        description="Search for text or regex across an approved project folder (uses ripgrep if installed; skips .env and secret files).",
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "query": {"type": "string"},
                "is_regex": {"type": "boolean", "default": False},
                "case_insensitive": {"type": "boolean", "default": True},
                "file_glob": {"type": "string", "description": "Optional filename glob, e.g. '*.swift' or '*.ts'."},
                "max_matches": {"type": "integer", "default": 80},
            },
            "required": ["project_dir", "query"],
        },
        annotations={"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        handler=_handle_grep_code,
    )
    registry.register_tool(
        name="run_verify",
        description="Run an allowlisted verification command (pytest, swift, npm, pnpm, yarn, bun, npx, go, cargo, ruff, docker read-only) in an approved folder.",
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "binary": {"type": "string", "enum": sorted(ALLOWED_VERIFIERS.keys())},
                "args": {"type": "array", "items": {"type": "string"}},
                "timeout_sec": {"type": "integer", "default": 180},
            },
            "required": ["project_dir", "binary"],
        },
        annotations={"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": False},
        handler=_handle_run_verify,
    )

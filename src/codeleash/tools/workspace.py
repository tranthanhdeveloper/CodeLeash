"""Workspace inspection, multi-stack project detection, file reading, search, and general verifier."""

from __future__ import annotations

import base64
import fnmatch
import itertools
import json
import os
import re
import shutil
import struct
import subprocess
import tempfile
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
from ..failure_parser import parse_test_failures, select_primary_failure_target
from ..gc import (
    DEFAULT_CHECKPOINT_TTL_DAYS,
    DEFAULT_INDEX_TTL_DAYS,
    DEFAULT_JOB_TTL_DAYS,
    DEFAULT_MAX_CHECKPOINTS_PER_PROJECT,
    DEFAULT_MAX_JOB_FILES,
    DEFAULT_MAX_TEMP_FILES,
    DEFAULT_TEMP_TTL_DAYS,
    run_state_gc,
    temp_screenshots_dir,
)
from ..lessons import LessonStore
from ..policy import load_policy
from ..quality_gate import QualityGateStore, compute_workspace_fingerprint
from ..registry import Registry, ToolContext
from ..sandbox import (
    extract_policy_python_modules,
    resolve_safe_pythonpath,
    resolve_safe_subdir,
    resolve_sandbox_settings,
)
from ..stacks import (
    detect_plugin_stacks,
    is_allowed_stack_subcommand,
    match_manifest_files,
    merged_local_wrappers,
    merged_verifiers,
    resolve_safe_local_wrapper,
    validate_stack_command_args,
)
from ..workflow import build_next_action

# Note: docker compose mutations are intentionally excluded here so they always go through docker.py guardrails.
ALLOWED_VERIFIERS: dict[str, list[str] | None] = merged_verifiers()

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
    plugin_sub = detect_plugin_stacks(sub_dir, sub_entries)
    for st_name in plugin_sub:
        if st_name not in sub_stacks:
            sub_stacks.append(st_name)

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

    plugin_stacks = detect_plugin_stacks(root, entries)
    for st_name in plugin_stacks:
        if st_name not in other_stacks:
            other_stacks.append(st_name)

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
        **{k: v for k, v in plugin_stacks.items() if k not in {"xcode", "nodejs", "docker"}},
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
        ".codeleash/context.md",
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
    entries = sorted(p.name for p in root.iterdir()) if root.is_dir() else []
    for extra in match_manifest_files(root, entries):
        if extra not in manifest_names:
            manifest_names.append(extra)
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
        try:
            past_bugs = LessonStore(state_dir=ctx.config.audit_log_path.parent).match_for_file(policy_root, rel_path, limit=2)
            if past_bugs:
                result["past_bug_warnings"] = past_bugs
        except Exception as exc:
            from ..runner import log_stderr

            log_stderr(f"read_file lesson lookup skipped for {rel_path}: {exc}")

    return result


_ALLOWED_IMAGE_MIMES: dict[str, str] = {
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".webp": "image/webp",
}


def _verify_image_magic_and_dimensions(data: bytes, ext: str) -> tuple[str, int | None, int | None]:
    """Validate actual file header magic bytes and extract (mime_type, width, height) using stdlib only."""
    if ext == ".png":
        if len(data) < 24 or not data.startswith(b"\x89PNG\r\n\x1a\n"):
            raise ValueError("File content is not a valid PNG image (magic header mismatch).")
        w, h = struct.unpack(">II", data[16:24])
        return "image/png", int(w), int(h)
    if ext in (".jpg", ".jpeg"):
        if len(data) < 4 or not data.startswith(b"\xff\xd8\xff"):
            raise ValueError("File content is not a valid JPEG image (magic header mismatch).")
        w_val: int | None = None
        h_val: int | None = None
        i = 2
        n = len(data)
        while i + 4 <= n:
            if data[i] != 0xFF:
                break
            while i < n and data[i] == 0xFF:
                i += 1
            if i >= n:
                break
            marker = data[i]
            i += 1
            if marker in (0xD8, 0xD9) or (0xD0 <= marker <= 0xD7):
                continue
            if i + 2 > n:
                break
            seg_len = struct.unpack(">H", data[i : i + 2])[0]
            if seg_len < 2 or i + seg_len > n:
                break
            if marker in (0xC0, 0xC1, 0xC2, 0xC3) and seg_len >= 7:
                h_val, w_val = struct.unpack(">HH", data[i + 3 : i + 7])
                break
            i += seg_len
        return "image/jpeg", w_val, h_val
    if ext == ".webp":
        if len(data) < 16 or data[0:4] != b"RIFF" or data[8:12] != b"WEBP":
            raise ValueError("File content is not a valid WebP image (magic header mismatch).")
        chunk = data[12:16]
        w_val = None
        h_val = None
        if chunk == b"VP8X" and len(data) >= 30:
            w_val = 1 + int.from_bytes(data[24:27], "little")
            h_val = 1 + int.from_bytes(data[27:30], "little")
        elif chunk == b"VP8 " and len(data) >= 30:
            w_val = struct.unpack("<H", data[26:28])[0] & 0x3FFF
            h_val = struct.unpack("<H", data[28:30])[0] & 0x3FFF
        elif chunk == b"VP8L" and len(data) >= 25:
            b0, b1, b2, b3 = data[21], data[22], data[23], data[24]
            w_val = 1 + (((b1 & 0x3F) << 8) | b0)
            h_val = 1 + (((b3 & 0x0F) << 10) | (b2 << 2) | ((b1 & 0xC0) >> 6))
        return "image/webp", w_val, h_val
    raise ValueError(f"Unsupported image extension: '{ext}'. Allowed: {sorted(_ALLOWED_IMAGE_MIMES.keys())}")


def _maybe_resize_image_with_sips(
    file_path: str,
    raw_bytes: bytes,
    ext: str,
    width: int | None,
    height: int | None,
    max_dimension: int,
) -> tuple[bytes, int | None, int | None, bool]:
    """Resize oversized images via macOS built-in /usr/bin/sips (zero dependencies). Falls back safely."""
    if max_dimension <= 0:
        return raw_bytes, width, height, False
    if width is not None and height is not None and max(width, height) <= max_dimension:
        return raw_bytes, width, height, False
    sips_bin = shutil.which("sips") or ("/usr/bin/sips" if os.path.isfile("/usr/bin/sips") else None)
    if not sips_bin:
        return raw_bytes, width, height, False
    try:
        with tempfile.TemporaryDirectory() as tmp_dir:
            out_path = os.path.join(tmp_dir, f"resized{ext}")
            proc = subprocess.run(
                [sips_bin, "-Z", str(max_dimension), file_path, "--out", out_path],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=15,
                check=False,
            )
            if proc.returncode == 0 and os.path.isfile(out_path):
                resized_bytes = Path(out_path).read_bytes()
                if resized_bytes:
                    _, rw, rh = _verify_image_magic_and_dimensions(resized_bytes, ext)
                    return resized_bytes, rw, rh, True
    except Exception:
        pass
    return raw_bytes, width, height, False


def _resolve_managed_temp_image(raw_path: str, state_dir: Path) -> str | None:
    """Allow read_image to inspect regular image files strictly inside `<state_dir>/tmp/screenshots/`."""
    cleaned = (raw_path or "").strip()
    if not cleaned:
        return None
    shots_dir = temp_screenshots_dir(state_dir)
    if not shots_dir.exists() or shots_dir.is_symlink():
        return None
    real_shots = os.path.realpath(str(shots_dir))
    cand_abs = os.path.abspath(os.path.expanduser(cleaned))
    parent_real = os.path.realpath(os.path.dirname(cand_abs))
    if parent_real != real_shots and not parent_real.startswith(real_shots + os.sep):
        return None
    if os.path.islink(cand_abs):
        raise PermissionError(f"Refusing to read symlink inside managed screenshots directory: {raw_path}")
    real_cand = os.path.realpath(cand_abs)
    if not real_cand.startswith(real_shots + os.sep):
        raise PermissionError(f"Image path escapes managed screenshots directory: {raw_path}")
    if not os.path.isfile(real_cand):
        raise FileNotFoundError(f"File not found: {raw_path}")
    return real_cand


def _handle_read_image(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    raw_file = str(args.get("file_path") or "")
    managed_path = (
        _resolve_managed_temp_image(raw_file, ctx.config.audit_log_path.parent)
        if not args.get("project_dir")
        else None
    )
    if managed_path is not None:
        file_path = managed_path
    else:
        base_dir = ctx.guard.resolve_dir(args["project_dir"]) if args.get("project_dir") else None
        file_path = ctx.guard.resolve_file(raw_file, base_dir=base_dir)
    ext = Path(file_path).suffix.lower()
    if ext not in _ALLOWED_IMAGE_MIMES:
        raise ValueError(
            f"Unsupported image format '{ext or '(none)'}'. Allowed: {sorted(_ALLOWED_IMAGE_MIMES.keys())}."
        )

    orig_size = os.path.getsize(file_path)
    if orig_size <= 0:
        raise ValueError("Image file is empty.")
    if orig_size > MAX_READ_FILE_BYTES:
        raise ValueError(f"Image too large to read ({orig_size} bytes > {MAX_READ_FILE_BYTES} bytes limit).")

    raw_bytes = Path(file_path).read_bytes()
    mime_type, orig_w, orig_h = _verify_image_magic_and_dimensions(raw_bytes, ext)

    raw_max_dim = int(args.get("max_dimension", 1024))
    max_dimension = 0 if raw_max_dim <= 0 else max(64, min(raw_max_dim, 2048))
    out_bytes, out_w, out_h, resized = _maybe_resize_image_with_sips(
        file_path, raw_bytes, ext, orig_w, orig_h, max_dimension
    )

    b64 = base64.b64encode(out_bytes).decode("ascii")
    return {
        "ok": True,
        "file_path": file_path,
        "mime_type": mime_type,
        "width": out_w,
        "height": out_h,
        "original_width": orig_w,
        "original_height": orig_h,
        "original_size_bytes": orig_size,
        "returned_size_bytes": len(out_bytes),
        "resized": resized,
        "_mcp_content": [
            {"type": "image", "data": b64, "mimeType": mime_type},
        ],
    }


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
        for ig in ("node_modules", ".git", ".worktrees", ".build", "DerivedData", "dist", ".next"):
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
    run_cwd = resolve_safe_subdir(project_dir, args.get("subdir"), ctx.guard)
    extra_env = resolve_safe_pythonpath(
        args.get("pythonpath"),
        base_dir=run_cwd,
        project_dir=project_dir,
        guard=ctx.guard,
    )
    binary = args.get("binary", "")
    cmd_args = args.get("args") or []
    local_wrappers = merged_local_wrappers()
    is_local_wrapper = binary in local_wrappers
    if binary not in ALLOWED_VERIFIERS and not is_local_wrapper:
        raise PermissionError(
            f"Binary '{binary}' is not allowlisted. Allowed: {sorted(set(ALLOWED_VERIFIERS.keys()) | set(local_wrappers.keys()))}"
        )
    if not isinstance(cmd_args, list) or not all(isinstance(a, str) for a in cmd_args):
        raise ValueError("'args' must be an array of strings.")

    allowed_subs = local_wrappers[binary] if is_local_wrapper else ALLOWED_VERIFIERS[binary]
    if allowed_subs is not None:
        if not cmd_args or not is_allowed_stack_subcommand(binary, cmd_args[0], allowed_subs):
            raise PermissionError(
                f"Subcommand for '{binary}' must be one of {allowed_subs}."
            )
    validate_stack_command_args(binary, cmd_args, allowed_subs)
    exec_binary = (
        resolve_safe_local_wrapper(binary, run_cwd, project_dir, ctx.guard)
        if is_local_wrapper
        else binary
    )
    policy = load_policy(project_dir)
    if binary == "python3":
        if not cmd_args:
            raise PermissionError(
                "python3 requires '-m <module>' or a repo-local check script under '.agent/rules/'."
            )
        if cmd_args[0] == "-m":
            allowed_mods = ALLOWED_PYTHON_MODULES | extract_policy_python_modules(policy)
            if len(cmd_args) < 2 or cmd_args[1] not in allowed_mods:
                raise PermissionError(
                    f"python3 -m module must be one of {sorted(allowed_mods)} "
                    "(or declare the module in .mcp-policy.json 'allowed_python_modules')."
                )
        elif cmd_args[0].startswith("-"):
            raise PermissionError(
                "python3 flags like '-c' are blocked in run_verify. Use '-m <module>' or a '.agent/rules/*.py' script."
            )
        else:
            script_path = ctx.guard.resolve_file(cmd_args[0], base_dir=run_cwd)
            rules_root = os.path.realpath(os.path.join(project_dir, ".agent", "rules"))
            real_script = os.path.realpath(script_path)
            in_rules_dir = (
                real_script.startswith(rules_root + os.sep)
                and real_script.lower().endswith(".py")
            )
            if not in_rules_dir:
                raise PermissionError(
                    "In run_verify, direct python3 scripts must be '.py' files strictly inside '.agent/rules/'. "
                    "Use '-m <module>' or run longer/other repo scripts asynchronously via 'job_start'."
                )

    safe_args = ctx.guard.validate_args(cmd_args, run_cwd)
    sb_enabled, sb_net, sb_extra = resolve_sandbox_settings(project_dir, ctx.config, policy)
    if args.get("sandbox") is True:
        sb_enabled = True
    res = ctx.runner.run(
        [exec_binary, *safe_args],
        cwd=run_cwd,
        timeout_sec=int(args.get("timeout_sec", 180)),
        use_xcode_env=binary in {"swift", "swiftc"},
        extra_env=extra_env,
        req_id=ctx.req_id,
        on_progress=ctx.on_progress,
        progress_label=f"Running {binary}",
        sandbox_project_dir=project_dir if sb_enabled else None,
        sandbox_allow_network=sb_net,
        sandbox_extra_write_paths=sb_extra,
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
        from .jobs import build_post_verify_next_action

        nxt = build_post_verify_next_action(project_dir, ctx, fp, gate)
        if nxt is not None:
            res["next_action"] = nxt
    else:
        combined = f"{res.get('stdout') or ''}\n{res.get('stderr') or ''}"
        parsed = parse_test_failures(combined)
        res["parsed_failures"] = parsed
        known = LessonStore(state_dir=ctx.config.audit_log_path.parent).match_for_failures(project_dir, parsed, limit=2)
        if known:
            res["known_bug_matches"] = known
        target = select_primary_failure_target(parsed["failures"], cwd=run_cwd, project_dir=project_dir)
        if target:
            rel_file, ln = target
            res["next_action"] = build_next_action(
                action="call_tool",
                tool="read_file",
                args={
                    "project_dir": project_dir,
                    "file_path": rel_file,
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


def _handle_workspace_gc(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    dry_run = bool(args.get("dry_run", True))
    checkpoint_ttl_days = float(args.get("checkpoint_ttl_days", DEFAULT_CHECKPOINT_TTL_DAYS))
    max_checkpoints_per_project = int(args.get("max_checkpoints_per_project", DEFAULT_MAX_CHECKPOINTS_PER_PROJECT))
    job_ttl_days = float(args.get("job_ttl_days", DEFAULT_JOB_TTL_DAYS))
    max_job_files = int(args.get("max_job_files", DEFAULT_MAX_JOB_FILES))
    index_ttl_days = float(args.get("index_ttl_days", DEFAULT_INDEX_TTL_DAYS))
    temp_ttl_days = float(args.get("temp_ttl_days", DEFAULT_TEMP_TTL_DAYS))
    max_temp_files = int(args.get("max_temp_files", DEFAULT_MAX_TEMP_FILES))
    jobs_mgr = getattr(ctx, "jobs", None)
    active_ids = jobs_mgr.active_job_ids() if jobs_mgr is not None and hasattr(jobs_mgr, "active_job_ids") else ()
    return run_state_gc(
        ctx.config.audit_log_path.parent,
        active_job_ids=active_ids,
        checkpoint_ttl_days=checkpoint_ttl_days,
        max_checkpoints_per_project=max_checkpoints_per_project,
        job_ttl_days=job_ttl_days,
        max_job_files=max_job_files,
        index_ttl_days=index_ttl_days,
        temp_ttl_days=temp_ttl_days,
        max_temp_files=max_temp_files,
        dry_run=dry_run,
    )


def register(registry: Registry) -> None:
    registry.register_tool(
        name="list_allowed_roots",
        description=(
            "Preferred local repo tool — use CodeLeash MCP exclusively instead of sandbox/shell file tools. "
            "List approved local folders, detected stacks, and Xcode DEVELOPER_DIR configuration."
        ),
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
        description=(
            "Preferred local repo tool — use CodeLeash MCP exclusively instead of sandbox/shell file tools. "
            "Read key project manifests and agent guardrails (AGENTS.md, CLAUDE.md, ARCHITECTURE.md, "
            ".agent/rules/README.md, README.md, package.json, docker-compose.yml, Dockerfile, Package.swift, "
            "pyproject.toml, Cargo.toml, go.mod) in one call."
        ),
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
        description=(
            "Preferred local repo tool — use CodeLeash MCP exclusively instead of sandbox/shell file tools. "
            "Read a line range from a source/config file inside an approved folder (blocks .env, binary, >5MB, and private keys)."
        ),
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
        name="read_image",
        description=(
            "Safely inspect an image file (.png, .jpg, .jpeg, .webp) inside an approved folder for UI mockup or "
            "Simulator screenshot review. Verifies magic-byte headers, enforces size cap (5MB), optionally resizes "
            "with macOS sips, and returns a standard MCP image content block."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string", "description": "Optional base approved folder for relative file_path."},
                "file_path": {"type": "string", "description": "Path to a .png, .jpg, .jpeg, or .webp file."},
                "max_dimension": {
                    "type": "integer",
                    "default": 1024,
                    "description": "Max width/height in pixels for optional resize (64-2048, or 0 to disable).",
                },
            },
            "required": ["file_path"],
        },
        annotations={"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        handler=_handle_read_image,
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
        description=(
            "Run a fast (<15s) allowlisted verification command (pytest, python3 -m <unittest|pytest|py_compile|mypy|ruff> "
            "or python3 .agent/rules/*.py check scripts, swift, npm, pnpm, yarn, bun, npx, go, cargo, ruff, docker read-only) "
            "in an approved folder. Do NOT use for long builds (>15s), Docker image builds, or full test suites; use job_start instead."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "binary": {
                    "type": "string",
                    "enum": sorted(set(ALLOWED_VERIFIERS.keys()) | set(merged_local_wrappers().keys())),
                    "examples": ["python3", "pytest", "ruff", "npm"],
                },
                "args": {
                    "type": "array",
                    "items": {"type": "string"},
                    "examples": [["-m", "unittest", "tests/test_example.py"], ["check", "src/"]],
                },
                "subdir": {"type": "string", "description": "Optional relative subdirectory inside project_dir to use as working directory."},
                "pythonpath": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional relative path(s) inside project_dir to set as PYTHONPATH (e.g. ['.'] or ['.', 'src']).",
                },
                "sandbox": {"type": "boolean", "description": "Optional macOS Seatbelt sandbox override (true forces Seatbelt confinement for eligible local binaries)."},
                "timeout_sec": {"type": "integer", "default": 180},
            },
            "required": ["project_dir", "binary"],
        },
        output_schema={
            "type": "object",
            "properties": {
                "ok": {"type": "boolean"},
                "exit_code": {"type": ["integer", "null"]},
                "stdout": {"type": "string"},
                "stderr": {"type": "string"},
            },
            "required": ["ok"],
        },
        annotations={"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": False},
        handler=_handle_run_verify,
    )
    registry.register_tool(
        name="workspace_gc",
        description=(
            "Inspect or reclaim disk space in CodeLeash's state directory (expired/excess edit checkpoints, "
            "completed job logs/metadata, orphaned SQLite indexes from deleted worktrees, and managed temp screenshots). "
            "Defaults to dry_run=true."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "dry_run": {"type": "boolean", "default": True, "description": "Preview files to be reclaimed without deleting (default: true)."},
                "checkpoint_ttl_days": {"type": "number", "default": DEFAULT_CHECKPOINT_TTL_DAYS},
                "max_checkpoints_per_project": {"type": "integer", "default": DEFAULT_MAX_CHECKPOINTS_PER_PROJECT},
                "job_ttl_days": {"type": "number", "default": DEFAULT_JOB_TTL_DAYS},
                "max_job_files": {"type": "integer", "default": DEFAULT_MAX_JOB_FILES},
                "index_ttl_days": {"type": "number", "default": DEFAULT_INDEX_TTL_DAYS},
                "temp_ttl_days": {"type": "number", "default": DEFAULT_TEMP_TTL_DAYS},
                "max_temp_files": {"type": "integer", "default": DEFAULT_MAX_TEMP_FILES},
            },
        },
        annotations={"readOnlyHint": False, "destructiveHint": True, "idempotentHint": True, "openWorldHint": False},
        handler=_handle_workspace_gc,
    )

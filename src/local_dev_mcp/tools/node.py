"""Node.js (npm, pnpm, yarn, bun) inspection, script execution, test, lint, and typecheck tools."""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

from ..config import assert_safe_value, build_macos_path
from ..registry import Registry, ToolContext


def detect_package_manager(project_dir: str, override: str | None = None) -> str:
    if override:
        if override not in {"npm", "pnpm", "yarn", "bun"}:
            raise ValueError("package_manager must be one of: npm, pnpm, yarn, bun.")
        return override
    root = Path(project_dir)
    if (root / "pnpm-lock.yaml").is_file():
        return "pnpm"
    if (root / "yarn.lock").is_file():
        return "yarn"
    if (root / "bun.lockb").is_file() or (root / "bun.lock").is_file():
        return "bun"
    return "npm"


def read_package_json(project_dir: str) -> dict[str, Any]:
    pkg_path = Path(project_dir) / "package.json"
    if not pkg_path.is_file():
        raise ValueError(f"No package.json found in {project_dir}")
    return json.loads(pkg_path.read_text(encoding="utf-8"))


def build_script_cmd(pm: str, script: str, extra_args: list[str] | None = None, workspace: str | None = None) -> list[str]:
    script = assert_safe_value(script, "script")
    if workspace:
        workspace = assert_safe_value(workspace, "workspace")
    args = extra_args or []
    if pm == "pnpm":
        cmd = ["pnpm"]
        if workspace:
            cmd.extend(["--filter", workspace])
        cmd.extend(["run", script])
        if args:
            cmd.extend(["--", *args])
        return cmd
    if pm == "yarn":
        cmd = ["yarn"]
        if workspace:
            cmd.extend(["workspace", workspace])
        cmd.append(script)
        cmd.extend(args)
        return cmd
    if pm == "bun":
        cmd = ["bun"]
        if workspace:
            cmd.extend(["--filter", workspace])
        cmd.extend(["run", script, *args])
        return cmd
    # npm
    cmd = ["npm", "run", script]
    if workspace:
        cmd.extend(["--workspace", workspace])
    if args:
        cmd.extend(["--", *args])
    return cmd


def _handle_node_info(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    project_dir = ctx.guard.resolve_dir(args.get("project_dir", ""))
    pkg = read_package_json(project_dir)
    pm = detect_package_manager(project_dir, args.get("package_manager"))
    enriched_path = build_macos_path(ctx.config.extra_paths)

    versions: dict[str, str | None] = {}
    for tool in ("node", "npm", "pnpm", "yarn", "bun"):
        if shutil.which(tool, path=enriched_path):
            r = ctx.runner.run([tool, "--version"], cwd=project_dir, timeout_sec=10)
            versions[tool] = (r.get("stdout") or "").strip() if r.get("ok") else None
        else:
            versions[tool] = None

    return {
        "ok": True,
        "project_dir": project_dir,
        "package_manager": pm,
        "runtime_versions": versions,
        "package": {
            "name": pkg.get("name"),
            "version": pkg.get("version"),
            "private": pkg.get("private"),
            "type": pkg.get("type"),
            "engines": pkg.get("engines"),
            "workspaces": pkg.get("workspaces"),
            "scripts": pkg.get("scripts") or {},
            "dependency_count": len(pkg.get("dependencies") or {}),
            "dev_dependency_count": len(pkg.get("devDependencies") or {}),
        },
    }


def _handle_node_list_scripts(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    project_dir = ctx.guard.resolve_dir(args.get("project_dir", ""))
    pkg = read_package_json(project_dir)
    pm = detect_package_manager(project_dir, args.get("package_manager"))
    return {
        "ok": True,
        "project_dir": project_dir,
        "package_manager": pm,
        "scripts": pkg.get("scripts") or {},
    }


def _handle_node_run_script(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    project_dir = ctx.guard.resolve_dir(args.get("project_dir", ""))
    script = assert_safe_value(args.get("script", ""), "script")
    workspace = assert_safe_value(args["workspace"], "workspace") if args.get("workspace") else None
    pm = detect_package_manager(project_dir, args.get("package_manager"))
    if not workspace:
        pkg = read_package_json(project_dir)
        scripts = pkg.get("scripts") or {}
        if script not in scripts:
            raise ValueError(
                f"Script '{script}' not found in package.json. Available: {sorted(scripts.keys())}"
            )
    extra_args = ctx.guard.validate_args(args.get("args") or [], project_dir)
    cmd = build_script_cmd(pm, script, extra_args=extra_args, workspace=workspace)
    return ctx.runner.run(
        cmd,
        cwd=project_dir,
        timeout_sec=int(args.get("timeout_sec", 240)),
        req_id=ctx.req_id,
        on_progress=ctx.on_progress,
        progress_label=f"Running {pm} script '{script}'",
    )


def _handle_node_test(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    project_dir = ctx.guard.resolve_dir(args.get("project_dir", ""))
    pkg = read_package_json(project_dir)
    pm = detect_package_manager(project_dir, args.get("package_manager"))
    scripts = pkg.get("scripts") or {}
    explicit_script = args.get("script")
    workspace = assert_safe_value(args["workspace"], "workspace") if args.get("workspace") else None
    extra_args = ctx.guard.validate_args(args.get("args") or [], project_dir)

    if explicit_script:
        script_name = assert_safe_value(str(explicit_script), "script")
        if not workspace and script_name not in scripts:
            raise ValueError(
                f"Requested test script '{script_name}' not found in package.json. Available: {sorted(scripts.keys())}"
            )
        cmd = build_script_cmd(pm, script_name, extra_args=extra_args, workspace=workspace)
    elif "test" in scripts:
        cmd = build_script_cmd(pm, "test", extra_args=extra_args, workspace=workspace)
    else:
        deps = {**pkg.get("dependencies", {}), **pkg.get("devDependencies", {})}
        if "vitest" in deps:
            cmd = ["npx", "vitest", "run", *extra_args]
        elif "jest" in deps:
            cmd = ["npx", "jest", *extra_args]
        else:
            raise ValueError("No 'test' script or vitest/jest dependency found in package.json.")

    return ctx.runner.run(
        cmd,
        cwd=project_dir,
        timeout_sec=int(args.get("timeout_sec", 240)),
        extra_env={"CI": "true"},
        req_id=ctx.req_id,
        on_progress=ctx.on_progress,
        progress_label="Running Node.js tests",
    )


def _handle_node_lint_typecheck(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    project_dir = ctx.guard.resolve_dir(args.get("project_dir", ""))
    pkg = read_package_json(project_dir)
    pm = detect_package_manager(project_dir, args.get("package_manager"))
    scripts = pkg.get("scripts") or {}
    deps = {**pkg.get("dependencies", {}), **pkg.get("devDependencies", {})}

    run_typecheck = bool(args.get("typecheck", True))
    run_lint = bool(args.get("lint", True))
    results: dict[str, Any] = {}
    overall_ok = True

    if run_typecheck:
        if "typecheck" in scripts:
            tc_cmd = build_script_cmd(pm, "typecheck")
        elif "type-check" in scripts:
            tc_cmd = build_script_cmd(pm, "type-check")
        elif "typescript" in deps or (Path(project_dir) / "tsconfig.json").is_file():
            tc_cmd = ["npx", "tsc", "--noEmit"]
        else:
            tc_cmd = None
        if tc_cmd:
            tc_res = ctx.runner.run(
                tc_cmd,
                cwd=project_dir,
                timeout_sec=180,
                req_id=ctx.req_id,
                on_progress=ctx.on_progress,
                progress_label="Running TypeScript typecheck",
            )
            results["typecheck"] = tc_res
            overall_ok = overall_ok and bool(tc_res.get("ok"))

    if run_lint:
        if "lint" in scripts:
            lint_cmd = build_script_cmd(pm, "lint")
        elif "@biomejs/biome" in deps:
            lint_cmd = ["npx", "biome", "check", "."]
        elif "eslint" in deps:
            lint_cmd = ["npx", "eslint", "."]
        else:
            lint_cmd = None
        if lint_cmd:
            lint_res = ctx.runner.run(
                lint_cmd,
                cwd=project_dir,
                timeout_sec=180,
                req_id=ctx.req_id,
                on_progress=ctx.on_progress,
                progress_label="Running linter",
            )
            results["lint"] = lint_res
            overall_ok = overall_ok and bool(lint_res.get("ok"))

    return {"ok": overall_ok, "project_dir": project_dir, "package_manager": pm, "checks": results}


def _handle_node_install(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    project_dir = ctx.guard.resolve_dir(args.get("project_dir", ""))
    pm = detect_package_manager(project_dir, args.get("package_manager"))
    frozen = bool(args.get("frozen_lockfile", False))

    if pm == "npm":
        cmd = ["npm", "ci"] if frozen else ["npm", "install"]
    elif pm == "pnpm":
        cmd = ["pnpm", "install", "--frozen-lockfile"] if frozen else ["pnpm", "install"]
    elif pm == "yarn":
        cmd = ["yarn", "install", "--frozen-lockfile"] if frozen else ["yarn", "install"]
    else:
        cmd = ["bun", "install", "--frozen-lockfile"] if frozen else ["bun", "install"]

    return ctx.runner.run(
        cmd,
        cwd=project_dir,
        timeout_sec=int(args.get("timeout_sec", 300)),
        req_id=ctx.req_id,
        on_progress=ctx.on_progress,
        progress_label=f"Installing dependencies with {pm}",
        serialize_dir=True,
    )


def register(registry: Registry) -> None:
    registry.register_tool(
        name="node_info",
        description="Inspect Node.js / package manager versions, package.json metadata, workspaces, and scripts.",
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "package_manager": {"type": "string", "enum": ["npm", "pnpm", "yarn", "bun"]},
            },
            "required": ["project_dir"],
        },
        annotations={"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        handler=_handle_node_info,
    )
    registry.register_tool(
        name="node_list_scripts",
        description="List all scripts defined in package.json and the detected package manager.",
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "package_manager": {"type": "string", "enum": ["npm", "pnpm", "yarn", "bun"]},
            },
            "required": ["project_dir"],
        },
        annotations={"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        handler=_handle_node_list_scripts,
    )
    registry.register_tool(
        name="node_run_script",
        description="Run a script defined in package.json (auto-detects npm/pnpm/yarn/bun).",
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "script": {"type": "string"},
                "args": {"type": "array", "items": {"type": "string"}},
                "workspace": {"type": "string"},
                "package_manager": {"type": "string", "enum": ["npm", "pnpm", "yarn", "bun"]},
                "timeout_sec": {"type": "integer", "default": 240},
            },
            "required": ["project_dir", "script"],
        },
        annotations={"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": False},
        handler=_handle_node_run_script,
    )
    registry.register_tool(
        name="node_test",
        description="Run Node.js tests (package.json test script, vitest, or jest) with CI=true.",
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "script": {"type": "string"},
                "args": {"type": "array", "items": {"type": "string"}},
                "workspace": {"type": "string"},
                "package_manager": {"type": "string", "enum": ["npm", "pnpm", "yarn", "bun"]},
                "timeout_sec": {"type": "integer", "default": 240},
            },
            "required": ["project_dir"],
        },
        annotations={"readOnlyHint": False, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        handler=_handle_node_test,
    )
    registry.register_tool(
        name="node_lint_typecheck",
        description="Run TypeScript typecheck (`tsc --noEmit` / typecheck script) and linter (eslint/biome/lint script).",
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "typecheck": {"type": "boolean", "default": True},
                "lint": {"type": "boolean", "default": True},
                "package_manager": {"type": "string", "enum": ["npm", "pnpm", "yarn", "bun"]},
            },
            "required": ["project_dir"],
        },
        annotations={"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        handler=_handle_node_lint_typecheck,
    )
    registry.register_tool(
        name="node_install",
        description="Install Node.js dependencies using the detected package manager (npm/pnpm/yarn/bun).",
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "frozen_lockfile": {"type": "boolean", "default": False},
                "package_manager": {"type": "string", "enum": ["npm", "pnpm", "yarn", "bun"]},
                "timeout_sec": {"type": "integer", "default": 300},
            },
            "required": ["project_dir"],
        },
        annotations={"readOnlyHint": False, "destructiveHint": False, "idempotentHint": True, "openWorldHint": True},
        handler=_handle_node_install,
    )

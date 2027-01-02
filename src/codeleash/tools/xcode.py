"""Xcode, SwiftPM, Simulator control, xcresulttool & xccov tools for macOS."""

from __future__ import annotations

import json
import os
import re
import shutil
import tempfile
import time
from pathlib import Path
from typing import Any

from ..config import assert_safe_value
from ..gc import prune_temp_files, should_run_lazy_gc, temp_screenshots_dir
from ..quality_gate import QualityGateStore, compute_workspace_fingerprint
from ..registry import Registry, ToolContext

UDID_RE = re.compile(r"^(booted|[A-Fa-f0-9-]{8,64})$")
_ALLOWED_SCREENSHOT_EXTS = frozenset({".png", ".jpg", ".jpeg", ".webp"})


def _sanitize_screenshot_filename(raw_name: str) -> str:
    """Validate flat filename for managed temp screenshots (blocks path traversal and unsupported extensions)."""
    cleaned = (raw_name or "").strip()
    if not cleaned:
        return f"sim_screenshot_{int(time.time() * 1000)}.png"
    cleaned = assert_safe_value(cleaned, "output_filename")
    if "/" in cleaned or "\\" in cleaned or ".." in cleaned or cleaned.startswith("."):
        raise ValueError(f"Invalid output_filename '{cleaned}': must be a plain filename without path separators.")
    ext = Path(cleaned).suffix.lower()
    if not ext:
        cleaned = f"{cleaned}.png"
    elif ext not in _ALLOWED_SCREENSHOT_EXTS:
        raise ValueError(
            f"Unsupported screenshot extension '{ext}'. Allowed: {sorted(_ALLOWED_SCREENSHOT_EXTS)}."
        )
    return cleaned


def _runtime_version_key(runtime: str) -> tuple[int, ...]:
    nums = [int(n) for n in re.findall(r"\d+", runtime or "")]
    return tuple(nums) if nums else (0,)


def _list_simulators(ctx: ToolContext, runtime_filter: str = "iOS") -> dict[str, Any]:
    res = ctx.runner.run(
        ["xcrun", "simctl", "list", "devices", "available", "--json"],
        cwd=os.path.expanduser("~"),
        timeout_sec=30,
        use_xcode_env=True,
        req_id=ctx.req_id,
    )
    if not res.get("ok"):
        return res
    try:
        data = json.loads(res.get("stdout", "{}"))
    except json.JSONDecodeError as exc:
        return {"ok": False, "error": f"Failed to parse simctl JSON: {exc}"}

    devices_out: list[dict[str, Any]] = []
    for runtime, dev_list in data.get("devices", {}).items():
        if runtime_filter and runtime_filter.lower() not in runtime.lower():
            continue
        short_rt = runtime.split("SimRuntime.")[-1].replace("-", " ")
        for dev in dev_list:
            if not dev.get("isAvailable", True):
                continue
            devices_out.append({
                "name": dev.get("name") or "",
                "udid": dev.get("udid") or "",
                "state": dev.get("state") or "",
                "runtime": short_rt,
            })

    devices_out.sort(
        key=lambda d: (
            0 if d["state"] == "Booted" else 1,
            tuple(-x for x in _runtime_version_key(d["runtime"])),
            d["name"],
        )
    )
    return {"ok": True, "count": len(devices_out), "simulators": devices_out}


def _pick_default_destination(ctx: ToolContext) -> str:
    sim_res = _list_simulators(ctx, runtime_filter="iOS")
    if sim_res.get("ok"):
        sims = sim_res.get("simulators", [])
        iphones = [s for s in sims if "iPhone" in (s.get("name") or "")]
        if iphones:
            # List is already sorted: Booted first, then highest iOS version first
            chosen = iphones[0]
            if chosen.get("udid"):
                return f"platform=iOS Simulator,id={chosen['udid']}"
    return "platform=iOS Simulator,name=iPhone 16"


def _detect_xcode_container(
    ctx: ToolContext,
    project_dir: str,
    workspace: str | None = None,
    project: str | None = None,
) -> list[str]:
    if workspace:
        ws_path = ctx.guard.resolve_path_entry(workspace, base_dir=project_dir)
        return ["-workspace", ws_path]
    if project:
        proj_path = ctx.guard.resolve_path_entry(project, base_dir=project_dir)
        return ["-project", proj_path]
    root = Path(project_dir)
    workspaces = sorted(p.name for p in root.glob("*.xcworkspace"))
    if workspaces:
        return ["-workspace", workspaces[0]]
    projects = sorted(p.name for p in root.glob("*.xcodeproj"))
    if projects:
        return ["-project", projects[0]]
    return []


def parse_xcresult_summary(ctx: ToolContext, bundle_path: str, include_coverage: bool = False) -> dict[str, Any]:
    parsed: dict[str, Any] = {}
    summary_res = ctx.runner.run(
        ["xcrun", "xcresulttool", "get", "test-results", "summary", "--path", bundle_path, "--compact"],
        cwd=os.path.dirname(bundle_path),
        timeout_sec=30,
        use_xcode_env=True,
    )
    if summary_res.get("ok") and summary_res.get("stdout"):
        try:
            s = json.loads(summary_res["stdout"])
            parsed["summary"] = {
                "result": s.get("result"),
                "totalTestCount": s.get("totalTestCount"),
                "passedTests": s.get("passedTests"),
                "failedTests": s.get("failedTests"),
                "skippedTests": s.get("skippedTests"),
                "expectedFailures": s.get("expectedFailures"),
                "testFailures": s.get("testFailures", [])[:25],
            }
        except json.JSONDecodeError:
            parsed["summary_raw"] = summary_res["stdout"]

    if include_coverage:
        cov_res = ctx.runner.run(
            ["xcrun", "xccov", "view", "--report", "--json", bundle_path],
            cwd=os.path.dirname(bundle_path),
            timeout_sec=30,
            use_xcode_env=True,
        )
        if cov_res.get("ok") and cov_res.get("stdout"):
            try:
                c = json.loads(cov_res["stdout"])
                parsed["coverage"] = {
                    "lineCoverage": round(float(c.get("lineCoverage", 0.0)) * 100, 2),
                    "targets": [
                        {
                            "name": t.get("name"),
                            "lineCoverage": round(float(t.get("lineCoverage", 0.0)) * 100, 2),
                            "coveredLines": t.get("coveredLines"),
                            "executableLines": t.get("executableLines"),
                        }
                        for t in c.get("targets", [])[:15]
                    ],
                }
            except Exception:
                pass
    return parsed


def extract_xcode_diagnostics(output: str, limit: int = 30) -> dict[str, Any]:
    """Extract compiler errors and warnings from xcodebuild stdout/stderr."""
    errors: list[str] = []
    warnings: list[str] = []
    for line in output.splitlines():
        if re.search(r":\d+:\d+:\s+error:", line) or "** BUILD FAILED **" in line or "** TEST FAILED **" in line:
            if len(errors) < limit:
                errors.append(line.strip())
        elif re.search(r":\d+:\d+:\s+warning:", line):
            if len(warnings) < limit:
                warnings.append(line.strip())
    return {"error_count": len(errors), "warning_count": len(warnings), "errors": errors, "warnings": warnings[:15]}


def _handle_list_simulators(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    return _list_simulators(ctx, runtime_filter=args.get("runtime_filter", "iOS"))


def _handle_list_schemes(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    project_dir = ctx.guard.resolve_dir(args.get("project_dir", ""))
    container = _detect_xcode_container(ctx, project_dir, args.get("workspace"), args.get("project"))
    cmd = ["xcodebuild", "-list", "-json", *container]
    res = ctx.runner.run(cmd, cwd=project_dir, timeout_sec=30, use_xcode_env=True, req_id=ctx.req_id)
    if res.get("ok") and res.get("stdout"):
        try:
            res["parsed"] = json.loads(res["stdout"])
        except json.JSONDecodeError:
            pass
    return res


def _handle_xcode_build(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    project_dir = ctx.guard.resolve_dir(args.get("project_dir", ""))
    scheme = assert_safe_value(args.get("scheme", ""), "scheme")
    destination = assert_safe_value(args["destination"], "destination") if args.get("destination") else _pick_default_destination(ctx)
    configuration = assert_safe_value(args.get("configuration", "Debug"), "configuration")
    container = _detect_xcode_container(ctx, project_dir, args.get("workspace"), args.get("project"))

    cmd = [
        "xcodebuild",
        "build",
        *container,
        "-scheme",
        scheme,
        "-configuration",
        configuration,
        "-destination",
        destination,
    ]
    res = ctx.runner.run(
        cmd,
        cwd=project_dir,
        timeout_sec=int(args.get("timeout_sec", 300)),
        use_xcode_env=True,
        req_id=ctx.req_id,
        on_progress=ctx.on_progress,
        progress_label=f"Building Xcode scheme '{scheme}'",
        serialize_dir=True,
    )
    res["destination_used"] = destination
    res["diagnostics"] = extract_xcode_diagnostics(
        (res.get("stdout") or "") + "\n" + (res.get("stderr") or "")
    )
    return res


def _handle_xcode_test(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    project_dir = ctx.guard.resolve_dir(args.get("project_dir", ""))
    scheme = assert_safe_value(args.get("scheme", ""), "scheme")
    destination = assert_safe_value(args["destination"], "destination") if args.get("destination") else _pick_default_destination(ctx)
    only_testing = args.get("only_testing") or []
    enable_coverage = bool(args.get("enable_coverage", False))
    container = _detect_xcode_container(ctx, project_dir, args.get("workspace"), args.get("project"))

    tmp_dir = tempfile.mkdtemp(prefix="codeleash_xcresult_")
    result_bundle = os.path.join(tmp_dir, "TestResults.xcresult")

    cmd = [
        "xcodebuild",
        "test",
        *container,
        "-scheme",
        scheme,
        "-destination",
        destination,
        "-resultBundlePath",
        result_bundle,
    ]
    if enable_coverage:
        cmd.extend(["-enableCodeCoverage", "YES"])
    for target in only_testing:
        safe_target = assert_safe_value(str(target), "only_testing target")
        cmd.extend(["-only-testing:" + safe_target])

    try:
        res = ctx.runner.run(
            cmd,
            cwd=project_dir,
            timeout_sec=int(args.get("timeout_sec", 360)),
            use_xcode_env=True,
            req_id=ctx.req_id,
            on_progress=ctx.on_progress,
            progress_label=f"Testing Xcode scheme '{scheme}'",
            serialize_dir=True,
        )
        res["destination_used"] = destination
        if os.path.exists(result_bundle):
            res["xcresult"] = parse_xcresult_summary(ctx, result_bundle, include_coverage=enable_coverage)
        res["diagnostics"] = extract_xcode_diagnostics(
            (res.get("stdout") or "") + "\n" + (res.get("stderr") or "")
        )
        return res
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def _handle_swift_test(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    project_dir = ctx.guard.resolve_dir(args.get("project_dir", ""))
    action = args.get("action", "test")
    if action not in {"test", "build"}:
        raise ValueError("action must be 'test' or 'build'.")
    cmd = ["swift", action]
    if action == "test" and args.get("filter"):
        cmd.extend(["--filter", assert_safe_value(str(args["filter"]), "filter")])
    return ctx.runner.run(
        cmd,
        cwd=project_dir,
        timeout_sec=int(args.get("timeout_sec", 240)),
        use_xcode_env=True,
        req_id=ctx.req_id,
        on_progress=ctx.on_progress,
        progress_label=f"Running swift {action}",
        serialize_dir=True,
    )


def _handle_simulator_control(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    action = args.get("action", "")
    udid = str(args.get("udid") or "booted")
    if not UDID_RE.match(udid):
        raise ValueError(f"Invalid simulator udid: {udid!r}")
    if action not in {"boot", "shutdown", "openurl", "screenshot", "list_apps"}:
        raise ValueError("action must be one of: boot, shutdown, openurl, screenshot, list_apps.")

    cwd = os.path.expanduser("~")
    if action == "boot":
        cmd = ["xcrun", "simctl", "boot", udid]
    elif action == "shutdown":
        cmd = ["xcrun", "simctl", "shutdown", udid]
    elif action == "openurl":
        url = assert_safe_value(args.get("url", ""), "url")
        cmd = ["xcrun", "simctl", "openurl", udid, url]
    elif action == "screenshot":
        save_in_project = bool(args.get("save_in_project", False))
        raw_out_name = str(args.get("output_filename") or "").strip()
        resolved_project_dir: str | None = None
        if save_in_project:
            resolved_project_dir = ctx.guard.resolve_dir(args.get("project_dir", ""))
            out_name = assert_safe_value(raw_out_name or "sim_screenshot.png", "output_filename")
            out_path = ctx.guard.resolve_new_file(out_name, base_dir=resolved_project_dir)
            run_cwd = resolved_project_dir
            storage = "project"
        else:
            if args.get("project_dir"):
                resolved_project_dir = ctx.guard.resolve_dir(str(args["project_dir"]))
            state_dir = ctx.config.audit_log_path.parent
            shots_dir = temp_screenshots_dir(state_dir)
            if shots_dir.is_symlink():
                raise PermissionError(f"Refusing to write screenshot into symlinked temp dir: {shots_dir}")
            shots_dir.mkdir(parents=True, exist_ok=True)
            real_shots = os.path.realpath(str(shots_dir))
            out_name = _sanitize_screenshot_filename(raw_out_name)
            out_path = os.path.join(real_shots, out_name)
            if os.path.islink(out_path):
                raise PermissionError(f"Refusing to overwrite symlink in managed screenshots dir: {out_path}")
            if os.path.realpath(os.path.dirname(out_path)) != real_shots:
                raise PermissionError(f"Screenshot path escapes managed temp directory: {out_path}")
            run_cwd = real_shots
            storage = "managed_temp"
            if should_run_lazy_gc("temp_files", min_interval_sec=300.0):
                prune_temp_files(state_dir)
        cmd = ["xcrun", "simctl", "io", udid, "screenshot", out_path]
        res = ctx.runner.run(cmd, cwd=run_cwd, timeout_sec=30, use_xcode_env=True, req_id=ctx.req_id)
        res["screenshot_path"] = out_path
        res["storage"] = storage
        visual_stamped = False
        if res.get("ok") and resolved_project_dir:
            try:
                fp = compute_workspace_fingerprint(resolved_project_dir, ctx.runner)
                QualityGateStore(state_dir=ctx.config.audit_log_path.parent).record(
                    project_dir=resolved_project_dir,
                    kind="visual_verified",
                    fingerprint=fp["fingerprint"],
                    passed=True,
                    detail=f"xcode_simulator_control screenshot ({udid})",
                )
                visual_stamped = True
            except Exception:
                visual_stamped = False
        res["visual_verified_stamped"] = visual_stamped
        return res
    else:  # list_apps
        cmd = ["xcrun", "simctl", "listapps", udid]

    return ctx.runner.run(cmd, cwd=cwd, timeout_sec=45, use_xcode_env=True, req_id=ctx.req_id)


def register(registry: Registry) -> None:
    registry.register_tool(
        name="xcode_list_simulators",
        description="List available Xcode Simulators (UDID, name, state, runtime).",
        input_schema={
            "type": "object",
            "properties": {"runtime_filter": {"type": "string", "default": "iOS"}},
        },
        annotations={"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        handler=_handle_list_simulators,
    )
    registry.register_tool(
        name="xcode_list_schemes",
        description="List Xcode schemes, targets, and build configurations in an approved project directory.",
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "workspace": {"type": "string"},
                "project": {"type": "string"},
            },
            "required": ["project_dir"],
        },
        annotations={"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        handler=_handle_list_schemes,
    )
    registry.register_tool(
        name="xcode_build",
        description="Build an Xcode scheme with auto-selected iOS Simulator and parsed compiler error/warning diagnostics.",
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "scheme": {"type": "string"},
                "workspace": {"type": "string"},
                "project": {"type": "string"},
                "configuration": {"type": "string", "default": "Debug"},
                "destination": {"type": "string"},
                "timeout_sec": {"type": "integer", "default": 300},
            },
            "required": ["project_dir", "scheme"],
        },
        annotations={"readOnlyHint": False, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        handler=_handle_xcode_build,
    )
    registry.register_tool(
        name="xcode_test",
        description="Run `xcodebuild test` with structured xcresulttool pass/fail summary, failure list, and optional xccov coverage.",
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "scheme": {"type": "string"},
                "workspace": {"type": "string"},
                "project": {"type": "string"},
                "destination": {"type": "string"},
                "only_testing": {"type": "array", "items": {"type": "string"}},
                "enable_coverage": {"type": "boolean", "default": False},
                "timeout_sec": {"type": "integer", "default": 360},
            },
            "required": ["project_dir", "scheme"],
        },
        annotations={"readOnlyHint": False, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        handler=_handle_xcode_test,
    )
    registry.register_tool(
        name="swift_test",
        description="Run `swift test` or `swift build` in an approved Swift Package directory.",
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "action": {"type": "string", "enum": ["test", "build"], "default": "test"},
                "filter": {"type": "string"},
                "timeout_sec": {"type": "integer", "default": 240},
            },
            "required": ["project_dir"],
        },
        annotations={"readOnlyHint": False, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        handler=_handle_swift_test,
    )
    registry.register_tool(
        name="xcode_simulator_control",
        description=(
            "Control an iOS Simulator: boot, shutdown, openurl, screenshot "
            "(saved in managed temp dir by default so git status stays clean; pass save_in_project=true to write into project_dir), "
            "or list_apps."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["boot", "shutdown", "openurl", "screenshot", "list_apps"]},
                "udid": {"type": "string", "default": "booted"},
                "url": {"type": "string", "description": "Required for openurl."},
                "project_dir": {
                    "type": "string",
                    "description": "Optional for screenshot (required only when save_in_project=true).",
                },
                "save_in_project": {
                    "type": "boolean",
                    "default": False,
                    "description": "Write screenshot inside project_dir instead of managed temp storage (default: false).",
                },
                "output_filename": {
                    "type": "string",
                    "description": "Optional screenshot filename (defaults to timestamped .png in managed temp dir).",
                },
            },
            "required": ["action"],
        },
        annotations={"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": False},
        handler=_handle_simulator_control,
    )

"""Code compliance tools: check_compliance, list_policies, and init_policy."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from ..config import MAX_READ_FILE_BYTES, is_blocked_sensitive_path, redact_secrets, truncate_output
from ..indexer import CodeIndexer, detect_language
from ..policy import (
    AVAILABLE_PRESETS,
    POLICY_FILENAME,
    evaluate_file_compliance,
    generate_starter_policy,
    get_scoped_rules_for_file,
    load_policy,
)
from ..quality_gate import QualityGateStore, compute_workspace_fingerprint
from ..registry import Registry, ToolContext
from ..workflow import build_next_action
from .workspace import detect_project_stacks


def _indexer_for(ctx: ToolContext) -> CodeIndexer:
    return CodeIndexer(state_dir=ctx.config.audit_log_path.parent / "indexes")


def _discover_git_changed_files(project_dir: str, ctx: ToolContext) -> list[str]:
    res = ctx.runner.run(
        ["git", "status", "--porcelain"],
        cwd=project_dir,
        timeout_sec=15,
        req_id=ctx.req_id,
    )
    if not res.get("ok"):
        return []
    files: list[str] = []
    for line in (res.get("stdout") or "").splitlines():
        if len(line) < 4:
            continue
        status = line[:2]
        if "D" in status:
            continue
        rel = line[3:].strip()
        if " -> " in rel:
            rel = rel.split(" -> ", 1)[1].strip()
        rel = rel.strip('"')
        full = os.path.join(project_dir, rel)
        if os.path.isfile(full) and not is_blocked_sensitive_path(full):
            files.append(rel.replace(os.sep, "/"))
    return files


def _handle_list_policies(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    project_dir = ctx.guard.resolve_dir(args.get("project_dir", ""))
    raw_file = args.get("file_path")
    rel: str | None = None
    if raw_file:
        full = ctx.guard.resolve_file(str(raw_file), base_dir=project_dir)
        rel = os.path.relpath(full, project_dir).replace(os.sep, "/")

    pol = load_policy(project_dir, rel_path=rel)
    result: dict[str, Any] = {
        "ok": True,
        "project_dir": project_dir,
        "policy": pol,
    }
    if rel:
        result["file_path"] = rel
        result["matching_scoped_rules"] = get_scoped_rules_for_file(rel, pol)
    return result


def _handle_init_policy(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    project_dir = ctx.guard.resolve_dir(args.get("project_dir", ""))
    overwrite = bool(args.get("overwrite", False))
    preset = str(args.get("preset", "auto")).strip().lower()
    if preset not in AVAILABLE_PRESETS:
        raise ValueError(f"Unsupported preset '{preset}'. Choose one of {AVAILABLE_PRESETS}.")

    target = Path(ctx.guard.resolve_new_file(POLICY_FILENAME, base_dir=project_dir))
    if target.exists() and not overwrite:
        return {
            "ok": False,
            "error": f"{POLICY_FILENAME} already exists at {target}. Pass overwrite=true to replace it.",
            "policy_path": str(target),
        }
    detected = detect_project_stacks(project_dir)
    starter = generate_starter_policy(
        detected.get("stacks") or [],
        preset=preset,
        project_dir=project_dir,
    )
    target.write_text(json.dumps(starter, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return {
        "ok": True,
        "policy_path": str(target),
        "preset": starter.get("preset"),
        "detected_stacks": detected.get("stacks") or [],
        "policy": starter,
    }


def _run_repo_rules_check(project_dir: str, ctx: ToolContext) -> dict[str, Any]:
    """Auto-detect and run repo-local `.agent/rules/run_checks.py` for fail-fast compliance."""
    rel_script = ".agent/rules/run_checks.py"
    script_path = Path(project_dir) / rel_script
    if not script_path.is_file():
        return {"detected": False, "passed": True}
    # Ensure script resolves inside approved project_dir (no symlink escape)
    ctx.guard.resolve_file(rel_script, base_dir=project_dir)
    res = ctx.runner.run(
        ["python3", rel_script],
        cwd=project_dir,
        timeout_sec=20,
        req_id=ctx.req_id,
    )
    out_txt = redact_secrets(truncate_output((res.get("stdout") or "").strip(), limit=3000))
    err_txt = redact_secrets(truncate_output((res.get("stderr") or res.get("error") or "").strip(), limit=3000))
    return {
        "detected": True,
        "script": rel_script,
        "passed": bool(res.get("ok")),
        "exit_code": res.get("exit_code"),
        "stdout": out_txt,
        "stderr": err_txt,
    }


def _handle_check_compliance(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    project_dir = ctx.guard.resolve_dir(args.get("project_dir", ""))
    raw_files = args.get("files")
    run_dup = bool(args.get("check_duplicates", True))
    run_repo_rules = bool(args.get("run_repo_rules", True))

    target_rels: list[str] = []
    if isinstance(raw_files, list) and raw_files:
        for item in raw_files:
            full = ctx.guard.resolve_file(str(item), base_dir=project_dir)
            target_rels.append(os.path.relpath(full, project_dir).replace(os.sep, "/"))
    else:
        target_rels = _discover_git_changed_files(project_dir, ctx)

    if not target_rels:
        return {
            "ok": True,
            "project_dir": project_dir,
            "checked_files": 0,
            "error_count": 0,
            "warning_count": 0,
            "errors": [],
            "warnings": [],
            "note": "No changed files found in git status. Pass 'files' explicitly to audit specific files.",
        }

    indexer = _indexer_for(ctx)
    if run_dup:
        indexer.sync_project(project_dir)

    all_errors: list[dict[str, Any]] = []
    all_warnings: list[dict[str, Any]] = []
    checked: list[str] = []

    for rel in target_rels[:50]:
        full = os.path.join(project_dir, rel)
        if not os.path.isfile(full) or os.path.getsize(full) > MAX_READ_FILE_BYTES:
            continue
        if detect_language(rel) is None and not rel.lower().endswith(".json"):
            continue
        source = Path(full).read_text(encoding="utf-8", errors="replace")
        pol = load_policy(project_dir, rel_path=rel)
        res = evaluate_file_compliance(
            project_dir,
            rel,
            source,
            policy=pol,
            indexer=indexer,
            run_duplicate_check=run_dup,
            skip_sync=True,
        )
        checked.append(rel)
        all_errors.extend(res["errors"])
        all_warnings.extend(res["warnings"])

    repo_rules_res: dict[str, Any] = {"detected": False, "passed": True}
    if run_repo_rules:
        repo_rules_res = _run_repo_rules_check(project_dir, ctx)
        if repo_rules_res.get("detected") and not repo_rules_res.get("passed"):
            detail = repo_rules_res.get("stderr") or repo_rules_res.get("stdout") or "Repo rules check failed."
            all_errors.append(
                {
                    "rule_id": "repo-rules-check",
                    "severity": "error",
                    "file": repo_rules_res.get("script", ".agent/rules/run_checks.py"),
                    "line": 1,
                    "message": f"Repo rules script failed (exit={repo_rules_res.get('exit_code')}): {detail[:400]}",
                    "replacement": "Fix the repo rule violation(s) reported by .agent/rules/run_checks.py before running builds or committing.",
                }
            )

    passed = len(all_errors) == 0
    fp = compute_workspace_fingerprint(project_dir, ctx.runner)
    QualityGateStore(state_dir=ctx.config.audit_log_path.parent).record(
        project_dir=project_dir,
        kind="compliance",
        fingerprint=fp["fingerprint"],
        passed=passed,
        detail=f"checked={len(checked)} errors={len(all_errors)} warnings={len(all_warnings)}",
    )

    if all_errors:
        first_err = all_errors[0]
        if first_err.get("rule_id") == "repo-rules-check":
            next_action = build_next_action(
                action="fix_and_retry",
                recommended_tools=["read_file", "apply_patch", "check_compliance"],
                ask_user=False,
                reason=(
                    "Fix the code violation(s) reported by .agent/rules/run_checks.py "
                    "(do not modify or weaken the rules script), then re-run check_compliance."
                ),
            )
        else:
            first_file = first_err.get("file") or (checked[0] if checked else None)
            next_action = build_next_action(
                action="fix_and_retry",
                tool="apply_patch",
                args={"project_dir": project_dir, "file_path": first_file} if first_file else {"project_dir": project_dir},
                ask_user=False,
                reason="Fix the reported compliance error(s) with apply_patch and re-run check_compliance until error_count is 0.",
            )
    else:
        next_action = build_next_action(
            action="call_tool",
            tool="git_inspect",
            args={"project_dir": project_dir, "stat_only": True},
            ask_user=False,
            reason="Compliance passed with 0 errors. Inspect git diff or advance the active workflow without asking the user.",
        )

    return {
        "ok": passed,
        "project_dir": project_dir,
        "checked_files": len(checked),
        "files": checked,
        "error_count": len(all_errors),
        "warning_count": len(all_warnings),
        "errors": all_errors,
        "warnings": all_warnings,
        "repo_rules": repo_rules_res,
        "quality_gate_fingerprint": fp["fingerprint"],
        "next_action": next_action,
    }


def register(registry: Registry) -> None:
    registry.register_tool(
        name="check_compliance",
        description=(
            "Run deterministic compliance checks (syntax, banned calls/APIs, banned imports, "
            "architecture boundaries, and duplicate code detection) with hierarchical monorepo policy merging."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "files": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional list of file paths. Defaults to modified/untracked files from git status.",
                },
                "check_duplicates": {"type": "boolean", "default": True},
                "run_repo_rules": {
                    "type": "boolean",
                    "default": True,
                    "description": "Auto-detect and run repo-local .agent/rules/run_checks.py (if present) for fail-fast compliance before builds/commits.",
                },
            },
            "required": ["project_dir"],
        },
        annotations={"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        handler=_handle_check_compliance,
    )
    registry.register_tool(
        name="list_policies",
        description="Inspect active .mcp-policy.json rules (including hierarchically merged service policies when file_path is passed).",
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "file_path": {"type": "string", "description": "Optional file path to resolve nested policies and show matching scoped_rules."},
            },
            "required": ["project_dir"],
        },
        annotations={"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        handler=_handle_list_policies,
    )
    registry.register_tool(
        name="init_policy",
        description="Create a starter .mcp-policy.json tailored to the project's architecture preset (auto, ios-mvvm, microservices, frontend, python-backend).",
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "preset": {"type": "string", "enum": list(AVAILABLE_PRESETS), "default": "auto"},
                "overwrite": {"type": "boolean", "default": False},
            },
            "required": ["project_dir"],
        },
        annotations={"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": False},
        handler=_handle_init_policy,
    )

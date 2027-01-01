"""Code compliance tools: check_compliance, list_policies, and init_policy."""

from __future__ import annotations

import json
import os
import shutil
from pathlib import Path
from typing import Any

from ..config import MAX_READ_FILE_BYTES, is_blocked_sensitive_path, redact_secrets, truncate_output
from ..indexer import CodeIndexer, detect_language
from ..policy import (
    AVAILABLE_PRESETS,
    POLICY_FILENAME,
    _matches_any_glob,
    evaluate_file_compliance,
    generate_starter_policy,
    get_scoped_rules_for_file,
    load_policy,
    resolve_required_pipelines,
)
from ..quality_gate import QualityGateStore, compute_workspace_fingerprint
from ..registry import Registry, ToolContext
from ..stacks import (
    is_allowed_stack_subcommand,
    merged_local_wrappers,
    merged_repo_check_binaries,
    resolve_safe_local_wrapper,
    validate_stack_command_args,
)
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


def _discover_head_commit_files(project_dir: str, ctx: ToolContext) -> list[str]:
    """Fallback for clean working trees: inspect files modified in HEAD (or @{u}..HEAD) for compliance."""
    res = ctx.runner.run(
        ["git", "diff", "--name-only", "@{u}..HEAD"],
        cwd=project_dir,
        timeout_sec=15,
        req_id=ctx.req_id,
    )
    if not res.get("ok") or not (res.get("stdout") or "").strip():
        res = ctx.runner.run(
            ["git", "diff-tree", "--no-commit-id", "--name-only", "-r", "HEAD"],
            cwd=project_dir,
            timeout_sec=15,
            req_id=ctx.req_id,
        )
    if not res.get("ok"):
        return []
    files: list[str] = []
    for line in (res.get("stdout") or "").splitlines():
        rel = line.strip().strip('"')
        if not rel:
            continue
        full = os.path.join(project_dir, rel)
        if os.path.isfile(full) and not is_blocked_sensitive_path(full):
            files.append(rel.replace(os.sep, "/"))
    return files


def _collect_branch_changed_files(
    project_dir: str,
    ctx: ToolContext,
    *,
    explicit_files: list[str] | None = None,
) -> list[str]:
    """Collect normalized relative paths changed on the current branch (vs base) plus working tree."""
    collected: set[str] = set()
    for f in explicit_files or []:
        rel = str(f).replace("\\", "/").lstrip("./").strip()
        if rel:
            collected.add(rel)

    # 1) Working tree (staged, unstaged, untracked)
    st = ctx.runner.run(
        ["git", "--no-optional-locks", "status", "--porcelain=v1", "-uall"],
        cwd=project_dir,
        timeout_sec=10,
        req_id=ctx.req_id,
    )
    if st.get("ok"):
        for line in (st.get("stdout") or "").splitlines():
            if len(line) < 4:
                continue
            path_part = line[3:].strip()
            if " -> " in path_part:
                path_part = path_part.split(" -> ", 1)[1].strip()
            rel = path_part.strip('"').replace("\\", "/").lstrip("./")
            if rel:
                collected.add(rel)

    # 2) Branch commits since merge-base with default base ref (covers clean committed trees before push/PR)
    head_res = ctx.runner.run(
        ["git", "rev-parse", "--abbrev-ref", "HEAD"],
        cwd=project_dir,
        timeout_sec=10,
        req_id=ctx.req_id,
    )
    cur_branch = (head_res.get("stdout") or "").strip() if head_res.get("ok") else ""
    if cur_branch and cur_branch != "HEAD":
        base_candidates = ("origin/main", "origin/master", "main", "master")
        for base_ref in base_candidates:
            if base_ref == cur_branch:
                continue
            mb = ctx.runner.run(
                ["git", "merge-base", base_ref, "HEAD"],
                cwd=project_dir,
                timeout_sec=10,
                req_id=ctx.req_id,
            )
            if not mb.get("ok"):
                continue
            merge_base = (mb.get("stdout") or "").strip()
            if not merge_base:
                continue
            diff_res = ctx.runner.run(
                ["git", "diff", "--name-only", f"{merge_base}...HEAD"],
                cwd=project_dir,
                timeout_sec=15,
                req_id=ctx.req_id,
            )
            if diff_res.get("ok"):
                for line in (diff_res.get("stdout") or "").splitlines():
                    rel = line.strip().strip('"').replace("\\", "/").lstrip("./")
                    if rel:
                        collected.add(rel)
            break

    return sorted(collected)


def ensure_quality_gate_for_write(
    project_dir: str,
    ctx: ToolContext,
    *,
    fp: dict[str, Any],
    gate_store: QualityGateStore,
    files: list[str] | None = None,
    action: str = "git_push",
) -> tuple[dict[str, Any], dict[str, Any] | None]:
    """Fail-closed Quality Gate check with path-scoped required_pipelines & automatic scoped compliance.

    - Never skips or fabricates test verification or required_pipelines: if `tests_verified` is False
      or any path-scoped required `verify_pipeline` stamp is missing, remains fail-closed.
    - If `tests_verified` is True and ONLY `compliance` is missing/stale, runs full `check_compliance`
      (including duplicate check & repo rules) on the target files. If 0 errors, refreshes the stamp;
      if >= 1 error, remains fail-closed and returns the compliance result so the caller blocks with exact errors.
    """
    req_pipelines: list[str] = []
    try:
        pol = load_policy(project_dir)
        if pol.get("required_pipelines"):
            changed = _collect_branch_changed_files(project_dir, ctx, explicit_files=files)
            req_pipelines = resolve_required_pipelines(pol, changed, action=action)
    except Exception:
        req_pipelines = []

    gate_status = gate_store.check(
        project_dir,
        fp["fingerprint"],
        required_pipelines=req_pipelines,
    )
    if gate_status["ready_to_push"] or not gate_status["tests_verified"]:
        return gate_status, None
    if gate_status["compliance_verified"]:
        return gate_status, None

    comp_args: dict[str, Any] = {
        "project_dir": project_dir,
        "check_duplicates": True,
        "run_repo_rules": True,
    }
    if files:
        existing_files = [
            f for f in files if os.path.isfile(os.path.join(project_dir, f)) and not is_blocked_sensitive_path(os.path.join(project_dir, f))
        ]
        if existing_files:
            comp_args["files"] = existing_files

    comp_res = _handle_check_compliance(comp_args, ctx)
    updated_gate = gate_store.check(
        project_dir,
        fp["fingerprint"],
        required_pipelines=req_pipelines,
    )
    return updated_gate, comp_res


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


ALLOWED_REPO_CHECK_BINARIES: dict[str, list[str] | None] = merged_repo_check_binaries()
ALLOWED_REPO_CHECK_PY_MODS = frozenset({"unittest", "pytest", "py_compile", "mypy", "ruff"})


def _validate_repo_check_cmd(binary: str, cmd_args: list[str], project_dir: str, ctx: ToolContext) -> list[str]:
    local_wrappers = merged_local_wrappers()
    is_local_wrapper = binary in local_wrappers
    if binary not in ALLOWED_REPO_CHECK_BINARIES and not is_local_wrapper:
        raise PermissionError(
            f"Binary '{binary}' is not allowlisted for repo_checks. Allowed: {sorted(set(ALLOWED_REPO_CHECK_BINARIES.keys()) | set(local_wrappers.keys()))}"
        )
    if not isinstance(cmd_args, list) or not all(isinstance(a, str) for a in cmd_args):
        raise ValueError("'args' in repo_checks must be an array of strings.")
    allowed_subs = local_wrappers[binary] if is_local_wrapper else ALLOWED_REPO_CHECK_BINARIES[binary]
    if allowed_subs is not None:
        if not cmd_args or not is_allowed_stack_subcommand(binary, cmd_args[0], allowed_subs):
            raise PermissionError(f"Subcommand for '{binary}' in repo_checks must be one of {allowed_subs}.")
    validate_stack_command_args(binary, cmd_args, allowed_subs)
    exec_binary = (
        resolve_safe_local_wrapper(binary, project_dir, project_dir, ctx.guard)
        if is_local_wrapper
        else binary
    )
    if binary == "python3":
        if not cmd_args:
            raise PermissionError("python3 repo_check requires '-m <module>' or a repo-local .py script.")
        if cmd_args[0] == "-m":
            if len(cmd_args) < 2 or cmd_args[1] not in ALLOWED_REPO_CHECK_PY_MODS:
                raise PermissionError(f"python3 -m module in repo_checks must be one of {sorted(ALLOWED_REPO_CHECK_PY_MODS)}.")
        elif cmd_args[0].startswith("-"):
            raise PermissionError("python3 flags like '-c' are blocked in repo_checks.")
        else:
            script_path = ctx.guard.resolve_file(cmd_args[0], base_dir=project_dir)
            if not script_path.lower().endswith(".py"):
                raise PermissionError("Only .py scripts inside project_dir may be executed via python3 repo_checks.")
    safe_args = ctx.guard.validate_args(cmd_args, project_dir)
    return [exec_binary, *safe_args]


def _run_repo_rules_check(
    project_dir: str,
    ctx: ToolContext,
    *,
    target_rels: list[str] | None = None,
    policy: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Run `.agent/rules/run_checks.py`, declarative `.mcp-policy.json` `repo_checks`, and auto-detected SwiftLint."""
    checks_run: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    changed = target_rels or []
    pol = policy if policy is not None else load_policy(project_dir)

    # 1. Legacy/standard `.agent/rules/run_checks.py`
    rel_script = ".agent/rules/run_checks.py"
    script_path = Path(project_dir) / rel_script
    legacy_meta: dict[str, Any] | None = None
    if script_path.is_file():
        ctx.guard.resolve_file(rel_script, base_dir=project_dir)
        raw_args = pol.get("repo_rules_args")
        script_args = [str(a) for a in raw_args if isinstance(a, str) and a.strip()] if isinstance(raw_args, list) else []
        cmd = ["python3", rel_script, *script_args]
        res = ctx.runner.run(cmd, cwd=project_dir, timeout_sec=20, req_id=ctx.req_id)
        err_raw = (res.get("stderr") or res.get("error") or "").strip()
        if (
            not res.get("ok")
            and not script_args
            and res.get("exit_code") == 2
            and "usage:" in err_raw.lower()
            and "repo" in err_raw
        ):
            cmd = ["python3", rel_script, "repo"]
            res = ctx.runner.run(cmd, cwd=project_dir, timeout_sec=20, req_id=ctx.req_id)
        out_txt = redact_secrets(truncate_output((res.get("stdout") or "").strip(), limit=3000))
        err_txt = redact_secrets(truncate_output((res.get("stderr") or res.get("error") or "").strip(), limit=3000))
        passed = bool(res.get("ok"))
        legacy_meta = {
            "id": "agent-rules-run-checks",
            "script": rel_script,
            "args": cmd[2:],
            "passed": passed,
            "exit_code": res.get("exit_code"),
            "stdout": out_txt,
            "stderr": err_txt,
        }
        checks_run.append(legacy_meta)
        if not passed:
            detail = err_txt or out_txt or "Repo rules check failed."
            findings.append(
                {
                    "rule_id": "repo-rules-check",
                    "severity": "error",
                    "file": rel_script,
                    "line": 1,
                    "message": f"Repo rules script failed (exit={res.get('exit_code')}): {detail[:400]}",
                    "replacement": "Fix the code violation(s) reported by .agent/rules/run_checks.py before running builds or committing.",
                }
            )

    # 2. Declarative `repo_checks` in `.mcp-policy.json`
    declared_binaries: set[str] = set()
    for spec in pol.get("repo_checks") or []:
        if not isinstance(spec, dict) or not spec.get("enabled", True):
            continue
        when_globs = spec.get("when_globs")
        if isinstance(when_globs, list) and when_globs and changed:
            if not any(_matches_any_glob(rel, when_globs) for rel in changed):
                continue
        cid = str(spec.get("id") or "repo-check").strip()
        binary = str(spec.get("binary") or "").strip()
        cmd_args = spec.get("args") or []
        severity = "warn" if str(spec.get("severity") or "error").lower() in ("warn", "warning") else "error"
        timeout_sec = max(5, min(int(spec.get("timeout_sec", 20)), 60))
        declared_binaries.add(binary)
        try:
            cmd = _validate_repo_check_cmd(binary, cmd_args, project_dir, ctx)
        except Exception as exc:
            checks_run.append({"id": cid, "binary": binary, "passed": False, "error": str(exc)})
            findings.append(
                {
                    "rule_id": "repo-rules-check",
                    "severity": severity,
                    "file": POLICY_FILENAME,
                    "line": 1,
                    "message": f"Invalid repo_check '{cid}': {exc}",
                    "replacement": "Fix the repo_checks entry in .mcp-policy.json.",
                }
            )
            continue
        res = ctx.runner.run(cmd, cwd=project_dir, timeout_sec=timeout_sec, req_id=ctx.req_id)
        out_txt = redact_secrets(truncate_output((res.get("stdout") or "").strip(), limit=3000))
        err_txt = redact_secrets(truncate_output((res.get("stderr") or res.get("error") or "").strip(), limit=3000))
        passed = bool(res.get("ok"))
        checks_run.append(
            {
                "id": cid,
                "binary": binary,
                "command": cmd,
                "passed": passed,
                "exit_code": res.get("exit_code"),
                "stdout": out_txt,
                "stderr": err_txt,
            }
        )
        if not passed:
            detail = err_txt or out_txt or f"repo_check '{cid}' failed."
            findings.append(
                {
                    "rule_id": "repo-rules-check",
                    "severity": severity,
                    "file": POLICY_FILENAME,
                    "line": 1,
                    "message": f"Repo check '{cid}' failed (exit={res.get('exit_code')}): {detail[:400]}",
                    "replacement": f"Fix the violation(s) reported by repo_check '{cid}' before building or committing.",
                }
            )

    # 3. Auto-detect SwiftLint when `.swiftlint.yml` exists, Swift files changed, and swiftlint is installed
    swift_files = [r for r in changed if r.lower().endswith(".swift")]
    has_swiftlint_cfg = (Path(project_dir) / ".swiftlint.yml").is_file() or (Path(project_dir) / ".swiftlint.yaml").is_file()
    if has_swiftlint_cfg and swift_files and "swiftlint" not in declared_binaries and shutil.which("swiftlint"):
        cmd = ["swiftlint", "lint", "--quiet", *swift_files[:30]]
        res = ctx.runner.run(cmd, cwd=project_dir, timeout_sec=25, req_id=ctx.req_id)
        out_txt = redact_secrets(truncate_output((res.get("stdout") or "").strip(), limit=3000))
        err_txt = redact_secrets(truncate_output((res.get("stderr") or res.get("error") or "").strip(), limit=3000))
        passed = bool(res.get("ok"))
        checks_run.append(
            {
                "id": "auto-swiftlint",
                "binary": "swiftlint",
                "passed": passed,
                "exit_code": res.get("exit_code"),
                "stdout": out_txt,
                "stderr": err_txt,
            }
        )
        if not passed:
            detail = out_txt or err_txt or "SwiftLint reported violations."
            findings.append(
                {
                    "rule_id": "repo-rules-check",
                    "severity": "error",
                    "file": swift_files[0],
                    "line": 1,
                    "message": f"SwiftLint failed (exit={res.get('exit_code')}): {detail[:400]}",
                    "replacement": "Fix the SwiftLint violations reported above and re-run check_compliance.",
                }
            )

    if not checks_run:
        return {"detected": False, "passed": True, "checks": []}, []

    all_passed = all(c.get("passed", False) for c in checks_run)
    summary: dict[str, Any] = {
        "detected": True,
        "passed": all_passed,
        "checks": checks_run,
    }
    if legacy_meta is not None:
        summary["script"] = legacy_meta["script"]
        summary["exit_code"] = legacy_meta["exit_code"]
        summary["stdout"] = legacy_meta["stdout"]
        summary["stderr"] = legacy_meta["stderr"]
    return summary, findings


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
            target_rels = _discover_head_commit_files(project_dir, ctx)

    if not target_rels:
        root_pol = load_policy(project_dir)
        repo_rules_res: dict[str, Any] = {"detected": False, "passed": True, "checks": []}
        all_errors: list[dict[str, Any]] = []
        all_warnings: list[dict[str, Any]] = []
        if run_repo_rules:
            repo_rules_res, repo_findings = _run_repo_rules_check(
                project_dir,
                ctx,
                target_rels=[],
                policy=root_pol,
            )
            for rf in repo_findings:
                if rf.get("severity") == "error":
                    all_errors.append(rf)
                else:
                    all_warnings.append(rf)
        passed = len(all_errors) == 0
        fp = compute_workspace_fingerprint(project_dir, ctx.runner)
        QualityGateStore(state_dir=ctx.config.audit_log_path.parent).record(
            project_dir=project_dir,
            kind="compliance",
            fingerprint=fp["fingerprint"],
            passed=passed,
            detail=f"checked=0 errors={len(all_errors)} warnings={len(all_warnings)}",
        )
        return {
            "ok": passed,
            "project_dir": project_dir,
            "checked_files": 0,
            "error_count": len(all_errors),
            "warning_count": len(all_warnings),
            "errors": all_errors,
            "warnings": all_warnings,
            "repo_rules": repo_rules_res,
            "quality_gate_stamped": passed,
            "note": "No changed files found in git status or HEAD. Pass 'files' explicitly to audit specific files.",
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

    root_pol = load_policy(project_dir)
    repo_rules_res: dict[str, Any] = {"detected": False, "passed": True, "checks": []}
    if run_repo_rules:
        repo_rules_res, repo_findings = _run_repo_rules_check(
            project_dir,
            ctx,
            target_rels=target_rels,
            policy=root_pol,
        )
        for rf in repo_findings:
            if rf.get("severity") == "error":
                all_errors.append(rf)
            else:
                all_warnings.append(rf)

    passed = len(all_errors) == 0
    fp = compute_workspace_fingerprint(project_dir, ctx.runner)
    dup_cfg = root_pol.get("duplicate_check") or {}
    dup_required_for_gate = bool(dup_cfg.get("enabled", True)) and not bool(dup_cfg.get("allow_skip_in_gate", False))
    gate_skipped_dup = (not run_dup) and dup_required_for_gate

    quality_gate_stamped = False
    if not gate_skipped_dup or not passed:
        QualityGateStore(state_dir=ctx.config.audit_log_path.parent).record(
            project_dir=project_dir,
            kind="compliance",
            fingerprint=fp["fingerprint"],
            passed=passed and not gate_skipped_dup,
            detail=f"checked={len(checked)} errors={len(all_errors)} warnings={len(all_warnings)}",
        )
        quality_gate_stamped = passed and not gate_skipped_dup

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

    out_payload: dict[str, Any] = {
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
        "quality_gate_stamped": quality_gate_stamped,
        "next_action": next_action,
    }
    if gate_skipped_dup and passed:
        out_payload["quality_gate_note"] = (
            "check_duplicates=false skipped required duplicate_check; Quality Gate was NOT stamped. "
            "Re-run check_compliance(check_duplicates=true) or set duplicate_check.allow_skip_in_gate=true in .mcp-policy.json."
        )
    return out_payload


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

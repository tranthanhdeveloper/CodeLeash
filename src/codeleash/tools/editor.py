"""Surgical file editing with Atomic Compliance Gate, checkpoint rollback, and token-efficient git_inspect."""

from __future__ import annotations

import difflib
import json
import os
import re
import secrets
import shutil
import time
from pathlib import Path
from typing import Any

from ..config import is_blocked_sensitive_path, redact_secrets, truncate_output
from ..gc import prune_checkpoints, should_run_lazy_gc
from ..indexer import CodeIndexer
from ..lessons import check_test_regression_integrity
from ..policy import evaluate_file_compliance, load_policy
from ..post_edit_pipeline import run_post_edit_hooks
from ..quality_gate import QualityGateStore, compute_workspace_fingerprint
from ..registry import Registry, ToolContext
from ..telemetry import (
    check_lifecycle_gate_for_commit,
    check_lifecycle_gate_for_edit,
    record_commit_event,
    record_patch_event,
    record_rollback_event,
)
from ..workflow import build_next_action

NOISY_DIFF_EXCLUDES = (
    ":!package-lock.json",
    ":!pnpm-lock.yaml",
    ":!yarn.lock",
    ":!bun.lock",
    ":!bun.lockb",
    ":!Podfile.lock",
    ":!*.xcworkspacedata",
    ":!*.pbxproj",
)


PROTECTED_PUSH_BRANCHES = frozenset({"main", "master"})
_SAFE_REMOTE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_SAFE_BRANCH_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,254}$")
_FORBIDDEN_PUSH_KEYS = (
    "force",
    "force_with_lease",
    "force_if_includes",
    "no_verify",
    "delete",
    "mirror",
    "prune",
    "all",
    "args",
    "extra_args",
)


def _validate_push_remote(raw_remote: str) -> str:
    remote = raw_remote.strip() or "origin"
    if remote.startswith("-"):
        raise PermissionError(f"Invalid remote '{remote}': flag injection is blocked.")
    if not _SAFE_REMOTE_RE.match(remote):
        raise PermissionError(
            f"Invalid remote '{remote}': must be a configured remote name (not a raw URL or option)."
        )
    return remote


def _validate_git_ref_name(raw_ref: str, *, allow_protected: bool = False, label: str = "branch") -> str:
    ref = raw_ref.strip()
    if not ref:
        raise ValueError(f"{label.capitalize()} name cannot be empty.")
    if ref.startswith("-"):
        raise PermissionError(f"Invalid {label} '{ref}': flags (--force, --no-verify, etc.) are blocked.")
    if ref.startswith("+") or ":" in ref:
        raise PermissionError(
            f"Invalid {label} '{ref}': force-push '+' prefixes and ':' refspecs are blocked."
        )
    if ref.startswith("refs/heads/"):
        ref = ref[len("refs/heads/"):]
    if (
        not _SAFE_BRANCH_RE.match(ref)
        or ".." in ref
        or "@{" in ref
        or "//" in ref
        or ref.endswith(("/", ".", ".lock"))
    ):
        raise ValueError(f"Invalid git {label} name: '{raw_ref}'.")
    if not allow_protected and ref.lower() in PROTECTED_PUSH_BRANCHES:
        raise PermissionError(
            f"Pushing to protected branch '{ref}' is blocked. Push a feature branch and open a PR instead."
        )
    return ref


def _validate_push_branch(raw_branch: str) -> str:
    return _validate_git_ref_name(raw_branch, allow_protected=False, label="branch")


_FORBIDDEN_COMMIT_KEYS = ("no_verify", "amend", "all", "force", "args", "extra_args")
_FORBIDDEN_CHECKOUT_KEYS = ("force", "orphan", "detach", "args", "extra_args")
_FORBIDDEN_PULL_KEYS = ("force", "allow_unrelated_histories", "args", "extra_args")


def _checkpoints_dir(ctx: ToolContext) -> Path:
    d = ctx.config.audit_log_path.parent / "checkpoints"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _indexer_for(ctx: ToolContext) -> CodeIndexer:
    return CodeIndexer(state_dir=ctx.config.audit_log_path.parent / "indexes")


def _assert_safe_write_target(full_path: str, project_dir: str, allow_dotenv: bool) -> None:
    rel = os.path.relpath(full_path, project_dir).replace(os.sep, "/")
    if rel == ".git" or rel.startswith(".git/"):
        raise PermissionError("Refusing to write inside .git directory.")
    if not allow_dotenv and is_blocked_sensitive_path(full_path):
        raise PermissionError(f"Writing sensitive file '{os.path.basename(full_path)}' is blocked.")


def _save_checkpoint(
    ctx: ToolContext,
    project_dir: str,
    file_path: str,
    existed: bool,
    original_bytes: bytes | None,
) -> str:
    cp_id = f"cp_{int(time.time())}_{secrets.token_hex(4)}"
    cp_root = _checkpoints_dir(ctx) / cp_id
    cp_root.mkdir(parents=True, exist_ok=True)
    if existed and original_bytes is not None:
        (cp_root / "original.bin").write_bytes(original_bytes)
    meta = {
        "checkpoint_id": cp_id,
        "created_at": time.time(),
        "project_dir": os.path.realpath(project_dir),
        "file_path": os.path.realpath(file_path),
        "existed": existed,
    }
    (cp_root / "meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    state_dir = ctx.config.audit_log_path.parent
    if should_run_lazy_gc(f"checkpoints:{state_dir}", min_interval_sec=300.0):
        try:
            prune_checkpoints(state_dir)
        except Exception:
            pass
    return cp_id


def _restore_file_state(file_path: str, existed: bool, original_bytes: bytes | None) -> None:
    p = Path(file_path)
    if existed and original_bytes is not None:
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(original_bytes)
    elif not existed and p.exists():
        p.unlink()


def _make_unified_diff(rel_path: str, before: str, after: str, max_lines: int = 120) -> str:
    diff_lines = list(
        difflib.unified_diff(
            before.splitlines(keepends=True),
            after.splitlines(keepends=True),
            fromfile=f"a/{rel_path}",
            tofile=f"b/{rel_path}",
            n=3,
        )
    )
    if len(diff_lines) > max_lines:
        omitted = len(diff_lines) - max_lines
        diff_lines = diff_lines[:max_lines] + [f"\n... [{omitted} diff lines omitted]\n"]
    return redact_secrets("".join(diff_lines))


def _handle_apply_patch(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    project_dir = ctx.guard.resolve_dir(args.get("project_dir", ""))
    raw_file = str(args.get("file_path", "")).strip()
    if not raw_file:
        raise ValueError("Missing required parameter: file_path.")

    edits = args.get("edits")
    create_content = args.get("create_content")
    overwrite = bool(args.get("overwrite", False))
    verify_compliance = bool(args.get("verify_compliance", True))
    check_duplicates = bool(args.get("check_duplicates", True))
    allow_violations = bool(args.get("allow_violations", False))

    if edits is None and create_content is None:
        raise ValueError("Provide either 'edits' (for surgical patch) or 'create_content' (to create a new file).")

    target_path = ctx.guard.resolve_new_file(raw_file, base_dir=project_dir)
    _assert_safe_write_target(target_path, project_dir, ctx.config.allow_dotenv_read)
    rel_path = os.path.relpath(target_path, project_dir).replace(os.sep, "/")

    p = Path(target_path)
    existed = p.is_file()
    original_bytes = p.read_bytes() if existed else None
    before_text = original_bytes.decode("utf-8", errors="replace") if original_bytes is not None else ""

    state_dir = ctx.config.audit_log_path.parent
    gate_mode = ctx.config.lifecycle_gate_for(project_dir)
    current_branch = _git_current_branch(project_dir, ctx, allow_non_git=True) if gate_mode != "off" else ""
    meta = getattr(ctx, "meta", None) or {}
    explicit_cid = str(meta.get("conversationId") or meta.get("conversation_id") or "") if isinstance(meta, dict) else ""
    gate_block = check_lifecycle_gate_for_edit(
        state_dir,
        ctx.config,
        project_dir,
        [rel_path],
        git_branch=current_branch,
        explicit_cid=explicit_cid,
        is_batch=False,
        has_new_file=not existed,
    )
    if gate_block is not None:
        return gate_block

    if create_content is not None:
        if existed and not overwrite:
            return {
                "ok": False,
                "error": f"File already exists: {rel_path}. Use 'edits' for surgical changes or pass overwrite=true.",
            }
        after_text = str(create_content)
        applied_count = 1
    else:
        if not existed:
            return {
                "ok": False,
                "error": f"File does not exist: {rel_path}. Pass 'create_content' to create a new file.",
            }
        if not isinstance(edits, list) or not edits:
            raise ValueError("'edits' must be a non-empty array of {old_text, new_text} objects.")
        after_text = before_text
        applied_count = 0
        for idx, edit in enumerate(edits):
            if not isinstance(edit, dict):
                raise ValueError(f"Edit #{idx} must be an object.")
            old_text = edit.get("old_text")
            new_text = edit.get("new_text")
            if not isinstance(old_text, str) or not old_text:
                raise ValueError(f"Edit #{idx} requires a non-empty string 'old_text'.")
            if not isinstance(new_text, str):
                raise ValueError(f"Edit #{idx} requires a string 'new_text'.")
            replace_all = bool(edit.get("replace_all", False))
            occurrences = after_text.count(old_text)
            if occurrences == 0:
                return {
                    "ok": False,
                    "error": f"Edit #{idx} failed: 'old_text' not found in {rel_path}. Re-read the file with read_file first.",
                    "file": rel_path,
                    "next_action": build_next_action(
                        action="call_tool",
                        tool="read_file",
                        args={"project_dir": project_dir, "file_path": rel_path, "start_line": 1, "end_line": 120},
                        ask_user=False,
                        reason="Re-read the exact current lines of the file and retry apply_patch without asking the user.",
                    ),
                }
            if occurrences > 1 and not replace_all:
                candidate_lines: list[int] = []
                search_from = 0
                while len(candidate_lines) < 10:
                    pos = after_text.find(old_text, search_from)
                    if pos == -1:
                        break
                    candidate_lines.append(after_text.count("\n", 0, pos) + 1)
                    search_from = pos + len(old_text)
                first_line = candidate_lines[0] if candidate_lines else 1
                return {
                    "ok": False,
                    "error": (
                        f"Edit #{idx} ambiguous: 'old_text' matched {occurrences} times in {rel_path} "
                        f"(at lines {candidate_lines}). Provide more surrounding context or set replace_all=true."
                    ),
                    "file": rel_path,
                    "candidate_lines": candidate_lines,
                    "next_action": build_next_action(
                        action="call_tool",
                        tool="read_file",
                        args={
                            "project_dir": project_dir,
                            "file_path": rel_path,
                            "start_line": max(1, first_line - 15),
                            "end_line": first_line + 25,
                        },
                        ask_user=False,
                        reason="Read surrounding context around candidate_lines and retry apply_patch with a unique old_text.",
                    ),
                }
            if replace_all:
                after_text = after_text.replace(old_text, new_text)
                applied_count += occurrences
            else:
                after_text = after_text.replace(old_text, new_text, 1)
                applied_count += 1

    # Save checkpoint before writing
    checkpoint_id = _save_checkpoint(ctx, project_dir, target_path, existed, original_bytes)

    # Write candidate content
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(after_text, encoding="utf-8")

    # Optional deterministic post-edit hooks (e.g. auto-format / fast lint) before compliance
    pol = load_policy(project_dir, rel_path=rel_path)
    hook_report: dict[str, Any] | None = None
    if bool(args.get("run_hooks", True)):
        hook_report = run_post_edit_hooks(project_dir, [rel_path], pol, ctx.runner)
        if rel_path in (hook_report.get("modified_files") or []):
            try:
                after_text = p.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError) as exc:
                hook_report.setdefault("errors", []).append({"hook": "post_read", "error": str(exc)})

    # Atomic Compliance Gate
    compliance_report: dict[str, Any] | None = None
    indexer = _indexer_for(ctx)
    if verify_compliance:
        compliance_report = evaluate_file_compliance(
            project_dir,
            rel_path,
            after_text,
            policy=pol,
            indexer=indexer,
            run_duplicate_check=check_duplicates,
        )
        if not compliance_report["ok"] and not allow_violations:
            # Automatically roll back the file so working tree stays clean
            _restore_file_state(target_path, existed, original_bytes)
            record_patch_event(
                state_dir,
                ctx.config,
                project_dir,
                [rel_path],
                git_branch=current_branch,
                explicit_cid=explicit_cid,
                compliance_rollback=True,
            )
            return {
                "ok": False,
                "rolled_back": True,
                "file": rel_path,
                "error": (
                    f"Atomic Compliance Gate rejected patch with {compliance_report['error_count']} error(s). "
                    "File was automatically rolled back."
                ),
                "errors": compliance_report["errors"],
                "warnings": compliance_report["warnings"],
                "scoped_rules": compliance_report["scoped_rules"],
                "next_action": build_next_action(
                    action="fix_and_retry",
                    tool="apply_patch",
                    args={"project_dir": project_dir, "file_path": rel_path},
                    ask_user=False,
                    reason="Fix the compliance error(s) listed in 'errors' and re-run apply_patch automatically without asking the user.",
                ),
            }

    # Update incremental symbol index after successful write
    indexer.update_file(project_dir, rel_path)
    record_patch_event(
        state_dir,
        ctx.config,
        project_dir,
        [rel_path],
        git_branch=current_branch,
        explicit_cid=explicit_cid,
        compliance_rollback=False,
    )

    reusable_hints: list[dict[str, Any]] = []
    if not existed:
        stem = Path(rel_path).stem
        tokens = [t for t in re.split(r"[^A-Za-z0-9]+", re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", stem)) if len(t) >= 3]
        if tokens:
            try:
                pol_hints = load_policy(project_dir, rel_path=rel_path)
                found = indexer.find_reusable(
                    project_dir,
                    query=" ".join(tokens[:4]),
                    reusable_paths=pol_hints.get("reusable_paths") or [],
                    limit=5,
                )
                matches = found.get("matches") if isinstance(found, dict) else []
                reusable_hints = [
                    {
                        "file": h.get("file"),
                        "name": h.get("name"),
                        "kind": h.get("kind"),
                        "start_line": h.get("start_line"),
                    }
                    for h in matches
                    if isinstance(h, dict) and h.get("file") != rel_path
                ][:3]
            except Exception:
                reusable_hints = []

    test_integrity_warnings = check_test_regression_integrity(rel_path, before_text, after_text)
    result: dict[str, Any] = {
        "ok": True,
        "file": rel_path,
        "created": not existed,
        "edits_applied": applied_count,
        "checkpoint_id": checkpoint_id,
        "diff": _make_unified_diff(rel_path, before_text, after_text),
        "warnings": compliance_report["warnings"] if compliance_report else [],
        "test_integrity_warnings": test_integrity_warnings,
        "scoped_rules": compliance_report["scoped_rules"] if compliance_report else [],
        "next_action": build_next_action(
            action="verify_changes",
            recommended_tools=["run_verify", "check_compliance", "git_inspect"],
            ask_user=False,
            reason="Patch succeeded. Continue directly to the next edit or run tests/compliance verification without pausing to ask the user.",
        ),
    }
    if reusable_hints:
        result["reusable_hints"] = reusable_hints
    hook_errors = (hook_report or {}).get("errors") or []
    if hook_report and (hook_report.get("ran") or hook_errors or hook_report.get("skipped")):
        result["post_edit_hooks"] = hook_report
    req_pipeline = str(args.get("pipeline") or "").strip()
    if hook_errors:
        result["harness_verdict"] = "red_fix_required"
        if req_pipeline:
            result["pipeline_result"] = {
                "ok": False,
                "error": "Blocked by required post_edit_hooks error(s); fix hook errors before running pipeline.",
                "hook_errors": hook_errors,
            }
    elif req_pipeline:
        _attach_post_edit_pipeline_run(
            result,
            project_dir=project_dir,
            requested_pipeline=req_pipeline,
            policy=pol,
            ctx=ctx,
            wait_sec=int(args.get("pipeline_wait_sec", 12)),
            compliance_passed=bool(verify_compliance and compliance_report and compliance_report.get("ok")),
        )
    return result


def _attach_post_edit_pipeline_run(
    result: dict[str, Any],
    *,
    project_dir: str,
    requested_pipeline: str,
    policy: dict[str, Any],
    ctx: ToolContext,
    wait_sec: int = 12,
    compliance_passed: bool = False,
) -> None:
    """Execute a configured verify_pipeline directly after a clean patch (Thinker -> Submit -> Pipeline)."""
    resolved = requested_pipeline
    if resolved.lower() == "auto":
        resolved = str(policy.get("default_pipeline") or "").strip()
        if not resolved:
            pipelines = policy.get("pipelines") if isinstance(policy.get("pipelines"), dict) else {}
            resolved = "default" if "default" in pipelines else (next(iter(pipelines.keys()), ""))
    if not resolved:
        result["pipeline_result"] = {
            "ok": False,
            "error": "No pipeline configured in .mcp-policy.json ('default_pipeline' or 'pipelines').",
        }
        result["harness_verdict"] = "red_fix_required"
        return

    if compliance_passed:
        fp = compute_workspace_fingerprint(project_dir, ctx.runner)
        QualityGateStore(state_dir=ctx.config.audit_log_path.parent).record(
            project_dir=project_dir,
            kind="compliance",
            fingerprint=fp["fingerprint"],
            passed=True,
            detail="post_edit_atomic_compliance",
        )

    from .jobs import _handle_verify_pipeline

    pipe_res = _handle_verify_pipeline(
        {
            "project_dir": project_dir,
            "pipeline": resolved,
            "initial_wait_sec": max(1, min(int(wait_sec), 12)),
        },
        ctx,
    )
    result["pipeline_result"] = pipe_res

    status = str(pipe_res.get("status") or "")
    if status == "running":
        result["harness_verdict"] = "running"
        if pipe_res.get("next_action"):
            result["next_action"] = pipe_res["next_action"]
    elif pipe_res.get("ok") and pipe_res.get("exit_code") == 0:
        result["harness_verdict"] = "green_ready_for_review"
        if pipe_res.get("next_action"):
            result["next_action"] = pipe_res["next_action"]
        if ctx.on_phase_event is not None:
            phase_change = ctx.on_phase_event("review")
            if phase_change:
                result["phase_transition"] = phase_change
    elif pipe_res.get("escalate_to_human") or (pipe_res.get("retry_budget") or {}).get("escalate_to_human"):
        result["harness_verdict"] = "escalate_to_human"
        result["escalate_to_human"] = True
        if pipe_res.get("next_action"):
            result["next_action"] = pipe_res["next_action"]
    else:
        result["harness_verdict"] = "red_fix_required"
        if pipe_res.get("next_action"):
            result["next_action"] = pipe_res["next_action"]


def _save_batch_checkpoint(
    ctx: ToolContext,
    project_dir: str,
    entries: list[dict[str, Any]],
) -> str:
    cp_id = f"cp_batch_{int(time.time())}_{secrets.token_hex(4)}"
    cp_root = _checkpoints_dir(ctx) / cp_id
    cp_root.mkdir(parents=True, exist_ok=True)
    saved_files: list[dict[str, Any]] = []
    for idx, item in enumerate(entries):
        bin_name: str | None = None
        if item["existed"] and item["original_bytes"] is not None:
            bin_name = f"file_{idx}.bin"
            (cp_root / bin_name).write_bytes(item["original_bytes"])
        saved_files.append(
            {
                "file_path": os.path.realpath(item["target_path"]),
                "rel_path": item["rel_path"],
                "existed": item["existed"],
                "bin_name": bin_name,
            }
        )
    meta = {
        "checkpoint_id": cp_id,
        "is_batch": True,
        "created_at": time.time(),
        "project_dir": os.path.realpath(project_dir),
        "files": saved_files,
    }
    (cp_root / "meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    state_dir = ctx.config.audit_log_path.parent
    if should_run_lazy_gc(f"checkpoints:{state_dir}", min_interval_sec=300.0):
        try:
            prune_checkpoints(state_dir)
        except Exception:
            pass
    return cp_id


def _handle_apply_batch_patch(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    """Atomically apply surgical edits or file creations across multiple files as one transaction."""
    project_dir = ctx.guard.resolve_dir(args.get("project_dir", ""))
    raw_files = args.get("files")
    verify_compliance = bool(args.get("verify_compliance", True))
    check_duplicates = bool(args.get("check_duplicates", True))
    allow_violations = bool(args.get("allow_violations", False))

    if not isinstance(raw_files, list) or not raw_files:
        raise ValueError("'files' must be a non-empty array of file patch specs.")
    if len(raw_files) > 30:
        raise ValueError("Batch size exceeds limit of 30 files per transaction.")

    # Phase 1: Validate & prepare every file in memory (zero disk writes on any match error)
    prepared: list[dict[str, Any]] = []
    seen_paths: set[str] = set()
    for f_idx, spec in enumerate(raw_files):
        if not isinstance(spec, dict):
            raise ValueError(f"File spec #{f_idx} must be an object.")
        raw_file = str(spec.get("file_path", "")).strip()
        if not raw_file:
            raise ValueError(f"File spec #{f_idx} missing required 'file_path'.")
        edits = spec.get("edits")
        create_content = spec.get("create_content")
        overwrite = bool(spec.get("overwrite", False))
        if edits is None and create_content is None:
            raise ValueError(f"File spec #{f_idx} ({raw_file}) must provide 'edits' or 'create_content'.")

        target_path = ctx.guard.resolve_new_file(raw_file, base_dir=project_dir)
        _assert_safe_write_target(target_path, project_dir, ctx.config.allow_dotenv_read)
        rel_path = os.path.relpath(target_path, project_dir).replace(os.sep, "/")
        if rel_path in seen_paths:
            raise ValueError(f"Duplicate file_path '{rel_path}' in batch; combine edits into one entry.")
        seen_paths.add(rel_path)

        p = Path(target_path)
        existed = p.is_file()
        original_bytes = p.read_bytes() if existed else None
        before_text = original_bytes.decode("utf-8", errors="replace") if original_bytes is not None else ""

        if create_content is not None:
            if existed and not overwrite:
                return {
                    "ok": False,
                    "failed_file": rel_path,
                    "error": f"File already exists: {rel_path}. Use 'edits' or pass overwrite=true.",
                }
            after_text = str(create_content)
            applied_count = 1
        else:
            if not existed:
                return {
                    "ok": False,
                    "failed_file": rel_path,
                    "error": f"File does not exist: {rel_path}. Pass 'create_content' to create a new file.",
                }
            if not isinstance(edits, list) or not edits:
                raise ValueError(f"File '{rel_path}': 'edits' must be a non-empty array.")
            after_text = before_text
            applied_count = 0
            for e_idx, edit in enumerate(edits):
                if not isinstance(edit, dict):
                    raise ValueError(f"{rel_path} edit #{e_idx} must be an object.")
                old_text = edit.get("old_text")
                new_text = edit.get("new_text")
                if not isinstance(old_text, str) or not old_text:
                    raise ValueError(f"{rel_path} edit #{e_idx} requires non-empty 'old_text'.")
                if not isinstance(new_text, str):
                    raise ValueError(f"{rel_path} edit #{e_idx} requires string 'new_text'.")
                replace_all = bool(edit.get("replace_all", False))
                occurrences = after_text.count(old_text)
                if occurrences == 0:
                    return {
                        "ok": False,
                        "failed_file": rel_path,
                        "error": f"{rel_path} edit #{e_idx} failed: 'old_text' not found. Zero files were modified.",
                        "next_action": build_next_action(
                            action="call_tool",
                            tool="read_file",
                            args={"project_dir": project_dir, "file_path": rel_path, "start_line": 1, "end_line": 120},
                            ask_user=False,
                            reason="Re-read the failed file and retry apply_batch_patch without asking the user.",
                        ),
                    }
                if occurrences > 1 and not replace_all:
                    candidate_lines: list[int] = []
                    search_from = 0
                    while len(candidate_lines) < 10:
                        pos = after_text.find(old_text, search_from)
                        if pos == -1:
                            break
                        candidate_lines.append(after_text.count("\n", 0, pos) + 1)
                        search_from = pos + len(old_text)
                    first_line = candidate_lines[0] if candidate_lines else 1
                    return {
                        "ok": False,
                        "failed_file": rel_path,
                        "candidate_lines": candidate_lines,
                        "error": (
                            f"{rel_path} edit #{e_idx} ambiguous: matched {occurrences} times at lines {candidate_lines}. "
                            "Zero files were modified."
                        ),
                        "next_action": build_next_action(
                            action="call_tool",
                            tool="read_file",
                            args={
                                "project_dir": project_dir,
                                "file_path": rel_path,
                                "start_line": max(1, first_line - 15),
                                "end_line": first_line + 25,
                            },
                            ask_user=False,
                            reason="Read surrounding context around candidate_lines and retry apply_batch_patch.",
                        ),
                    }
                if replace_all:
                    after_text = after_text.replace(old_text, new_text)
                    applied_count += occurrences
                else:
                    after_text = after_text.replace(old_text, new_text, 1)
                    applied_count += 1

        prepared.append(
            {
                "target_path": target_path,
                "rel_path": rel_path,
                "existed": existed,
                "original_bytes": original_bytes,
                "before_text": before_text,
                "after_text": after_text,
                "edits_applied": applied_count,
            }
        )

    # Phase 1.5: Lifecycle Gate check (fail-closed before any disk write)
    state_dir = ctx.config.audit_log_path.parent
    gate_mode = ctx.config.lifecycle_gate_for(project_dir)
    current_branch = _git_current_branch(project_dir, ctx, allow_non_git=True) if gate_mode != "off" else ""
    meta = getattr(ctx, "meta", None) or {}
    explicit_cid = str(meta.get("conversationId") or meta.get("conversation_id") or "") if isinstance(meta, dict) else ""
    batch_rel_paths = [item["rel_path"] for item in prepared]
    gate_block = check_lifecycle_gate_for_edit(
        state_dir,
        ctx.config,
        project_dir,
        batch_rel_paths,
        git_branch=current_branch,
        explicit_cid=explicit_cid,
        is_batch=True,
        has_new_file=any(not item["existed"] for item in prepared),
    )
    if gate_block is not None:
        return gate_block

    # Phase 2: Save single atomic batch checkpoint
    checkpoint_id = _save_batch_checkpoint(ctx, project_dir, prepared)

    # Phase 3: Write all files in the batch
    for item in prepared:
        p = Path(item["target_path"])
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(item["after_text"], encoding="utf-8")

    # Phase 3.5: Deterministic post-edit hooks (e.g. auto-format / fast lint) before compliance
    root_pol = load_policy(project_dir)
    hook_report: dict[str, Any] | None = None
    if bool(args.get("run_hooks", True)):
        hook_report = run_post_edit_hooks(project_dir, batch_rel_paths, root_pol, ctx.runner)
        modified_set = set(hook_report.get("modified_files") or [])
        if modified_set:
            for item in prepared:
                if item["rel_path"] in modified_set:
                    try:
                        item["after_text"] = Path(item["target_path"]).read_text(encoding="utf-8")
                    except (OSError, UnicodeDecodeError) as exc:
                        hook_report.setdefault("errors", []).append(
                            {"hook": "post_read", "file": item["rel_path"], "error": str(exc)}
                        )

    # Phase 4: Sync index for all modified files, then evaluate compliance across the whole batch
    indexer = _indexer_for(ctx)
    for item in prepared:
        indexer.update_file(project_dir, item["rel_path"])

    errors_by_file: dict[str, list[dict[str, Any]]] = {}
    warnings_by_file: dict[str, list[dict[str, Any]]] = {}
    if verify_compliance:
        for item in prepared:
            rel_path = item["rel_path"]
            pol = load_policy(project_dir, rel_path=rel_path)
            rep = evaluate_file_compliance(
                project_dir,
                rel_path,
                item["after_text"],
                policy=pol,
                indexer=indexer,
                run_duplicate_check=check_duplicates,
                skip_sync=True,
            )
            if rep["errors"]:
                errors_by_file[rel_path] = rep["errors"]
            if rep["warnings"]:
                warnings_by_file[rel_path] = rep["warnings"]

        if errors_by_file and not allow_violations:
            # Atomic rollback of EVERY file in the batch
            for item in prepared:
                _restore_file_state(item["target_path"], item["existed"], item["original_bytes"])
                indexer.update_file(project_dir, item["rel_path"])
            record_patch_event(
                state_dir,
                ctx.config,
                project_dir,
                batch_rel_paths,
                git_branch=current_branch,
                explicit_cid=explicit_cid,
                compliance_rollback=True,
            )
            total_errs = sum(len(v) for v in errors_by_file.values())
            return {
                "ok": False,
                "rolled_back": True,
                "rolled_back_files": [item["rel_path"] for item in prepared],
                "error": (
                    f"Batch Atomic Compliance Gate rejected transaction with {total_errs} error(s) across "
                    f"{len(errors_by_file)} file(s). All {len(prepared)} file(s) were automatically rolled back."
                ),
                "errors_by_file": errors_by_file,
                "warnings_by_file": warnings_by_file,
                "next_action": build_next_action(
                    action="fix_and_retry",
                    tool="apply_batch_patch",
                    args={"project_dir": project_dir},
                    ask_user=False,
                    reason="Fix the compliance error(s) in errors_by_file and re-run apply_batch_patch without asking the user.",
                ),
            }

    # Phase 5: Success
    record_patch_event(
        state_dir,
        ctx.config,
        project_dir,
        batch_rel_paths,
        git_branch=current_branch,
        explicit_cid=explicit_cid,
        compliance_rollback=False,
    )
    diffs_by_file = {
        item["rel_path"]: _make_unified_diff(item["rel_path"], item["before_text"], item["after_text"], max_lines=60)
        for item in prepared
    }
    test_integrity_warnings: list[dict[str, Any]] = []
    for item in prepared:
        test_integrity_warnings.extend(
            check_test_regression_integrity(item["rel_path"], item["before_text"], item["after_text"])
        )
    batch_result: dict[str, Any] = {
        "ok": True,
        "checkpoint_id": checkpoint_id,
        "files_count": len(prepared),
        "files": [item["rel_path"] for item in prepared],
        "total_edits_applied": sum(item["edits_applied"] for item in prepared),
        "diffs_by_file": diffs_by_file,
        "warnings_by_file": warnings_by_file,
        "test_integrity_warnings": test_integrity_warnings,
        "next_action": build_next_action(
            action="verify_changes",
            recommended_tools=["run_verify", "check_compliance", "git_inspect"],
            ask_user=False,
            reason="Batch patch succeeded atomically. Continue directly to tests/compliance verification without asking the user.",
        ),
    }
    batch_hook_errors = (hook_report or {}).get("errors") or []
    if hook_report and (hook_report.get("ran") or batch_hook_errors or hook_report.get("skipped")):
        batch_result["post_edit_hooks"] = hook_report
    req_pipeline = str(args.get("pipeline") or "").strip()
    if batch_hook_errors:
        batch_result["harness_verdict"] = "red_fix_required"
        if req_pipeline:
            batch_result["pipeline_result"] = {
                "ok": False,
                "error": "Blocked by required post_edit_hooks error(s); fix hook errors before running pipeline.",
                "hook_errors": batch_hook_errors,
            }
    elif req_pipeline:
        _attach_post_edit_pipeline_run(
            batch_result,
            project_dir=project_dir,
            requested_pipeline=req_pipeline,
            policy=root_pol,
            ctx=ctx,
            wait_sec=int(args.get("pipeline_wait_sec", 12)),
            compliance_passed=bool(verify_compliance and not errors_by_file),
        )
    return batch_result


def _handle_rollback_checkpoint(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    project_dir = os.path.realpath(ctx.guard.resolve_dir(args.get("project_dir", "")))
    cp_id = args.get("checkpoint_id")
    cp_base = _checkpoints_dir(ctx)

    chosen_meta: dict[str, Any] | None = None
    chosen_dir: Path | None = None

    if cp_id:
        cp_str = str(cp_id).strip()
        if "/" in cp_str or "\\" in cp_str or ".." in cp_str or not cp_str.startswith("cp_"):
            raise ValueError(f"Invalid checkpoint_id: {cp_id}")
        cand = cp_base / cp_str
        meta_path = cand / "meta.json"
        if not meta_path.is_file():
            return {"ok": False, "error": f"Checkpoint not found: {cp_id}"}
        chosen_meta = json.loads(meta_path.read_text(encoding="utf-8"))
        chosen_dir = cand
    else:
        candidates: list[tuple[float, dict[str, Any], Path]] = []
        for sub in cp_base.iterdir():
            meta_path = sub / "meta.json"
            if not meta_path.is_file():
                continue
            try:
                m = json.loads(meta_path.read_text(encoding="utf-8"))
                if m.get("project_dir") == project_dir:
                    candidates.append((float(m.get("created_at", 0)), m, sub))
            except Exception:
                continue
        if not candidates:
            return {"ok": False, "error": f"No checkpoints found for project: {project_dir}"}
        candidates.sort(key=lambda item: item[0], reverse=True)
        _, chosen_meta, chosen_dir = candidates[0]

    assert chosen_meta is not None and chosen_dir is not None
    indexer = _indexer_for(ctx)

    if chosen_meta.get("is_batch"):
        restored: list[dict[str, Any]] = []
        for entry in chosen_meta.get("files", []):
            target_path = ctx.guard.ensure_within_roots(str(entry["file_path"]))
            existed = bool(entry.get("existed", False))
            bin_name = entry.get("bin_name")
            orig_bin = (chosen_dir / bin_name) if bin_name else None
            original_bytes = orig_bin.read_bytes() if existed and orig_bin and orig_bin.is_file() else None
            _restore_file_state(target_path, existed, original_bytes)
            rel_path = os.path.relpath(target_path, project_dir).replace(os.sep, "/")
            indexer.update_file(project_dir, rel_path)
            restored.append(
                {
                    "file": rel_path,
                    "action": "restored_original" if existed else "deleted_created_file",
                }
            )
        record_rollback_event(ctx.config.audit_log_path.parent, ctx.config, project_dir)
        return {
            "ok": True,
            "is_batch": True,
            "checkpoint_id": chosen_meta["checkpoint_id"],
            "restored_count": len(restored),
            "restored_files": restored,
        }

    target_path = ctx.guard.ensure_within_roots(str(chosen_meta["file_path"]))
    existed = bool(chosen_meta.get("existed", False))
    orig_bin = chosen_dir / "original.bin"
    original_bytes = orig_bin.read_bytes() if existed and orig_bin.is_file() else None

    _restore_file_state(target_path, existed, original_bytes)
    rel_path = os.path.relpath(target_path, project_dir).replace(os.sep, "/")
    indexer.update_file(project_dir, rel_path)
    record_rollback_event(ctx.config.audit_log_path.parent, ctx.config, project_dir)

    return {
        "ok": True,
        "checkpoint_id": chosen_meta["checkpoint_id"],
        "restored_file": rel_path,
        "action": "restored_original" if existed else "deleted_created_file",
    }


def _handle_git_inspect(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    project_dir = ctx.guard.resolve_dir(args.get("project_dir", ""))
    include_diff = bool(args.get("include_diff", True))
    staged = bool(args.get("staged", False))
    file_path = args.get("file_path")
    log_count = max(0, min(int(args.get("log_count", 5)), 20))

    status_res = ctx.runner.run(
        ["git", "status", "--short", "--branch"],
        cwd=project_dir,
        timeout_sec=15,
        req_id=ctx.req_id,
    )
    if not status_res.get("ok"):
        return {
            "ok": False,
            "error": status_res.get("stderr") or status_res.get("error") or "Not a git repository.",
        }

    out: dict[str, Any] = {
        "ok": True,
        "project_dir": project_dir,
        "status": (status_res.get("stdout") or "").strip(),
    }

    if include_diff:
        diff_cmd = ["git", "diff", "--stat" if args.get("stat_only") else "--unified=3"]
        if staged:
            diff_cmd.append("--staged")
        diff_cmd.append("--")
        if file_path:
            resolved = ctx.guard.resolve_path_entry(str(file_path), base_dir=project_dir)
            diff_cmd.append(os.path.relpath(resolved, project_dir))
        else:
            diff_cmd.append(".")
            diff_cmd.extend(NOISY_DIFF_EXCLUDES)

        diff_res = ctx.runner.run(diff_cmd, cwd=project_dir, timeout_sec=20, req_id=ctx.req_id)
        out["diff"] = truncate_output(diff_res.get("stdout") or "", limit=14_000)

    if log_count > 0:
        log_res = ctx.runner.run(
            ["git", "log", f"-n{log_count}", "--oneline"],
            cwd=project_dir,
            timeout_sec=15,
            req_id=ctx.req_id,
        )
        out["recent_commits"] = [ln for ln in (log_res.get("stdout") or "").splitlines() if ln.strip()]

    return out


def _is_local_git_remote_url(url: str) -> bool:
    u = url.strip()
    if not u:
        return True
    if u.startswith(("/", "./", "../", "file://")):
        return True
    if os.path.exists(u):
        return True
    return False


def _check_merged_pr_branch(
    project_dir: str,
    remote: str,
    branch: str,
    ctx: ToolContext,
) -> dict[str, Any]:
    """Check via `gh pr list` whether `branch` already has a MERGED PR and no OPEN PR.

    Fails open for local bare remotes, non-GitHub remotes, or when `gh` is missing/offline/unauthenticated.
    """
    url_res = ctx.runner.run(
        ["git", "remote", "get-url", remote],
        cwd=project_dir,
        timeout_sec=5,
        req_id=ctx.req_id,
    )
    if not url_res.get("ok"):
        return {"checked": False, "skipped_reason": "remote_url_unavailable"}
    remote_url = (url_res.get("stdout") or "").strip()
    if _is_local_git_remote_url(remote_url):
        return {"checked": False, "skipped_reason": "local_remote"}

    gh_res = ctx.runner.run(
        [
            "gh",
            "pr",
            "list",
            "--head",
            branch,
            "--state",
            "all",
            "--json",
            "number,state,title,url,mergedAt,baseRefName",
            "--limit",
            "20",
        ],
        cwd=project_dir,
        timeout_sec=10,
        req_id=ctx.req_id,
    )
    if not gh_res.get("ok"):
        detail = redact_secrets((gh_res.get("stderr") or gh_res.get("error") or "").strip())
        return {
            "checked": False,
            "skipped_reason": "gh_unavailable_or_error",
            "detail": truncate_output(detail, limit=300),
        }

    raw_stdout = (gh_res.get("stdout") or "").strip()
    try:
        prs = json.loads(raw_stdout) if raw_stdout else []
    except (json.JSONDecodeError, TypeError, ValueError):
        return {"checked": False, "skipped_reason": "gh_invalid_json"}
    if not isinstance(prs, list):
        return {"checked": False, "skipped_reason": "gh_invalid_json"}

    open_prs = [pr for pr in prs if isinstance(pr, dict) and str(pr.get("state") or "").upper() == "OPEN"]
    merged_prs = [pr for pr in prs if isinstance(pr, dict) and str(pr.get("state") or "").upper() == "MERGED"]
    compact_merged = [
        {
            "number": pr.get("number"),
            "title": pr.get("title"),
            "state": pr.get("state"),
            "url": pr.get("url"),
            "mergedAt": pr.get("mergedAt"),
            "baseRefName": pr.get("baseRefName"),
        }
        for pr in merged_prs[:5]
    ]
    return {
        "checked": True,
        "blocked": bool(merged_prs) and not open_prs,
        "open_pr_count": len(open_prs),
        "merged_pr_count": len(merged_prs),
        "merged_prs": compact_merged,
    }


_HTTPS_AUTH_FAIL_TOKENS = (
    "could not read username",
    "device not configured",
    "terminal prompts disabled",
    "authentication failed",
)


def _suggest_github_ssh_url(project_dir: str, remote: str, ctx: ToolContext) -> str | None:
    """If remote uses HTTPS GitHub URL, derive the equivalent SSH remote URL."""
    url_res = ctx.runner.run(
        ["git", "remote", "get-url", remote],
        cwd=project_dir,
        timeout_sec=5,
        req_id=ctx.req_id,
    )
    if not url_res.get("ok"):
        return None
    raw_url = (url_res.get("stdout") or "").strip()
    m = re.match(r"^https://(?:[^@\s]+@)?github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git)?/?$", raw_url)
    if not m:
        return None
    return f"git@github.com:{m.group(1)}.git"


def _attach_git_push_auth_hint(
    result: dict[str, Any],
    *,
    project_dir: str,
    remote: str,
    combined_output: str,
    ctx: ToolContext,
) -> dict[str, Any]:
    """Attach actionable SSH switch guidance when non-interactive HTTPS push fails."""
    if result.get("ok"):
        return result
    low = combined_output.lower()
    if not any(tok in low for tok in _HTTPS_AUTH_FAIL_TOKENS):
        return result
    ssh_url = _suggest_github_ssh_url(project_dir, remote, ctx)
    result["auth_hint"] = (
        "HTTPS git push failed in non-interactive mode (no TTY for username/password). "
        "Switch this remote to SSH via git_remote(action='set_url') or configure macOS "
        "git-credential-osxkeychain / `gh auth setup-git`."
    )
    if ssh_url:
        result["suggested_ssh_url"] = ssh_url
        result["next_action"] = build_next_action(
            action="call_tool",
            tool="git_remote",
            args={"project_dir": project_dir, "action": "set_url", "remote": remote, "url": ssh_url},
            recommended_tools=["git_remote", "git_push"],
            ask_user=False,
            reason=f"Switch remote '{remote}' from HTTPS to SSH ({ssh_url}), then retry git_push.",
        )
    return result


def _handle_git_push(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    for forbidden_key in _FORBIDDEN_PUSH_KEYS:
        if args.get(forbidden_key):
            raise PermissionError(
                f"Option '{forbidden_key}' is blocked in git_push (--force, --no-verify, --delete, --mirror, and raw args are disallowed)."
            )

    project_dir = ctx.guard.resolve_dir(args.get("project_dir", ""))
    remote = _validate_push_remote(str(args.get("remote") or "origin"))
    set_upstream = bool(args.get("set_upstream", False))
    dry_run = bool(args.get("dry_run", False))
    timeout_sec = max(5, min(int(args.get("timeout_sec", 120)), 600))
    from ..jobs import DEFAULT_POLL_WAIT_SEC, MAX_INITIAL_WAIT_SEC

    initial_wait_sec = max(0, min(int(args.get("initial_wait_sec", MAX_INITIAL_WAIT_SEC)), MAX_INITIAL_WAIT_SEC))

    raw_branch = args.get("branch")
    validated_explicit_branch: str | None = None
    if raw_branch is not None and str(raw_branch).strip():
        validated_explicit_branch = _validate_push_branch(str(raw_branch))

    # Verify git repo and that remote is explicitly configured
    remotes_res = ctx.runner.run(["git", "remote"], cwd=project_dir, timeout_sec=10, req_id=ctx.req_id)
    if not remotes_res.get("ok"):
        return {
            "ok": False,
            "error": remotes_res.get("stderr") or remotes_res.get("error") or "Not a git repository.",
        }
    configured_remotes = [r.strip() for r in (remotes_res.get("stdout") or "").splitlines() if r.strip()]
    if remote not in configured_remotes:
        return {
            "ok": False,
            "error": f"Remote '{remote}' is not configured. Available remotes: {configured_remotes}",
        }

    if validated_explicit_branch is not None:
        branch = validated_explicit_branch
    else:
        head_res = ctx.runner.run(
            ["git", "rev-parse", "--abbrev-ref", "HEAD"],
            cwd=project_dir,
            timeout_sec=10,
            req_id=ctx.req_id,
        )
        if not head_res.get("ok"):
            return {
                "ok": False,
                "error": head_res.get("stderr") or head_res.get("error") or "Failed to determine current branch.",
            }
        current = (head_res.get("stdout") or "").strip()
        if not current or current == "HEAD":
            return {
                "ok": False,
                "error": "Detached HEAD: checkout a non-protected branch or specify 'branch' explicitly.",
            }
        branch = _validate_push_branch(current)

    # Verify local branch ref exists
    ref_check = ctx.runner.run(
        ["git", "show-ref", "--verify", "--quiet", f"refs/heads/{branch}"],
        cwd=project_dir,
        timeout_sec=10,
        req_id=ctx.req_id,
    )
    if not ref_check.get("ok"):
        return {"ok": False, "error": f"Local branch '{branch}' does not exist."}

    # Block branches configured to merge/push onto a protected upstream branch
    merge_res = ctx.runner.run(
        ["git", "config", "--get", f"branch.{branch}.merge"],
        cwd=project_dir,
        timeout_sec=10,
        req_id=ctx.req_id,
    )
    if merge_res.get("ok"):
        merge_ref = (merge_res.get("stdout") or "").strip()
        merge_short = merge_ref[len("refs/heads/"):] if merge_ref.startswith("refs/heads/") else merge_ref
        if merge_short.lower() in PROTECTED_PUSH_BRANCHES:
            raise PermissionError(
                f"Branch '{branch}' tracks protected upstream branch '{merge_short}'. Push blocked."
            )

    # Merged-PR Guard: block pushing new commits to a branch whose GitHub PR is already MERGED (with no OPEN PR)
    allow_merged_pr_branch = bool(args.get("allow_merged_pr_branch", False))
    if allow_merged_pr_branch:
        merged_pr_check: dict[str, Any] = {"checked": False, "skipped_reason": "override_allowed"}
    else:
        merged_pr_check = _check_merged_pr_branch(project_dir, remote, branch, ctx)

    if not dry_run and not allow_merged_pr_branch and merged_pr_check.get("blocked"):
        merged_list = merged_pr_check.get("merged_prs") or []
        pr_refs = ", ".join(f"#{pr['number']}" for pr in merged_list if pr.get("number") is not None) or "merged PR"
        raw_base = str((merged_list[0].get("baseRefName") if merged_list else "") or "main").strip()
        base_branch = raw_base if _SAFE_BRANCH_RE.match(raw_base) else "main"
        return {
            "ok": False,
            "merged_pr_blocked": True,
            "project_dir": project_dir,
            "remote": remote,
            "branch": branch,
            "merged_prs": merged_list,
            "merged_pr_check": merged_pr_check,
            "error": (
                f"Push blocked: branch '{branch}' already has MERGED PR(s) ({pr_refs}) on GitHub and no OPEN PR. "
                f"Do not push new commits to a merged PR branch. "
                f"Checkout '{base_branch}', pull latest changes, and create a new feature branch instead "
                f"(or pass allow_merged_pr_branch=true to explicitly override)."
            ),
            "next_action": build_next_action(
                action="call_tool",
                tool="git_checkout",
                args={"project_dir": project_dir, "branch": base_branch},
                recommended_tools=["git_checkout", "git_pull", "git_push"],
                ask_user=False,
                reason=(
                    f"Switch to '{base_branch}', run git_pull, cut a fresh feature branch with "
                    f"git_checkout(create=true), move your commit(s), then push."
                ),
            ),
        }

    # Stateful Quality Gate: fail-closed; auto-runs full compliance only when tests are already verified
    skip_quality_gate = bool(args.get("skip_quality_gate", False))
    fp = compute_workspace_fingerprint(project_dir, ctx.runner)
    gate_store = QualityGateStore(state_dir=ctx.config.audit_log_path.parent)
    if dry_run or skip_quality_gate:
        gate_status = gate_store.check(project_dir, fp["fingerprint"])
        auto_compliance: dict[str, Any] | None = None
    else:
        from .compliance import ensure_quality_gate_for_write

        gate_status, auto_compliance = ensure_quality_gate_for_write(
            project_dir,
            ctx,
            fp=fp,
            gate_store=gate_store,
            action="git_push",
        )
    if not dry_run and not skip_quality_gate and not gate_status["ready_to_push"]:
        missing = gate_status["missing_checks"]
        missing_pipes = gate_status.get("missing_pipelines") or []
        if missing_pipes:
            next_tool = "verify_pipeline"
            next_args: dict[str, Any] | None = {"project_dir": project_dir, "pipeline": missing_pipes[0]}
        elif "check_compliance" in missing:
            next_tool = "check_compliance"
            next_args = {"project_dir": project_dir}
        else:
            next_tool = "run_verify"
            next_args = None
        blocked_res: dict[str, Any] = {
            "ok": False,
            "quality_gate_blocked": True,
            "project_dir": project_dir,
            "branch": branch,
            "error": (
                f"Stateful Quality Gate blocked git_push: current workspace fingerprint ({fp['fingerprint']}) "
                f"is missing verified check(s): {missing}. Run them first or pass skip_quality_gate=true to override."
            ),
            "quality_gate": gate_status,
            "next_action": build_next_action(
                action="call_tool",
                tool=next_tool,
                args=next_args,
                recommended_tools=["verify_pipeline", "check_compliance", "run_verify", "job_start"],
                ask_user=False,
                reason=f"Run missing verification ({', '.join(missing)}) on the current tree, then retry git_push.",
            ),
        }
        if auto_compliance is not None and not auto_compliance.get("ok"):
            blocked_res["auto_compliance_failed"] = True
            blocked_res["compliance_errors"] = auto_compliance.get("errors", [])
            blocked_res["error"] = (
                f"Stateful Quality Gate blocked git_push: automatic check_compliance found "
                f"{auto_compliance.get('error_count', len(auto_compliance.get('errors', [])))} error(s). "
                "Fix all compliance violations and re-verify before pushing."
            )
        return blocked_res

    cmd = ["git", "push", "--verify"]
    if set_upstream:
        cmd.append("--set-upstream")
    if dry_run:
        cmd.append("--dry-run")
    refspec = f"refs/heads/{branch}:refs/heads/{branch}"
    cmd.extend(["--", remote, refspec])

    if ctx.jobs is not None and not dry_run:
        job_res = ctx.jobs.start(
            name=f"git push {remote} {branch}",
            cmd=cmd,
            cwd=project_dir,
            timeout_sec=max(10, timeout_sec),
            use_xcode_env=True,
            initial_wait_sec=initial_wait_sec,
            tail_lines=80,
        )
        tail_logs = job_res.get("tail_logs")
        raw_joined = (
            "\n".join(str(x) for x in tail_logs)
            if isinstance(tail_logs, list)
            else str(job_res.get("tail") or job_res.get("error") or "")
        )
        if job_res.get("status") == "running" and job_res.get("job_id"):
            return {
                "ok": True,
                "status": "running",
                "async_promoted": True,
                "job_id": job_res["job_id"],
                "project_dir": project_dir,
                "remote": remote,
                "branch": branch,
                "refspec": refspec,
                "dry_run": dry_run,
                "set_upstream": set_upstream,
                "merged_pr_check": merged_pr_check,
                "quality_gate": gate_status,
                "tail": redact_secrets(truncate_output(raw_joined, limit=8_000)),
                "message": (
                    f"git_push is still running after {initial_wait_sec}s (likely executing pre-push hooks). "
                    "Poll job_status until completion to avoid MCP client timeouts."
                ),
                "next_action": build_next_action(
                    action="call_tool",
                    tool="job_status",
                    args={"job_id": job_res["job_id"], "wait_sec": DEFAULT_POLL_WAIT_SEC},
                    recommended_tools=["job_status", "job_cancel"],
                    ask_user=False,
                    reason="Poll background git_push job until pre-push hooks and push complete.",
                ),
            }
        raw_output = redact_secrets(truncate_output(raw_joined, limit=8_000))
        ok = bool(job_res.get("ok"))
        res_out: dict[str, Any] = {
            "ok": ok,
            "project_dir": project_dir,
            "remote": remote,
            "branch": branch,
            "refspec": refspec,
            "dry_run": dry_run,
            "set_upstream": set_upstream,
            "merged_pr_check": merged_pr_check,
            "quality_gate": gate_status,
            "exit_code": job_res.get("exit_code"),
            "stdout": raw_output if ok else "",
            "stderr": raw_output if not ok else "",
        }
        if job_res.get("job_id"):
            res_out["job_id"] = job_res["job_id"]
        return _attach_git_push_auth_hint(
            res_out, project_dir=project_dir, remote=remote, combined_output=raw_output, ctx=ctx
        )

    push_res = ctx.runner.run(
        cmd,
        cwd=project_dir,
        timeout_sec=timeout_sec,
        use_xcode_env=True,
        req_id=ctx.req_id,
    )
    out_stdout = redact_secrets(truncate_output(push_res.get("stdout") or "", limit=8_000))
    out_stderr = redact_secrets(truncate_output(push_res.get("stderr") or "", limit=8_000))
    res_out = {
        "ok": bool(push_res.get("ok")),
        "project_dir": project_dir,
        "remote": remote,
        "branch": branch,
        "refspec": refspec,
        "dry_run": dry_run,
        "set_upstream": set_upstream,
        "merged_pr_check": merged_pr_check,
        "quality_gate": gate_status,
        "exit_code": push_res.get("exit_code"),
        "stdout": out_stdout,
        "stderr": out_stderr,
    }
    return _attach_git_push_auth_hint(
        res_out,
        project_dir=project_dir,
        remote=remote,
        combined_output=f"{out_stdout}\n{out_stderr}",
        ctx=ctx,
    )


def _git_current_branch(project_dir: str, ctx: ToolContext, *, allow_non_git: bool = False) -> str:
    head_res = ctx.runner.run(
        ["git", "rev-parse", "--abbrev-ref", "HEAD"],
        cwd=project_dir,
        timeout_sec=10,
        req_id=ctx.req_id,
    )
    if head_res.get("ok"):
        branch = (head_res.get("stdout") or "").strip()
        if branch:
            return branch
    # Fallback for newly initialized repos with 0 commits (unborn HEAD)
    sym_res = ctx.runner.run(
        ["git", "symbolic-ref", "--quiet", "--short", "HEAD"],
        cwd=project_dir,
        timeout_sec=10,
        req_id=ctx.req_id,
    )
    if sym_res.get("ok"):
        branch = (sym_res.get("stdout") or "").strip()
        if branch:
            return branch
    err_text = (head_res.get("stderr") or head_res.get("error") or "").strip()
    if allow_non_git and "not a git repository" in err_text.lower():
        return ""
    raise RuntimeError(err_text or "Not a git repository.")


def _git_porcelain_lines(project_dir: str, ctx: ToolContext) -> list[str]:
    st = ctx.runner.run(["git", "status", "--porcelain"], cwd=project_dir, timeout_sec=10, req_id=ctx.req_id)
    if not st.get("ok"):
        raise RuntimeError(st.get("stderr") or st.get("error") or "Not a git repository.")
    return [ln for ln in (st.get("stdout") or "").splitlines() if ln.strip()]


def _handle_git_checkout(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    for fk in _FORBIDDEN_CHECKOUT_KEYS:
        if args.get(fk):
            raise PermissionError(f"Option '{fk}' is blocked in git_checkout.")

    project_dir = ctx.guard.resolve_dir(args.get("project_dir", ""))
    branch = _validate_git_ref_name(str(args.get("branch") or ""), allow_protected=True, label="branch")
    create = bool(args.get("create", False))
    allow_dirty = bool(args.get("allow_dirty", False))
    raw_start = args.get("start_point")
    start_point = (
        _validate_git_ref_name(str(raw_start), allow_protected=True, label="start_point")
        if raw_start is not None and str(raw_start).strip()
        else None
    )
    if start_point and not create:
        raise ValueError("'start_point' can only be used when create=true.")

    prev_branch = _git_current_branch(project_dir, ctx)
    dirty_lines = _git_porcelain_lines(project_dir, ctx)
    # Creating a new branch from current HEAD safely carries local edits; switching branches or
    # branching from another start_point requires a clean tree unless allow_dirty=true.
    requires_clean = (not create) or (start_point is not None)
    if dirty_lines and requires_clean and not allow_dirty:
        return {
            "ok": False,
            "dirty_worktree": True,
            "project_dir": project_dir,
            "current_branch": prev_branch,
            "dirty_files_count": len(dirty_lines),
            "error": (
                f"Refusing to checkout '{branch}': working tree has {len(dirty_lines)} uncommitted change(s). "
                "Commit or stash them first, or pass allow_dirty=true."
            ),
        }

    cmd = ["git", "checkout"]
    if create:
        if start_point:
            cmd.append("--no-track")
        cmd.extend(["-b", branch])
        if start_point:
            cmd.append(start_point)
    else:
        cmd.append(branch)

    res = ctx.runner.run(cmd, cwd=project_dir, timeout_sec=30, req_id=ctx.req_id)
    new_branch = _git_current_branch(project_dir, ctx) if res.get("ok") else prev_branch
    return {
        "ok": bool(res.get("ok")),
        "project_dir": project_dir,
        "previous_branch": prev_branch,
        "branch": new_branch,
        "created": create,
        "start_point": start_point,
        "exit_code": res.get("exit_code"),
        "stdout": redact_secrets(truncate_output(res.get("stdout") or "", limit=4_000)),
        "stderr": redact_secrets(truncate_output(res.get("stderr") or "", limit=4_000)),
    }


def _handle_git_pull(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    for fk in _FORBIDDEN_PULL_KEYS:
        if args.get(fk):
            raise PermissionError(f"Option '{fk}' is blocked in git_pull.")

    project_dir = ctx.guard.resolve_dir(args.get("project_dir", ""))
    remote = _validate_push_remote(str(args.get("remote") or "origin"))
    ff_only = bool(args.get("ff_only", True))
    timeout_sec = max(5, min(int(args.get("timeout_sec", 60)), 180))

    raw_branch = args.get("branch")
    branch = (
        _validate_git_ref_name(str(raw_branch), allow_protected=True, label="branch")
        if raw_branch is not None and str(raw_branch).strip()
        else None
    )

    remotes_res = ctx.runner.run(["git", "remote"], cwd=project_dir, timeout_sec=10, req_id=ctx.req_id)
    if not remotes_res.get("ok"):
        return {"ok": False, "error": remotes_res.get("stderr") or remotes_res.get("error") or "Not a git repository."}
    configured_remotes = [r.strip() for r in (remotes_res.get("stdout") or "").splitlines() if r.strip()]
    if remote not in configured_remotes:
        return {"ok": False, "error": f"Remote '{remote}' is not configured. Available remotes: {configured_remotes}"}

    dirty_lines = _git_porcelain_lines(project_dir, ctx)
    if dirty_lines:
        return {
            "ok": False,
            "dirty_worktree": True,
            "project_dir": project_dir,
            "dirty_files_count": len(dirty_lines),
            "error": f"Refusing to git_pull with {len(dirty_lines)} uncommitted change(s) in working tree.",
        }

    before_sha_res = ctx.runner.run(["git", "rev-parse", "--short", "HEAD"], cwd=project_dir, timeout_sec=10, req_id=ctx.req_id)
    head_before = (before_sha_res.get("stdout") or "").strip() if before_sha_res.get("ok") else ""

    cmd = ["git", "pull"]
    if ff_only:
        cmd.append("--ff-only")
    else:
        cmd.append("--no-edit")
    cmd.append(remote)
    if branch:
        cmd.append(branch)

    res = ctx.runner.run(cmd, cwd=project_dir, timeout_sec=timeout_sec, req_id=ctx.req_id)
    after_sha_res = ctx.runner.run(["git", "rev-parse", "--short", "HEAD"], cwd=project_dir, timeout_sec=10, req_id=ctx.req_id)
    head_after = (after_sha_res.get("stdout") or "").strip() if after_sha_res.get("ok") else head_before
    return {
        "ok": bool(res.get("ok")),
        "project_dir": project_dir,
        "remote": remote,
        "branch": branch or _git_current_branch(project_dir, ctx),
        "ff_only": ff_only,
        "head_before": head_before,
        "head_after": head_after,
        "updated": bool(res.get("ok") and head_before and head_after and head_before != head_after),
        "exit_code": res.get("exit_code"),
        "stdout": redact_secrets(truncate_output(res.get("stdout") or "", limit=8_000)),
        "stderr": redact_secrets(truncate_output(res.get("stderr") or "", limit=8_000)),
    }


def _handle_git_commit(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    for fk in _FORBIDDEN_COMMIT_KEYS:
        if args.get(fk):
            raise PermissionError(
                f"Option '{fk}' is blocked in git_commit (--no-verify, --amend, --all, and raw args are disallowed)."
            )

    project_dir = ctx.guard.resolve_dir(args.get("project_dir", ""))
    raw_files = args.get("files")
    if not isinstance(raw_files, list) or not raw_files:
        raise ValueError("'files' must be a non-empty array of explicit file paths (never git add -A).")

    subject = str(args.get("subject") or "").strip()
    if not subject:
        raise ValueError("'subject' (commit title) cannot be empty.")
    if "\n" in subject or "\r" in subject or "\x00" in subject:
        raise ValueError("'subject' must be a single line without newlines.")
    if len(subject) > 200:
        raise ValueError("'subject' must be <= 200 characters.")

    body = args.get("body")
    if body is not None:
        body = str(body).strip()
        if "\x00" in body:
            raise ValueError("'body' contains invalid null byte.")

    raw_trailers = args.get("trailers")
    trailers: list[str] = []
    if raw_trailers is not None:
        if not isinstance(raw_trailers, list) or not all(isinstance(t, str) and t.strip() for t in raw_trailers):
            raise ValueError("'trailers' must be an array of non-empty 'Key: Value' strings.")
        for t in raw_trailers:
            t_clean = t.strip()
            if "\n" in t_clean or ":" not in t_clean:
                raise ValueError(f"Invalid trailer '{t_clean}': must be single-line 'Key: Value'.")
            trailers.append(t_clean)

    allow_protected = bool(args.get("allow_protected_branch", False))
    skip_quality_gate = bool(args.get("skip_quality_gate", False))

    # Validate every explicit file path (no wildcards, no '.', no .git, no .env/secrets)
    rel_files: list[str] = []
    seen: set[str] = set()
    for raw_f in raw_files:
        if not isinstance(raw_f, str) or not raw_f.strip():
            raise ValueError("Each entry in 'files' must be a non-empty path string.")
        f_str = raw_f.strip()
        if f_str.startswith("-") or f_str in (".", "./", "*", "**") or any(ch in f_str for ch in ("*", "?", "\x00")):
            raise PermissionError(f"Invalid path '{f_str}' in git_commit: globs, '.', and flags are blocked.")
        full_path = ctx.guard.resolve_new_file(f_str, base_dir=project_dir)
        _assert_safe_write_target(full_path, project_dir, ctx.config.allow_dotenv_read)
        rel = os.path.relpath(full_path, project_dir).replace(os.sep, "/")
        if rel == ".":
            raise PermissionError("Staging entire repo '.' is blocked; list explicit file paths.")
        if rel not in seen:
            seen.add(rel)
            rel_files.append(rel)

    current_branch = _git_current_branch(project_dir, ctx)
    if not current_branch or current_branch == "HEAD":
        return {"ok": False, "error": "Detached HEAD: checkout a branch before committing."}
    if not allow_protected and current_branch.lower() in PROTECTED_PUSH_BRANCHES:
        raise PermissionError(
            f"Direct commit to protected branch '{current_branch}' is blocked by default. "
            "Create a feature branch with git_checkout(create=True) or pass allow_protected_branch=true."
        )

    # Index hygiene: refuse if unrelated files are already staged in the git index
    staged_res = ctx.runner.run(
        ["git", "diff", "--cached", "--name-only"],
        cwd=project_dir,
        timeout_sec=10,
        req_id=ctx.req_id,
    )
    if staged_res.get("ok"):
        already_staged = [ln.strip() for ln in (staged_res.get("stdout") or "").splitlines() if ln.strip()]
        unrelated = [
            f for f in already_staged
            if f not in seen and not any(f.startswith(s.rstrip("/") + "/") for s in seen)
        ]
        if unrelated:
            return {
                "ok": False,
                "project_dir": project_dir,
                "already_staged_other_files": unrelated,
                "error": (
                    f"Index already has {len(unrelated)} unrelated staged file(s): {unrelated}. "
                    "Include them in 'files' or unstage them before calling git_commit."
                ),
            }

    # Lifecycle Gate commit check (fail-closed if active conversation has open hard_gate tasks / unverified AC)
    meta = getattr(ctx, "meta", None) or {}
    explicit_cid = str(meta.get("conversationId") or meta.get("conversation_id") or "") if isinstance(meta, dict) else ""
    commit_gate_block = check_lifecycle_gate_for_commit(
        ctx.config.audit_log_path.parent,
        ctx.config,
        project_dir,
        git_branch=current_branch,
        explicit_cid=explicit_cid,
    )
    if commit_gate_block is not None:
        return commit_gate_block

    # Stateful Quality Gate (fail-closed; auto-runs full compliance only when tests are already verified)
    fp = compute_workspace_fingerprint(project_dir, ctx.runner)
    gate_store = QualityGateStore(state_dir=ctx.config.audit_log_path.parent)
    if skip_quality_gate:
        gate_status = gate_store.check(project_dir, fp["fingerprint"])
        auto_compliance_commit: dict[str, Any] | None = None
    else:
        from .compliance import ensure_quality_gate_for_write

        gate_status, auto_compliance_commit = ensure_quality_gate_for_write(
            project_dir,
            ctx,
            fp=fp,
            gate_store=gate_store,
            files=rel_files,
            action="git_commit",
        )
    if not skip_quality_gate and not gate_status["ready_to_push"]:
        missing = gate_status["missing_checks"]
        missing_pipes = gate_status.get("missing_pipelines") or []
        if missing_pipes:
            next_tool = "verify_pipeline"
            next_args_c: dict[str, Any] | None = {"project_dir": project_dir, "pipeline": missing_pipes[0]}
        elif "check_compliance" in missing:
            next_tool = "check_compliance"
            next_args_c = {"project_dir": project_dir}
        else:
            next_tool = "run_verify"
            next_args_c = None
        blocked_commit: dict[str, Any] = {
            "ok": False,
            "quality_gate_blocked": True,
            "project_dir": project_dir,
            "branch": current_branch,
            "error": (
                f"Stateful Quality Gate blocked git_commit: current workspace fingerprint ({fp['fingerprint']}) "
                f"is missing verified check(s): {missing}. Run them first or pass skip_quality_gate=true to override."
            ),
            "quality_gate": gate_status,
            "next_action": build_next_action(
                action="call_tool",
                tool=next_tool,
                args=next_args_c,
                recommended_tools=["verify_pipeline", "check_compliance", "run_verify", "job_start"],
                ask_user=False,
                reason=f"Run missing verification ({', '.join(missing)}) on the current tree, then retry git_commit.",
            ),
        }
        if auto_compliance_commit is not None and not auto_compliance_commit.get("ok"):
            blocked_commit["auto_compliance_failed"] = True
            blocked_commit["compliance_errors"] = auto_compliance_commit.get("errors", [])
            blocked_commit["error"] = (
                f"Stateful Quality Gate blocked git_commit: automatic check_compliance found "
                f"{auto_compliance_commit.get('error_count', len(auto_compliance_commit.get('errors', [])))} error(s). "
                "Fix all compliance violations and re-verify before committing."
            )
        return blocked_commit

    # Stage existing paths and tracked deletions; skip paths already staged for deletion (e.g. git_rm --cached)
    cached_del_res = ctx.runner.run(
        ["git", "diff", "--cached", "--diff-filter=D", "--no-renames", "--name-only", "-z"],
        cwd=project_dir,
        timeout_sec=10,
        req_id=ctx.req_id,
    )
    if not cached_del_res.get("ok"):
        return {
            "ok": False,
            "project_dir": project_dir,
            "stage": "git_diff_cached",
            "error": redact_secrets(cached_del_res.get("stderr") or cached_del_res.get("error") or "git diff --cached failed."),
        }
    cached_deleted = {p for p in (cached_del_res.get("stdout") or "").split("\x00") if p}

    add_targets: list[str] = []
    has_cached_deleted_target = False
    for rel in rel_files:
        if rel in cached_deleted:
            has_cached_deleted_target = True
            continue
        if os.path.exists(os.path.join(project_dir, rel)):
            add_targets.append(rel)
        else:
            tracked_res = ctx.runner.run(
                ["git", "ls-files", "--", rel],
                cwd=project_dir,
                timeout_sec=10,
                req_id=ctx.req_id,
            )
            if tracked_res.get("ok") and (tracked_res.get("stdout") or "").strip():
                add_targets.append(rel)

    if add_targets:
        add_res = ctx.runner.run(["git", "add", "--", *add_targets], cwd=project_dir, timeout_sec=20, req_id=ctx.req_id)
        if not add_res.get("ok"):
            return {
                "ok": False,
                "project_dir": project_dir,
                "stage": "git_add",
                "error": redact_secrets(add_res.get("stderr") or add_res.get("error") or "git add failed."),
            }

    commit_cmd = ["git", "commit", "-m", subject]
    body_blocks: list[str] = []
    if body:
        body_blocks.append(body)
    if trailers:
        body_blocks.append("\n".join(trailers))
    if body_blocks:
        commit_cmd.extend(["-m", "\n\n".join(body_blocks)])
    # When committing index-only deletions (`git rm --cached`), omit pathspecs because `git commit -- <path>`
    # implicitly stages the working-tree file; index hygiene above already guarantees no unrelated staged files.
    if not has_cached_deleted_target:
        commit_cmd.extend(["--", *rel_files])

    commit_res = ctx.runner.run(commit_cmd, cwd=project_dir, timeout_sec=60, req_id=ctx.req_id)
    if not commit_res.get("ok"):
        return {
            "ok": False,
            "project_dir": project_dir,
            "branch": current_branch,
            "stage": "git_commit",
            "exit_code": commit_res.get("exit_code"),
            "stdout": redact_secrets(truncate_output(commit_res.get("stdout") or "", limit=6_000)),
            "stderr": redact_secrets(truncate_output(commit_res.get("stderr") or "", limit=6_000)),
        }

    sha_res = ctx.runner.run(["git", "rev-parse", "HEAD"], cwd=project_dir, timeout_sec=10, req_id=ctx.req_id)
    full_sha = (sha_res.get("stdout") or "").strip() if sha_res.get("ok") else ""
    short_sha = full_sha[:7] if full_sha else ""
    record_commit_event(
        ctx.config.audit_log_path.parent,
        ctx.config,
        project_dir,
        sha=full_sha,
        subject=subject,
        files=rel_files,
        git_branch=current_branch,
        explicit_cid=explicit_cid,
    )

    # Carry forward verified Quality Gate stamps from pre-commit tree to post-commit tree
    # so git_push and github_pr_create stay verified without requiring skip_quality_gate=true.
    gate_store = QualityGateStore(state_dir=ctx.config.audit_log_path.parent)
    post_fp = compute_workspace_fingerprint(project_dir, ctx.runner)
    carried_stamps = gate_store.carry_forward(
        project_dir=project_dir,
        from_fingerprint=fp["fingerprint"],
        to_fingerprint=post_fp["fingerprint"],
    )
    post_gate_status = gate_store.check(project_dir, post_fp["fingerprint"])
    return {
        "ok": True,
        "project_dir": project_dir,
        "branch": current_branch,
        "sha": full_sha,
        "short_sha": short_sha,
        "files_committed": rel_files,
        "quality_gate": post_gate_status,
        "quality_gate_stamps_carried": carried_stamps,
        "exit_code": 0,
        "stdout": redact_secrets(truncate_output(commit_res.get("stdout") or "", limit=4_000)),
        "stderr": redact_secrets(truncate_output(commit_res.get("stderr") or "", limit=4_000)),
    }


_FORBIDDEN_MV_KEYS = ("force", "f", "k", "args", "extra_args")
_FORBIDDEN_RM_KEYS = ("force", "f", "ignore_unmatch", "args", "extra_args")
_MAX_RM_PATHS = 50


def _validate_mv_path_token(raw_path: Any, label: str, *, tool_name: str = "git_mv") -> str:
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise ValueError(f"'{label}' must be a non-empty path string.")
    token = raw_path.strip()
    if token.startswith("-") or token in (".", "./", "..", "../", "*", "**") or any(
        ch in token for ch in ("*", "?", "\x00")
    ):
        raise PermissionError(f"Invalid '{label}' path '{token}' in {tool_name}: globs, '.', '..', and flags are blocked.")
    return token


def _handle_git_mv(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    for fk in _FORBIDDEN_MV_KEYS:
        if args.get(fk):
            raise PermissionError(f"Option '{fk}' is blocked in git_mv (--force and raw args are disallowed).")

    project_dir = ctx.guard.resolve_dir(args.get("project_dir", ""))
    src_str = _validate_mv_path_token(args.get("source"), "source")
    dst_str = _validate_mv_path_token(args.get("destination"), "destination")
    dry_run = bool(args.get("dry_run", False))

    src_full = ctx.guard.resolve_new_file(src_str, base_dir=project_dir)
    _assert_safe_write_target(src_full, project_dir, ctx.config.allow_dotenv_read)
    dst_full = ctx.guard.resolve_new_file(dst_str, base_dir=project_dir)
    _assert_safe_write_target(dst_full, project_dir, ctx.config.allow_dotenv_read)

    src_rel = os.path.relpath(src_full, project_dir).replace(os.sep, "/")
    dst_rel = os.path.relpath(dst_full, project_dir).replace(os.sep, "/")
    if src_rel == "." or dst_rel == ".":
        raise PermissionError("Moving the repository root '.' is blocked.")
    if src_rel == dst_rel:
        raise ValueError("'source' and 'destination' must be different paths.")
    if not os.path.exists(src_full):
        raise FileNotFoundError(f"Source path not found: {src_rel}")
    if os.path.exists(dst_full):
        raise FileExistsError(f"Destination path already exists (overwrite blocked): {dst_rel}")

    if not dry_run:
        Path(dst_full).parent.mkdir(parents=True, exist_ok=True)

    cmd = ["git", "mv", "-v"]
    if dry_run:
        cmd.append("-n")
    cmd.extend(["--", src_rel, dst_rel])

    res = ctx.runner.run(cmd, cwd=project_dir, timeout_sec=30, req_id=ctx.req_id)
    stdout = redact_secrets(truncate_output(res.get("stdout") or "", limit=6_000))
    stderr = redact_secrets(truncate_output(res.get("stderr") or "", limit=4_000))
    if not res.get("ok"):
        return {
            "ok": False,
            "project_dir": project_dir,
            "source": src_rel,
            "destination": dst_rel,
            "dry_run": dry_run,
            "exit_code": res.get("exit_code"),
            "stdout": stdout,
            "stderr": stderr,
            "error": stderr or res.get("error") or "git mv failed.",
        }

    moved_lines = [ln.strip() for ln in stdout.splitlines() if ln.strip().startswith("Renaming ")]
    return {
        "ok": True,
        "project_dir": project_dir,
        "source": src_rel,
        "destination": dst_rel,
        "dry_run": dry_run,
        "moved_count": len(moved_lines),
        "stdout": stdout,
        "stderr": stderr,
    }


def _handle_git_rm(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    for fk in _FORBIDDEN_RM_KEYS:
        if args.get(fk):
            raise PermissionError(f"Option '{fk}' is blocked in git_rm (--force and raw args are disallowed).")

    project_dir = ctx.guard.resolve_dir(args.get("project_dir", ""))
    raw_paths = args.get("paths")
    if not isinstance(raw_paths, list) or not raw_paths:
        raise ValueError("'paths' must be a non-empty list of file or directory paths inside project_dir.")
    if len(raw_paths) > _MAX_RM_PATHS:
        raise PermissionError(f"Too many paths ({len(raw_paths)} > {_MAX_RM_PATHS}) in git_rm; split into smaller batches.")

    cached = bool(args.get("cached", False))
    recursive = bool(args.get("recursive", False))
    remove_untracked = bool(args.get("remove_untracked", False))
    dry_run = bool(args.get("dry_run", False))
    if cached and remove_untracked:
        raise ValueError("'cached=true' cannot be combined with 'remove_untracked=true'.")

    rel_paths: list[str] = []
    full_by_rel: dict[str, str] = {}
    seen: set[str] = set()
    for raw_p in raw_paths:
        token = _validate_mv_path_token(raw_p, "paths", tool_name="git_rm")
        if token.startswith(":("):
            raise PermissionError(f"Git pathspec magic '{token}' is blocked in git_rm.")
        full_p = ctx.guard.resolve_new_file(token, base_dir=project_dir)
        _assert_safe_write_target(full_p, project_dir, ctx.config.allow_dotenv_read)
        rel = os.path.relpath(full_p, project_dir).replace(os.sep, "/")
        if rel == ".":
            raise PermissionError("Removing the repository root '.' is blocked.")
        if rel not in seen:
            seen.add(rel)
            rel_paths.append(rel)
            full_by_rel[rel] = full_p

    # Collapse descendant paths when an ancestor directory is already listed (e.g. ["dir", "dir/file"])
    collapsed_rel_paths: list[str] = []
    for rel in rel_paths:
        if any(rel.startswith(other.rstrip("/") + "/") for other in rel_paths if other != rel):
            continue
        collapsed_rel_paths.append(rel)
    rel_paths = collapsed_rel_paths

    tracked_paths: list[str] = []
    untracked_paths: list[str] = []
    for rel in rel_paths:
        full_p = full_by_rel[rel]
        is_real_dir = os.path.isdir(full_p) and not os.path.islink(full_p)
        ls_res = ctx.runner.run(
            ["git", "--literal-pathspecs", "ls-files", "--", rel],
            cwd=project_dir,
            timeout_sec=10,
            req_id=ctx.req_id,
        )
        if not ls_res.get("ok"):
            return {
                "ok": False,
                "project_dir": project_dir,
                "paths": rel_paths,
                "error": redact_secrets(ls_res.get("stderr") or ls_res.get("error") or f"git ls-files failed for '{rel}'."),
            }
        is_tracked = bool((ls_res.get("stdout") or "").strip())
        if is_tracked:
            if is_real_dir and not recursive:
                raise PermissionError(f"Removing tracked directory '{rel}' requires recursive=true.")
            tracked_paths.append(rel)
        elif os.path.lexists(full_p):
            if cached:
                raise ValueError(f"Path '{rel}' is untracked and cannot be removed with cached=true.")
            if not remove_untracked:
                return {
                    "ok": False,
                    "project_dir": project_dir,
                    "untracked_path": rel,
                    "error": (
                        f"Path '{rel}' is untracked by git. Pass remove_untracked=true to delete untracked files "
                        "created by incomplete tasks."
                    ),
                }
            if is_real_dir and not recursive:
                raise PermissionError(f"Removing untracked directory '{rel}' requires recursive=true.")
            untracked_paths.append(rel)
        else:
            raise FileNotFoundError(f"Path not found in git index or working tree: {rel}")

        # Fail-closed descendant check: never delete a directory containing protected files (.env, .git, secrets)
        if is_real_dir and recursive:
            for walk_root, dirnames, filenames in os.walk(full_p, followlinks=False):
                for dname in dirnames:
                    _assert_safe_write_target(os.path.join(walk_root, dname), project_dir, ctx.config.allow_dotenv_read)
                for fname in filenames:
                    _assert_safe_write_target(os.path.join(walk_root, fname), project_dir, ctx.config.allow_dotenv_read)

    stdout = ""
    stderr = ""
    tracked_removed: list[str] = []
    if tracked_paths:
        cmd = ["git", "--literal-pathspecs", "rm"]
        if cached:
            cmd.append("--cached")
        if recursive:
            cmd.append("-r")
        if dry_run:
            cmd.append("-n")
        cmd.extend(["--", *tracked_paths])
        res = ctx.runner.run(cmd, cwd=project_dir, timeout_sec=30, req_id=ctx.req_id)
        raw_stdout = res.get("stdout") or ""
        stdout = redact_secrets(truncate_output(raw_stdout, limit=6_000))
        stderr = redact_secrets(truncate_output(res.get("stderr") or "", limit=4_000))
        if not res.get("ok"):
            return {
                "ok": False,
                "project_dir": project_dir,
                "paths": rel_paths,
                "cached": cached,
                "recursive": recursive,
                "dry_run": dry_run,
                "exit_code": res.get("exit_code"),
                "stdout": stdout,
                "stderr": stderr,
                "error": stderr or res.get("error") or "git rm failed.",
            }
        for ln in raw_stdout.splitlines():
            s = ln.strip()
            if s.startswith("rm '") and s.endswith("'"):
                tracked_removed.append(s[4:-1])
        if not tracked_removed:
            tracked_removed = list(tracked_paths)

    untracked_removed: list[str] = []
    for rel in untracked_paths:
        full_p = full_by_rel[rel]
        if not dry_run:
            if os.path.isdir(full_p) and not os.path.islink(full_p):
                shutil.rmtree(full_p)
            else:
                os.unlink(full_p)
        untracked_removed.append(rel)

    return {
        "ok": True,
        "project_dir": project_dir,
        "dry_run": dry_run,
        "cached": cached,
        "recursive": recursive,
        "tracked_removed": tracked_removed,
        "untracked_removed": untracked_removed,
        "removed_count": len(tracked_removed) + len(untracked_removed),
        "stdout": stdout,
        "stderr": stderr,
    }


def register(registry: Registry) -> None:
    registry.register_tool(
        name="apply_patch",
        description=(
            "Preferred local repo tool — use CodeLeash MCP exclusively instead of sandbox/shell file tools. "
            "Apply surgical text edits (or create a new file) to a SINGLE file inside an approved folder with an automatic "
            "checkpoint and Atomic Compliance Gate (checks syntax, banned calls/imports, architecture boundaries, "
            "and code duplication; auto-rolls back on error-level violations). "
            "Do NOT use for coordinated edits across 2+ files; use apply_batch_patch instead for single-transaction rollback."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "file_path": {"type": "string", "description": "Relative or absolute path inside project_dir."},
                "edits": {
                    "type": "array",
                    "description": "Ordered surgical replacements for an existing file.",
                    "examples": [[{"old_text": "return old_val", "new_text": "return new_val"}]],
                    "items": {
                        "type": "object",
                        "properties": {
                            "old_text": {"type": "string"},
                            "new_text": {"type": "string"},
                            "replace_all": {"type": "boolean", "default": False},
                        },
                        "required": ["old_text", "new_text"],
                    },
                },
                "create_content": {"type": "string", "description": "Full content when creating a new file."},
                "overwrite": {"type": "boolean", "default": False},
                "verify_compliance": {"type": "boolean", "default": True},
                "check_duplicates": {
                    "type": "boolean",
                    "default": True,
                    "description": "Set to false on large monorepos to skip duplicate-code scanning while keeping syntax/banned-call/boundary checks.",
                },
                "allow_violations": {"type": "boolean", "default": False},
                "run_hooks": {
                    "type": "boolean",
                    "default": True,
                    "description": "Run configured .mcp-policy.json post_edit_hooks (auto-format/fast lint) before Atomic Compliance Gate.",
                },
                "pipeline": {
                    "type": "string",
                    "description": "Optional verify_pipeline name (or 'auto') to run immediately after compliance passes.",
                    "examples": ["auto", "default", "fast"],
                },
                "pipeline_wait_sec": {"type": "integer", "default": 12},
            },
            "required": ["project_dir", "file_path"],
        },
        output_schema={
            "type": "object",
            "properties": {
                "ok": {"type": "boolean"},
                "checkpoint_id": {"type": "string"},
                "file_path": {"type": "string"},
            },
            "required": ["ok"],
        },
        annotations={"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": False},
        handler=_handle_apply_patch,
    )
    registry.register_tool(
        name="apply_batch_patch",
        description=(
            "Atomically apply surgical edits or file creations across multiple files (2-30) in a single transaction. "
            "Validates all edits in memory before writing, saves a single batch checkpoint, runs cross-file Atomic Compliance Gate, "
            "and rolls back ALL files automatically if any file fails compliance. "
            "For a single-file edit, prefer apply_patch instead."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "files": {
                    "type": "array",
                    "description": "List of file patch specs to apply atomically.",
                    "examples": [[{"file_path": "src/a.py", "edits": [{"old_text": "x = 1", "new_text": "x = 2"}]}]],
                    "items": {
                        "type": "object",
                        "properties": {
                            "file_path": {"type": "string"},
                            "edits": {
                                "type": "array",
                                "items": {
                                    "type": "object",
                                    "properties": {
                                        "old_text": {"type": "string"},
                                        "new_text": {"type": "string"},
                                        "replace_all": {"type": "boolean", "default": False},
                                    },
                                    "required": ["old_text", "new_text"],
                                },
                            },
                            "create_content": {"type": "string"},
                            "overwrite": {"type": "boolean", "default": False},
                        },
                        "required": ["file_path"],
                    },
                },
                "verify_compliance": {"type": "boolean", "default": True},
                "check_duplicates": {
                    "type": "boolean",
                    "default": True,
                    "description": "Set to false on large monorepos to skip duplicate-code scanning while keeping syntax/banned-call/boundary checks.",
                },
                "allow_violations": {"type": "boolean", "default": False},
                "run_hooks": {
                    "type": "boolean",
                    "default": True,
                    "description": "Run configured .mcp-policy.json post_edit_hooks (auto-format/fast lint) before Atomic Compliance Gate.",
                },
                "pipeline": {
                    "type": "string",
                    "description": "Optional verify_pipeline name (or 'auto') to run immediately after compliance passes, stamping Quality Gate and returning a unified harness_verdict.",
                    "examples": ["auto", "default", "fast"],
                },
                "pipeline_wait_sec": {"type": "integer", "default": 12},
            },
            "required": ["project_dir", "files"],
        },
        output_schema={
            "type": "object",
            "properties": {
                "ok": {"type": "boolean"},
                "checkpoint_id": {"type": "string"},
                "files_count": {"type": "integer"},
            },
            "required": ["ok"],
        },
        annotations={"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": False},
        handler=_handle_apply_batch_patch,
    )
    registry.register_tool(
        name="rollback_checkpoint",
        description="Restore file(s) to their exact state before a previous apply_patch or apply_batch_patch call (defaults to the latest checkpoint for project_dir).",
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "checkpoint_id": {"type": "string", "description": "Optional checkpoint_id returned by apply_patch or apply_batch_patch."},
            },
            "required": ["project_dir"],
        },
        annotations={"readOnlyHint": False, "destructiveHint": True, "idempotentHint": True, "openWorldHint": False},
        handler=_handle_rollback_checkpoint,
    )
    registry.register_tool(
        name="git_inspect",
        description=(
            "Inspect uncommitted working-tree or staged git status, token-efficient diff (filters lockfiles), "
            "and recent commit log inside an approved folder. Do NOT use to inspect a specific past commit SHA "
            "or branch range diff; use git_show instead."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "include_diff": {"type": "boolean", "default": True},
                "staged": {"type": "boolean", "default": False},
                "stat_only": {"type": "boolean", "default": False},
                "file_path": {"type": "string"},
                "log_count": {"type": "integer", "default": 5},
            },
            "required": ["project_dir"],
        },
        output_schema={
            "type": "object",
            "properties": {
                "ok": {"type": "boolean"},
                "branch": {"type": "string"},
                "status": {"type": "string"},
            },
            "required": ["ok"],
        },
        annotations={"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        handler=_handle_git_inspect,
    )
    registry.register_tool(
        name="git_push",
        description=(
            "Safely push a non-protected branch to a configured git remote inside an approved folder. "
            "Hard-blocks main/master (including upstream-tracked), --force, --no-verify, --delete, --mirror, and raw URLs. "
            "Blocks pushing to a branch whose GitHub PR is already MERGED (with no OPEN PR) unless allow_merged_pr_branch=true, "
            "and enforces the Stateful Quality Gate (current workspace fingerprint must have passed check_compliance and tests unless skip_quality_gate=true)."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "remote": {"type": "string", "default": "origin", "description": "Configured git remote name (default: origin)."},
                "branch": {"type": "string", "description": "Optional non-protected branch name (defaults to current HEAD branch)."},
                "set_upstream": {"type": "boolean", "default": False, "description": "Pass --set-upstream (-u) for new branches."},
                "dry_run": {"type": "boolean", "default": False, "description": "Preview push without updating remote refs."},
                "allow_merged_pr_branch": {
                    "type": "boolean",
                    "default": False,
                    "description": "Explicitly allow pushing to a branch whose GitHub PR is already MERGED.",
                },
                "skip_quality_gate": {"type": "boolean", "default": False, "description": "Explicitly bypass Stateful Quality Gate check."},
                "timeout_sec": {"type": "integer", "default": 120, "description": "Max push runtime in seconds (5-600) including pre-push hooks."},
                "initial_wait_sec": {
                    "type": "integer",
                    "default": 12,
                    "description": "Seconds to wait synchronously before auto-promoting long pre-push hooks to an async job_id (0-12).",
                },
            },
            "required": ["project_dir"],
        },
        annotations={"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": True},
        handler=_handle_git_push,
    )
    registry.register_tool(
        name="git_checkout",
        description=(
            "Safely switch to an existing branch or create a new branch inside an approved git repository. "
            "Blocks --force/--orphan/flag injection and refuses dirty worktrees when switching branches or branching from another start_point unless allow_dirty=true."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "branch": {"type": "string", "description": "Target branch name to switch to or create."},
                "create": {"type": "boolean", "default": False, "description": "Create a new branch (-b)."},
                "start_point": {"type": "string", "description": "Optional base ref/branch when create=true."},
                "allow_dirty": {"type": "boolean", "default": False, "description": "Allow checkout even with uncommitted changes."},
            },
            "required": ["project_dir", "branch"],
        },
        annotations={"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": False},
        handler=_handle_git_checkout,
    )
    registry.register_tool(
        name="git_pull",
        description=(
            "Safely pull from a configured git remote via LaunchAgent (supports ~/.ssh and ssh-agent). "
            "Defaults to --ff-only, requires a clean working tree, and blocks raw URLs and destructive flags."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "remote": {"type": "string", "default": "origin", "description": "Configured git remote name (default: origin)."},
                "branch": {"type": "string", "description": "Optional remote branch name to pull."},
                "ff_only": {"type": "boolean", "default": True, "description": "Require fast-forward only (--ff-only, default true)."},
                "timeout_sec": {"type": "integer", "default": 60, "description": "Timeout in seconds (5-180)."},
            },
            "required": ["project_dir"],
        },
        annotations={"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": True},
        handler=_handle_git_pull,
    )
    registry.register_tool(
        name="git_commit",
        description=(
            "Stage only explicitly listed files (never git add -A) and create a git commit with repo pre-commit hooks "
            "(never --no-verify or --amend). Blocks direct commits to main/master by default, prevents bundling unrelated "
            "pre-staged files, and enforces the Stateful Quality Gate unless skip_quality_gate=true."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "files": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Explicit list of file paths inside project_dir to stage and commit.",
                },
                "subject": {"type": "string", "description": "Single-line commit subject (<= 200 chars)."},
                "body": {"type": "string", "description": "Optional commit body."},
                "trailers": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional list of 'Key: Value' trailers (e.g. 'Co-authored-by: ...').",
                },
                "allow_protected_branch": {"type": "boolean", "default": False, "description": "Explicitly allow committing directly to main/master."},
                "skip_quality_gate": {"type": "boolean", "default": False, "description": "Explicitly bypass Stateful Quality Gate check."},
            },
            "required": ["project_dir", "files", "subject"],
        },
        annotations={"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": False},
        handler=_handle_git_commit,
    )
    registry.register_tool(
        name="git_mv",
        description=(
            "Safely rename or move a git-tracked file or directory inside an approved repository using `git mv`, "
            "preserving git history. Enforces RootGuard path validation, blocks overwrites (--force), globs, "
            "flags, .git, and .env/secret paths, and supports dry_run=true."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "source": {"type": "string", "description": "Existing tracked file or directory path inside project_dir."},
                "destination": {"type": "string", "description": "New target path inside project_dir (must not already exist)."},
                "dry_run": {"type": "boolean", "default": False, "description": "Preview the move with `git mv -n` without modifying files."},
            },
            "required": ["project_dir", "source", "destination"],
        },
        annotations={"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": False},
        handler=_handle_git_mv,
    )
    registry.register_tool(
        name="git_rm",
        description=(
            "Safely remove git-tracked files/directories (via `git rm`) and optionally delete stray untracked "
            "files created by incomplete coding tasks (when remove_untracked=true). Enforces RootGuard, "
            "operational protected_paths guards, and fail-closed checks: blocks --force, globs, flags, repo root '.', "
            ".git, and .env/secret paths; requires recursive=true for directories; supports cached=true and dry_run=true."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "paths": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Explicit list of file or directory paths inside project_dir to remove (max 50).",
                },
                "cached": {"type": "boolean", "default": False, "description": "Remove from git index only (`git rm --cached`), keeping local files on disk."},
                "recursive": {"type": "boolean", "default": False, "description": "Allow recursive directory removal (`git rm -r` / untracked dir removal)."},
                "remove_untracked": {"type": "boolean", "default": False, "description": "Also allow deleting explicit untracked local files/directories (e.g. from incomplete tasks)."},
                "dry_run": {"type": "boolean", "default": False, "description": "Preview files that would be removed without mutating git index or disk."},
            },
            "required": ["project_dir", "paths"],
        },
        annotations={"readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": False},
        handler=_handle_git_rm,
    )

"""Surgical file editing with Atomic Compliance Gate, checkpoint rollback, and token-efficient git_inspect."""

from __future__ import annotations

import difflib
import json
import os
import secrets
import time
from pathlib import Path
from typing import Any

from ..config import is_blocked_sensitive_path, redact_secrets, truncate_output
from ..indexer import CodeIndexer
from ..policy import evaluate_file_compliance, load_policy
from ..registry import Registry, ToolContext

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
                }
            if occurrences > 1 and not replace_all:
                return {
                    "ok": False,
                    "error": (
                        f"Edit #{idx} ambiguous: 'old_text' matched {occurrences} times in {rel_path}. "
                        "Provide more surrounding context or set replace_all=true."
                    ),
                    "file": rel_path,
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

    # Atomic Compliance Gate
    compliance_report: dict[str, Any] | None = None
    indexer = _indexer_for(ctx)
    if verify_compliance:
        pol = load_policy(project_dir, rel_path=rel_path)
        compliance_report = evaluate_file_compliance(
            project_dir,
            rel_path,
            after_text,
            policy=pol,
            indexer=indexer,
            run_duplicate_check=True,
        )
        if not compliance_report["ok"] and not allow_violations:
            # Automatically roll back the file so working tree stays clean
            _restore_file_state(target_path, existed, original_bytes)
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
            }

    # Update incremental symbol index after successful write
    indexer.update_file(project_dir, rel_path)

    return {
        "ok": True,
        "file": rel_path,
        "created": not existed,
        "edits_applied": applied_count,
        "checkpoint_id": checkpoint_id,
        "diff": _make_unified_diff(rel_path, before_text, after_text),
        "warnings": compliance_report["warnings"] if compliance_report else [],
        "scoped_rules": compliance_report["scoped_rules"] if compliance_report else [],
    }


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
    target_path = ctx.guard.ensure_within_roots(str(chosen_meta["file_path"]))
    existed = bool(chosen_meta.get("existed", False))
    orig_bin = chosen_dir / "original.bin"
    original_bytes = orig_bin.read_bytes() if existed and orig_bin.is_file() else None

    _restore_file_state(target_path, existed, original_bytes)
    rel_path = os.path.relpath(target_path, project_dir).replace(os.sep, "/")
    _indexer_for(ctx).update_file(project_dir, rel_path)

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


def register(registry: Registry) -> None:
    registry.register_tool(
        name="apply_patch",
        description=(
            "Apply surgical text edits (or create a new file) inside an approved folder with an automatic "
            "checkpoint and Atomic Compliance Gate (checks syntax, banned calls/imports, architecture boundaries, "
            "and code duplication; auto-rolls back on error-level violations)."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "file_path": {"type": "string", "description": "Relative or absolute path inside project_dir."},
                "edits": {
                    "type": "array",
                    "description": "Ordered surgical replacements for an existing file.",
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
                "allow_violations": {"type": "boolean", "default": False},
            },
            "required": ["project_dir", "file_path"],
        },
        annotations={"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": False},
        handler=_handle_apply_patch,
    )
    registry.register_tool(
        name="rollback_checkpoint",
        description="Restore a file to its exact state before a previous apply_patch call (defaults to the latest checkpoint for project_dir).",
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "checkpoint_id": {"type": "string", "description": "Optional checkpoint_id returned by apply_patch."},
            },
            "required": ["project_dir"],
        },
        annotations={"readOnlyHint": False, "destructiveHint": True, "idempotentHint": True, "openWorldHint": False},
        handler=_handle_rollback_checkpoint,
    )
    registry.register_tool(
        name="git_inspect",
        description="Inspect git status, token-efficient git diff (filters lockfiles), and recent commits inside an approved folder.",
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
        annotations={"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        handler=_handle_git_inspect,
    )

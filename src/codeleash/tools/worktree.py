"""Guarded Git Worktree lifecycle tools for parallel multi-task / multi-agent isolation."""

from __future__ import annotations

import fnmatch
import os
import re
import shutil
import time
from pathlib import Path
from typing import Any

from ..config import MAX_READ_FILE_BYTES, redact_secrets, truncate_output
from ..gc import delete_project_index, path_matches_prefix, run_state_gc
from ..registry import Registry, ToolContext
from ..workflow import WorkflowStore, build_next_action
from .editor import _validate_git_ref_name

WORKTREES_DIRNAME = ".worktrees"
_WORKTREE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_RESERVED_WORKTREE_NAMES = frozenset({".", "..", ".git", WORKTREES_DIRNAME})
_MAX_WORKTREEINCLUDE_FILES = 50


def _validate_worktree_name(raw_name: str) -> str:
    """Strictly validate worktree slug to block path traversal, flag injection, and CVE-2026-55607."""
    name = (raw_name or "").strip()
    if not name:
        raise ValueError("Missing required parameter: name.")
    if name in _RESERVED_WORKTREE_NAMES or ".." in name or "/" in name or "\\" in name:
        raise ValueError(f"Invalid worktree name '{name}': reserved name or path separator is not allowed.")
    if name.startswith("-") or not _WORKTREE_NAME_RE.match(name):
        raise ValueError(
            f"Invalid worktree name '{name}': must match ^[A-Za-z0-9][A-Za-z0-9._-]{{0,63}}$."
        )
    return name


def _resolve_repo_roots(project_dir: str, ctx: ToolContext) -> tuple[str, str]:
    """Return (main_worktree_root, git_common_dir) for any main or linked git worktree."""
    res_common = ctx.runner.run(
        ["git", "rev-parse", "--path-format=absolute", "--git-common-dir"],
        cwd=project_dir,
        timeout_sec=10,
        req_id=ctx.req_id,
    )
    if not res_common.get("ok"):
        # Fallback for older git without --path-format=absolute
        res_common = ctx.runner.run(
            ["git", "rev-parse", "--git-common-dir"],
            cwd=project_dir,
            timeout_sec=10,
            req_id=ctx.req_id,
        )
    if not res_common.get("ok"):
        err = redact_secrets((res_common.get("stderr") or res_common.get("error") or "").strip())
        raise ValueError(f"Not a git repository: {project_dir}" + (f" ({err})" if err else ""))

    raw_common = (res_common.get("stdout") or "").strip()
    if not raw_common:
        raise ValueError(f"Could not determine git common dir for: {project_dir}")
    common_dir = os.path.realpath(
        raw_common if os.path.isabs(raw_common) else os.path.join(project_dir, raw_common)
    )
    # Standard non-bare repo: common_dir is <main_repo>/.git
    if os.path.basename(common_dir) == ".git":
        main_root = os.path.realpath(os.path.dirname(common_dir))
    else:
        res_top = ctx.runner.run(
            ["git", "rev-parse", "--show-toplevel"],
            cwd=project_dir,
            timeout_sec=10,
            req_id=ctx.req_id,
        )
        top = (res_top.get("stdout") or "").strip() if res_top.get("ok") else project_dir
        main_root = os.path.realpath(top or project_dir)

    # Ensure main_root is itself inside approved roots
    main_root = ctx.guard.resolve_dir(main_root)
    return main_root, common_dir


def _parse_worktree_porcelain(stdout: str, main_root: str) -> list[dict[str, Any]]:
    """Parse `git worktree list --porcelain` into structured worktree dicts."""
    entries: list[dict[str, Any]] = []
    cur: dict[str, Any] = {}
    for line in stdout.splitlines():
        if not line.strip():
            if cur:
                entries.append(cur)
                cur = {}
            continue
        if line.startswith("worktree "):
            cur["path"] = os.path.realpath(line[len("worktree ") :].strip())
        elif line.startswith("HEAD "):
            cur["head"] = line[len("HEAD ") :].strip()
        elif line.startswith("branch "):
            ref = line[len("branch ") :].strip()
            cur["branch"] = ref[len("refs/heads/") :] if ref.startswith("refs/heads/") else ref
        elif line == "detached":
            cur["detached"] = True
        elif line == "bare":
            cur["bare"] = True
        elif line.startswith("locked"):
            cur["locked"] = True
            reason = line[len("locked") :].strip()
            if reason:
                cur["lock_reason"] = reason
        elif line.startswith("prunable"):
            cur["prunable"] = True
            reason = line[len("prunable") :].strip()
            if reason:
                cur["prunable_reason"] = reason
    if cur:
        entries.append(cur)

    managed_root = os.path.realpath(os.path.join(main_root, WORKTREES_DIRNAME))
    repo_slug = re.sub(r"[^a-z0-9]+", "-", Path(main_root).name.lower()).strip("-") or "repo"

    result: list[dict[str, Any]] = []
    linked_slot = 0
    for idx, item in enumerate(entries):
        wt_path = item.get("path", "")
        is_main = idx == 0 or wt_path == main_root
        is_managed = wt_path.startswith(managed_root + os.sep)
        slot = 0 if is_main else (linked_slot := linked_slot + 1)
        head_full = str(item.get("head") or "")
        result.append(
            {
                "path": wt_path,
                "name": Path(wt_path).name if wt_path else "",
                "branch": item.get("branch"),
                "head": head_full[:12] if head_full else None,
                "detached": bool(item.get("detached", False)),
                "bare": bool(item.get("bare", False)),
                "is_main": is_main,
                "is_managed": is_managed,
                "locked": bool(item.get("locked", False)),
                "prunable": bool(item.get("prunable", False)),
                "slot": slot,
                "suggested_compose_project": f"{repo_slug}" if is_main else f"{repo_slug}-wt-{slot}",
            }
        )
    return result


def _ensure_worktrees_ignored(main_root: str, common_dir: str, ctx: ToolContext) -> bool:
    """Ensure `.worktrees/` is ignored in local `.git/info/exclude` without modifying tracked `.gitignore`."""
    chk = ctx.runner.run(
        ["git", "check-ignore", "-q", WORKTREES_DIRNAME],
        cwd=main_root,
        timeout_sec=10,
        req_id=ctx.req_id,
    )
    if chk.get("exit_code") == 0:
        return False

    info_dir = Path(common_dir) / "info"
    exclude_path = info_dir / "exclude"
    info_dir.mkdir(parents=True, exist_ok=True)
    existing = exclude_path.read_text(encoding="utf-8", errors="replace") if exclude_path.is_file() else ""
    lines = [ln.strip() for ln in existing.splitlines()]
    if f"{WORKTREES_DIRNAME}/" in lines or WORKTREES_DIRNAME in lines:
        return False
    prefix = "" if (not existing or existing.endswith("\n")) else "\n"
    exclude_path.write_text(
        f"{existing}{prefix}# CodeLeash managed git worktrees\n{WORKTREES_DIRNAME}/\n",
        encoding="utf-8",
    )
    return True


def _copy_worktreeinclude_files(main_root: str, wt_path: str) -> list[str]:
    """Copy matching untracked/gitignored regular files listed in `.worktreeinclude` safely."""
    include_file = Path(main_root) / ".worktreeinclude"
    if not include_file.is_file() or include_file.is_symlink():
        return []

    patterns: list[str] = []
    for raw_line in include_file.read_text(encoding="utf-8", errors="replace").splitlines():
        pat = raw_line.strip()
        if not pat or pat.startswith("#") or pat.startswith("!"):
            continue
        patterns.append(pat.lstrip("/"))
    if not patterns:
        return []

    real_main = os.path.realpath(main_root)
    real_wt = os.path.realpath(wt_path)
    copied: list[str] = []

    for dirpath, dirnames, filenames in os.walk(real_main):
        dirnames[:] = sorted(
            d
            for d in dirnames
            if d not in {".git", WORKTREES_DIRNAME, "node_modules", ".venv", "venv", "DerivedData", ".build"}
        )
        for fn in sorted(filenames):
            if len(copied) >= _MAX_WORKTREEINCLUDE_FILES:
                return copied
            src_abs = os.path.join(dirpath, fn)
            if os.path.islink(src_abs):
                continue
            rel = os.path.relpath(src_abs, real_main).replace(os.sep, "/")
            if rel == ".git" or rel.startswith(".git/") or rel.startswith(f"{WORKTREES_DIRNAME}/"):
                continue
            if not any(fnmatch.fnmatch(rel, p) or fnmatch.fnmatch(fn, p) for p in patterns):
                continue
            src_real = os.path.realpath(src_abs)
            if not src_real.startswith(real_main + os.sep):
                continue
            try:
                if os.path.getsize(src_real) > MAX_READ_FILE_BYTES:
                    continue
            except OSError:
                continue

            dst_abs = os.path.join(real_wt, rel)
            if os.path.exists(dst_abs):
                continue
            dst_parent = os.path.dirname(dst_abs)
            os.makedirs(dst_parent, exist_ok=True)
            dst_real_parent = os.path.realpath(dst_parent)
            if dst_real_parent != real_wt and not dst_real_parent.startswith(real_wt + os.sep):
                continue
            shutil.copy2(src_real, dst_abs)
            copied.append(rel)

    return copied


def _is_worktree_dirty(wt_path: str, ctx: ToolContext) -> tuple[bool, list[str]]:
    if not os.path.isdir(wt_path):
        return False, []
    st = ctx.runner.run(
        ["git", "--no-optional-locks", "status", "--porcelain=v1"],
        cwd=wt_path,
        timeout_sec=10,
        req_id=ctx.req_id,
    )
    if not st.get("ok"):
        return False, []
    lines = [ln for ln in (st.get("stdout") or "").splitlines() if ln.strip()]
    return bool(lines), lines[:20]


def _handle_git_worktree_list(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    project_dir = ctx.guard.resolve_dir(args["project_dir"])
    include_status = bool(args.get("include_status", True))
    main_root, _ = _resolve_repo_roots(project_dir, ctx)

    res = ctx.runner.run(
        ["git", "worktree", "list", "--porcelain"],
        cwd=main_root,
        timeout_sec=15,
        req_id=ctx.req_id,
    )
    if not res.get("ok"):
        return {
            "ok": False,
            "project_dir": project_dir,
            "error": redact_secrets((res.get("stderr") or res.get("error") or "git worktree list failed.").strip()),
        }

    worktrees = _parse_worktree_porcelain(res.get("stdout") or "", main_root)
    if include_status:
        for wt in worktrees:
            dirty, changed = _is_worktree_dirty(wt["path"], ctx)
            wt["is_dirty"] = dirty
            wt["dirty_count"] = len(changed)

    return {
        "ok": True,
        "project_dir": project_dir,
        "main_worktree": main_root,
        "managed_dir": os.path.join(main_root, WORKTREES_DIRNAME),
        "count": len(worktrees),
        "worktrees": worktrees,
    }


def _handle_git_worktree_create(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    project_dir = ctx.guard.resolve_dir(args["project_dir"])
    name = _validate_worktree_name(str(args.get("name") or ""))
    create_branch = bool(args.get("create_branch", True))
    allow_protected = bool(args.get("allow_protected_branch", False))
    copy_included = bool(args.get("copy_included", True))
    dry_run = bool(args.get("dry_run", False))

    raw_branch = str(args.get("branch") or "").strip()
    if not raw_branch:
        raw_branch = f"wt/{name}"
    branch = _validate_git_ref_name(raw_branch, allow_protected=allow_protected, label="branch")

    raw_start = args.get("start_point")
    start_point = (
        _validate_git_ref_name(str(raw_start), allow_protected=True, label="start_point")
        if raw_start is not None and str(raw_start).strip()
        else None
    )
    if start_point and not create_branch:
        raise ValueError("start_point is only valid when create_branch=true.")

    main_root, common_dir = _resolve_repo_roots(project_dir, ctx)
    managed_dir = os.path.join(main_root, WORKTREES_DIRNAME)

    # CVE-2026-55607 defense: refuse symlinked .worktrees container
    if os.path.islink(managed_dir):
        raise PermissionError(f"Refusing to create worktree inside symlinked '{WORKTREES_DIRNAME}' directory.")

    target_path = os.path.join(managed_dir, name)
    real_managed = os.path.realpath(managed_dir)
    real_target = os.path.realpath(target_path)
    if not real_target.startswith(real_managed + os.sep):
        raise PermissionError(f"Resolved worktree path escapes '{WORKTREES_DIRNAME}': {real_target}")
    if os.path.exists(target_path):
        raise ValueError(f"Worktree destination already exists: {target_path}")

    cmd = ["git", "worktree", "add"]
    if create_branch:
        if start_point:
            cmd.append("--no-track")
        cmd.extend(["-b", branch, target_path])
        if start_point:
            cmd.append(start_point)
    else:
        cmd.extend([target_path, branch])

    if dry_run:
        return {
            "ok": True,
            "dry_run": True,
            "main_worktree": main_root,
            "worktree_path": target_path,
            "name": name,
            "branch": branch,
            "create_branch": create_branch,
            "start_point": start_point,
            "command": cmd,
        }

    os.makedirs(managed_dir, exist_ok=True)
    with ctx.runner.get_dir_lock(common_dir):
        if os.path.exists(target_path):
            raise ValueError(f"Worktree destination already exists: {target_path}")
        added_exclude = _ensure_worktrees_ignored(main_root, common_dir, ctx)
        res = ctx.runner.run(cmd, cwd=main_root, timeout_sec=60, req_id=ctx.req_id, serialize_dir=True)
    stdout = redact_secrets(truncate_output(res.get("stdout") or "", limit=4_000))
    stderr = redact_secrets(truncate_output(res.get("stderr") or "", limit=4_000))
    if not res.get("ok"):
        return {
            "ok": False,
            "main_worktree": main_root,
            "worktree_path": target_path,
            "branch": branch,
            "exit_code": res.get("exit_code"),
            "stdout": stdout,
            "stderr": stderr,
            "error": stderr or res.get("error") or "git worktree add failed.",
        }

    real_wt = ctx.guard.resolve_dir(target_path)
    copied_files = _copy_worktreeinclude_files(main_root, real_wt) if copy_included else []

    # Compute slot metadata from updated worktree list
    listed = _handle_git_worktree_list({"project_dir": main_root, "include_status": False}, ctx)
    matched = next((w for w in listed.get("worktrees", []) if w.get("path") == real_wt), {})

    # Best-effort binding of worktree_path to an existing conversation when conversation_id is provided or in _meta
    bound_conversation_id: str | None = None
    from .workflow import _extract_meta_conversation_id, _resolve_conversation_id

    explicit_cid = str(args.get("conversation_id") or "").strip() or _extract_meta_conversation_id(ctx)
    cid = _resolve_conversation_id(
        args.get("conversation_id"),
        ctx,
        project_dir=main_root,
        git_branch=matched.get("branch") or branch,
    )
    if cid:
        try:
            store = WorkflowStore(state_dir=ctx.config.audit_log_path.parent)
            existing = store.get_conversation(conversation_id=cid)
            if existing.get("ok") and existing.get("conversation"):
                conv_obj = existing["conversation"]
                existing_wt = str((conv_obj.get("metadata") or {}).get("worktree_path") or "").strip()
                if explicit_cid or not existing_wt or existing_wt == real_wt:
                    conv_proj = str(conv_obj["project_dir"])
                    store.upsert_conversation(
                        project_dir=conv_proj,
                        conversation_id=cid,
                        metadata={
                            "worktree_path": real_wt,
                            "worktree_name": name,
                            "worktree_branch": matched.get("branch") or branch,
                        },
                    )
                    bound_conversation_id = cid
        except Exception:
            pass

    return {
        "ok": True,
        "main_worktree": main_root,
        "worktree_path": real_wt,
        "name": name,
        "branch": matched.get("branch") or branch,
        "head": matched.get("head"),
        "slot": matched.get("slot", 1),
        "suggested_compose_project": matched.get("suggested_compose_project"),
        "local_exclude_updated": added_exclude,
        "copied_files": copied_files,
        "bound_conversation_id": bound_conversation_id,
        "stdout": stdout,
        "stderr": stderr,
        "next_action": build_next_action(
            action="execute_in_worktree",
            ask_user=False,
            recommended_tools=["read_file", "apply_patch", "run_verify", "check_compliance", "git_commit"],
            reason=(
                f"Worktree ready at '{real_wt}' on branch '{branch}'. "
                "Pass project_dir=worktree_path to all subsequent CodeLeash tools for isolated parallel work."
            ),
        ),
    }


def _count_unmerged_commits(main_root: str, branch: str | None, ctx: ToolContext) -> int:
    if not branch:
        return 0
    res = ctx.runner.run(
        ["git", "rev-list", "--count", f"HEAD..{branch}"],
        cwd=main_root,
        timeout_sec=10,
        req_id=ctx.req_id,
    )
    if not res.get("ok"):
        return 0
    try:
        return int((res.get("stdout") or "0").strip())
    except ValueError:
        return 0


def _handle_git_worktree_remove(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    project_dir = ctx.guard.resolve_dir(args["project_dir"])
    raw_target = str(args.get("target") or "").strip()
    if not raw_target:
        raise ValueError("Missing required parameter: target (worktree name or path).")
    delete_branch = bool(args.get("delete_branch", False))
    force = bool(args.get("force", False))
    force_delete_branch = bool(args.get("force_delete_branch", False))
    stop_processes = bool(args.get("stop_processes", False))
    dry_run = bool(args.get("dry_run", False))

    main_root, common_dir = _resolve_repo_roots(project_dir, ctx)
    listed = _handle_git_worktree_list({"project_dir": main_root, "include_status": False}, ctx)
    if not listed.get("ok"):
        return listed
    worktrees = listed.get("worktrees", [])

    # Resolve target by managed name OR explicit path
    managed_candidate = os.path.realpath(os.path.join(main_root, WORKTREES_DIRNAME, raw_target))
    path_candidate = os.path.realpath(
        raw_target if os.path.isabs(raw_target) else os.path.join(main_root, raw_target)
    )
    matched = next(
        (
            w
            for w in worktrees
            if w.get("path") in (managed_candidate, path_candidate)
            or (w.get("is_managed") and w.get("name") == raw_target)
        ),
        None,
    )
    if matched is None:
        raise ValueError(f"Worktree '{raw_target}' not found in repository '{main_root}'.")
    if matched.get("is_main"):
        raise PermissionError("Refusing to remove the main git worktree.")
    if matched.get("locked") and not force:
        return {
            "ok": False,
            "blocked": True,
            "worktree_path": str(matched["path"]),
            "branch": matched.get("branch"),
            "locked": True,
            "error": (
                f"Refusing to remove locked worktree '{matched['path']}'. "
                "Unlock it first or pass force=true explicitly."
            ),
        }

    wt_path = str(matched["path"])
    # Ensure target stays inside approved roots
    if os.path.exists(wt_path):
        ctx.guard.resolve_dir(wt_path)

    branch = matched.get("branch")
    is_dirty, dirty_lines = _is_worktree_dirty(wt_path, ctx)
    unmerged_commits = _count_unmerged_commits(main_root, branch, ctx)

    # Active Process Guard: check for running managed services or background jobs inside this worktree
    services_mgr = getattr(ctx, "services", None)
    jobs_mgr = getattr(ctx, "jobs", None)
    active_services = (
        services_mgr.find_matching(cwd_prefix=wt_path, running_only=True)
        if services_mgr is not None and hasattr(services_mgr, "find_matching")
        else []
    )
    active_jobs = (
        jobs_mgr.find_matching(cwd_prefix=wt_path, running_only=True)
        if jobs_mgr is not None and hasattr(jobs_mgr, "find_matching")
        else []
    )

    if (active_services or active_jobs) and not stop_processes and not force and not dry_run:
        return {
            "ok": False,
            "blocked": True,
            "worktree_path": wt_path,
            "branch": branch,
            "active_services": active_services,
            "active_jobs": active_jobs,
            "error": (
                f"Refusing to remove worktree '{wt_path}' while {len(active_services)} service(s) "
                f"and {len(active_jobs)} job(s) are still running in it. "
                "Stop them first or pass stop_processes=true."
            ),
        }

    if is_dirty and not force:
        return {
            "ok": False,
            "blocked": True,
            "worktree_path": wt_path,
            "branch": branch,
            "is_dirty": True,
            "dirty_sample": dirty_lines,
            "unmerged_commits": unmerged_commits,
            "active_services": active_services,
            "active_jobs": active_jobs,
            "error": (
                f"Refusing to remove dirty worktree '{wt_path}' ({len(dirty_lines)} uncommitted/untracked item(s)). "
                "Commit/stash changes first or pass force=true explicitly."
            ),
        }

    rm_cmd = ["git", "worktree", "remove"]
    if force:
        rm_cmd.append("--force")
    rm_cmd.append(wt_path)

    branch_cmd = (
        ["git", "branch", "-D" if force_delete_branch else "-d", branch]
        if (delete_branch and branch)
        else None
    )

    if dry_run:
        return {
            "ok": True,
            "dry_run": True,
            "main_worktree": main_root,
            "worktree_path": wt_path,
            "branch": branch,
            "is_dirty": is_dirty,
            "unmerged_commits": unmerged_commits,
            "active_services": active_services,
            "active_jobs": active_jobs,
            "will_stop_processes": bool((stop_processes or force) and (active_services or active_jobs)),
            "delete_branch": delete_branch,
            "commands": [c for c in (rm_cmd, branch_cmd) if c],
        }

    stopped_services: list[dict[str, Any]] = []
    cancelled_jobs: list[dict[str, Any]] = []
    if stop_processes or force:
        if active_services and services_mgr is not None and hasattr(services_mgr, "stop_matching"):
            stopped_services = services_mgr.stop_matching(cwd_prefix=wt_path)
        if active_jobs and jobs_mgr is not None and hasattr(jobs_mgr, "cancel_matching"):
            cancelled_jobs = jobs_mgr.cancel_matching(cwd_prefix=wt_path)

    with ctx.runner.get_dir_lock(common_dir):
        res = ctx.runner.run(rm_cmd, cwd=main_root, timeout_sec=60, req_id=ctx.req_id, serialize_dir=True)
        stdout = redact_secrets(truncate_output(res.get("stdout") or "", limit=4_000))
        stderr = redact_secrets(truncate_output(res.get("stderr") or "", limit=4_000))
        if not res.get("ok"):
            return {
                "ok": False,
                "worktree_path": wt_path,
                "branch": branch,
                "exit_code": res.get("exit_code"),
                "stdout": stdout,
                "stderr": stderr,
                "stopped_services": stopped_services,
                "cancelled_jobs": cancelled_jobs,
                "error": stderr or res.get("error") or "git worktree remove failed.",
            }

        branch_deleted = False
        branch_error: str | None = None
        if branch_cmd:
            br_res = ctx.runner.run(branch_cmd, cwd=main_root, timeout_sec=15, req_id=ctx.req_id, serialize_dir=True)
            if br_res.get("ok"):
                branch_deleted = True
            else:
                branch_error = redact_secrets((br_res.get("stderr") or br_res.get("error") or "").strip())

    # Reclaim orphaned SQLite code index for the removed worktree
    index_cleanup = delete_project_index(ctx.config.audit_log_path.parent, wt_path)

    return {
        "ok": True,
        "main_worktree": main_root,
        "removed_path": wt_path,
        "branch": branch,
        "unmerged_commits": unmerged_commits,
        "branch_deleted": branch_deleted,
        "branch_delete_error": branch_error,
        "stopped_services": stopped_services,
        "cancelled_jobs": cancelled_jobs,
        "index_cleanup": index_cleanup,
        "stdout": stdout,
        "stderr": stderr,
    }


def _worktree_last_activity_ts(wt_path: str) -> float:
    """Estimate last activity timestamp for a managed worktree using its directory and gitdir metadata mtimes."""
    candidates: list[str] = [wt_path]
    git_pointer = os.path.join(wt_path, ".git")
    if os.path.exists(git_pointer):
        candidates.append(git_pointer)
        if os.path.isfile(git_pointer):
            try:
                raw = Path(git_pointer).read_text(encoding="utf-8", errors="replace").strip()
                if raw.startswith("gitdir:"):
                    raw_dir = raw[len("gitdir:") :].strip()
                    admin_dir = raw_dir if os.path.isabs(raw_dir) else os.path.join(wt_path, raw_dir)
                    for fname in ("HEAD", "index"):
                        fpath = os.path.join(admin_dir, fname)
                        if os.path.exists(fpath):
                            candidates.append(fpath)
            except OSError:
                pass
    latest = 0.0
    for path in candidates:
        try:
            mt = os.path.getmtime(path)
            if mt > latest:
                latest = mt
        except OSError:
            pass
    return latest


def _active_conversation_worktree_paths(state_dir: Path) -> list[str]:
    """Collect project_dir and bound metadata.worktree_path values for all active conversations."""
    paths: list[str] = []
    try:
        store = WorkflowStore(state_dir=state_dir)
        listed = store.list_conversations(status="active", limit=50)
        for conv in listed.get("conversations", []):
            pdir = str(conv.get("project_dir") or "").strip()
            if pdir:
                paths.append(pdir)
            meta = conv.get("metadata")
            if isinstance(meta, dict):
                wpath = str(meta.get("worktree_path") or "").strip()
                if wpath:
                    paths.append(wpath)
    except Exception:
        pass
    return paths


def _handle_git_worktree_prune(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    project_dir = ctx.guard.resolve_dir(args["project_dir"])
    dry_run = bool(args.get("dry_run", False))
    detect_stale = bool(args.get("detect_stale", True))
    stale_days = max(0.0, float(args.get("stale_days", 7)))
    remove_stale = bool(args.get("remove_stale", False))
    delete_stale_branches = bool(args.get("delete_stale_branches", False))
    main_root, common_dir = _resolve_repo_roots(project_dir, ctx)

    cmd = ["git", "worktree", "prune", "-v"]
    if dry_run:
        cmd.append("--dry-run")
    with ctx.runner.get_dir_lock(common_dir):
        res = ctx.runner.run(cmd, cwd=main_root, timeout_sec=30, req_id=ctx.req_id, serialize_dir=True)
    stdout = redact_secrets(truncate_output(res.get("stdout") or "", limit=4_000))
    stderr = redact_secrets(truncate_output(res.get("stderr") or "", limit=4_000))

    stale_worktrees: list[dict[str, Any]] = []
    removed_stale: list[dict[str, Any]] = []
    remove_errors: list[dict[str, Any]] = []

    if detect_stale and res.get("ok"):
        listed = _handle_git_worktree_list({"project_dir": main_root, "include_status": False}, ctx)
        now = time.time()
        active_conv_paths = _active_conversation_worktree_paths(ctx.config.audit_log_path.parent)
        services_mgr = getattr(ctx, "services", None)
        jobs_mgr = getattr(ctx, "jobs", None)

        for wt in listed.get("worktrees", []):
            if not wt.get("is_managed") or wt.get("is_main") or wt.get("locked") or wt.get("prunable"):
                continue
            wt_path = str(wt.get("path") or "")
            if not wt_path or not os.path.isdir(wt_path):
                continue
            last_ts = _worktree_last_activity_ts(wt_path)
            age_days = max(0.0, (now - last_ts) / 86400.0) if last_ts > 0 else 0.0
            if age_days < stale_days:
                continue

            branch = wt.get("branch")
            is_dirty, dirty_lines = _is_worktree_dirty(wt_path, ctx)
            unmerged = _count_unmerged_commits(main_root, branch, ctx)
            active_services = (
                services_mgr.find_matching(cwd_prefix=wt_path, running_only=True)
                if services_mgr is not None and hasattr(services_mgr, "find_matching")
                else []
            )
            active_jobs = (
                jobs_mgr.find_matching(cwd_prefix=wt_path, running_only=True)
                if jobs_mgr is not None and hasattr(jobs_mgr, "find_matching")
                else []
            )
            has_active_conv = any(path_matches_prefix(cp, wt_path) for cp in active_conv_paths)

            reasons: list[str] = []
            if is_dirty:
                reasons.append(f"dirty ({len(dirty_lines)} item(s))")
            if unmerged > 0:
                reasons.append(f"unmerged_commits ({unmerged})")
            if active_services:
                reasons.append(f"active_services ({len(active_services)})")
            if active_jobs:
                reasons.append(f"active_jobs ({len(active_jobs)})")
            if has_active_conv:
                reasons.append("active_conversation")

            safe_to_remove = not reasons
            stale_entry: dict[str, Any] = {
                "name": wt.get("name"),
                "path": wt_path,
                "branch": branch,
                "age_days": round(age_days, 2),
                "safe_to_remove": safe_to_remove,
                "protected_reasons": reasons,
            }
            stale_worktrees.append(stale_entry)

            if remove_stale and safe_to_remove and not dry_run:
                rm_res = _handle_git_worktree_remove(
                    {
                        "project_dir": main_root,
                        "target": wt_path,
                        "delete_branch": delete_stale_branches,
                        "force": False,
                        "stop_processes": False,
                        "dry_run": False,
                    },
                    ctx,
                )
                if rm_res.get("ok"):
                    removed_stale.append(
                        {
                            "name": wt.get("name"),
                            "path": wt_path,
                            "branch": branch,
                            "branch_deleted": bool(rm_res.get("branch_deleted")),
                            "index_deleted": bool((rm_res.get("index_cleanup") or {}).get("deleted")),
                        }
                    )
                else:
                    remove_errors.append(
                        {
                            "name": wt.get("name"),
                            "path": wt_path,
                            "error": rm_res.get("error") or "Failed to remove stale worktree.",
                        }
                    )

    gc_result: dict[str, Any] | None = None
    if bool(args.get("gc_state", True)):
        try:
            gc_result = run_state_gc(ctx.config.audit_log_path.parent, dry_run=dry_run)
        except Exception as exc:
            gc_result = {"ok": False, "error": str(exc)}

    return {
        "ok": bool(res.get("ok")),
        "main_worktree": main_root,
        "dry_run": dry_run,
        "stale_days": stale_days,
        "stale_worktrees": stale_worktrees,
        "stale_count": len(stale_worktrees),
        "safe_to_remove_count": sum(1 for item in stale_worktrees if item["safe_to_remove"]),
        "removed_stale": removed_stale,
        "removed_stale_count": len(removed_stale),
        "remove_errors": remove_errors,
        "gc_result": gc_result,
        "stdout": stdout,
        "stderr": stderr,
        "error": None if res.get("ok") else (stderr or res.get("error") or "git worktree prune failed."),
    }


def register(registry: Registry) -> None:
    registry.register_tool(
        name="git_worktree_list",
        description=(
            "List all Git worktrees for an approved repository (works from main or any linked worktree), "
            "including branch, HEAD, dirty status, managed status, and deterministic slot/COMPOSE_PROJECT_NAME for parallel agents."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string", "description": "Path to main repository or any linked worktree."},
                "include_status": {
                    "type": "boolean",
                    "default": True,
                    "description": "Check git dirty/untracked status for each worktree (default: true).",
                },
            },
            "required": ["project_dir"],
        },
        annotations={"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        handler=_handle_git_worktree_list,
    )
    registry.register_tool(
        name="git_worktree_create",
        description=(
            "Create an isolated Git worktree under `<main_repo>/.worktrees/<name>` for parallel multi-task or multi-agent work. "
            "Enforces strict slug validation (blocks path traversal, symlinks, and reserved names like `.git`), "
            "keeps `.worktrees/` locally excluded in `.git/info/exclude` without dirtying `.gitignore`, "
            "and optionally copies matching gitignored files from `.worktreeinclude`."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string", "description": "Path to main repository or any linked worktree."},
                "name": {"type": "string", "description": "Short worktree slug (e.g. 'feat-auth', 'fix-timeout')."},
                "branch": {"type": "string", "description": "Target branch name (defaults to 'wt/<name>')."},
                "create_branch": {
                    "type": "boolean",
                    "default": True,
                    "description": "Create a new branch with -b (default: true). Set false to checkout an existing branch.",
                },
                "start_point": {"type": "string", "description": "Optional base ref/branch when create_branch=true."},
                "allow_protected_branch": {
                    "type": "boolean",
                    "default": False,
                    "description": "Explicitly allow checking out main/master in a worktree (default: false).",
                },
                "copy_included": {
                    "type": "boolean",
                    "default": True,
                    "description": "Copy matching gitignored files listed in `.worktreeinclude` into the new worktree (default: true).",
                },
                "conversation_id": {
                    "type": "string",
                    "description": "Optional conversation ID to link this worktree to for safe teardown via conversation_close.",
                },
                "dry_run": {"type": "boolean", "default": False, "description": "Preview without creating the worktree."},
            },
            "required": ["project_dir", "name"],
        },
        annotations={"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": False},
        handler=_handle_git_worktree_create,
    )
    registry.register_tool(
        name="git_worktree_remove",
        description=(
            "Safely remove a linked Git worktree (fail-closed: refuses removing main worktree or dirty worktrees unless force=true). "
            "Reports unmerged commit count and keeps the branch by default (uses safe `git branch -d` when delete_branch=true)."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string", "description": "Path to main repository or any linked worktree."},
                "target": {"type": "string", "description": "Managed worktree name (e.g. 'feat-auth') or full worktree path."},
                "delete_branch": {
                    "type": "boolean",
                    "default": False,
                    "description": "Delete the worktree's branch after removal using safe `git branch -d` (default: false).",
                },
                "force": {
                    "type": "boolean",
                    "default": False,
                    "description": "Force removal even if the worktree has uncommitted/untracked changes (default: false).",
                },
                "force_delete_branch": {
                    "type": "boolean",
                    "default": False,
                    "description": "Use `git branch -D` when delete_branch=true to delete unmerged branches (default: false).",
                },
                "stop_processes": {
                    "type": "boolean",
                    "default": False,
                    "description": "Automatically stop any running managed services and cancel background jobs inside this worktree before removal (default: false, fail-closed).",
                },
                "dry_run": {
                    "type": "boolean",
                    "default": False,
                    "description": "Preview dirty status, unmerged commits, and commands without deleting anything.",
                },
            },
            "required": ["project_dir", "target"],
        },
        annotations={"readOnlyHint": False, "destructiveHint": True, "idempotentHint": False, "openWorldHint": False},
        handler=_handle_git_worktree_remove,
    )
    registry.register_tool(
        name="git_worktree_prune",
        description=(
            "Prune stale or orphaned Git worktree metadata in `.git/worktrees/` and detect abandoned managed "
            "`.worktrees/*` directories older than `stale_days`. Clean, fully merged, unlocked worktrees with "
            "no active processes or active conversations can optionally be removed with `remove_stale=true`."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string", "description": "Path to main repository or any linked worktree."},
                "dry_run": {"type": "boolean", "default": False, "description": "Preview prune and stale removal without deleting."},
                "detect_stale": {
                    "type": "boolean",
                    "default": True,
                    "description": "Scan managed `.worktrees/*` for abandoned worktrees older than stale_days (default: true).",
                },
                "stale_days": {
                    "type": "number",
                    "default": 7,
                    "description": "Inactivity threshold in days to classify a managed worktree as stale (default: 7).",
                },
                "remove_stale": {
                    "type": "boolean",
                    "default": False,
                    "description": "Opt-in: automatically remove stale worktrees that are clean, merged, unlocked, and idle (default: false).",
                },
                "delete_stale_branches": {
                    "type": "boolean",
                    "default": False,
                    "description": "When remove_stale=true, also safely delete merged branches with `git branch -d` (default: false).",
                },
            },
            "required": ["project_dir"],
        },
        annotations={"readOnlyHint": False, "destructiveHint": True, "idempotentHint": True, "openWorldHint": False},
        handler=_handle_git_worktree_prune,
    )

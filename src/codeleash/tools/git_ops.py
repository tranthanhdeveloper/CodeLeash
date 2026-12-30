"""Extended safe Git workflow tools: git_restore, git_stash, git_fetch, git_branch, and git_show."""

from __future__ import annotations

import os
import re
from typing import Any

from ..config import redact_secrets, truncate_output
from ..registry import Registry, ToolContext
from .editor import (
    NOISY_DIFF_EXCLUDES,
    PROTECTED_PUSH_BRANCHES,
    _assert_safe_write_target,
    _git_current_branch,
    _validate_git_ref_name,
    _validate_mv_path_token,
    _validate_push_remote,
)

_MAX_PATHS = 50
_FORBIDDEN_RESTORE_KEYS = ("force", "f", "ours", "theirs", "patch", "p", "args", "extra_args")
_FORBIDDEN_STASH_KEYS = ("all", "a", "clear", "force", "f", "args", "extra_args")
_FORBIDDEN_FETCH_KEYS = ("force", "f", "all", "args", "extra_args")
_FORBIDDEN_BRANCH_KEYS = ("force", "f", "copy", "c", "args", "extra_args")
_FORBIDDEN_INIT_KEYS = ("bare", "template", "separate_git_dir", "shared", "args", "extra_args")
_STASH_REF_RE = re.compile(r"^stash@\{\d+\}$")
_SAFE_COMMIT_REF_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/~^@-]{0,254}$")


def _validate_commit_ref(raw_ref: str, *, label: str = "ref") -> str:
    ref = raw_ref.strip()
    if not ref:
        raise ValueError(f"'{label}' cannot be empty.")
    if ref.startswith("-") or ref.startswith(":(") or ".." in ref or "@{" in ref or "//" in ref:
        raise PermissionError(f"Invalid git {label} '{raw_ref}': flags, pathspec magic, and reflog/range syntax are blocked.")
    if not _SAFE_COMMIT_REF_RE.match(ref) or ref.endswith(("/", ".", ".lock")):
        raise ValueError(f"Invalid git {label}: '{raw_ref}'.")
    return ref


def _validate_show_ref_or_range(raw_ref: str) -> tuple[str, bool]:
    ref = raw_ref.strip() or "HEAD"
    if ref.startswith("-") or ref.startswith(":(") or any(ch.isspace() or ch == "\x00" for ch in ref):
        raise PermissionError(f"Invalid git ref '{raw_ref}': flags and whitespace are blocked.")
    for sep in ("...", ".."):
        if sep in ref:
            parts = ref.split(sep)
            if len(parts) != 2 or not parts[0] or not parts[1]:
                raise ValueError(f"Invalid git range '{raw_ref}': expected '<base>{sep}<head>'.")
            left = _validate_commit_ref(parts[0], label="range start")
            right = _validate_commit_ref(parts[1], label="range end")
            return f"{left}{sep}{right}", True
    return _validate_commit_ref(ref, label="ref"), False


def _resolve_explicit_paths(
    raw_paths: Any,
    project_dir: str,
    ctx: ToolContext,
    *,
    tool_name: str,
) -> list[str]:
    if not isinstance(raw_paths, list) or not raw_paths:
        raise ValueError(f"'paths' must be a non-empty list of paths inside project_dir for {tool_name}.")
    if len(raw_paths) > _MAX_PATHS:
        raise PermissionError(f"Too many paths ({len(raw_paths)} > {_MAX_PATHS}) in {tool_name}; split into smaller batches.")
    rel_paths: list[str] = []
    seen: set[str] = set()
    for raw_p in raw_paths:
        token = _validate_mv_path_token(raw_p, "paths", tool_name=tool_name)
        if token.startswith(":("):
            raise PermissionError(f"Git pathspec magic '{token}' is blocked in {tool_name}.")
        full_p = ctx.guard.resolve_new_file(token, base_dir=project_dir)
        _assert_safe_write_target(full_p, project_dir, ctx.config.allow_dotenv_read)
        rel = os.path.relpath(full_p, project_dir).replace(os.sep, "/")
        if rel == ".":
            raise PermissionError(f"Targeting the repository root '.' is blocked in {tool_name}.")
        if rel not in seen:
            seen.add(rel)
            rel_paths.append(rel)
    return rel_paths


def _handle_git_restore(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    for fk in _FORBIDDEN_RESTORE_KEYS:
        if args.get(fk):
            raise PermissionError(f"Option '{fk}' is blocked in git_restore.")

    project_dir = ctx.guard.resolve_dir(args.get("project_dir", ""))
    rel_paths = _resolve_explicit_paths(args.get("paths"), project_dir, ctx, tool_name="git_restore")
    staged = bool(args.get("staged", False))
    worktree = bool(args.get("worktree", True))
    dry_run = bool(args.get("dry_run", False))
    if not staged and not worktree:
        raise ValueError("At least one of 'staged' or 'worktree' must be true in git_restore.")

    raw_source = args.get("source")
    source = (
        _validate_commit_ref(str(raw_source), label="source")
        if raw_source is not None and str(raw_source).strip()
        else None
    )

    for rel in rel_paths:
        full_p = os.path.join(project_dir, rel)
        if os.path.isdir(full_p) and not os.path.islink(full_p):
            for walk_root, dirnames, filenames in os.walk(full_p, followlinks=False):
                for dname in dirnames:
                    _assert_safe_write_target(os.path.join(walk_root, dname), project_dir, ctx.config.allow_dotenv_read)
                for fname in filenames:
                    _assert_safe_write_target(os.path.join(walk_root, fname), project_dir, ctx.config.allow_dotenv_read)

    if dry_run:
        if source:
            diff_cmd = ["git", "--literal-pathspecs", "diff"]
            if staged and not worktree:
                diff_cmd.append("--cached")
            diff_cmd.extend(["--name-only", "-z", source, "--", *rel_paths])
            st_res = ctx.runner.run(
                diff_cmd,
                cwd=project_dir,
                timeout_sec=15,
                req_id=ctx.req_id,
            )
        else:
            st_res = ctx.runner.run(
                ["git", "--literal-pathspecs", "status", "--porcelain=v1", "-z", "--", *rel_paths],
                cwd=project_dir,
                timeout_sec=15,
                req_id=ctx.req_id,
            )
        if not st_res.get("ok"):
            return {
                "ok": False,
                "project_dir": project_dir,
                "dry_run": True,
                "error": redact_secrets(st_res.get("stderr") or st_res.get("error") or "git status failed."),
            }
        affected = [entry for entry in (st_res.get("stdout") or "").split("\x00") if entry]
        return {
            "ok": True,
            "project_dir": project_dir,
            "dry_run": True,
            "staged": staged,
            "worktree": worktree,
            "source": source,
            "paths": rel_paths,
            "affected_entries": affected,
            "affected_count": len(affected),
        }

    cmd = ["git", "--literal-pathspecs", "restore"]
    if source:
        cmd.append(f"--source={source}")
    if staged:
        cmd.append("--staged")
    if worktree:
        cmd.append("--worktree")
    cmd.extend(["--", *rel_paths])

    res = ctx.runner.run(cmd, cwd=project_dir, timeout_sec=30, req_id=ctx.req_id)
    stdout = redact_secrets(truncate_output(res.get("stdout") or "", limit=6_000))
    stderr = redact_secrets(truncate_output(res.get("stderr") or "", limit=4_000))
    return {
        "ok": bool(res.get("ok")),
        "project_dir": project_dir,
        "dry_run": False,
        "staged": staged,
        "worktree": worktree,
        "source": source,
        "paths": rel_paths,
        "exit_code": res.get("exit_code"),
        "stdout": stdout,
        "stderr": stderr,
        **({} if res.get("ok") else {"error": stderr or res.get("error") or "git restore failed."}),
    }


def _handle_git_stash(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    for fk in _FORBIDDEN_STASH_KEYS:
        if args.get(fk):
            raise PermissionError(f"Option '{fk}' is blocked in git_stash.")

    project_dir = ctx.guard.resolve_dir(args.get("project_dir", ""))
    action = str(args.get("action") or "").strip().lower()
    if action == "clear":
        raise PermissionError("Mass 'git stash clear' is blocked; use action='drop' with an explicit stash_ref.")
    if action not in ("list", "push", "pop", "apply", "show", "drop"):
        raise ValueError("Invalid 'action' for git_stash; expected one of: list, push, pop, apply, show, drop.")

    raw_ref = args.get("stash_ref")
    stash_ref: str | None = None
    if raw_ref is not None and str(raw_ref).strip():
        candidate = str(raw_ref).strip()
        if not _STASH_REF_RE.match(candidate):
            raise PermissionError(f"Invalid stash_ref '{candidate}'; expected format 'stash@{{N}}'.")
        stash_ref = candidate

    if action == "list":
        res = ctx.runner.run(
            ["git", "stash", "list", "--format=%gd%x09%gs"],
            cwd=project_dir,
            timeout_sec=15,
            req_id=ctx.req_id,
        )
        if not res.get("ok"):
            return {
                "ok": False,
                "project_dir": project_dir,
                "action": action,
                "error": redact_secrets(res.get("stderr") or res.get("error") or "git stash list failed."),
            }
        stashes: list[dict[str, str]] = []
        for ln in (res.get("stdout") or "").splitlines():
            if not ln.strip():
                continue
            parts = ln.split("\t", 1)
            stashes.append({"ref": parts[0].strip(), "summary": redact_secrets(parts[1].strip() if len(parts) > 1 else "")})
        return {
            "ok": True,
            "project_dir": project_dir,
            "action": action,
            "count": len(stashes),
            "stashes": stashes,
        }

    if action == "push":
        raw_msg = str(args.get("message") or "").strip()
        if "\x00" in raw_msg or "\n" in raw_msg or "\r" in raw_msg:
            raise ValueError("'message' must be a single line without NUL characters.")
        if len(raw_msg) > 200:
            raise ValueError("'message' must be <= 200 characters.")
        include_untracked = bool(args.get("include_untracked", False))
        raw_paths = args.get("paths")
        rel_paths = (
            _resolve_explicit_paths(raw_paths, project_dir, ctx, tool_name="git_stash")
            if raw_paths is not None
            else []
        )
        cmd = ["git", "--literal-pathspecs", "stash", "push"] if rel_paths else ["git", "stash", "push"]
        if include_untracked:
            cmd.append("-u")
        if raw_msg:
            cmd.extend(["-m", raw_msg])
        if rel_paths:
            cmd.extend(["--", *rel_paths])
        res = ctx.runner.run(cmd, cwd=project_dir, timeout_sec=30, req_id=ctx.req_id)
        stdout = redact_secrets(truncate_output(res.get("stdout") or "", limit=6_000))
        stderr = redact_secrets(truncate_output(res.get("stderr") or "", limit=4_000))
        return {
            "ok": bool(res.get("ok")),
            "project_dir": project_dir,
            "action": action,
            "include_untracked": include_untracked,
            "paths": rel_paths,
            "exit_code": res.get("exit_code"),
            "stdout": stdout,
            "stderr": stderr,
            **({} if res.get("ok") else {"error": stderr or res.get("error") or "git stash push failed."}),
        }

    if action == "drop":
        if not stash_ref:
            raise ValueError("action='drop' requires an explicit 'stash_ref' (e.g. 'stash@{0}').")
        cmd = ["git", "stash", "drop", stash_ref]
    elif action == "show":
        target = stash_ref or "stash@{0}"
        stat_only = bool(args.get("stat_only", False))
        cmd = (
            ["git", "stash", "show", "--stat", target]
            if stat_only
            else ["git", "stash", "show", "-p", "--stat", target, "--", ".", *NOISY_DIFF_EXCLUDES]
        )
    else:
        cmd = ["git", "stash", action]
        if stash_ref:
            cmd.append(stash_ref)

    res = ctx.runner.run(cmd, cwd=project_dir, timeout_sec=30, req_id=ctx.req_id)
    stdout = truncate_output(redact_secrets(res.get("stdout") or ""), limit=12_000)
    stderr = truncate_output(redact_secrets(res.get("stderr") or ""), limit=4_000)
    return {
        "ok": bool(res.get("ok")),
        "project_dir": project_dir,
        "action": action,
        "stash_ref": stash_ref or ("stash@{0}" if action == "show" else None),
        "exit_code": res.get("exit_code"),
        "stdout": stdout,
        "stderr": stderr,
        **({} if res.get("ok") else {"error": stderr or res.get("error") or f"git stash {action} failed."}),
    }


def _handle_git_fetch(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    for fk in _FORBIDDEN_FETCH_KEYS:
        if args.get(fk):
            raise PermissionError(f"Option '{fk}' is blocked in git_fetch.")

    project_dir = ctx.guard.resolve_dir(args.get("project_dir", ""))
    remote = _validate_push_remote(str(args.get("remote") or "origin"))
    prune = bool(args.get("prune", False))
    timeout_sec = max(5, min(int(args.get("timeout_sec", 45)), 180))

    raw_branch = args.get("branch")
    branch = (
        _validate_git_ref_name(str(raw_branch), allow_protected=True, label="branch")
        if raw_branch is not None and str(raw_branch).strip()
        else None
    )

    remotes_res = ctx.runner.run(["git", "remote"], cwd=project_dir, timeout_sec=10, req_id=ctx.req_id)
    if not remotes_res.get("ok"):
        return {"ok": False, "error": redact_secrets(remotes_res.get("stderr") or remotes_res.get("error") or "Not a git repository.")}
    configured_remotes = [r.strip() for r in (remotes_res.get("stdout") or "").splitlines() if r.strip()]
    if remote not in configured_remotes:
        return {"ok": False, "error": f"Remote '{remote}' is not configured. Available remotes: {configured_remotes}"}

    cmd = ["git", "fetch"]
    if prune:
        cmd.append("--prune")
    cmd.append(remote)
    if branch:
        cmd.append(branch)

    res = ctx.runner.run(cmd, cwd=project_dir, timeout_sec=timeout_sec, req_id=ctx.req_id)
    stdout = redact_secrets(truncate_output(res.get("stdout") or "", limit=8_000))
    stderr = redact_secrets(truncate_output(res.get("stderr") or "", limit=8_000))
    return {
        "ok": bool(res.get("ok")),
        "project_dir": project_dir,
        "remote": remote,
        "branch": branch,
        "prune": prune,
        "exit_code": res.get("exit_code"),
        "stdout": stdout,
        "stderr": stderr,
        **({} if res.get("ok") else {"error": stderr or res.get("error") or "git fetch failed."}),
    }


def _handle_git_branch(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    for fk in _FORBIDDEN_BRANCH_KEYS:
        if args.get(fk):
            raise PermissionError(f"Option '{fk}' is blocked in git_branch.")

    project_dir = ctx.guard.resolve_dir(args.get("project_dir", ""))
    action = str(args.get("action") or "list").strip().lower()
    if action not in ("list", "delete", "rename"):
        raise ValueError("Invalid 'action' for git_branch; expected one of: list, delete, rename.")

    current_branch = _git_current_branch(project_dir, ctx)

    if action == "list":
        include_remote = bool(args.get("include_remote", False))
        cmd = ["git", "branch"]
        if include_remote:
            cmd.append("-a")
        cmd.append("--format=%(HEAD)\t%(refname:short)\t%(upstream:short)\t%(upstream:track)")
        res = ctx.runner.run(cmd, cwd=project_dir, timeout_sec=15, req_id=ctx.req_id)
        if not res.get("ok"):
            return {
                "ok": False,
                "project_dir": project_dir,
                "action": action,
                "error": redact_secrets(res.get("stderr") or res.get("error") or "git branch list failed."),
            }
        branches: list[dict[str, Any]] = []
        for ln in (res.get("stdout") or "").splitlines():
            if not ln.strip():
                continue
            parts = ln.split("\t")
            head_mark = parts[0].strip() if len(parts) > 0 else ""
            name = parts[1].strip() if len(parts) > 1 else ""
            upstream = parts[2].strip() if len(parts) > 2 else ""
            track = parts[3].strip() if len(parts) > 3 else ""
            if not name:
                continue
            branches.append({
                "name": name,
                "current": head_mark == "*",
                "upstream": upstream,
                "track": track,
            })
        return {
            "ok": True,
            "project_dir": project_dir,
            "action": action,
            "current_branch": current_branch,
            "include_remote": include_remote,
            "count": len(branches),
            "branches": branches,
        }

    if action == "delete":
        raw_branch = str(args.get("branch") or "").strip()
        if not raw_branch:
            raise ValueError("action='delete' requires 'branch'.")
        branch = _validate_git_ref_name(raw_branch, allow_protected=False, label="branch")
        if branch == current_branch:
            raise PermissionError(f"Cannot delete the currently checked-out branch '{branch}'. Switch branches first.")
        force_delete = bool(args.get("force_delete", False))
        flag = "-D" if force_delete else "-d"
        res = ctx.runner.run(["git", "branch", flag, branch], cwd=project_dir, timeout_sec=15, req_id=ctx.req_id)
        stdout = redact_secrets(truncate_output(res.get("stdout") or "", limit=4_000))
        stderr = redact_secrets(truncate_output(res.get("stderr") or "", limit=4_000))
        return {
            "ok": bool(res.get("ok")),
            "project_dir": project_dir,
            "action": action,
            "branch": branch,
            "force_delete": force_delete,
            "exit_code": res.get("exit_code"),
            "stdout": stdout,
            "stderr": stderr,
            **({} if res.get("ok") else {"error": stderr or res.get("error") or "git branch delete failed."}),
        }

    # action == "rename"
    raw_new = str(args.get("new_name") or "").strip()
    if not raw_new:
        raise ValueError("action='rename' requires 'new_name'.")
    new_name = _validate_git_ref_name(raw_new, allow_protected=False, label="new_name")
    raw_old = str(args.get("branch") or "").strip()
    old_name = (
        _validate_git_ref_name(raw_old, allow_protected=True, label="branch")
        if raw_old
        else current_branch
    )
    if not old_name or old_name == "HEAD":
        raise ValueError("Cannot determine source branch to rename (detached HEAD).")
    if old_name.lower() in PROTECTED_PUSH_BRANCHES:
        raise PermissionError(f"Renaming protected branch '{old_name}' is blocked.")
    if old_name == new_name:
        raise ValueError("'branch' and 'new_name' must be different.")
    res = ctx.runner.run(["git", "branch", "-m", old_name, new_name], cwd=project_dir, timeout_sec=15, req_id=ctx.req_id)
    stdout = redact_secrets(truncate_output(res.get("stdout") or "", limit=4_000))
    stderr = redact_secrets(truncate_output(res.get("stderr") or "", limit=4_000))
    return {
        "ok": bool(res.get("ok")),
        "project_dir": project_dir,
        "action": action,
        "old_name": old_name,
        "new_name": new_name,
        "exit_code": res.get("exit_code"),
        "stdout": stdout,
        "stderr": stderr,
        **({} if res.get("ok") else {"error": stderr or res.get("error") or "git branch rename failed."}),
    }


def _handle_git_show(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    project_dir = ctx.guard.resolve_dir(args.get("project_dir", ""))
    ref, is_range = _validate_show_ref_or_range(str(args.get("ref") or "HEAD"))
    stat_only = bool(args.get("stat_only", False))
    max_chars = max(1_000, min(int(args.get("max_chars", 12_000)), 40_000))

    file_rel: str | None = None
    raw_fp = args.get("file_path")
    if raw_fp is not None and str(raw_fp).strip():
        token = _validate_mv_path_token(raw_fp, "file_path", tool_name="git_show")
        if token.startswith(":("):
            raise PermissionError(f"Git pathspec magic '{token}' is blocked in git_show.")
        full_p = ctx.guard.resolve_new_file(token, base_dir=project_dir)
        _assert_safe_write_target(full_p, project_dir, ctx.config.allow_dotenv_read)
        file_rel = os.path.relpath(full_p, project_dir).replace(os.sep, "/")
        if file_rel == ".":
            file_rel = None

    if is_range:
        cmd = ["git", "diff"]
        if stat_only:
            cmd.append("--stat")
        cmd.append(ref)
    else:
        cmd = ["git", "show", "--stat"] if stat_only else ["git", "show"]
        cmd.append(ref)

    cmd.append("--")
    if file_rel:
        cmd.append(f":(literal){file_rel}")
    else:
        cmd.append(".")
        cmd.extend(NOISY_DIFF_EXCLUDES)

    res = ctx.runner.run(cmd, cwd=project_dir, timeout_sec=30, req_id=ctx.req_id)
    stdout = truncate_output(redact_secrets(res.get("stdout") or ""), limit=max_chars)
    stderr = truncate_output(redact_secrets(res.get("stderr") or ""), limit=4_000)
    return {
        "ok": bool(res.get("ok")),
        "project_dir": project_dir,
        "ref": ref,
        "is_range": is_range,
        "stat_only": stat_only,
        "file_path": file_rel,
        "exit_code": res.get("exit_code"),
        "output": stdout,
        "stderr": stderr,
        **({} if res.get("ok") else {"error": stderr or res.get("error") or "git show failed."}),
    }


_SAFE_REMOTE_NAME_RE = re.compile(r"^[A-Za-z0-9._/-]{1,64}$")
_SAFE_REMOTE_URL_RE = re.compile(
    r"^(?:git@[A-Za-z0-9._-]+:[A-Za-z0-9._/-]+(?:\.git)?|"
    r"ssh://git@[A-Za-z0-9._-]+(?::\d+)?/[A-Za-z0-9._/-]+(?:\.git)?|"
    r"https://[A-Za-z0-9._-]+/[A-Za-z0-9._/-]+(?:\.git)?)$"
)


def _handle_git_remote(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    project_dir = ctx.guard.resolve_dir(args.get("project_dir", ""))
    action = str(args.get("action") or "list").strip().lower()
    if action not in {"list", "set_url"}:
        raise ValueError("action must be 'list' or 'set_url'.")

    if action == "list":
        res = ctx.runner.run(["git", "remote", "-v"], cwd=project_dir, timeout_sec=10, req_id=ctx.req_id)
        remotes: dict[str, dict[str, str]] = {}
        for ln in (res.get("stdout") or "").splitlines():
            parts = ln.strip().split()
            if len(parts) >= 2:
                rname, rurl = parts[0], redact_secrets(parts[1])
                kind = parts[2].strip("()") if len(parts) >= 3 else "fetch"
                remotes.setdefault(rname, {})[kind] = rurl
        return {
            "ok": bool(res.get("ok")),
            "project_dir": project_dir,
            "action": "list",
            "remotes": remotes,
            "stdout": redact_secrets(res.get("stdout") or ""),
            "stderr": redact_secrets(res.get("stderr") or ""),
        }

    remote = str(args.get("remote") or "origin").strip()
    if not remote or not _SAFE_REMOTE_NAME_RE.match(remote) or remote.startswith("-") or ".." in remote:
        raise ValueError(f"Invalid git remote name: '{remote}'.")
    url = str(args.get("url") or "").strip()
    if not url or url.startswith("-") or "@" in url.split("://", 1)[-1].split("/", 1)[0] and url.startswith("https://"):
        raise PermissionError("Remote URL must not embed credentials or start with '-'.")
    if not _SAFE_REMOTE_URL_RE.match(url):
        raise PermissionError(
            "Invalid or unsupported remote URL. Only clean SSH (git@host:owner/repo.git) or HTTPS (https://host/owner/repo.git) URLs without credentials are allowed."
        )
    dry_run = bool(args.get("dry_run", False))
    cur = ctx.runner.run(["git", "remote", "get-url", remote], cwd=project_dir, timeout_sec=10, req_id=ctx.req_id)
    if not cur.get("ok"):
        raise ValueError(f"Remote '{remote}' does not exist in {project_dir}.")
    old_url = redact_secrets((cur.get("stdout") or "").strip())
    if dry_run:
        return {
            "ok": True,
            "dry_run": True,
            "project_dir": project_dir,
            "action": "set_url",
            "remote": remote,
            "old_url": old_url,
            "new_url": url,
        }
    res = ctx.runner.run(["git", "remote", "set-url", remote, url], cwd=project_dir, timeout_sec=10, req_id=ctx.req_id)
    return {
        "ok": bool(res.get("ok")),
        "project_dir": project_dir,
        "action": "set_url",
        "remote": remote,
        "old_url": old_url,
        "new_url": url,
        "stderr": redact_secrets(res.get("stderr") or ""),
        **({} if res.get("ok") else {"error": redact_secrets(res.get("stderr") or "git remote set-url failed.")}),
    }


def _handle_git_init(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    for fk in _FORBIDDEN_INIT_KEYS:
        if args.get(fk):
            raise PermissionError(f"Option '{fk}' is blocked in git_init.")

    project_dir = ctx.guard.resolve_dir(args.get("project_dir", ""))
    raw_branch = args.get("initial_branch")
    if raw_branch is None:
        branch_candidate = "main"
    elif isinstance(raw_branch, str):
        branch_candidate = raw_branch.strip() or "main"
    else:
        raise ValueError("'initial_branch' must be a string.")
    initial_branch = _validate_git_ref_name(
        branch_candidate,
        allow_protected=True,
        label="initial_branch",
    )

    git_entry = os.path.join(project_dir, ".git")
    if os.path.lexists(git_entry):
        try:
            branch = _git_current_branch(project_dir, ctx, allow_non_git=False)
        except RuntimeError as exc:
            return {
                "ok": False,
                "project_dir": project_dir,
                "error": f"Existing '.git' entry in '{project_dir}' is not a valid git repository: {exc}",
            }
        return {
            "ok": True,
            "project_dir": project_dir,
            "branch": branch,
            "already_initialized": True,
            "exit_code": 0,
            "stdout": "",
            "stderr": "",
        }

    # Prevent accidental nested git repo initialization inside an existing parent git repository
    top_res = ctx.runner.run(
        ["git", "rev-parse", "--show-toplevel"],
        cwd=project_dir,
        timeout_sec=10,
        req_id=ctx.req_id,
    )
    if top_res.get("ok"):
        toplevel = (top_res.get("stdout") or "").strip()
        if toplevel and os.path.realpath(toplevel) != os.path.realpath(project_dir):
            return {
                "ok": False,
                "project_dir": project_dir,
                "parent_git_root": toplevel,
                "error": (
                    f"Refusing to create a nested git repository inside existing git repo '{toplevel}'. "
                    "Run git_init only on a standalone approved project directory."
                ),
            }
    else:
        top_err = (top_res.get("stderr") or top_res.get("error") or "").strip()
        if "not a git repository" not in top_err.lower():
            return {
                "ok": False,
                "project_dir": project_dir,
                "error": redact_secrets(top_err or "Failed to inspect parent git repository state."),
            }

    res = ctx.runner.run(
        ["git", "init", "-b", initial_branch],
        cwd=project_dir,
        timeout_sec=15,
        req_id=ctx.req_id,
    )
    stdout = redact_secrets(truncate_output(res.get("stdout") or "", limit=4_000))
    stderr = redact_secrets(truncate_output(res.get("stderr") or "", limit=4_000))
    ok = bool(res.get("ok"))
    branch = (_git_current_branch(project_dir, ctx, allow_non_git=True) or initial_branch) if ok else ""
    return {
        "ok": ok,
        "project_dir": project_dir,
        "branch": branch,
        "already_initialized": False,
        "exit_code": res.get("exit_code"),
        "stdout": stdout,
        "stderr": stderr,
        **({} if ok else {"error": stderr or res.get("error") or "git init failed."}),
    }


def register(registry: Registry) -> None:
    registry.register_tool(
        name="git_restore",
        description=(
            "Safely unstage staged files (`staged=true`) or discard working-tree modifications (`worktree=true`) "
            "for explicitly listed paths using `git restore`. Enforces RootGuard, operational protected_paths guards, "
            "and fail-closed checks: blocks --force, globs, pathspec magic, repo root '.', .git, and .env/secret paths; "
            "supports source ref and dry_run=true."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "paths": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Explicit list of file or directory paths inside project_dir (max 50).",
                },
                "staged": {"type": "boolean", "default": False, "description": "Unstage changes from the git index (`--staged`)."},
                "worktree": {"type": "boolean", "default": True, "description": "Restore working-tree files (`--worktree`)."},
                "source": {"type": "string", "description": "Optional commit/ref to restore from (e.g. 'HEAD', commit SHA, or branch)."},
                "dry_run": {"type": "boolean", "default": False, "description": "Preview affected paths without mutating git index or disk."},
            },
            "required": ["project_dir", "paths"],
        },
        annotations={"readOnlyHint": False, "destructiveHint": True, "idempotentHint": True, "openWorldHint": False},
        handler=_handle_git_restore,
    )
    registry.register_tool(
        name="git_stash",
        description=(
            "Safely park, inspect, apply, pop, or drop uncommitted changes with `git stash` so you can switch "
            "branches or pull without dirty-worktree blocks. Blocks mass `clear` and `--all` (protects ignored .env/build dirs), "
            "and requires an explicit `stash_ref` (e.g. 'stash@{0}') for `drop`."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "action": {
                    "type": "string",
                    "enum": ["list", "push", "pop", "apply", "show", "drop"],
                    "description": "Stash operation to perform.",
                },
                "message": {"type": "string", "description": "Optional single-line stash message when action='push' (<= 200 chars)."},
                "include_untracked": {"type": "boolean", "default": False, "description": "Include untracked files (`-u`) when action='push'."},
                "stash_ref": {"type": "string", "description": "Explicit stash reference ('stash@{N}'). Required for action='drop'."},
                "paths": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional explicit paths to stash when action='push' (max 50).",
                },
                "stat_only": {"type": "boolean", "default": False, "description": "Show stat summary only when action='show'."},
            },
            "required": ["project_dir", "action"],
        },
        annotations={"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": False},
        handler=_handle_git_stash,
    )
    registry.register_tool(
        name="git_fetch",
        description=(
            "Safely fetch remote refs from a configured git remote via LaunchAgent (supports ~/.ssh and ssh-agent) "
            "without touching the working tree. Blocks raw URLs, --force, and --all; supports optional branch and prune=true."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "remote": {"type": "string", "default": "origin", "description": "Configured git remote name (default: origin)."},
                "branch": {"type": "string", "description": "Optional remote branch name to fetch."},
                "prune": {"type": "boolean", "default": False, "description": "Prune deleted remote-tracking refs (`--prune`)."},
                "timeout_sec": {"type": "integer", "default": 45, "description": "Timeout in seconds (5-180)."},
            },
            "required": ["project_dir"],
        },
        annotations={"readOnlyHint": False, "destructiveHint": False, "idempotentHint": True, "openWorldHint": True},
        handler=_handle_git_fetch,
    )
    registry.register_tool(
        name="git_branch",
        description=(
            "List, rename, or safely delete local git branches. Blocks deleting or renaming protected branches "
            "(main/master) and deleting the currently checked-out branch; uses safe merged-only delete (`-d`) by default "
            "(pass `force_delete=true` for `-D` on non-protected branches)."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "action": {
                    "type": "string",
                    "enum": ["list", "delete", "rename"],
                    "default": "list",
                    "description": "Branch operation: list, delete, or rename.",
                },
                "include_remote": {"type": "boolean", "default": False, "description": "Include remote-tracking branches (`-a`) when action='list'."},
                "branch": {"type": "string", "description": "Target branch name (required for delete; defaults to current branch for rename)."},
                "new_name": {"type": "string", "description": "New branch name (required for rename)."},
                "force_delete": {"type": "boolean", "default": False, "description": "Use `-D` for unmerged non-protected branches when action='delete'."},
            },
            "required": ["project_dir"],
        },
        annotations={"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": False},
        handler=_handle_git_branch,
    )
    registry.register_tool(
        name="git_show",
        description=(
            "Read-only, token-efficient inspection of a specific commit (`git show <ref>`) or branch/commit range "
            "diff (`git diff <base>...<head>`). Automatically filters lockfiles/noisy artifacts and redacts secrets. "
            "Do NOT use for uncommitted working-tree or staged status; use git_inspect instead."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "ref": {
                    "type": "string",
                    "default": "HEAD",
                    "description": "Commit SHA, ref (e.g. 'HEAD~1'), or range (e.g. 'origin/main...HEAD').",
                    "examples": ["HEAD", "HEAD~1", "origin/main...HEAD"],
                },
                "stat_only": {"type": "boolean", "default": False, "description": "Return diffstat summary only."},
                "file_path": {"type": "string", "description": "Optional file path inside project_dir to filter the diff."},
                "max_chars": {"type": "integer", "default": 12000, "description": "Maximum output characters (1000-40000)."},
            },
            "required": ["project_dir"],
        },
        output_schema={
            "type": "object",
            "properties": {
                "ok": {"type": "boolean"},
                "ref": {"type": "string"},
                "output": {"type": "string"},
            },
            "required": ["ok"],
        },
        annotations={"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        handler=_handle_git_show,
    )
    registry.register_tool(
        name="git_remote",
        description=(
            "Inspect configured git remotes (`action='list'`) or safely update a remote URL (`action='set_url'`) "
            "for clean SSH/HTTPS GitHub/Git URLs without credentials. Supports `dry_run=true`."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "action": {"type": "string", "enum": ["list", "set_url"], "default": "list"},
                "remote": {"type": "string", "default": "origin", "description": "Remote name (default: origin)."},
                "url": {"type": "string", "description": "New clean SSH or HTTPS remote URL (required for set_url)."},
                "dry_run": {"type": "boolean", "default": False, "description": "Preview URL change without modifying .git/config."},
            },
            "required": ["project_dir"],
        },
        annotations={"readOnlyHint": False, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        handler=_handle_git_remote,
    )
    registry.register_tool(
        name="git_init",
        description=(
            "Safely initialize a new Git repository (`git init -b <initial_branch>`) inside an approved project folder. "
            "Idempotent if `.git` already exists in project_dir; blocks nested repo creation inside a parent git repo "
            "and disallows `--bare`, `--template`, `--separate-git-dir`, and raw flags."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "initial_branch": {
                    "type": "string",
                    "default": "main",
                    "description": "Initial branch name for the new repository (default: main).",
                },
            },
            "required": ["project_dir"],
        },
        annotations={"readOnlyHint": False, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        handler=_handle_git_init,
    )

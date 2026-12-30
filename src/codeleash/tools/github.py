"""GitHub workflow tools powered by `gh` CLI (PRs, Issues, Comments, CI Checks) with Fail-Closed guards & Quality Gate."""

from __future__ import annotations

import fnmatch
import json
import os
import re
from typing import Any

from ..config import redact_secrets, truncate_output
from ..failure_parser import parse_test_failures
from ..lessons import LessonStore
from ..quality_gate import QualityGateStore, compute_workspace_fingerprint
from ..registry import Registry, ToolContext
from ..workflow import build_next_action

PROTECTED_PR_HEAD_BRANCHES = frozenset({"main", "master"})
_SAFE_SLUG_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_SAFE_TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/@: -]{0,127}$")
_NOISY_DIFF_FILES = (
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "bun.lock",
    "bun.lockb",
    "Podfile.lock",
)
_NOISY_DIFF_EXTS = (".pbxproj", ".xcworkspacedata", ".min.js", ".min.css")


def _validate_positive_int(raw: Any, field_name: str) -> int:
    if isinstance(raw, bool) or raw is None:
        raise ValueError(f"'{field_name}' must be a positive integer.")
    try:
        val = int(raw)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"'{field_name}' must be a positive integer.") from exc
    if val <= 0:
        raise ValueError(f"'{field_name}' must be > 0.")
    return val


def _validate_safe_option(raw: Any, field_name: str) -> str:
    val = str(raw or "").strip()
    if not val:
        raise ValueError(f"'{field_name}' cannot be empty.")
    if val.startswith("-"):
        raise PermissionError(f"Invalid {field_name} '{val}': flag injection is blocked.")
    if "\x00" in val or "\n" in val or "\r" in val:
        raise ValueError(f"Invalid {field_name}: control characters are disallowed.")
    return val


def _validate_repo_arg(raw: Any) -> str | None:
    if raw is None or not str(raw).strip():
        return None
    slug = str(raw).strip()
    if slug.startswith("-"):
        raise PermissionError(f"Invalid repo '{slug}': flag injection is blocked.")
    if not _SAFE_SLUG_RE.match(slug):
        raise ValueError(f"Invalid repo '{slug}': expected 'owner/name' format.")
    return slug


def _validate_str_list(raw: Any, field_name: str) -> list[str]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise ValueError(f"'{field_name}' must be an array of strings.")
    out: list[str] = []
    for item in raw:
        s = _validate_safe_option(item, field_name)
        if not _SAFE_TOKEN_RE.match(s):
            raise ValueError(f"Invalid value '{s}' in '{field_name}'.")
        out.append(s)
    return out


def _validate_diff_pattern_list(raw: Any, field_name: str) -> list[str]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise ValueError(f"'{field_name}' must be an array of strings.")
    if len(raw) > 100:
        raise ValueError(f"'{field_name}' supports at most 100 patterns.")
    out: list[str] = []
    for item in raw:
        s = _validate_safe_option(item, field_name)
        if len(s) > 256:
            raise ValueError(f"Pattern in '{field_name}' exceeds 256 characters.")
        out.append(s)
    return out


def _matches_diff_pattern(path: str, patterns: list[str]) -> bool:
    norm = path.replace("\\", "/").lstrip("./")
    base = os.path.basename(norm)
    for raw_pat in patterns:
        pat = raw_pat.replace("\\", "/").lstrip("./")
        if not pat:
            continue
        if norm == pat or norm.startswith(pat.rstrip("/") + "/"):
            return True
        if fnmatch.fnmatch(norm, pat):
            return True
        if "/" not in pat and fnmatch.fnmatch(base, pat):
            return True
    return False


def _classify_gh_error(res: dict[str, Any]) -> dict[str, Any]:
    stderr = redact_secrets(res.get("stderr") or "")
    stdout = redact_secrets(res.get("stdout") or "")
    err = redact_secrets(res.get("error") or "")
    combined = f"{err}\n{stderr}\n{stdout}".lower()

    if res.get("exit_code") == 127 or "no such file or directory" in combined or "not found" in combined and "gh" in combined:
        return {
            "ok": False,
            "gh_installed": False,
            "authenticated": False,
            "error": "GitHub CLI (`gh`) is not installed or not on PATH.",
            "hint": "Install via Homebrew (`brew install gh`) and authenticate with `gh auth login`.",
        }
    if "not logged into any github hosts" in combined or "gh auth login" in combined or "authentication" in combined and "required" in combined:
        return {
            "ok": False,
            "gh_installed": True,
            "authenticated": False,
            "error": "GitHub CLI (`gh`) is not authenticated.",
            "hint": "Run `gh auth login` in macOS Terminal to authenticate via Keychain/OAuth.",
            "stderr": truncate_output(stderr, limit=2000),
        }
    return {
        "ok": False,
        "exit_code": res.get("exit_code"),
        "error": err or stderr.strip() or stdout.strip() or "gh command failed.",
        "stderr": truncate_output(stderr, limit=4000),
    }


def _parse_json_stdout(res: dict[str, Any]) -> Any:
    raw = (res.get("stdout") or "").strip()
    if not raw:
        return None
    return json.loads(raw)


def _filter_noisy_pr_diff(
    raw_diff: str,
    max_chars: int = 16_000,
    *,
    file_paths: list[str] | None = None,
    exclude_globs: list[str] | None = None,
) -> dict[str, Any]:
    """Strip noisy lockfiles/generated files and apply optional file_paths / exclude_globs filters."""
    if not raw_diff:
        out: dict[str, Any] = {"diff": "", "filtered_files": [], "truncated": False}
        if file_paths or exclude_globs:
            out["matched_files"] = []
            out["excluded_by_filter"] = []
        return out

    kept_chunks: list[str] = []
    filtered_files: list[str] = []
    matched_files: list[str] = []
    excluded_by_filter: list[str] = []
    sections = re.split(r"(?m)(?=^diff --git )", raw_diff)

    for sec in sections:
        if not sec:
            continue
        first_line = sec.splitlines()[0] if sec else ""
        m = re.match(r"^diff --git a/(.+?) b/(.+)$", first_line)
        if m:
            a_path = m.group(1).strip()
            b_path = m.group(2).strip()
            base = os.path.basename(b_path)
            if base in _NOISY_DIFF_FILES or any(b_path.endswith(ext) for ext in _NOISY_DIFF_EXTS):
                filtered_files.append(b_path)
                continue
            if file_paths and not (
                _matches_diff_pattern(b_path, file_paths) or _matches_diff_pattern(a_path, file_paths)
            ):
                excluded_by_filter.append(b_path)
                continue
            if exclude_globs and (
                _matches_diff_pattern(b_path, exclude_globs) or _matches_diff_pattern(a_path, exclude_globs)
            ):
                excluded_by_filter.append(b_path)
                continue
            matched_files.append(b_path)
        kept_chunks.append(sec)

    joined = redact_secrets("".join(kept_chunks))
    truncated = len(joined) > max_chars
    out = {
        "diff": truncate_output(joined, limit=max_chars),
        "filtered_files": filtered_files,
        "truncated": truncated,
    }
    if file_paths or exclude_globs:
        out["matched_files"] = matched_files
        out["excluded_by_filter"] = excluded_by_filter
    return out


def _handle_github_auth_status(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    cwd = os.path.realpath(os.path.expanduser("~"))
    if args.get("project_dir"):
        cwd = ctx.guard.resolve_dir(args["project_dir"])

    ver_res = ctx.runner.run(["gh", "--version"], cwd=cwd, timeout_sec=10, req_id=ctx.req_id)
    if not ver_res.get("ok"):
        return _classify_gh_error(ver_res)
    gh_version = (ver_res.get("stdout") or "").splitlines()[0].strip() if ver_res.get("stdout") else "unknown"

    auth_res = ctx.runner.run(["gh", "auth", "status"], cwd=cwd, timeout_sec=15, req_id=ctx.req_id)
    combined = redact_secrets(
        "\n".join(p for p in ((auth_res.get("stdout") or "").strip(), (auth_res.get("stderr") or "").strip()) if p)
    )
    authenticated = bool(auth_res.get("ok"))
    return {
        "ok": True,
        "gh_installed": True,
        "gh_version": gh_version,
        "authenticated": authenticated,
        "details": truncate_output(combined, limit=4000),
        "hint": None if authenticated else "Run `gh auth login` in macOS Terminal.",
    }


def _handle_github_repo_info(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    project_dir = ctx.guard.resolve_dir(args.get("project_dir", ""))
    repo = _validate_repo_arg(args.get("repo"))
    fields = "name,nameWithOwner,description,url,defaultBranchRef,isPrivate,isArchived,viewerPermission"
    cmd = ["gh", "repo", "view"]
    if repo:
        cmd.append(repo)
    cmd.extend(["--json", fields])

    res = ctx.runner.run(cmd, cwd=project_dir, timeout_sec=20, req_id=ctx.req_id)
    if not res.get("ok"):
        return _classify_gh_error(res)
    data = _parse_json_stdout(res) or {}
    return {"ok": True, "project_dir": project_dir, "repo": data}


def _handle_github_pr_list(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    project_dir = ctx.guard.resolve_dir(args.get("project_dir", ""))
    repo = _validate_repo_arg(args.get("repo"))
    state = str(args.get("state") or "open").strip().lower()
    if state not in ("open", "closed", "merged", "all"):
        raise ValueError("state must be one of: open, closed, merged, all.")
    limit = max(1, min(int(args.get("limit", 20)), 50))

    fields = "number,title,state,isDraft,author,headRefName,baseRefName,url,updatedAt,reviewDecision,labels"
    cmd = ["gh", "pr", "list", "--state", state, "--limit", str(limit), "--json", fields]
    if repo:
        cmd.extend(["--repo", repo])
    if args.get("author"):
        cmd.extend(["--author", _validate_safe_option(args["author"], "author")])
    if args.get("base"):
        cmd.extend(["--base", _validate_safe_option(args["base"], "base")])
    if args.get("label"):
        cmd.extend(["--label", _validate_safe_option(args["label"], "label")])
    if args.get("search"):
        cmd.extend(["--search", _validate_safe_option(args["search"], "search")])

    res = ctx.runner.run(cmd, cwd=project_dir, timeout_sec=25, req_id=ctx.req_id)
    if not res.get("ok"):
        return _classify_gh_error(res)
    prs = _parse_json_stdout(res) or []
    return {
        "ok": True,
        "project_dir": project_dir,
        "state": state,
        "count": len(prs),
        "pull_requests": prs,
    }


def _handle_github_pr_view(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    project_dir = ctx.guard.resolve_dir(args.get("project_dir", ""))
    pr_number = _validate_positive_int(args.get("pr_number"), "pr_number")
    repo = _validate_repo_arg(args.get("repo"))
    include_comments = bool(args.get("include_comments", True))

    fields = [
        "number",
        "title",
        "body",
        "state",
        "isDraft",
        "author",
        "headRefName",
        "baseRefName",
        "url",
        "mergeable",
        "reviewDecision",
        "additions",
        "deletions",
        "changedFiles",
        "files",
        "statusCheckRollup",
    ]
    if include_comments:
        fields.extend(["reviews", "comments"])

    cmd = ["gh", "pr", "view", str(pr_number), "--json", ",".join(fields)]
    if repo:
        cmd.extend(["--repo", repo])

    res = ctx.runner.run(cmd, cwd=project_dir, timeout_sec=25, req_id=ctx.req_id)
    if not res.get("ok"):
        return _classify_gh_error(res)
    pr = _parse_json_stdout(res) or {}
    if isinstance(pr, dict) and isinstance(pr.get("body"), str):
        pr["body"] = redact_secrets(truncate_output(pr["body"], limit=8000))
    return {"ok": True, "project_dir": project_dir, "pull_request": pr}


def _handle_github_pr_diff(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    project_dir = ctx.guard.resolve_dir(args.get("project_dir", ""))
    pr_number = _validate_positive_int(args.get("pr_number"), "pr_number")
    repo = _validate_repo_arg(args.get("repo"))
    max_chars = max(1000, min(int(args.get("max_chars", 16_000)), 40_000))
    file_paths = _validate_diff_pattern_list(args.get("file_paths"), "file_paths")
    exclude_globs = _validate_diff_pattern_list(args.get("exclude_globs"), "exclude_globs")

    cmd = ["gh", "pr", "diff", str(pr_number)]
    if repo:
        cmd.extend(["--repo", repo])

    res = ctx.runner.run(cmd, cwd=project_dir, timeout_sec=30, req_id=ctx.req_id)
    if not res.get("ok"):
        return _classify_gh_error(res)
    filtered = _filter_noisy_pr_diff(
        res.get("stdout") or "",
        max_chars=max_chars,
        file_paths=file_paths or None,
        exclude_globs=exclude_globs or None,
    )
    return {
        "ok": True,
        "project_dir": project_dir,
        "pr_number": pr_number,
        **filtered,
    }


def _handle_github_pr_create(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    project_dir = ctx.guard.resolve_dir(args.get("project_dir", ""))
    title = str(args.get("title") or "").strip()
    if not title:
        raise ValueError("Missing required parameter: title.")
    body = str(args.get("body") or "")
    draft = bool(args.get("draft", False))
    repo = _validate_repo_arg(args.get("repo"))
    base = _validate_safe_option(args["base"], "base") if args.get("base") else None
    head = _validate_safe_option(args["head"], "head") if args.get("head") else None
    labels = _validate_str_list(args.get("labels"), "labels")
    reviewers = _validate_str_list(args.get("reviewers"), "reviewers")
    assignees = _validate_str_list(args.get("assignees"), "assignees")
    skip_quality_gate = bool(args.get("skip_quality_gate", False))

    # Determine head branch and block creating PRs directly from main/master
    resolved_head = head
    if not resolved_head:
        head_res = ctx.runner.run(
            ["git", "rev-parse", "--abbrev-ref", "HEAD"],
            cwd=project_dir,
            timeout_sec=10,
            req_id=ctx.req_id,
        )
        if not head_res.get("ok"):
            return {
                "ok": False,
                "error": head_res.get("stderr") or head_res.get("error") or "Failed to determine current git branch.",
            }
        resolved_head = (head_res.get("stdout") or "").strip()
        if not resolved_head or resolved_head == "HEAD":
            return {
                "ok": False,
                "error": "Detached HEAD: checkout a feature branch or pass 'head' explicitly before creating a PR.",
            }

    if resolved_head.lower() in PROTECTED_PR_HEAD_BRANCHES:
        raise PermissionError(
            f"Creating a PR from protected branch '{resolved_head}' is blocked. Checkout a feature branch first."
        )

    # Stateful Quality Gate check (fail-closed; auto-runs full compliance only when tests are already verified)
    fp = compute_workspace_fingerprint(project_dir, ctx.runner)
    gate_store = QualityGateStore(state_dir=ctx.config.audit_log_path.parent)
    if skip_quality_gate:
        gate_status = gate_store.check(project_dir, fp["fingerprint"])
        auto_compliance: dict[str, Any] | None = None
    else:
        from .compliance import ensure_quality_gate_for_write

        gate_status, auto_compliance = ensure_quality_gate_for_write(
            project_dir,
            ctx,
            fp=fp,
            gate_store=gate_store,
            action="github_pr_create",
        )
    if not skip_quality_gate and not gate_status["ready_to_push"]:
        missing = gate_status["missing_checks"]
        missing_pipes = gate_status.get("missing_pipelines") or []
        if missing_pipes:
            next_tool = "verify_pipeline"
            next_args_pr: dict[str, Any] | None = {"project_dir": project_dir, "pipeline": missing_pipes[0]}
        elif "check_compliance" in missing:
            next_tool = "check_compliance"
            next_args_pr = {"project_dir": project_dir}
        else:
            next_tool = "run_verify"
            next_args_pr = None
        blocked_res: dict[str, Any] = {
            "ok": False,
            "quality_gate_blocked": True,
            "project_dir": project_dir,
            "head": resolved_head,
            "error": (
                f"Stateful Quality Gate blocked github_pr_create: current workspace fingerprint ({fp['fingerprint']}) "
                f"is missing verified check(s): {missing}. Run them first or pass skip_quality_gate=true to override."
            ),
            "quality_gate": gate_status,
            "next_action": build_next_action(
                action="call_tool",
                tool=next_tool,
                args=next_args_pr,
                recommended_tools=["verify_pipeline", "check_compliance", "run_verify", "job_start"],
                ask_user=False,
                reason=f"Run missing verification ({', '.join(missing)}) on the current tree, then retry github_pr_create.",
            ),
        }
        if auto_compliance is not None and not auto_compliance.get("ok"):
            blocked_res["auto_compliance_failed"] = True
            blocked_res["compliance_errors"] = auto_compliance.get("errors", [])
            blocked_res["error"] = (
                f"Stateful Quality Gate blocked github_pr_create: automatic check_compliance found "
                f"{auto_compliance.get('error_count', len(auto_compliance.get('errors', [])))} error(s). "
                "Fix all compliance violations and re-verify before creating the PR."
            )
        return blocked_res

    cmd = ["gh", "pr", "create", "--title", title, "--body", body]
    if draft:
        cmd.append("--draft")
    if base:
        cmd.extend(["--base", base])
    if head:
        cmd.extend(["--head", head])
    if repo:
        cmd.extend(["--repo", repo])
    for lbl in labels:
        cmd.extend(["--label", lbl])
    for rev in reviewers:
        cmd.extend(["--reviewer", rev])
    for asg in assignees:
        cmd.extend(["--assignee", asg])

    res = ctx.runner.run(cmd, cwd=project_dir, timeout_sec=30, req_id=ctx.req_id)
    if not res.get("ok"):
        return _classify_gh_error(res)

    url_out = (res.get("stdout") or "").strip()
    pr_url = url_out.splitlines()[-1].strip() if url_out else ""
    return {
        "ok": True,
        "project_dir": project_dir,
        "head": resolved_head,
        "base": base,
        "draft": draft,
        "url": pr_url,
        "quality_gate": gate_status,
        "output": redact_secrets(truncate_output(url_out, limit=2000)),
    }


def _handle_github_pr_comment(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    project_dir = ctx.guard.resolve_dir(args.get("project_dir", ""))
    pr_number = _validate_positive_int(args.get("pr_number"), "pr_number")
    body = str(args.get("body") or "").strip()
    if not body:
        raise ValueError("Missing required parameter: body.")
    repo = _validate_repo_arg(args.get("repo"))

    cmd = ["gh", "pr", "comment", str(pr_number), "--body", body]
    if repo:
        cmd.extend(["--repo", repo])

    res = ctx.runner.run(cmd, cwd=project_dir, timeout_sec=25, req_id=ctx.req_id)
    if not res.get("ok"):
        return _classify_gh_error(res)

    out_text = (res.get("stdout") or "").strip()
    return {
        "ok": True,
        "project_dir": project_dir,
        "pr_number": pr_number,
        "url": out_text.splitlines()[-1].strip() if out_text else "",
        "output": redact_secrets(truncate_output(out_text, limit=2000)),
    }


_MERGE_METHODS = frozenset({"squash", "merge", "rebase"})
_FAILING_CHECK_STATES = frozenset({"FAILURE", "ERROR", "TIMED_OUT", "CANCELLED", "ACTION_REQUIRED", "STARTUP_FAILURE"})
_PENDING_CHECK_STATES = frozenset({"PENDING", "IN_PROGRESS", "QUEUED", "WAITING", "REQUESTED"})


def _handle_github_pr_merge(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    """Safely merge an open GitHub PR after verifying mergeable state and green CI checks."""
    project_dir = ctx.guard.resolve_dir(args.get("project_dir", ""))
    pr_number = _validate_positive_int(args.get("pr_number"), "pr_number")
    method = str(args.get("method") or "squash").strip().lower()
    if method not in _MERGE_METHODS:
        raise ValueError(f"Unsupported merge method '{method}'. Choose one of {sorted(_MERGE_METHODS)}.")
    delete_branch = bool(args.get("delete_branch", True))
    require_green_ci = bool(args.get("require_green_ci", True))
    dry_run = bool(args.get("dry_run", False))
    repo = _validate_repo_arg(args.get("repo"))

    # Pre-flight inspection via gh pr view
    view_fields = "number,title,state,isDraft,mergeable,mergeStateStatus,headRefName,baseRefName,url,statusCheckRollup"
    view_cmd = ["gh", "pr", "view", str(pr_number), "--json", view_fields]
    if repo:
        view_cmd.extend(["--repo", repo])
    view_res = ctx.runner.run(view_cmd, cwd=project_dir, timeout_sec=25, req_id=ctx.req_id)
    if not view_res.get("ok"):
        return _classify_gh_error(view_res)
    try:
        pr = json.loads(view_res.get("stdout") or "{}")
    except json.JSONDecodeError as exc:
        return {"ok": False, "error": f"Failed to parse gh pr view JSON: {exc}"}

    state = str(pr.get("state") or "").upper()
    if state != "OPEN":
        return {"ok": False, "pr_number": pr_number, "state": state, "error": f"PR #{pr_number} is '{state}', not OPEN."}
    if pr.get("isDraft"):
        return {"ok": False, "pr_number": pr_number, "is_draft": True, "error": f"PR #{pr_number} is still a Draft PR."}
    mergeable = str(pr.get("mergeable") or "").upper()
    if mergeable == "CONFLICTING":
        return {
            "ok": False,
            "pr_number": pr_number,
            "mergeable": mergeable,
            "error": f"PR #{pr_number} has merge conflicts (mergeable=CONFLICTING). Resolve conflicts before merging.",
        }

    failing_checks: list[str] = []
    pending_checks: list[str] = []
    for chk in pr.get("statusCheckRollup") or []:
        if not isinstance(chk, dict):
            continue
        cname = str(chk.get("name") or chk.get("context") or "check")
        conclusion = str(chk.get("conclusion") or "").upper()
        status = str(chk.get("status") or chk.get("state") or "").upper()
        if conclusion in _FAILING_CHECK_STATES or status in _FAILING_CHECK_STATES:
            failing_checks.append(f"{cname} ({conclusion or status})")
        elif not conclusion and status in _PENDING_CHECK_STATES:
            pending_checks.append(f"{cname} ({status})")

    if require_green_ci and (failing_checks or pending_checks):
        return {
            "ok": False,
            "ci_blocked": True,
            "pr_number": pr_number,
            "failing_checks": failing_checks,
            "pending_checks": pending_checks,
            "error": (
                f"Blocked merge of PR #{pr_number}: CI is not green "
                f"(failing={len(failing_checks)}, pending={len(pending_checks)}). "
                "Wait for checks to pass or pass require_green_ci=false to override."
            ),
        }

    # Path-scoped required_pipelines guard when merging from the PR's head branch checkout
    skip_quality_gate = bool(args.get("skip_quality_gate", False))
    pr_head = str(pr.get("headRefName") or "").strip()
    if not dry_run and not skip_quality_gate and pr_head:
        cur_br_res = ctx.runner.run(
            ["git", "rev-parse", "--abbrev-ref", "HEAD"],
            cwd=project_dir,
            timeout_sec=10,
            req_id=ctx.req_id,
        )
        cur_br = (cur_br_res.get("stdout") or "").strip() if cur_br_res.get("ok") else ""
        if cur_br == pr_head:
            from .compliance import ensure_quality_gate_for_write

            fp = compute_workspace_fingerprint(project_dir, ctx.runner)
            gate_store = QualityGateStore(state_dir=ctx.config.audit_log_path.parent)
            gate_status, _ = ensure_quality_gate_for_write(
                project_dir,
                ctx,
                fp=fp,
                gate_store=gate_store,
                action="github_pr_merge",
            )
            missing_pipes = gate_status.get("missing_pipelines") or []
            if missing_pipes:
                return {
                    "ok": False,
                    "quality_gate_blocked": True,
                    "pr_number": pr_number,
                    "project_dir": project_dir,
                    "quality_gate": gate_status,
                    "error": (
                        f"Stateful Quality Gate blocked github_pr_merge for PR #{pr_number}: "
                        f"missing required verify_pipeline stamp(s) {missing_pipes} for current tree ({fp['fingerprint']}). "
                        "Run verify_pipeline first or pass skip_quality_gate=true to override."
                    ),
                    "next_action": build_next_action(
                        action="call_tool",
                        tool="verify_pipeline",
                        args={"project_dir": project_dir, "pipeline": missing_pipes[0]},
                        ask_user=False,
                        reason=f"Run required verify_pipeline '{missing_pipes[0]}' before merging PR #{pr_number}.",
                    ),
                }

    if dry_run:
        return {
            "ok": True,
            "dry_run": True,
            "ready_to_merge": True,
            "pr_number": pr_number,
            "title": pr.get("title"),
            "head": pr.get("headRefName"),
            "base": pr.get("baseRefName"),
            "method": method,
            "delete_branch": delete_branch,
            "url": pr.get("url"),
        }

    merge_cmd = ["gh", "pr", "merge", str(pr_number), f"--{method}"]
    if delete_branch:
        merge_cmd.append("--delete-branch")
    if repo:
        merge_cmd.extend(["--repo", repo])

    merge_res = ctx.runner.run(merge_cmd, cwd=project_dir, timeout_sec=45, req_id=ctx.req_id)
    if not merge_res.get("ok"):
        return _classify_gh_error(merge_res)

    return {
        "ok": True,
        "merged": True,
        "project_dir": project_dir,
        "pr_number": pr_number,
        "title": pr.get("title"),
        "head": pr.get("headRefName"),
        "base": pr.get("baseRefName"),
        "method": method,
        "delete_branch": delete_branch,
        "url": pr.get("url"),
        "output": redact_secrets(truncate_output((merge_res.get("stdout") or "").strip(), limit=2000)),
    }


def _handle_github_pr_close(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    """Safely close an open GitHub Pull Request with an optional closing comment and branch deletion."""
    project_dir = ctx.guard.resolve_dir(args.get("project_dir", ""))
    pr_number = _validate_positive_int(args.get("pr_number"), "pr_number")
    repo = _validate_repo_arg(args.get("repo"))
    delete_branch = bool(args.get("delete_branch", False))
    dry_run = bool(args.get("dry_run", False))

    raw_comment = args.get("comment")
    comment: str | None = None
    if raw_comment is not None:
        if not isinstance(raw_comment, str):
            raise ValueError("'comment' must be a string.")
        comment_str = raw_comment.strip()
        if "\x00" in comment_str:
            raise ValueError("'comment' contains invalid null byte.")
        if len(comment_str) > 65_536:
            raise ValueError("'comment' exceeds maximum length of 65536 characters.")
        if comment_str:
            comment = comment_str

    view_fields = "number,title,state,headRefName,baseRefName,url"
    view_cmd = ["gh", "pr", "view", str(pr_number), "--json", view_fields]
    if repo:
        view_cmd.extend(["--repo", repo])
    view_res = ctx.runner.run(view_cmd, cwd=project_dir, timeout_sec=25, req_id=ctx.req_id)
    if not view_res.get("ok"):
        return _classify_gh_error(view_res)
    try:
        pr = json.loads(view_res.get("stdout") or "{}")
    except json.JSONDecodeError as exc:
        return {"ok": False, "error": f"Failed to parse gh pr view JSON: {exc}"}
    if not isinstance(pr, dict):
        return {"ok": False, "error": "Unexpected non-object JSON payload from gh pr view."}

    state = str(pr.get("state") or "").upper()
    if state == "MERGED":
        return {
            "ok": False,
            "pr_number": pr_number,
            "state": state,
            "url": pr.get("url"),
            "error": f"PR #{pr_number} is already MERGED and cannot be closed.",
        }
    if state == "CLOSED":
        return {
            "ok": True,
            "closed": False,
            "already_closed": True,
            "project_dir": project_dir,
            "pr_number": pr_number,
            "state": state,
            "title": pr.get("title"),
            "head": pr.get("headRefName"),
            "base": pr.get("baseRefName"),
            "url": pr.get("url"),
        }
    if state != "OPEN":
        return {
            "ok": False,
            "pr_number": pr_number,
            "state": state or "UNKNOWN",
            "url": pr.get("url"),
            "error": f"PR #{pr_number} is in unexpected state '{state or 'UNKNOWN'}' and cannot be closed.",
        }

    if dry_run:
        return {
            "ok": True,
            "dry_run": True,
            "ready_to_close": True,
            "project_dir": project_dir,
            "pr_number": pr_number,
            "title": pr.get("title"),
            "head": pr.get("headRefName"),
            "base": pr.get("baseRefName"),
            "delete_branch": delete_branch,
            "comment_provided": bool(comment),
            "url": pr.get("url"),
        }

    close_cmd = ["gh", "pr", "close", str(pr_number)]
    if comment:
        close_cmd.append(f"--comment={comment}")
    if delete_branch:
        close_cmd.append("--delete-branch")
    if repo:
        close_cmd.extend(["--repo", repo])

    close_res = ctx.runner.run(close_cmd, cwd=project_dir, timeout_sec=30, req_id=ctx.req_id)
    if not close_res.get("ok"):
        return _classify_gh_error(close_res)

    return {
        "ok": True,
        "closed": True,
        "already_closed": False,
        "project_dir": project_dir,
        "pr_number": pr_number,
        "title": pr.get("title"),
        "head": pr.get("headRefName"),
        "base": pr.get("baseRefName"),
        "delete_branch": delete_branch,
        "comment_posted": bool(comment),
        "url": pr.get("url"),
        "output": redact_secrets(truncate_output((close_res.get("stdout") or "").strip(), limit=2000)),
    }


def _handle_github_ci_status(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    project_dir = ctx.guard.resolve_dir(args.get("project_dir", ""))
    repo = _validate_repo_arg(args.get("repo"))
    pr_number = _validate_positive_int(args["pr_number"], "pr_number") if args.get("pr_number") is not None else None
    run_id = _validate_positive_int(args["run_id"], "run_id") if args.get("run_id") is not None else None
    branch = _validate_safe_option(args["branch"], "branch") if args.get("branch") else None
    limit = max(1, min(int(args.get("limit", 10)), 25))
    include_failed_logs = bool(args.get("include_failed_logs", True))

    out: dict[str, Any] = {"ok": True, "project_dir": project_dir}
    failed_run_id: int | None = run_id

    if pr_number is not None:
        cmd = ["gh", "pr", "checks", str(pr_number), "--json", "name,state,bucket,workflow,link,startedAt,completedAt"]
        if repo:
            cmd.extend(["--repo", repo])
        res = ctx.runner.run(cmd, cwd=project_dir, timeout_sec=25, req_id=ctx.req_id)
        # Note: `gh pr checks` can exit non-zero (e.g. exit 8) when checks are pending/failing while still returning valid JSON
        checks = None
        if (res.get("stdout") or "").strip().startswith("["):
            try:
                checks = json.loads(res["stdout"])
            except json.JSONDecodeError:
                checks = None
        if checks is None and not res.get("ok"):
            return _classify_gh_error(res)
        out["pr_number"] = pr_number
        out["checks"] = checks or []
        if failed_run_id is None:
            for chk in out["checks"]:
                if str(chk.get("bucket", "")).lower() == "fail" or str(chk.get("state", "")).upper() in ("FAILURE", "ERROR"):
                    link = str(chk.get("link") or "")
                    m = re.search(r"/actions/runs/(\d+)", link)
                    if m:
                        failed_run_id = int(m.group(1))
                        break
    else:
        fields = "databaseId,displayTitle,workflowName,status,conclusion,headBranch,event,url,createdAt,updatedAt"
        cmd = ["gh", "run", "list", "--limit", str(limit), "--json", fields]
        if branch:
            cmd.extend(["--branch", branch])
        if repo:
            cmd.extend(["--repo", repo])
        res = ctx.runner.run(cmd, cwd=project_dir, timeout_sec=25, req_id=ctx.req_id)
        if not res.get("ok"):
            return _classify_gh_error(res)
        runs = _parse_json_stdout(res) or []
        out["branch"] = branch
        out["runs"] = runs
        if failed_run_id is None:
            for r in runs:
                if str(r.get("conclusion") or "").lower() in ("failure", "timed_out", "startup_failure"):
                    if r.get("databaseId"):
                        failed_run_id = int(r["databaseId"])
                        break

    if include_failed_logs and failed_run_id is not None:
        log_cmd = ["gh", "run", "view", str(failed_run_id), "--log-failed"]
        if repo:
            log_cmd.extend(["--repo", repo])
        log_res = ctx.runner.run(log_cmd, cwd=project_dir, timeout_sec=30, req_id=ctx.req_id)
        if log_res.get("ok"):
            raw_log = log_res.get("stdout") or ""
            parsed = parse_test_failures(raw_log)
            out["failed_run_id"] = failed_run_id
            out["parsed_failures"] = parsed
            out["failed_log_tail"] = redact_secrets(truncate_output(raw_log[-6000:], limit=6000))
            known_matches = LessonStore(state_dir=ctx.config.audit_log_path.parent).match_for_failures(
                project_dir, parsed
            )
            if known_matches:
                out["known_bug_matches"] = known_matches

    return out


def _handle_github_issue_list(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    project_dir = ctx.guard.resolve_dir(args.get("project_dir", ""))
    repo = _validate_repo_arg(args.get("repo"))
    state = str(args.get("state") or "open").strip().lower()
    if state not in ("open", "closed", "all"):
        raise ValueError("state must be one of: open, closed, all.")
    limit = max(1, min(int(args.get("limit", 20)), 50))

    fields = "number,title,state,author,labels,assignees,url,updatedAt"
    cmd = ["gh", "issue", "list", "--state", state, "--limit", str(limit), "--json", fields]
    if repo:
        cmd.extend(["--repo", repo])
    if args.get("label"):
        cmd.extend(["--label", _validate_safe_option(args["label"], "label")])
    if args.get("assignee"):
        cmd.extend(["--assignee", _validate_safe_option(args["assignee"], "assignee")])
    if args.get("author"):
        cmd.extend(["--author", _validate_safe_option(args["author"], "author")])
    if args.get("search"):
        cmd.extend(["--search", _validate_safe_option(args["search"], "search")])

    res = ctx.runner.run(cmd, cwd=project_dir, timeout_sec=25, req_id=ctx.req_id)
    if not res.get("ok"):
        return _classify_gh_error(res)
    issues = _parse_json_stdout(res) or []
    return {
        "ok": True,
        "project_dir": project_dir,
        "state": state,
        "count": len(issues),
        "issues": issues,
    }


def _handle_github_issue_view(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    project_dir = ctx.guard.resolve_dir(args.get("project_dir", ""))
    issue_number = _validate_positive_int(args.get("issue_number"), "issue_number")
    repo = _validate_repo_arg(args.get("repo"))
    include_comments = bool(args.get("include_comments", True))

    fields = ["number", "title", "body", "state", "author", "labels", "assignees", "url", "createdAt", "updatedAt"]
    if include_comments:
        fields.append("comments")

    cmd = ["gh", "issue", "view", str(issue_number), "--json", ",".join(fields)]
    if repo:
        cmd.extend(["--repo", repo])

    res = ctx.runner.run(cmd, cwd=project_dir, timeout_sec=25, req_id=ctx.req_id)
    if not res.get("ok"):
        return _classify_gh_error(res)
    issue = _parse_json_stdout(res) or {}
    if isinstance(issue, dict) and isinstance(issue.get("body"), str):
        issue["body"] = redact_secrets(truncate_output(issue["body"], limit=8000))
    return {"ok": True, "project_dir": project_dir, "issue": issue}


def _handle_github_issue_create(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    project_dir = ctx.guard.resolve_dir(args.get("project_dir", ""))
    title = str(args.get("title") or "").strip()
    if not title:
        raise ValueError("Missing required parameter: title.")
    body = str(args.get("body") or "")
    repo = _validate_repo_arg(args.get("repo"))
    labels = _validate_str_list(args.get("labels"), "labels")
    assignees = _validate_str_list(args.get("assignees"), "assignees")
    milestone = _validate_safe_option(args["milestone"], "milestone") if args.get("milestone") else None

    cmd = ["gh", "issue", "create", "--title", title, "--body", body]
    if repo:
        cmd.extend(["--repo", repo])
    for lbl in labels:
        cmd.extend(["--label", lbl])
    for asg in assignees:
        cmd.extend(["--assignee", asg])
    if milestone:
        cmd.extend(["--milestone", milestone])

    res = ctx.runner.run(cmd, cwd=project_dir, timeout_sec=25, req_id=ctx.req_id)
    if not res.get("ok"):
        return _classify_gh_error(res)
    out_text = (res.get("stdout") or "").strip()
    return {
        "ok": True,
        "project_dir": project_dir,
        "url": out_text.splitlines()[-1].strip() if out_text else "",
        "output": redact_secrets(truncate_output(out_text, limit=2000)),
    }


def register(registry: Registry) -> None:
    registry.register_tool(
        name="github_auth_status",
        description="Check whether GitHub CLI (`gh`) is installed and authenticated (secrets redacted).",
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string", "description": "Optional approved project folder."},
            },
        },
        annotations={"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": True},
        handler=_handle_github_auth_status,
    )
    registry.register_tool(
        name="github_repo_info",
        description="Inspect GitHub repository metadata (nameWithOwner, default branch, visibility, permissions) for an approved repo.",
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "repo": {"type": "string", "description": "Optional 'owner/name' override."},
            },
            "required": ["project_dir"],
        },
        annotations={"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": True},
        handler=_handle_github_repo_info,
    )
    registry.register_tool(
        name="github_pr_list",
        description="List GitHub Pull Requests with compact metadata (number, title, state, draft, branch, reviewDecision, labels).",
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "repo": {"type": "string"},
                "state": {"type": "string", "enum": ["open", "closed", "merged", "all"], "default": "open"},
                "author": {"type": "string"},
                "base": {"type": "string"},
                "label": {"type": "string"},
                "search": {"type": "string"},
                "limit": {"type": "integer", "default": 20},
            },
            "required": ["project_dir"],
        },
        annotations={"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": True},
        handler=_handle_github_pr_list,
    )
    registry.register_tool(
        name="github_pr_view",
        description="View full details of a GitHub Pull Request including description, changed files, checks, reviews, and comments.",
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "pr_number": {"type": "integer"},
                "repo": {"type": "string"},
                "include_comments": {"type": "boolean", "default": True},
            },
            "required": ["project_dir", "pr_number"],
        },
        annotations={"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": True},
        handler=_handle_github_pr_view,
    )
    registry.register_tool(
        name="github_pr_diff",
        description=(
            "Fetch a token-efficient unified diff for a GitHub Pull Request (filters lockfiles/generated noise; "
            "supports optional file_paths and exclude_globs filters for large PRs)."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "pr_number": {"type": "integer"},
                "repo": {"type": "string"},
                "max_chars": {"type": "integer", "default": 16000},
                "file_paths": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional list of file paths, directory prefixes, or glob patterns to include exclusively.",
                },
                "exclude_globs": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional list of file paths or glob patterns (e.g. '*.txt', 'data/*') to exclude from the diff.",
                },
            },
            "required": ["project_dir", "pr_number"],
        },
        annotations={"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": True},
        handler=_handle_github_pr_diff,
    )
    registry.register_tool(
        name="github_pr_create",
        description=(
            "Create a GitHub Pull Request (ready or draft) from a feature branch. "
            "Blocks creating PRs from main/master and enforces the Stateful Quality Gate unless skip_quality_gate=true."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "title": {"type": "string"},
                "body": {"type": "string", "default": ""},
                "draft": {"type": "boolean", "default": False, "description": "Set true for a Draft PR or false for Ready for Review."},
                "base": {"type": "string", "description": "Target base branch (defaults to repo default branch)."},
                "head": {"type": "string", "description": "Optional head branch (defaults to current git branch)."},
                "repo": {"type": "string"},
                "labels": {"type": "array", "items": {"type": "string"}},
                "reviewers": {"type": "array", "items": {"type": "string"}},
                "assignees": {"type": "array", "items": {"type": "string"}},
                "skip_quality_gate": {"type": "boolean", "default": False},
            },
            "required": ["project_dir", "title"],
        },
        annotations={"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": True},
        handler=_handle_github_pr_create,
    )
    registry.register_tool(
        name="github_pr_comment",
        description="Post a comment on an existing GitHub Pull Request.",
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "pr_number": {"type": "integer"},
                "body": {"type": "string"},
                "repo": {"type": "string"},
            },
            "required": ["project_dir", "pr_number", "body"],
        },
        annotations={"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": True},
        handler=_handle_github_pr_comment,
    )
    registry.register_tool(
        name="github_pr_merge",
        description=(
            "Safely merge an open GitHub Pull Request (squash, merge, or rebase) after verifying non-draft, "
            "mergeable state, and green CI status checks (fail-closed; never uses --admin)."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "pr_number": {"type": "integer"},
                "method": {"type": "string", "enum": ["squash", "merge", "rebase"], "default": "squash"},
                "delete_branch": {"type": "boolean", "default": True},
                "require_green_ci": {"type": "boolean", "default": True},
                "dry_run": {"type": "boolean", "default": False},
                "repo": {"type": "string"},
            },
            "required": ["project_dir", "pr_number"],
        },
        annotations={"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": True},
        handler=_handle_github_pr_merge,
    )
    registry.register_tool(
        name="github_pr_close",
        description=(
            "Close an open GitHub Pull Request (e.g. superseded or obsolete PR) with an optional closing comment "
            "and optional remote branch deletion (`delete_branch=true`). Idempotent if already closed; refuses closing "
            "MERGED PRs; supports `dry_run=true`."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "pr_number": {"type": "integer"},
                "comment": {"type": "string", "description": "Optional closing comment explaining why the PR is closed."},
                "delete_branch": {"type": "boolean", "default": False, "description": "Delete the PR's head branch after closing (default: false)."},
                "dry_run": {"type": "boolean", "default": False, "description": "Preview close action without closing the PR."},
                "repo": {"type": "string"},
            },
            "required": ["project_dir", "pr_number"],
        },
        annotations={"readOnlyHint": False, "destructiveHint": False, "idempotentHint": True, "openWorldHint": True},
        handler=_handle_github_pr_close,
    )
    registry.register_tool(
        name="github_ci_status",
        description=(
            "Check GitHub Actions CI runs or PR status checks, automatically extracting structured file:line failures "
            "(via failure_parser) and matching known bug lessons when a run fails."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "pr_number": {"type": "integer", "description": "Optional PR number to inspect PR checks."},
                "run_id": {"type": "integer", "description": "Optional GitHub Actions run ID to fetch failed logs directly."},
                "branch": {"type": "string", "description": "Optional branch filter for workflow runs."},
                "repo": {"type": "string"},
                "limit": {"type": "integer", "default": 10},
                "include_failed_logs": {"type": "boolean", "default": True},
            },
            "required": ["project_dir"],
        },
        annotations={"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": True},
        handler=_handle_github_ci_status,
    )
    registry.register_tool(
        name="github_issue_list",
        description="List GitHub Issues with compact metadata (number, title, state, author, labels, assignees, url).",
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "repo": {"type": "string"},
                "state": {"type": "string", "enum": ["open", "closed", "all"], "default": "open"},
                "label": {"type": "string"},
                "assignee": {"type": "string"},
                "author": {"type": "string"},
                "search": {"type": "string"},
                "limit": {"type": "integer", "default": 20},
            },
            "required": ["project_dir"],
        },
        annotations={"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": True},
        handler=_handle_github_issue_list,
    )
    registry.register_tool(
        name="github_issue_view",
        description="View full details of a GitHub Issue including description, labels, assignees, and comments.",
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "issue_number": {"type": "integer"},
                "repo": {"type": "string"},
                "include_comments": {"type": "boolean", "default": True},
            },
            "required": ["project_dir", "issue_number"],
        },
        annotations={"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": True},
        handler=_handle_github_issue_view,
    )
    registry.register_tool(
        name="github_issue_create",
        description="Create a new GitHub Issue with optional labels, assignees, and milestone.",
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "title": {"type": "string"},
                "body": {"type": "string", "default": ""},
                "repo": {"type": "string"},
                "labels": {"type": "array", "items": {"type": "string"}},
                "assignees": {"type": "array", "items": {"type": "string"}},
                "milestone": {"type": "string"},
            },
            "required": ["project_dir", "title"],
        },
        annotations={"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": True},
        handler=_handle_github_issue_create,
    )

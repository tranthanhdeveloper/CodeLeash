"""Deterministic Operational Guards and Registry Auto-Bootstrap Wrapper."""

from __future__ import annotations

import re
from typing import Any

from .policy import load_policy
from .quality_gate import QualityGateStore, compute_workspace_fingerprint
from .registry import Registry, ToolContext, ToolHandler
from .repo_context_compiler import compile_repo_context, discover_runbooks, match_scoped_rules
from .workflow import WorkflowStore


def _format_cmd_parts(binary: Any, command: Any, raw_args: Any) -> str:
    """Join binary/command + args into an inspectable command string."""
    parts: list[str] = []
    bin_str = str(binary or "").strip()
    if bin_str:
        parts.append(bin_str)
    elif isinstance(command, list):
        parts.extend(str(c) for c in command if c is not None)
    elif command is not None and str(command).strip():
        parts.append(str(command).strip())
    if isinstance(raw_args, list):
        parts.extend(str(a) for a in raw_args if a is not None)
    return " ".join(p for p in parts if p).strip()


def _extract_pipeline_commands(args: dict[str, Any], policy: dict[str, Any] | None) -> str:
    """Extract newline-delimited commands from ad-hoc or policy-defined verify_pipeline stages."""
    if bool(args.get("list_only", False)):
        return ""
    raw_stages = args.get("stages")
    raw_finally = args.get("finally_stages")
    stage_specs: list[Any] = []
    finally_specs: list[Any] = []

    if isinstance(raw_stages, list) and raw_stages:
        stage_specs = raw_stages
        if isinstance(raw_finally, list):
            finally_specs = raw_finally
    elif isinstance(policy, dict) and isinstance(policy.get("pipelines"), dict):
        pipelines = policy["pipelines"]
        if pipelines:
            pipeline_name = str(args.get("pipeline") or "").strip()
            chosen_name = pipeline_name or ("default" if "default" in pipelines else next(iter(pipelines.keys())))
            pdef = pipelines.get(chosen_name)
            if isinstance(pdef, dict):
                if isinstance(pdef.get("stages"), list):
                    stage_specs = pdef["stages"]
                if isinstance(pdef.get("finally"), list):
                    finally_specs = list(pdef["finally"])
                if isinstance(raw_finally, list):
                    finally_specs.extend(raw_finally)

    lines: list[str] = []
    for spec in [*stage_specs, *finally_specs]:
        if not isinstance(spec, dict):
            continue
        cmd_line = _format_cmd_parts(
            spec.get("binary"),
            spec.get("command") if spec.get("command") is not None else spec.get("cmd"),
            spec.get("args"),
        )
        if cmd_line:
            lines.append(cmd_line)
    return "\n".join(lines)


def _extract_command_text(
    tool_name: str,
    args: dict[str, Any],
    policy: dict[str, Any] | None = None,
) -> str:
    """Reconstruct an inspectable command string from tool arguments for deterministic command guards."""
    if tool_name == "run_verify":
        return _format_cmd_parts(args.get("binary"), None, args.get("args"))
    if tool_name == "job_start":
        return _format_cmd_parts(args.get("binary"), args.get("command"), args.get("args"))
    if tool_name == "service_start":
        if args.get("node_script"):
            pm = str(args.get("package_manager") or "npm").strip()
            script = str(args.get("node_script") or "").strip()
            extra = args.get("args") or []
            parts = [pm, "run", script] + [str(a) for a in extra if a is not None]
            return " ".join(p for p in parts if p).strip()
        return _format_cmd_parts(args.get("binary"), args.get("command"), args.get("args"))
    if tool_name == "verify_pipeline":
        return _extract_pipeline_commands(args, policy)
    if tool_name == "docker_exec":
        return _format_cmd_parts(None, args.get("command"), None)
    if tool_name == "node_run_script":
        script = str(args.get("script") or "").strip()
        extra = args.get("args") or []
        parts = ["npm", "run", script] + [str(a) for a in extra]
        return " ".join(p for p in parts if p).strip()
    if tool_name == "docker_build":
        tag = str(args.get("tag") or "").strip()
        df = str(args.get("dockerfile") or "Dockerfile").strip()
        return f"docker build -f {df} -t {tag}".strip()
    if tool_name == "docker_compose_up":
        svcs = args.get("services") or []
        return "docker compose up " + " ".join(str(s) for s in svcs)
    if tool_name == "git_push":
        remote = str(args.get("remote") or "origin").strip()
        branch = str(args.get("branch") or "").strip()
        return f"git push {remote} {branch}".strip()
    if tool_name == "github_pr_merge":
        num = str(args.get("pr_number") or "").strip()
        method = str(args.get("method") or "squash").strip()
        return f"gh pr merge {num} --{method}".strip()
    return ""


def _extract_target_rel_paths(project_dir: str, tool_name: str, args: dict[str, Any]) -> list[str]:
    from .repo_context import _norm_rel_path

    paths: list[str] = []
    fp = args.get("file_path")
    if isinstance(fp, str) and fp.strip():
        paths.append(_norm_rel_path(project_dir, fp))
    if tool_name == "apply_batch_patch" and isinstance(args.get("files"), list):
        for spec in args["files"]:
            if isinstance(spec, dict) and isinstance(spec.get("file_path"), str):
                paths.append(_norm_rel_path(project_dir, spec["file_path"]))
    if tool_name == "git_mv":
        for k in ("source", "destination"):
            v = args.get(k)
            if isinstance(v, str) and v.strip():
                paths.append(_norm_rel_path(project_dir, v))
    if tool_name in ("git_rm", "git_restore") and isinstance(args.get("paths"), list):
        for v in args["paths"]:
            if isinstance(v, str) and v.strip():
                paths.append(_norm_rel_path(project_dir, v))
    return list(dict.fromkeys(p for p in paths if p))


def _current_git_branch(project_dir: str, ctx: ToolContext) -> str:
    res = ctx.runner.run(["git", "rev-parse", "--abbrev-ref", "HEAD"], cwd=project_dir, timeout_sec=5)
    if res.get("ok"):
        branch = (res.get("stdout") or "").strip()
        if branch:
            return branch
    sym = ctx.runner.run(["git", "symbolic-ref", "--quiet", "--short", "HEAD"], cwd=project_dir, timeout_sec=5)
    if sym.get("ok"):
        return (sym.get("stdout") or "").strip()
    return ""


def _guard_block_response(
    *,
    guard_id: str,
    tool_name: str,
    message: str,
    instead_do: str = "",
    required_runbook: str = "",
    project_dir: str = "",
) -> dict[str, Any]:
    resp: dict[str, Any] = {
        "ok": False,
        "error_code": "OPERATIONAL_GUARD_BLOCKED",
        "guard_id": guard_id,
        "tool": tool_name,
        "error": message,
    }
    if instead_do:
        resp["instead_do"] = instead_do
    if required_runbook:
        resp["required_runbook"] = required_runbook
        resp["next_action"] = {
            "tool": "repo_runbook_get",
            "arguments": {"project_dir": project_dir, "name": required_runbook},
            "reason": f"Read and acknowledge the '{required_runbook}' runbook before running '{tool_name}'.",
        }
    return resp


def _check_blocked_commands(
    rules: list[Any], tool_name: str, cmd_text: str, norm_dir: str
) -> dict[str, Any] | None:
    from .repo_context import _as_str_list

    for rule in rules:
        if not isinstance(rule, dict):
            continue
        allowed_tools = _as_str_list(rule.get("tools"))
        if allowed_tools and tool_name not in allowed_tools:
            continue
        pattern = str(rule.get("pattern") or "")
        if not pattern or not cmd_text:
            continue
        is_regex = bool(rule.get("is_regex", True))
        if is_regex:
            try:
                matched = re.search(pattern, cmd_text, re.IGNORECASE | re.MULTILINE) is not None
            except re.error:
                matched = pattern.lower() in cmd_text.lower()
        else:
            matched = pattern.lower() in cmd_text.lower()
        if matched:
            return _guard_block_response(
                guard_id=str(rule.get("id") or "blocked-command"),
                tool_name=tool_name,
                message=str(rule.get("message") or f"Command '{cmd_text}' is blocked by repo operational policy."),
                instead_do=str(rule.get("instead_do") or ""),
                project_dir=norm_dir,
            )
    return None


def _check_protected_paths(
    rules: list[Any],
    tool_name: str,
    target_paths: list[str],
    runbooks: dict[str, Any],
    store: Any,
    session_key: str,
    norm_dir: str,
) -> dict[str, Any] | None:
    from .repo_context import _as_str_list, match_glob_pattern

    for rule in rules:
        if not isinstance(rule, dict):
            continue
        globs = _as_str_list(rule.get("globs"))
        if not globs:
            continue
        hit_path = next((tp for tp in target_paths if any(match_glob_pattern(tp, g) for g in globs)), None)
        if not hit_path:
            continue
        if bool(rule.get("block_direct_edit", False)):
            return _guard_block_response(
                guard_id=str(rule.get("id") or "protected-path"),
                tool_name=tool_name,
                message=str(rule.get("message") or f"Direct edits to protected path '{hit_path}' are blocked by repo policy."),
                instead_do=str(rule.get("instead_do") or ""),
                project_dir=norm_dir,
            )
        req_rb = str(rule.get("require_runbook") or "").strip()
        if req_rb:
            rb = runbooks.get(req_rb)
            expected_hash = rb["content_hash"] if rb else None
            if not store.has_read_runbook(session_key, norm_dir, req_rb, expected_hash):
                return _guard_block_response(
                    guard_id=str(rule.get("id") or f"protected-path:{req_rb}"),
                    tool_name=tool_name,
                    message=str(rule.get("message") or f"Path '{hit_path}' requires reading runbook '{req_rb}' before editing."),
                    instead_do=f"Call repo_runbook_get(project_dir='{norm_dir}', name='{req_rb}') first.",
                    required_runbook=req_rb,
                    project_dir=norm_dir,
                )
    return None


def _check_required_preconditions(
    rules: list[Any],
    tool_name: str,
    cmd_text: str,
    runbooks: dict[str, Any],
    ctx: ToolContext,
    store: Any,
    session_key: str,
    norm_dir: str,
) -> dict[str, Any] | None:
    from .repo_context import _as_str_list, _state_base_dir, match_glob_pattern

    for rule in rules:
        if not isinstance(rule, dict):
            continue
        tools = _as_str_list(rule.get("tools"))
        if tools and tool_name not in tools:
            continue
        cmd_pat = str(rule.get("command_pattern") or "").strip()
        if cmd_pat:
            if not cmd_text:
                continue
            try:
                if re.search(cmd_pat, cmd_text, re.IGNORECASE | re.MULTILINE) is None:
                    continue
            except re.error:
                if cmd_pat.lower() not in cmd_text.lower():
                    continue
        gid = str(rule.get("id") or "required-precondition")
        custom_msg = str(rule.get("message") or "")
        instead_do = str(rule.get("instead_do") or "")

        req_rb = str(rule.get("require_runbook") or "").strip()
        if req_rb:
            rb = runbooks.get(req_rb)
            expected_hash = rb["content_hash"] if rb else None
            if not store.has_read_runbook(session_key, norm_dir, req_rb, expected_hash):
                return _guard_block_response(
                    guard_id=gid,
                    tool_name=tool_name,
                    message=custom_msg or f"Precondition '{gid}' requires reading runbook '{req_rb}' before '{tool_name}'.",
                    instead_do=instead_do or f"Call repo_runbook_get(project_dir='{norm_dir}', name='{req_rb}') first.",
                    required_runbook=req_rb,
                    project_dir=norm_dir,
                )

        allowed_branches = _as_str_list(rule.get("allowed_branches"))
        blocked_branches = _as_str_list(rule.get("blocked_branches"))
        if allowed_branches or blocked_branches:
            cur_branch = _current_git_branch(norm_dir, ctx)
            if blocked_branches and any(match_glob_pattern(cur_branch, b) for b in blocked_branches):
                return _guard_block_response(
                    guard_id=gid,
                    tool_name=tool_name,
                    message=custom_msg or f"'{tool_name}' is blocked on branch '{cur_branch}' by repo policy ({gid}).",
                    instead_do=instead_do or "Switch to an allowed branch before retrying.",
                    project_dir=norm_dir,
                )
            if allowed_branches and not any(match_glob_pattern(cur_branch, b) for b in allowed_branches):
                return _guard_block_response(
                    guard_id=gid,
                    tool_name=tool_name,
                    message=custom_msg or f"'{tool_name}' is only allowed on branches {allowed_branches}, current branch is '{cur_branch}'.",
                    instead_do=instead_do or f"Checkout one of {allowed_branches} first.",
                    project_dir=norm_dir,
                )

        if bool(rule.get("require_quality_gate", False)):
            fp = compute_workspace_fingerprint(norm_dir, ctx.runner)
            status = QualityGateStore(state_dir=_state_base_dir(ctx)).check(norm_dir, fp["fingerprint"])
            if not status.get("ready_to_push"):
                missing = ", ".join(status.get("missing_checks") or ["check_compliance", "run_verify_or_job"])
                return _guard_block_response(
                    guard_id=gid,
                    tool_name=tool_name,
                    message=custom_msg or f"Precondition '{gid}' blocked '{tool_name}': missing verified Quality Gate stamps ({missing}) for current workspace.",
                    instead_do=instead_do or "Run check_compliance and verify_pipeline/run_verify on the current code before retrying.",
                    project_dir=norm_dir,
                )

        if bool(rule.get("require_subagent_review", False)):
            fp = compute_workspace_fingerprint(norm_dir, ctx.runner)
            status = QualityGateStore(state_dir=_state_base_dir(ctx)).check(norm_dir, fp["fingerprint"])
            if not status.get("subagent_review_verified"):
                return _guard_block_response(
                    guard_id=gid,
                    tool_name=tool_name,
                    message=custom_msg or f"Precondition '{gid}' blocked '{tool_name}': an independent subagent code review is required for the current workspace diff before proceeding.",
                    instead_do=instead_do or f"Call subagent_review_prepare(project_dir='{norm_dir}'), spawn a fresh read-only review subagent to audit the diff, then record its verdict via subagent_review_record(reviewer_type='subagent').",
                    project_dir=norm_dir,
                )
    return None


def evaluate_operational_guards(
    *,
    tool_name: str,
    args: dict[str, Any],
    project_dir: str,
    ctx: ToolContext,
    store: Any,
    session_key: str,
) -> dict[str, Any] | None:
    """Deterministically enforce .mcp-policy.json operational_guards & runbook required_before_tools."""
    from .repo_context import _GUARD_EXEMPT_TOOLS, _WRITE_TOOLS, _norm_project_dir, _state_base_dir

    if tool_name in _GUARD_EXEMPT_TOOLS:
        return None

    norm_dir = _norm_project_dir(project_dir)
    target_paths = _extract_target_rel_paths(norm_dir, tool_name, args)
    primary_rel = target_paths[0] if target_paths else None
    policy = load_policy(norm_dir, primary_rel)
    op_guards = policy.get("operational_guards") or {}
    cmd_text = _extract_command_text(tool_name, args, policy=policy)
    runbooks = {rb["name"]: rb for rb in discover_runbooks(norm_dir)}

    for rb_name, rb in runbooks.items():
        if tool_name in rb.get("required_before_tools", []):
            if not store.has_read_runbook(session_key, norm_dir, rb_name, rb["content_hash"]):
                return _guard_block_response(
                    guard_id=f"runbook-required:{rb_name}",
                    tool_name=tool_name,
                    message=f"Repo runbook '{rb_name}' ({rb['rel_path']}) must be read before calling '{tool_name}'.",
                    instead_do=f"Call repo_runbook_get(project_dir='{norm_dir}', name='{rb_name}') first.",
                    required_runbook=rb_name,
                    project_dir=norm_dir,
                )

    blocked = _check_blocked_commands(op_guards.get("blocked_commands") or [], tool_name, cmd_text, norm_dir)
    if blocked is not None:
        return blocked

    if tool_name in _WRITE_TOOLS and target_paths:
        blocked = _check_protected_paths(
            op_guards.get("protected_paths") or [], tool_name, target_paths, runbooks, store, session_key, norm_dir
        )
        if blocked is not None:
            return blocked

    blocked = _check_required_preconditions(
        op_guards.get("required_preconditions") or [], tool_name, cmd_text, runbooks, ctx, store, session_key, norm_dir
    )
    if blocked is not None:
        return blocked

    if tool_name in ("git_push", "github_pr_create") and ctx.config.subagent_review_gate_for(norm_dir) == "on":
        fp = compute_workspace_fingerprint(norm_dir, ctx.runner)
        status = QualityGateStore(state_dir=_state_base_dir(ctx)).check(norm_dir, fp["fingerprint"])
        if not status.get("subagent_review_verified"):
            return _guard_block_response(
                guard_id="default-subagent-review-gate",
                tool_name=tool_name,
                message=f"Blocked '{tool_name}': independent subagent code review is enabled by default for all repos and has not passed for the current workspace diff.",
                instead_do=f"Call subagent_review_prepare(project_dir='{norm_dir}'), spawn a fresh read-only review subagent to audit the diff, then record its verdict via subagent_review_record(reviewer_type='subagent').",
                project_dir=norm_dir,
            )
    return None


def wrap_registry_with_repo_context(registry: Registry) -> None:
    """Wrap all registered tool handlers with centralized Operational Guards + Anti-Compaction Repo Context Auto-Bootstrap."""
    from .repo_context import (
        _ALWAYS_REFRESH_TOOLS,
        _BOOTSTRAP_SKIP_TOOLS,
        RepoMemoryStore,
        _state_base_dir,
        derive_session_key,
    )

    for tool_name, spec in list(registry._tools.items()):
        original_handler = spec.handler

        def _make_wrapped(tname: str, fn: ToolHandler) -> ToolHandler:
            def _wrapped(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
                raw_dir = args.get("project_dir") if isinstance(args, dict) else None
                resolved_dir: str | None = None
                if isinstance(raw_dir, str) and raw_dir.strip():
                    try:
                        resolved_dir = ctx.guard.resolve_dir(raw_dir)
                    except Exception:
                        resolved_dir = None

                store = RepoMemoryStore(_state_base_dir(ctx) / "repo_memory")
                session_key = derive_session_key(ctx, args)

                if resolved_dir is not None:
                    blocked = evaluate_operational_guards(
                        tool_name=tname,
                        args=args if isinstance(args, dict) else {},
                        project_dir=resolved_dir,
                        ctx=ctx,
                        store=store,
                        session_key=session_key,
                    )
                    if blocked is not None:
                        return blocked

                result = fn(args, ctx)

                if resolved_dir is not None and isinstance(result, dict):
                    try:
                        cid_hint = ""
                        if isinstance(args, dict) and isinstance(args.get("conversation_id"), str):
                            cid_hint = args["conversation_id"]
                        elif isinstance(ctx.meta, dict):
                            for k in ("conversationId", "conversation_id"):
                                if isinstance(ctx.meta.get(k), str) and ctx.meta[k].strip():
                                    cid_hint = ctx.meta[k].strip()
                                    break
                        WorkflowStore(state_dir=_state_base_dir(ctx)).auto_progress_for_tool(
                            project_dir=resolved_dir,
                            tool_name=tname,
                            ok=bool(result.get("ok", True)),
                            conversation_id=cid_hint,
                            result=result,
                        )
                    except Exception:
                        pass

                if resolved_dir is None or not isinstance(result, dict) or not result.get("ok", True):
                    return result

                try:
                    target_paths = _extract_target_rel_paths(
                        resolved_dir, tname, args if isinstance(args, dict) else {}
                    )
                    if tname not in _BOOTSTRAP_SKIP_TOOLS:
                        compiled = compile_repo_context(
                            resolved_dir,
                            rel_path=target_paths[0] if target_paths else None,
                            store=store,
                            session_key=session_key,
                            subagent_review_gate=ctx.config.subagent_review_gate_for(resolved_dir),
                            sandbox_mode=ctx.config.sandbox_mode_for(resolved_dir),
                        )
                        if compiled["has_context"] and (
                            tname in _ALWAYS_REFRESH_TOOLS
                            or store.should_deliver_context(session_key, resolved_dir, compiled["context_hash"])
                        ):
                            store.record_context_delivery(session_key, resolved_dir, compiled["context_hash"])
                            result["_repo_context"] = {
                                "auto_injected": True,
                                "context_hash": compiled["context_hash"],
                                "sources": [s["path"] for s in compiled["guardrail_sources"]],
                                "digest": compiled["digest"],
                                "runbooks": compiled["runbook_index"],
                                "operational_guards": compiled["operational_guards"],
                                "autonomy_policy": compiled["autonomy_policy"],
                            }

                    if target_paths or tname not in _BOOTSTRAP_SKIP_TOOLS:
                        scoped = match_scoped_rules(
                            resolved_dir,
                            rel_paths=target_paths,
                            tool_name=tname,
                            store=store,
                        )
                        if scoped:
                            result["_scoped_rules"] = scoped
                except Exception:
                    pass

                return result

            return _wrapped

        spec.handler = _make_wrapped(tool_name, original_handler)

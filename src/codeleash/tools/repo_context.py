"""MCP tools for Per-Repo Context, On-Demand Runbooks, Durable Repo Memory, and Operational Guard promotion."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ..config import redact_secrets
from ..policy import POLICY_FILENAME, load_policy
from ..post_edit_pipeline import audit_policy_freshness, summarize_session_trace
from ..quality_gate import QualityGateStore, compute_workspace_fingerprint
from ..registry import Registry, ToolContext
from ..repo_context import (
    DEFAULT_MAX_DIGEST_CHARS,
    MAX_RUNBOOK_CHARS,
    RepoMemoryStore,
    VALID_MEMORY_CATEGORIES,
    VALID_MEMORY_PRIORITIES,
    compile_repo_context,
    derive_session_key,
    discover_runbooks,
    match_scoped_rules,
)
from ..workflow import WorkflowStore


def _store(ctx: ToolContext) -> RepoMemoryStore:
    return RepoMemoryStore(ctx.config.audit_log_path.parent / "repo_memory")


def _handle_repo_context_get(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    project_dir = ctx.guard.resolve_dir(args.get("project_dir", ""))
    file_path = str(args.get("file_path") or "").strip() or None
    include_full = bool(args.get("include_full", False))
    max_chars = max(500, min(int(args.get("max_digest_chars", DEFAULT_MAX_DIGEST_CHARS)), 24000))
    store = _store(ctx)
    session_key = derive_session_key(ctx, args)

    compiled = compile_repo_context(
        project_dir,
        rel_path=file_path,
        store=store,
        session_key=session_key,
        max_digest_chars=max_chars,
        include_full=include_full,
    )
    store.record_context_delivery(session_key, project_dir, compiled["context_hash"])
    scoped_rules = (
        match_scoped_rules(project_dir, rel_paths=[file_path], store=store)
        if file_path
        else []
    )
    freshness = audit_policy_freshness(project_dir, load_policy(project_dir))
    return {
        "ok": True,
        **compiled,
        "matched_scoped_rules": scoped_rules,
        "freshness_audit": freshness,
    }


def _handle_repo_runbook_list(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    project_dir = ctx.guard.resolve_dir(args.get("project_dir", ""))
    store = _store(ctx)
    session_key = derive_session_key(ctx, args)
    read_map = store.get_read_runbooks(session_key, project_dir)
    runbooks = [
        {
            "name": rb["name"],
            "title": rb["title"],
            "description": rb["description"],
            "triggers": rb["triggers"],
            "required_before_tools": rb["required_before_tools"],
            "globs": rb["globs"],
            "checklist": rb["checklist"],
            "rel_path": rb["rel_path"],
            "read_in_session": read_map.get(rb["name"]) == rb["content_hash"],
        }
        for rb in discover_runbooks(project_dir)
    ]
    return {
        "ok": True,
        "project_dir": project_dir,
        "count": len(runbooks),
        "runbooks": runbooks,
    }


def _handle_repo_runbook_get(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    project_dir = ctx.guard.resolve_dir(args.get("project_dir", ""))
    name = str(args.get("name") or "").strip()
    if not name:
        raise ValueError("Missing required parameter: name.")
    store = _store(ctx)
    session_key = derive_session_key(ctx, args)
    runbooks = discover_runbooks(project_dir)
    match = next((rb for rb in runbooks if rb["name"].lower() == name.lower()), None)
    if match is None:
        return {
            "ok": False,
            "error": f"Runbook '{name}' not found in .codeleash/runbooks/ or .claude/skills/.",
            "available_runbooks": [rb["name"] for rb in runbooks],
        }
    store.mark_runbook_read(session_key, project_dir, match["name"], match["content_hash"])
    body = match["body"]
    truncated = False
    if len(body) > MAX_RUNBOOK_CHARS:
        body = body[:MAX_RUNBOOK_CHARS] + "\n... [truncated]"
        truncated = True
    return {
        "ok": True,
        "project_dir": project_dir,
        "name": match["name"],
        "title": match["title"],
        "description": match["description"],
        "rel_path": match["rel_path"],
        "triggers": match["triggers"],
        "required_before_tools": match["required_before_tools"],
        "checklist": match["checklist"],
        "acknowledged_in_session": True,
        "truncated": truncated,
        "content": body,
    }


def _handle_repo_memory_upsert(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    project_dir = ctx.guard.resolve_dir(args.get("project_dir", ""))
    return _store(ctx).upsert(
        project_dir=project_dir,
        title=str(args.get("title") or ""),
        content=str(args.get("content") or ""),
        category=str(args.get("category") or "general"),
        globs=args.get("globs"),
        tools=args.get("tools"),
        priority=str(args.get("priority") or "high"),
        must_follow=bool(args.get("must_follow", True)),
        memory_id=args.get("memory_id"),
        sync_to_repo_file=bool(args.get("sync_to_repo_file", False)),
    )


def _handle_repo_memory_list(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    project_dir = ctx.guard.resolve_dir(args.get("project_dir", ""))
    memories = _store(ctx).list_memories(
        project_dir,
        category=args.get("category"),
        rel_path=args.get("file_path"),
        tool_name=args.get("tool_name"),
        query=args.get("query"),
    )
    return {
        "ok": True,
        "project_dir": project_dir,
        "count": len(memories),
        "memories": memories,
    }


def _handle_repo_memory_delete(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    project_dir = ctx.guard.resolve_dir(args.get("project_dir", ""))
    memory_id = str(args.get("memory_id") or "").strip()
    if not memory_id:
        raise ValueError("Missing required parameter: memory_id.")
    return _store(ctx).delete(project_dir, memory_id)


def _handle_promote_memory_to_guard(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    """Graduate a durable repo memory into a deterministic operational_guards rule in .mcp-policy.json."""
    project_dir = ctx.guard.resolve_dir(args.get("project_dir", ""))
    memory_id = str(args.get("memory_id") or "").strip()
    guard_type = str(args.get("guard_type") or "blocked_commands").strip()
    if guard_type not in ("blocked_commands", "protected_paths", "required_preconditions"):
        raise ValueError("guard_type must be one of: blocked_commands, protected_paths, required_preconditions.")

    store = _store(ctx)
    mem = store.get_memory(project_dir, memory_id) if memory_id else None
    if memory_id and mem is None:
        return {"ok": False, "error": f"Repo memory '{memory_id}' not found."}

    policy_path = Path(project_dir) / POLICY_FILENAME
    if policy_path.is_file():
        raw_policy = json.loads(policy_path.read_text(encoding="utf-8"))
    else:
        raw_policy = load_policy(project_dir)
        raw_policy.pop("source", None)
        raw_policy.pop("sources", None)

    og = raw_policy.setdefault("operational_guards", {})
    for k in ("blocked_commands", "protected_paths", "required_preconditions"):
        og.setdefault(k, [])

    rule_id = str(args.get("guard_id") or (f"guard-{memory_id}" if memory_id else "guard-custom")).strip()
    message = str(args.get("message") or (mem["content"] if mem else "")).strip()
    instead_do = str(args.get("instead_do") or "").strip()

    if guard_type == "blocked_commands":
        pattern = str(args.get("pattern") or "").strip()
        if not pattern:
            raise ValueError("pattern is required for blocked_commands guard.")
        entry: dict[str, Any] = {
            "id": rule_id,
            "pattern": pattern,
            "is_regex": bool(args.get("is_regex", True)),
            "tools": list(args.get("tools") or (mem.get("tools") if mem else []) or []),
            "message": message or f"Blocked command matching '{pattern}'.",
            "instead_do": instead_do,
        }
    elif guard_type == "protected_paths":
        globs = list(args.get("globs") or (mem.get("globs") if mem else []) or [])
        if not globs:
            raise ValueError("globs is required for protected_paths guard.")
        entry = {
            "id": rule_id,
            "globs": globs,
            "require_runbook": str(args.get("require_runbook") or "").strip(),
            "block_direct_edit": bool(args.get("block_direct_edit", False)),
            "message": message or f"Protected paths {globs} require following repo policy.",
            "instead_do": instead_do,
        }
    else:
        tools = list(args.get("tools") or (mem.get("tools") if mem else []) or [])
        if not tools:
            raise ValueError("tools is required for required_preconditions guard.")
        entry = {
            "id": rule_id,
            "tools": tools,
            "command_pattern": str(args.get("command_pattern") or "").strip(),
            "require_runbook": str(args.get("require_runbook") or "").strip(),
            "require_quality_gate": bool(args.get("require_quality_gate", False)),
            "require_subagent_review": bool(args.get("require_subagent_review", False)),
            "allowed_branches": list(args.get("allowed_branches") or []),
            "blocked_branches": list(args.get("blocked_branches") or []),
            "message": message or f"Precondition required before {tools}.",
            "instead_do": instead_do,
        }

    bucket = og[guard_type]
    updated = False
    for i, item in enumerate(bucket):
        if isinstance(item, dict) and item.get("id") == rule_id:
            bucket[i] = entry
            updated = True
            break
    if not updated:
        bucket.append(entry)

    policy_path.write_text(json.dumps(raw_policy, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return {
        "ok": True,
        "policy_file": str(policy_path),
        "guard_type": guard_type,
        "guard_id": rule_id,
        "updated": updated,
        "rule": entry,
    }


def _handle_subagent_review_prepare(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    """Package git diff, changed files, scoped rules, and repo memories into a ready-to-launch independent review subagent prompt."""
    project_dir = ctx.guard.resolve_dir(args.get("project_dir", ""))
    focus_areas = args.get("focus_areas") or [
        "Logic bugs & edge cases",
        "Security & secret handling",
        "Regressions & missing tests",
        "Adherence to repo deploy/workflow rules",
    ]
    status_res = ctx.runner.run(["git", "status", "--porcelain=v1"], cwd=project_dir, timeout_sec=10)
    changed_files: list[str] = []
    if status_res.get("ok"):
        for line in (status_res.get("stdout") or "").splitlines():
            if len(line) > 3:
                changed_files.append(line[3:].strip().strip('"'))

    diff_res = ctx.runner.run(["git", "diff", "HEAD"], cwd=project_dir, timeout_sec=15)
    diff_text = redact_secrets((diff_res.get("stdout") or "") if diff_res.get("ok") else "")
    if len(diff_text) > 12000:
        diff_text = diff_text[:12000] + "\n... [diff truncated; inspect remaining files via read_file]"

    untracked_res = ctx.runner.run(
        ["git", "ls-files", "--others", "--exclude-standard"],
        cwd=project_dir,
        timeout_sec=10,
    )
    untracked_files: list[str] = []
    if untracked_res.get("ok"):
        untracked_files = [
            ln.strip() for ln in (untracked_res.get("stdout") or "").splitlines() if ln.strip()
        ]

    untracked_blocks: list[str] = []
    untracked_skipped: list[str] = []
    untracked_chars = 0
    max_untracked_files = 12
    max_file_chars = 2500
    max_total_untracked_chars = 8000

    for rel in untracked_files[:max_untracked_files]:
        if untracked_chars >= max_total_untracked_chars:
            untracked_skipped.append(f"{rel} (budget exceeded)")
            continue
        try:
            abs_path = Path(ctx.guard.resolve_file(rel, base_dir=project_dir))
        except Exception:
            untracked_skipped.append(f"{rel} (blocked by guard)")
            continue
        if not abs_path.is_file() or abs_path.is_symlink():
            continue
        try:
            size = abs_path.stat().st_size
            if size > 200_000:
                untracked_skipped.append(f"{rel} ({size} bytes > 200KB)")
                continue
            raw_bytes = abs_path.read_bytes()
        except OSError:
            untracked_skipped.append(f"{rel} (unreadable)")
            continue
        if b"\x00" in raw_bytes[:4096]:
            untracked_skipped.append(f"{rel} (binary)")
            continue
        text = redact_secrets(raw_bytes.decode("utf-8", errors="replace"))
        if len(text) > max_file_chars:
            text = text[:max_file_chars] + "\n... [file truncated]"
        plus_lines = "\n".join(f"+{ln}" for ln in text.splitlines())
        block = f"--- /dev/null\n+++ b/{rel}\n@@ -0,0 +1 @@\n{plus_lines}"
        remaining = max_total_untracked_chars - untracked_chars
        if len(block) > remaining:
            block = block[:remaining] + "\n... [untracked section truncated]"
        untracked_blocks.append(block)
        untracked_chars += len(block)

    if len(untracked_files) > max_untracked_files:
        untracked_skipped.append(f"... and {len(untracked_files) - max_untracked_files} more untracked file(s)")

    combined_diff = diff_text
    if untracked_blocks:
        untracked_section = "\n\n".join(untracked_blocks)
        combined_diff = f"{diff_text}\n\n{untracked_section}".strip() if diff_text else untracked_section

    store = _store(ctx)
    scoped_rules = match_scoped_rules(project_dir, rel_paths=changed_files, store=store)
    fp = compute_workspace_fingerprint(project_dir, ctx.runner)

    rules_block = "\n".join(
        f"- [{r['source']}] {r['name']}: {r['content'][:240]}" for r in scoped_rules[:8]
    ) or "(None matched)"
    focus_block = "\n".join(f"- {f}" for f in focus_areas)
    execution_trace = summarize_session_trace(ctx.config.audit_log_path, project_dir)

    review_prompt = (
        f"You are an independent read-only Code Reviewer auditing changes in `{project_dir}`.\n"
        f"Changed files ({len(changed_files)}): {', '.join(changed_files) or '(clean tree / inspect recent commit)'}\n\n"
        f"Focus areas:\n{focus_block}\n\n"
        f"Active repo rules for these files:\n{rules_block}\n\n"
        f"Session execution trace (check for workarounds, repeated rollbacks, or guardrail bypasses):\n"
        f"{execution_trace['markdown_summary']}\n\n"
        "Instructions:\n"
        "1. Audit the diff below (including any new untracked files) WITHOUT modifying any files.\n"
        "2. Classify every finding as `blocker`, `major`, `minor`, or `info` with exact `file:line` references.\n"
        "3. Return a clear verdict: `approved`, `approved_with_notes`, or `changes_requested`.\n\n"
        f"```diff\n{combined_diff}\n```"
    )
    return {
        "ok": True,
        "project_dir": project_dir,
        "workspace_fingerprint": fp["fingerprint"],
        "changed_files": changed_files,
        "untracked_files": untracked_files,
        "untracked_included_count": len(untracked_blocks),
        "untracked_skipped": untracked_skipped,
        "scoped_rules_count": len(scoped_rules),
        "execution_trace": execution_trace,
        "review_prompt": review_prompt,
        "next_action": {
            "action": "spawn_review_subagent",
            "reason": (
                "Launch a fresh read-only review subagent with `review_prompt`, then call "
                "`subagent_review_record(project_dir=..., reviewer_type='subagent', verdict=..., summary=..., reviewed_files=...)`."
            ),
        },
    }


def _handle_subagent_review_record(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    """Record an independent subagent code review verdict and stamp QualityGate for the current workspace fingerprint."""
    project_dir = ctx.guard.resolve_dir(args.get("project_dir", ""))
    reviewer_type = str(args.get("reviewer_type") or "").strip().lower()
    verdict = str(args.get("verdict") or "").strip().lower()
    summary = str(args.get("summary") or "").strip()
    reviewed_files = [str(f).strip() for f in (args.get("reviewed_files") or []) if str(f).strip()]
    findings = args.get("findings") if isinstance(args.get("findings"), list) else []

    if reviewer_type != "subagent":
        return {
            "ok": False,
            "error_code": "SUBAGENT_REVIEW_REQUIRED",
            "error": (
                "Independent subagent review required: reviewer_type must be 'subagent' "
                "(self-review by the author agent is rejected)."
            ),
        }
    if verdict not in ("approved", "approved_with_notes", "changes_requested"):
        raise ValueError("verdict must be one of: approved, approved_with_notes, changes_requested.")
    if not summary:
        raise ValueError("summary is required.")

    open_blockers = [
        f for f in findings
        if isinstance(f, dict)
        and str(f.get("severity") or "").lower() == "blocker"
        and str(f.get("status") or "open").lower() not in ("resolved", "mitigated")
    ]
    review_passed = verdict in ("approved", "approved_with_notes") and len(open_blockers) == 0

    fp = compute_workspace_fingerprint(project_dir, ctx.runner)
    qstore = QualityGateStore(state_dir=ctx.config.audit_log_path.parent)
    qstore.record(
        project_dir=project_dir,
        kind="subagent_review",
        fingerprint=fp["fingerprint"],
        passed=review_passed,
        detail=f"{verdict} by subagent ({len(reviewed_files)} files, {len(open_blockers)} blockers): {summary[:160]}",
    )

    return {
        "ok": True,
        "project_dir": project_dir,
        "workspace_fingerprint": fp["fingerprint"],
        "reviewer_type": reviewer_type,
        "verdict": verdict,
        "review_passed": review_passed,
        "open_blockers": len(open_blockers),
        "reviewed_files": reviewed_files,
        "summary": summary,
    }


def register(registry: Registry) -> None:
    ro = {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False}
    rw = {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False}

    registry.register_tool(
        name="repo_context_get",
        description=(
            "Compile and return the hierarchical Per-Repo Context Digest (.codeleash/context.md, AGENTS.md, "
            "CLAUDE.md, durable repo memories, runbook index, active operational guards, and file-matched scoped rules)."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "file_path": {"type": "string", "description": "Optional repo-relative file path for nested context and glob-scoped rules."},
                "include_full": {"type": "boolean", "default": False},
                "max_digest_chars": {"type": "integer", "default": DEFAULT_MAX_DIGEST_CHARS},
            },
            "required": ["project_dir"],
        },
        annotations=ro,
        handler=_handle_repo_context_get,
    )
    registry.register_tool(
        name="repo_runbook_list",
        description="List on-demand repo runbooks/playbooks (.codeleash/runbooks/*.md, .claude/skills/*/SKILL.md) with triggers and session acknowledgement status.",
        input_schema={
            "type": "object",
            "properties": {"project_dir": {"type": "string"}},
            "required": ["project_dir"],
        },
        annotations=ro,
        handler=_handle_repo_runbook_list,
    )
    registry.register_tool(
        name="repo_runbook_get",
        description="Read an on-demand repo runbook (e.g., deploy, release, migration) and mark it acknowledged for the current session to satisfy operational guards.",
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "name": {"type": "string", "description": "Runbook name (filename stem or frontmatter name)."},
            },
            "required": ["project_dir", "name"],
        },
        annotations=ro,
        handler=_handle_repo_runbook_get,
    )
    registry.register_tool(
        name="repo_memory_upsert",
        description=(
            "Save or update a durable per-repo operational memory (deploy rules, internal workflows, tooling gotchas, "
            "branch/release rules) that auto-injects into agent sessions and survives compaction."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "title": {"type": "string"},
                "content": {"type": "string"},
                "category": {"type": "string", "enum": sorted(VALID_MEMORY_CATEGORIES), "default": "general"},
                "globs": {"type": "array", "items": {"type": "string"}, "description": "Optional file globs; empty means repo-wide."},
                "tools": {"type": "array", "items": {"type": "string"}, "description": "Optional tool names to trigger injection."},
                "priority": {"type": "string", "enum": sorted(VALID_MEMORY_PRIORITIES), "default": "high"},
                "must_follow": {"type": "boolean", "default": True},
                "memory_id": {"type": "string"},
                "sync_to_repo_file": {"type": "boolean", "default": False, "description": "Also persist to .codeleash/repo-memory.json so it can be committed with the repo."},
            },
            "required": ["project_dir", "title", "content"],
        },
        annotations=rw,
        handler=_handle_repo_memory_upsert,
    )
    registry.register_tool(
        name="repo_memory_list",
        description="List durable per-repo operational memories (merging SQLite and .codeleash/repo-memory.json), optionally filtered by category, file_path, tool_name, or query.",
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "category": {"type": "string"},
                "file_path": {"type": "string"},
                "tool_name": {"type": "string"},
                "query": {"type": "string"},
            },
            "required": ["project_dir"],
        },
        annotations=ro,
        handler=_handle_repo_memory_list,
    )
    registry.register_tool(
        name="repo_memory_delete",
        description="Delete a durable per-repo operational memory by memory_id.",
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "memory_id": {"type": "string"},
            },
            "required": ["project_dir", "memory_id"],
        },
        annotations={"readOnlyHint": False, "destructiveHint": True, "idempotentHint": True, "openWorldHint": False},
        handler=_handle_repo_memory_delete,
    )
    registry.register_tool(
        name="promote_memory_to_guard",
        description=(
            "Promote a durable repo operational rule/memory into a deterministic fail-closed operational_guards entry "
            "(blocked_commands, protected_paths, or required_preconditions) inside .mcp-policy.json."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "memory_id": {"type": "string"},
                "guard_id": {"type": "string"},
                "guard_type": {"type": "string", "enum": ["blocked_commands", "protected_paths", "required_preconditions"]},
                "pattern": {"type": "string"},
                "is_regex": {"type": "boolean", "default": True},
                "globs": {"type": "array", "items": {"type": "string"}},
                "tools": {"type": "array", "items": {"type": "string"}},
                "command_pattern": {"type": "string"},
                "require_runbook": {"type": "string"},
                "require_quality_gate": {"type": "boolean", "default": False},
                "require_subagent_review": {"type": "boolean", "default": False},
                "block_direct_edit": {"type": "boolean", "default": False},
                "allowed_branches": {"type": "array", "items": {"type": "string"}},
                "blocked_branches": {"type": "array", "items": {"type": "string"}},
                "message": {"type": "string"},
                "instead_do": {"type": "string"},
            },
            "required": ["project_dir", "guard_type"],
        },
        annotations=rw,
        handler=_handle_promote_memory_to_guard,
    )
    registry.register_tool(
        name="subagent_review_prepare",
        description=(
            "Build a self-contained diff + scoped-rules review brief (`review_prompt`) to spawn an independent "
            "fresh-context read-only Code Reviewer subagent before committing or merging."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "focus_areas": {"type": "array", "items": {"type": "string"}},
                "conversation_id": {"type": "string"},
            },
            "required": ["project_dir"],
        },
        annotations=ro,
        handler=_handle_subagent_review_prepare,
    )
    registry.register_tool(
        name="subagent_review_record",
        description=(
            "Record an independent subagent code review verdict (rejects self-review), stamp QualityGate "
            "`subagent_review` for the current workspace fingerprint, and auto-advance the `subagent_review` workflow gate."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "reviewer_type": {"type": "string", "enum": ["subagent"], "default": "subagent"},
                "verdict": {"type": "string", "enum": ["approved", "approved_with_notes", "changes_requested"]},
                "summary": {"type": "string"},
                "reviewed_files": {"type": "array", "items": {"type": "string"}},
                "findings": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "severity": {"type": "string", "enum": ["blocker", "major", "minor", "info"]},
                            "file": {"type": "string"},
                            "description": {"type": "string"},
                            "status": {"type": "string"},
                        },
                    },
                },
                "conversation_id": {"type": "string"},
            },
            "required": ["project_dir", "reviewer_type", "verdict", "summary"],
        },
        annotations=rw,
        handler=_handle_subagent_review_record,
    )

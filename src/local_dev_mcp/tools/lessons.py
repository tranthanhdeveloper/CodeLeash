"""Bug Memory & Policy Graduation tools: record_bug_lesson, search_bug_lessons, promote_lesson_to_policy."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ..lessons import DEFAULT_TTL_DAYS, LessonStore, validate_two_sided_regex
from ..policy import POLICY_FILENAME, load_policy
from ..registry import Registry, ToolContext


def _store(ctx: ToolContext) -> LessonStore:
    return LessonStore(state_dir=ctx.config.audit_log_path.parent)


def _handle_record_bug_lesson(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    project_dir = ctx.guard.resolve_dir(args.get("project_dir", ""))
    return _store(ctx).record(
        project_dir=project_dir,
        title=str(args.get("title", "")),
        symptom=str(args.get("symptom", "")),
        root_cause=str(args.get("root_cause", "")),
        instead_do=str(args.get("instead_do", "")),
        file_anchors=args.get("file_anchors"),
        symbol_anchors=args.get("symbol_anchors"),
        error_signature=str(args.get("error_signature", "")),
        anti_pattern_regex=str(args.get("anti_pattern_regex", "")),
        bad_example=str(args.get("bad_example", "")),
        good_example=str(args.get("good_example", "")),
        scope=str(args.get("scope", "project")),
        severity=str(args.get("severity", "warn")),
        ttl_days=int(args.get("ttl_days", DEFAULT_TTL_DAYS)),
    )


def _handle_search_bug_lessons(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    raw_dir = args.get("project_dir")
    project_dir = ctx.guard.resolve_dir(str(raw_dir)) if raw_dir else None
    return _store(ctx).search(
        project_dir=project_dir,
        query=str(args.get("query", "")),
        include_stale=bool(args.get("include_stale", False)),
        limit=max(1, min(int(args.get("limit", 20)), 50)),
    )


def _handle_promote_lesson_to_policy(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    """Graduate a verified mechanical bug lesson into .mcp-policy.json after Two-Sided Rule Gate validation."""
    project_dir = ctx.guard.resolve_dir(args.get("project_dir", ""))
    lesson_id = str(args.get("lesson_id", "")).strip()
    if not lesson_id:
        raise ValueError("Missing required parameter: lesson_id.")

    store = _store(ctx)
    lesson = store.get(lesson_id)
    if lesson is None:
        return {"ok": False, "error": f"Lesson not found: {lesson_id}"}

    pattern = str(args.get("anti_pattern_regex") or lesson.get("anti_pattern_regex") or "").strip()
    bad_ex = str(args.get("bad_example") or "").strip()
    good_ex = str(args.get("good_example") or "").strip()

    # If bad/good examples weren't passed explicitly, check the stored ones
    if not bad_ex or not good_ex:
        conn = store._connect()
        try:
            row = conn.execute(
                "SELECT bad_example, good_example FROM lessons WHERE lesson_id = ?",
                (lesson_id,),
            ).fetchone()
            if row:
                bad_ex = bad_ex or row["bad_example"]
                good_ex = good_ex or row["good_example"]
        finally:
            conn.close()

    # Mandatory Two-Sided Rule Gate before mutating .mcp-policy.json
    validate_two_sided_regex(pattern, bad_ex, good_ex)

    severity = str(args.get("severity") or "error").strip().lower()
    if severity not in {"error", "warning"}:
        raise ValueError("severity must be 'error' or 'warning'.")

    policy_path = Path(ctx.guard.resolve_new_file(POLICY_FILENAME, base_dir=project_dir))
    if policy_path.is_file():
        pol = json.loads(policy_path.read_text(encoding="utf-8"))
    else:
        pol = load_policy(project_dir)

    banned = list(pol.get("banned_calls") or [])
    rule_entry: dict[str, Any] = {
        "id": f"lesson-{lesson_id}",
        "pattern": pattern,
        "is_regex": True,
        "message": f"[Lesson {lesson_id}] {lesson['title']} — Instead: {lesson['instead_do']}",
        "replacement": lesson["instead_do"],
        "severity": "warn" if severity == "warning" else severity,
    }
    raw_file_globs = args.get("file_globs")
    if isinstance(raw_file_globs, list) and raw_file_globs:
        rule_entry["file_globs"] = [str(g) for g in raw_file_globs if str(g).strip()]
    elif lesson.get("file_anchors"):
        rule_entry["file_globs"] = list(lesson["file_anchors"])
    raw_exclude = args.get("exclude_globs")
    if isinstance(raw_exclude, list) and raw_exclude:
        rule_entry["exclude_globs"] = [str(g) for g in raw_exclude if str(g).strip()]

    if not any(isinstance(b, dict) and b.get("pattern") == pattern for b in banned):
        banned.append(rule_entry)
    pol["banned_calls"] = banned
    policy_path.write_text(json.dumps(pol, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    updated = store.mark_status(lesson_id, "promoted")
    return {
        "ok": True,
        "lesson_id": lesson_id,
        "policy_path": str(policy_path),
        "added_rule": rule_entry,
        "lesson_status": updated.get("lesson", {}).get("status", "promoted"),
    }


def register(registry: Registry) -> None:
    registry.register_tool(
        name="record_bug_lesson",
        description=(
            "Record a verified, anchored bug lesson (requires 'instead_do' alternative and at least one "
            "file_anchor, symbol_anchor, or error_signature). Automatically expires stale lessons (TTL 60d or deleted anchors). "
            "If anti_pattern_regex is supplied, enforces Two-Sided Rule Gate (bad_example must match, good_example must NOT match)."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "title": {"type": "string", "description": "Short descriptive title of the bug class."},
                "symptom": {"type": "string", "description": "Observed error or failure behavior."},
                "root_cause": {"type": "string", "description": "Concrete technical root cause."},
                "instead_do": {"type": "string", "description": "Mandatory actionable rule ('Always do Y instead')."},
                "file_anchors": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Concrete relative file paths or globs where this lesson applies.",
                },
                "symbol_anchors": {"type": "array", "items": {"type": "string"}},
                "error_signature": {"type": "string", "description": "Normalized error code or exception substring (e.g. TS2345, OperationalError)."},
                "anti_pattern_regex": {"type": "string", "description": "Optional mechanical regex (requires bad_example + good_example)."},
                "bad_example": {"type": "string"},
                "good_example": {"type": "string"},
                "scope": {"type": "string", "enum": ["project", "global"], "default": "project"},
                "severity": {"type": "string", "enum": ["warn", "block"], "default": "warn"},
                "ttl_days": {"type": "integer", "default": DEFAULT_TTL_DAYS},
            },
            "required": ["project_dir", "title", "root_cause", "instead_do"],
        },
        annotations={"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": False},
        handler=_handle_record_bug_lesson,
    )
    registry.register_tool(
        name="search_bug_lessons",
        description="List or search active bug lessons for a project (automatically prunes TTL-expired or deleted-file stale lessons).",
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "query": {"type": "string"},
                "include_stale": {"type": "boolean", "default": False},
                "limit": {"type": "integer", "default": 20},
            },
        },
        annotations={"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        handler=_handle_search_bug_lessons,
    )
    registry.register_tool(
        name="promote_lesson_to_policy",
        description=(
            "Graduate a verified mechanical bug lesson into .mcp-policy.json (banned_calls) after passing the "
            "Two-Sided Rule Gate (bad_example must match, good_example must NOT match) so it is enforced deterministically."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "lesson_id": {"type": "string"},
                "anti_pattern_regex": {"type": "string"},
                "bad_example": {"type": "string"},
                "good_example": {"type": "string"},
                "file_globs": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional file globs this promoted rule applies to (defaults to lesson file_anchors or all files).",
                },
                "exclude_globs": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional file globs exempted from this rule (e.g. ['**/AudioSessionController.swift']).",
                },
                "severity": {"type": "string", "enum": ["error", "warning"], "default": "error"},
            },
            "required": ["project_dir", "lesson_id"],
        },
        annotations={"readOnlyHint": False, "destructiveHint": False, "idempotentHint": False, "openWorldHint": False},
        handler=_handle_promote_lesson_to_policy,
    )

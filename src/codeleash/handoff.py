"""Self-contained Execution Brief exporter for Multi-Tool Planner -> Executor handoff."""

from __future__ import annotations

import os
import re
from typing import Any

from .config import redact_secrets

_SAFE_SLUG_RE = re.compile(r"[^A-Za-z0-9._-]+")


def _safe_handoff_filename(raw_name: str, fallback: str) -> str:
    base = _SAFE_SLUG_RE.sub("-", (raw_name or "").strip()).strip(".-")
    if not base:
        base = _SAFE_SLUG_RE.sub("-", fallback).strip(".-") or "handoff"
    if base.endswith(".md"):
        stem = base[:-3].rstrip(".-") or "handoff"
    else:
        stem = base
    return f"{stem[:117]}.md"


def _redact_obj(value: Any) -> Any:
    if isinstance(value, str):
        return redact_secrets(value)
    if isinstance(value, list):
        return [_redact_obj(v) for v in value]
    if isinstance(value, dict):
        return {k: _redact_obj(v) for k, v in value.items()}
    return value


def write_handoff_file(
    project_dir: str,
    guard: Any,
    filename: str,
    markdown: str,
) -> str:
    """Safely write an Execution Brief markdown file under <project_dir>/.agent/handoff/."""
    safe_name = _safe_handoff_filename(filename, "execution-brief")
    rel_target = f".agent/handoff/{safe_name}"
    abs_target = guard.resolve_new_file(rel_target, base_dir=project_dir)
    real_proj = os.path.realpath(project_dir)
    parent = os.path.dirname(abs_target)

    # Verify every existing directory component stays inside real_proj and is not a symlink BEFORE mkdir
    for anc in (os.path.join(real_proj, ".agent"), os.path.join(real_proj, ".agent", "handoff")):
        if os.path.islink(anc):
            raise PermissionError("Refusing to write handoff brief through a symlinked directory.")
        if os.path.exists(anc):
            real_anc = os.path.realpath(anc)
            if not (real_anc == real_proj or real_anc.startswith(real_proj + os.sep)):
                raise PermissionError("Handoff output directory escapes approved project directory.")

    os.makedirs(parent, exist_ok=True)
    real_parent = os.path.realpath(parent)
    if not (real_parent == real_proj or real_parent.startswith(real_proj + os.sep)):
        raise PermissionError("Handoff output directory escapes approved project directory.")
    if os.path.islink(abs_target):
        raise PermissionError("Refusing to write handoff brief through a symlink.")

    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(abs_target, flags, 0o644)
    except OSError as exc:
        raise PermissionError(f"Refusing to write handoff brief safely: {exc}") from exc
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(markdown)
    return os.path.relpath(abs_target, real_proj).replace(os.sep, "/")


def _format_task_md(task: dict[str, Any]) -> list[str]:
    lines: list[str] = []
    tid = str(task.get("task_id") or "")
    title = str(task.get("title") or tid)
    status = str(task.get("status") or "pending")
    priority = str(task.get("priority") or "normal")
    gate = str(task.get("gate_level") or "soft")
    assigned = str(task.get("assigned_to") or "")
    claimed = str(task.get("claimed_by") or "")
    deps = task.get("depends_on") or []
    targets = task.get("target_files") or []
    done_when = task.get("done_when") or []
    desc = str(task.get("description") or "").strip()
    handoff_notes = str(task.get("handoff_notes") or "").strip()

    meta_parts = [f"status=`{status}`", f"priority=`{priority}`", f"gate=`{gate}`"]
    if assigned:
        meta_parts.append(f"assigned_to=`{assigned}`")
    if claimed:
        meta_parts.append(f"claimed_by=`{claimed}`")
    lines.append(f"### Task `{tid}`: {redact_secrets(title)}")
    lines.append(f"- Meta: {', '.join(meta_parts)}")
    if deps:
        lines.append(f"- Depends on: {', '.join(f'`{d}`' for d in deps)}")
    if targets:
        lines.append(f"- Target files: {', '.join(f'`{f}`' for f in targets)}")
    if done_when:
        lines.append(f"- Done-when gates: {', '.join(f'`{g}`' for g in done_when)}")
    if desc:
        lines.append(f"- Details: {redact_secrets(desc)}")
    if handoff_notes:
        lines.append(f"- Handoff instructions: {redact_secrets(handoff_notes)}")
    lines.append("")
    return lines


def build_execution_brief(
    project_dir: str,
    conversation_payload: dict[str, Any],
    *,
    task_id: str | None = None,
    scoped_policy_rules: dict[str, list[str]] | None = None,
    relevant_lessons: list[dict[str, Any]] | None = None,
    quality_gate: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a self-contained structured JSON + Markdown Execution Brief for external or MCP executors."""
    conv = conversation_payload.get("conversation") or {}
    all_tasks: list[dict[str, Any]] = list(conversation_payload.get("tasks") or [])
    ready_ids: list[str] = list(conversation_payload.get("ready_task_ids") or [])
    lifecycle = conversation_payload.get("lifecycle") or {}
    spec = lifecycle.get("spec") or {}
    critique = lifecycle.get("critique") or {}

    if task_id:
        clean_tid = task_id.strip()
        selected_tasks = [t for t in all_tasks if str(t.get("task_id") or "") == clean_tid]
        if not selected_tasks:
            raise ValueError(f"Task '{clean_tid}' not found in conversation '{conv.get('conversation_id', '')}'.")
    else:
        selected_tasks = [
            t for t in all_tasks if str(t.get("status") or "") not in {"done", "skipped", "cancelled"}
        ] or all_tasks

    cid = str(conv.get("conversation_id") or "")
    title = str(conv.get("title") or cid)
    branch = str(conv.get("git_branch") or "")
    summary = str(conv.get("summary") or "").strip()

    md: list[str] = [
        f"# Execution Brief: {redact_secrets(title)}",
        "",
        f"- **Project**: `{project_dir}`",
        f"- **Conversation ID**: `{cid}`",
        f"- **Git Branch**: `{branch or '(current)'}`",
        f"- **Ready Task IDs**: {', '.join(f'`{r}`' for r in ready_ids) if ready_ids else '(none)'}",
    ]
    if summary:
        md.append(f"- **Plan Summary**: {redact_secrets(summary)}")
    md.append("")

    if spec:
        md.append("## Requirements Spec & Acceptance Criteria")
        if spec.get("problem_statement"):
            md.append(f"- **Problem**: {redact_secrets(str(spec['problem_statement']))}")
        if spec.get("goals"):
            md.append("- **Goals**:")
            for g in spec["goals"]:
                md.append(f"  - {redact_secrets(str(g))}")
        if spec.get("non_goals"):
            md.append("- **Non-Goals**:")
            for ng in spec["non_goals"]:
                md.append(f"  - {redact_secrets(str(ng))}")
        if spec.get("constraints"):
            md.append("- **Constraints**:")
            for c in spec["constraints"]:
                md.append(f"  - {redact_secrets(str(c))}")
        acs = spec.get("acceptance_criteria") or []
        if acs:
            md.append("- **Acceptance Criteria**:")
            for ac in acs:
                ac_id = ac.get("id") or "AC"
                ac_st = ac.get("status") or "pending"
                ac_title = redact_secrets(str(ac.get("title") or ""))
                ac_ver = redact_secrets(str(ac.get("verification") or ""))
                line = f"  - `{ac_id}` [{ac_st}]: {ac_title}"
                if ac_ver:
                    line += f" (verify: {ac_ver})"
                md.append(line)
        md.append("")

    if critique and (critique.get("summary") or critique.get("architecture_notes") or critique.get("findings")):
        md.append("## Architecture & Technical Critique")
        if critique.get("summary"):
            md.append(f"- **Summary**: {redact_secrets(str(critique['summary']))}")
        if critique.get("architecture_notes"):
            md.append(f"- **Architecture Notes**: {redact_secrets(str(critique['architecture_notes']))}")
        findings = critique.get("findings") or []
        if findings:
            md.append("- **Key Findings / Risks**:")
            for f in findings[:10]:
                sev = f.get("severity") or "info"
                st = f.get("status") or "open"
                desc = redact_secrets(str(f.get("description") or ""))
                mit = redact_secrets(str(f.get("mitigation") or ""))
                row = f"  - [{sev}/{st}] {desc}"
                if mit:
                    row += f" -> Mitigation: {mit}"
                md.append(row)
        md.append("")

    md.append("## Tasks To Execute")
    md.append("")
    for t in selected_tasks:
        md.extend(_format_task_md(t))

    if scoped_policy_rules:
        md.append("## Active Scoped Policy Rules")
        for fpath, rules in sorted(scoped_policy_rules.items()):
            md.append(f"- `{fpath}`:")
            for r in rules:
                md.append(f"  - {redact_secrets(str(r))}")
        md.append("")

    if relevant_lessons:
        md.append("## Known Bug Lessons (Avoid Repeating)")
        for les in relevant_lessons[:8]:
            title_l = redact_secrets(str(les.get("title") or les.get("lesson_id") or "lesson"))
            instead = redact_secrets(str(les.get("instead_do") or ""))
            md.append(f"- **{title_l}**: {instead}")
        md.append("")

    md.append("## Verification & Handoff-Back Protocol")
    md.append("1. Edit only the listed `target_files` (or document any justified expansion).")
    md.append("2. Run relevant tests and `check_compliance` until 0 errors.")
    handoff_tid = str(selected_tasks[0].get("task_id") or "<id>") if len(selected_tasks) == 1 else "<id>"
    md.append(
        f"3. If connected to CodeLeash MCP, call `task_handoff_submit(project_dir='{project_dir}', "
        f"conversation_id='{cid}', task_id='{handoff_tid}', next_status='in_review', handoff_notes='<summary of changes & tests>')`."
    )
    md.append("4. If running outside MCP, return changed files, test output, and any open risks to the Planner.")

    markdown = "\n".join(md).strip() + "\n"
    return {
        "conversation_id": cid,
        "project_dir": project_dir,
        "git_branch": branch,
        "title": redact_secrets(title),
        "ready_task_ids": ready_ids,
        "selected_task_ids": [str(t.get("task_id") or "") for t in selected_tasks],
        "tasks": _redact_obj(selected_tasks),
        "spec": _redact_obj(spec) if spec else None,
        "critique": _redact_obj(critique) if critique else None,
        "scoped_policy_rules": _redact_obj(scoped_policy_rules or {}),
        "relevant_lessons": _redact_obj(relevant_lessons or []),
        "quality_gate": _redact_obj(quality_gate) if quality_gate is not None else None,
        "markdown": markdown,
    }

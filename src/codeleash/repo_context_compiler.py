"""Per-Repo Context Compiler: Charter, Guardrail Sources, Scoped Rules, and Runbook Discovery."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any

from .config import redact_secrets
from .policy import load_policy


def discover_runbooks(project_dir: str) -> list[dict[str, Any]]:
    """Discover on-demand repo runbooks from .codeleash/runbooks/*.md and .claude/skills/*/SKILL.md."""
    from .repo_context import _as_str_list, _norm_project_dir, parse_frontmatter

    root = Path(_norm_project_dir(project_dir))
    candidates: list[tuple[str, Path]] = []

    rb_dir = root / ".codeleash" / "runbooks"
    if rb_dir.is_dir():
        for p in sorted(rb_dir.glob("*.md")):
            if p.is_file():
                candidates.append((p.stem, p))

    skills_dir = root / ".claude" / "skills"
    if skills_dir.is_dir():
        for p in sorted(skills_dir.glob("*/SKILL.md")):
            if p.is_file():
                candidates.append((p.parent.name, p))

    seen: set[str] = set()
    runbooks: list[dict[str, Any]] = []
    for default_name, path in candidates:
        try:
            raw = redact_secrets(path.read_text(encoding="utf-8", errors="replace"))
        except OSError:
            continue
        meta, body = parse_frontmatter(raw)
        name = str(meta.get("name") or default_name).strip()
        if not name or name in seen:
            continue
        seen.add(name)
        content_hash = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]
        first_line = ""
        for ln in body.splitlines():
            s = ln.strip().lstrip("#").strip()
            if s:
                first_line = s[:140]
                break
        runbooks.append(
            {
                "name": name,
                "title": str(meta.get("title") or name),
                "description": str(meta.get("description") or first_line),
                "triggers": _as_str_list(meta.get("triggers")),
                "required_before_tools": _as_str_list(meta.get("required_before_tools")),
                "globs": _as_str_list(meta.get("globs") or meta.get("paths")),
                "checklist": _as_str_list(meta.get("checklist")),
                "rel_path": os.path.relpath(path, root).replace(os.sep, "/"),
                "content_hash": content_hash,
                "body": body,
            }
        )
    return runbooks


def discover_scoped_rules(project_dir: str) -> list[dict[str, Any]]:
    """Discover scoped rules from .codeleash/rules/*.md, .claude/rules/*.md, .cursor/rules/*.mdc, .agent/rules/*.md."""
    from .repo_context import MAX_RULE_CHARS, _as_str_list, _norm_project_dir, parse_frontmatter

    root = Path(_norm_project_dir(project_dir))
    rule_dirs = [
        (root / ".codeleash" / "rules", "*.md"),
        (root / ".claude" / "rules", "*.md"),
        (root / ".cursor" / "rules", "*.mdc"),
        (root / ".agent" / "rules", "*.md"),
    ]
    rules: list[dict[str, Any]] = []
    for directory, glob_pat in rule_dirs:
        if not directory.is_dir():
            continue
        for p in sorted(directory.glob(glob_pat)):
            if not p.is_file() or p.name.upper() == "README.MD":
                continue
            try:
                raw = redact_secrets(p.read_text(encoding="utf-8", errors="replace"))
            except OSError:
                continue
            meta, body = parse_frontmatter(raw)
            globs = _as_str_list(meta.get("globs") or meta.get("paths"))
            tools = _as_str_list(meta.get("tools") or meta.get("triggers"))
            always_apply = bool(meta.get("alwaysApply") or meta.get("always_apply"))
            body_trimmed = body.strip()
            if len(body_trimmed) > MAX_RULE_CHARS:
                body_trimmed = body_trimmed[:MAX_RULE_CHARS] + "\n... [truncated]"
            rules.append(
                {
                    "name": str(meta.get("name") or p.stem),
                    "description": str(meta.get("description") or ""),
                    "globs": globs,
                    "tools": tools,
                    "always_apply": always_apply,
                    "rel_path": os.path.relpath(p, root).replace(os.sep, "/"),
                    "content": body_trimmed,
                }
            )
    return rules


def match_scoped_rules(
    project_dir: str,
    *,
    rel_paths: list[str] | None = None,
    tool_name: str | None = None,
    store: Any | None = None,
) -> list[dict[str, Any]]:
    """Return only the scoped rules & glob-scoped memories matching the target file(s) or tool."""
    from .repo_context import _norm_project_dir, _norm_rel_path, match_glob_pattern

    norm_dir = _norm_project_dir(project_dir)
    norm_paths = [_norm_rel_path(norm_dir, p) for p in (rel_paths or []) if p]
    matched: list[dict[str, Any]] = []

    for rule in discover_scoped_rules(norm_dir):
        hit = False
        if rule["always_apply"] and not norm_paths and not tool_name:
            hit = True
        if norm_paths and rule["globs"]:
            if any(match_glob_pattern(rp, g) for rp in norm_paths for g in rule["globs"]):
                hit = True
        if tool_name and rule["tools"] and tool_name in rule["tools"]:
            hit = True
        if hit:
            matched.append(
                {
                    "source": rule["rel_path"],
                    "name": rule["name"],
                    "description": rule["description"],
                    "content": rule["content"],
                }
            )

    if store is not None:
        all_memories = store.list_memories(norm_dir)
        for mem in all_memories:
            globs = mem.get("globs") or []
            tools = mem.get("tools") or []
            hit = False
            if norm_paths and globs and any(match_glob_pattern(rp, g) for rp in norm_paths for g in globs):
                hit = True
            if tool_name and tools and tool_name in tools:
                hit = True
            if hit:
                matched.append(
                    {
                        "source": f"repo_memory:{mem['memory_id']}",
                        "name": f"[{mem['category'].upper()}] {mem['title']}",
                        "priority": mem["priority"],
                        "must_follow": mem["must_follow"],
                        "content": mem["content"],
                    }
                )
    return matched


def load_product_charter(project_dir: str, *, max_chars: int = 2400) -> dict[str, Any]:
    """Load the repo's Product & Operations Charter (.codeleash/product-charter.md or .codeleash/charter.md)."""
    from .repo_context import PRODUCT_CHARTER_CANDIDATES, _norm_project_dir

    norm_dir = _norm_project_dir(project_dir)
    root = Path(norm_dir)
    for rel in PRODUCT_CHARTER_CANDIDATES:
        p = root / rel
        if not p.is_file() or p.is_symlink():
            continue
        real_p = os.path.realpath(str(p))
        if not (real_p == norm_dir or real_p.startswith(norm_dir + os.sep)):
            continue
        try:
            text = redact_secrets(p.read_text(encoding="utf-8", errors="replace")).strip()
        except OSError:
            continue
        if not text:
            continue
        truncated = len(text) > max_chars
        content = text[:max_chars] + ("\n... [charter truncated]" if truncated else "")
        return {
            "found": True,
            "path": rel,
            "chars": len(text),
            "truncated": truncated,
            "content": content,
        }
    return {
        "found": False,
        "path": "",
        "chars": 0,
        "truncated": False,
        "content": "",
    }


def _collect_guardrail_digest(
    root: Path,
    dirs_to_check: list[Path],
    budget_left: int,
) -> tuple[list[dict[str, Any]], list[str], int]:
    guardrail_sources: list[dict[str, Any]] = []
    digest_sections: list[str] = []
    candidate_names = (
        ".codeleash/product-charter.md",
        ".codeleash/charter.md",
        ".codeleash/context.md",
        "AGENTS.md",
        "CLAUDE.md",
        ".agent/rules/README.md",
    )
    for idx, d in enumerate(dirs_to_check):
        for fname in candidate_names:
            if idx > 0 and fname.startswith("."):
                continue
            p = d / fname
            if not p.is_file():
                continue
            try:
                text = redact_secrets(p.read_text(encoding="utf-8", errors="replace")).strip()
            except OSError:
                continue
            if not text:
                continue
            rel = os.path.relpath(p, root).replace(os.sep, "/")
            guardrail_sources.append({"path": rel, "chars": len(text)})
            if budget_left > 120:
                chunk = text[:budget_left]
                if len(text) > budget_left:
                    chunk += "\n... [truncated; call repo_context_get(include_full=true) for full file]"
                digest_sections.append(f"## {rel}\n{chunk}")
                budget_left -= len(chunk)
    return guardrail_sources, digest_sections, budget_left


def _summarize_guards_for_digest(
    op_guards: dict[str, Any],
    subagent_review_gate: str | None,
    sandbox_mode: str | None,
) -> dict[str, Any]:
    summary: dict[str, Any] = {
        "blocked_commands": [
            {"id": g.get("id", ""), "pattern": g.get("pattern", ""), "instead_do": g.get("instead_do", "")}
            for g in (op_guards.get("blocked_commands") or [])
            if isinstance(g, dict)
        ],
        "protected_paths": [
            {
                "id": g.get("id", ""),
                "globs": g.get("globs", []),
                "require_runbook": g.get("require_runbook", ""),
                "block_direct_edit": bool(g.get("block_direct_edit", False)),
            }
            for g in (op_guards.get("protected_paths") or [])
            if isinstance(g, dict)
        ],
        "required_preconditions": [
            {
                "id": g.get("id", ""),
                "tools": g.get("tools", []),
                "require_runbook": g.get("require_runbook", ""),
                "require_quality_gate": bool(g.get("require_quality_gate", False)),
                "require_subagent_review": bool(g.get("require_subagent_review", False)),
            }
            for g in (op_guards.get("required_preconditions") or [])
            if isinstance(g, dict)
        ],
    }
    if subagent_review_gate is not None:
        summary["subagent_review_gate"] = subagent_review_gate
    if sandbox_mode is not None:
        summary["sandbox_mode"] = sandbox_mode
    return summary


def compile_repo_context(
    project_dir: str,
    *,
    rel_path: str | None = None,
    store: Any | None = None,
    session_key: str | None = None,
    max_digest_chars: int = 3200,
    include_full: bool = False,
    subagent_review_gate: str | None = None,
    sandbox_mode: str | None = None,
) -> dict[str, Any]:
    """Compile a concise, token-budgeted, hierarchical Per-Repo Context Digest (Lớp 1-4)."""
    from .repo_context import AUTONOMY_POLICY, RepoMemoryStore, _norm_project_dir, _norm_rel_path

    norm_dir = _norm_project_dir(project_dir)
    root = Path(norm_dir)
    mem_store = store or RepoMemoryStore()
    norm_rel = _norm_rel_path(norm_dir, rel_path) if rel_path else ""

    dirs_to_check: list[Path] = [root]
    if norm_rel:
        cur = root
        for part in Path(norm_rel).parent.parts:
            if part in ("", "."):
                continue
            cur = cur / part
            if cur.is_dir():
                dirs_to_check.append(cur)

    budget_left = max_digest_chars if not include_full else 20000
    guardrail_sources, digest_sections, budget_left = _collect_guardrail_digest(root, dirs_to_check, budget_left)

    all_rules = discover_scoped_rules(norm_dir)
    for rule in [r for r in all_rules if r["always_apply"]]:
        if budget_left > 120:
            chunk = rule["content"][: min(budget_left, 800)]
            digest_sections.append(f"## Rule: {rule['rel_path']}\n{chunk}")
            budget_left -= len(chunk)

    memories = mem_store.list_memories(norm_dir)
    always_memories = [
        m for m in memories
        if (not m.get("globs") and not m.get("tools")) or m["priority"] == "critical"
    ]
    if always_memories:
        mem_lines = [
            f"- [{'MUST' if m['must_follow'] else 'NOTE'}/{m['category']}] {m['title']}: {m['content']}"
            for m in always_memories[:12]
        ]
        digest_sections.append("## Repo Operational Memory\n" + "\n".join(mem_lines))

    runbooks = discover_runbooks(norm_dir)
    read_map = mem_store.get_read_runbooks(session_key, norm_dir) if session_key else {}
    runbook_index = [
        {
            "name": rb["name"],
            "description": rb["description"],
            "triggers": rb["triggers"],
            "required_before_tools": rb["required_before_tools"],
            "read_in_session": read_map.get(rb["name"]) == rb["content_hash"],
        }
        for rb in runbooks
    ]

    policy = load_policy(norm_dir, norm_rel or None)
    guards_summary = _summarize_guards_for_digest(
        policy.get("operational_guards") or {}, subagent_review_gate, sandbox_mode
    )
    digest_text = "\n\n".join(digest_sections)
    hash_input = json.dumps(
        {
            "digest": digest_text,
            "runbooks": [(r["name"], r["content_hash"]) for r in runbooks],
            "guards": guards_summary,
        },
        sort_keys=True,
    )
    context_hash = hashlib.sha256(hash_input.encode("utf-8")).hexdigest()[:16]
    has_context = bool(
        digest_sections
        or runbook_index
        or guards_summary["blocked_commands"]
        or guards_summary["protected_paths"]
        or guards_summary["required_preconditions"]
    )
    return {
        "project_dir": norm_dir,
        "has_context": has_context,
        "context_hash": context_hash,
        "guardrail_sources": guardrail_sources,
        "digest": digest_text,
        "scoped_rules_count": len(all_rules),
        "memories_count": len(memories),
        "runbook_index": runbook_index,
        "operational_guards": guards_summary,
        "autonomy_policy": AUTONOMY_POLICY,
    }

"""Code intelligence tools: file outline, reusable symbol catalog, and symbol impact."""

from __future__ import annotations

import os
from typing import Any

from ..indexer import CodeIndexer, DEFAULT_REUSABLE_PATHS
from ..policy import get_scoped_rules_for_file, load_policy
from ..registry import Registry, ToolContext


def _indexer_for(ctx: ToolContext) -> CodeIndexer:
    return CodeIndexer(state_dir=ctx.config.audit_log_path.parent / "indexes")


def _handle_get_file_outline(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    project_dir = ctx.guard.resolve_dir(args.get("project_dir", ""))
    file_path = ctx.guard.resolve_file(args.get("file_path", ""), base_dir=project_dir)
    rel_path = os.path.relpath(file_path, project_dir).replace(os.sep, "/")

    indexer = _indexer_for(ctx)
    outline = indexer.get_file_outline(project_dir, rel_path)
    pol = load_policy(project_dir, rel_path=rel_path)
    outline["scoped_rules"] = get_scoped_rules_for_file(rel_path, pol)
    return {"ok": True, **outline}


def _handle_find_reusable(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    project_dir = ctx.guard.resolve_dir(args.get("project_dir", ""))
    query = str(args.get("query", "")).strip()
    exported_only = bool(args.get("exported_only", True))
    limit = max(1, min(int(args.get("limit", 25)), 100))

    pol = load_policy(project_dir)
    reusable_paths = pol.get("reusable_paths") or list(DEFAULT_REUSABLE_PATHS)
    indexer = _indexer_for(ctx)
    res = indexer.find_reusable(
        project_dir,
        query=query,
        reusable_paths=reusable_paths,
        exported_only=exported_only,
        limit=limit,
    )
    return {"ok": True, "project_dir": project_dir, **res}


def _handle_get_symbol_impact(args: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    project_dir = ctx.guard.resolve_dir(args.get("project_dir", ""))
    target = str(args.get("target", "")).strip()
    if not target:
        raise ValueError("Missing required parameter: target (symbol name or relative file path).")
    limit = max(1, min(int(args.get("limit", 40)), 100))

    indexer = _indexer_for(ctx)
    res = indexer.get_symbol_impact(project_dir, target, limit=limit)
    return {"ok": True, "project_dir": project_dir, **res}


def register(registry: Registry) -> None:
    registry.register_tool(
        name="get_file_outline",
        description=(
            "Return compact structural outline (functions, classes, methods, signatures, line ranges, imports) "
            "of a source file plus any matching scoped compliance rules — saves tokens vs reading the entire file."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "file_path": {"type": "string", "description": "Relative or absolute path inside project_dir."},
            },
            "required": ["project_dir", "file_path"],
        },
        annotations={"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        handler=_handle_get_file_outline,
    )
    registry.register_tool(
        name="find_reusable",
        description=(
            "Search existing exported helpers, utilities, services, and components in the project "
            "(prioritizing reusable_paths from .mcp-policy.json) so you reuse existing code instead of rewriting it."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "query": {"type": "string", "default": "", "description": "Keywords, e.g. 'format date' or 'http client'. Leave empty to list shared catalog."},
                "exported_only": {"type": "boolean", "default": True},
                "limit": {"type": "integer", "default": 25},
            },
            "required": ["project_dir"],
        },
        annotations={"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        handler=_handle_find_reusable,
    )
    registry.register_tool(
        name="get_symbol_impact",
        description="Inspect where a symbol is defined and which files import a target module or symbol (blast radius before refactoring).",
        input_schema={
            "type": "object",
            "properties": {
                "project_dir": {"type": "string"},
                "target": {"type": "string", "description": "Symbol name (e.g. 'RootGuard') or relative file path."},
                "limit": {"type": "integer", "default": 40},
            },
            "required": ["project_dir", "target"],
        },
        annotations={"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
        handler=_handle_get_symbol_impact,
    )

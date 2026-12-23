"""Cross-client MCP schema & annotation compatibility tests (Gemini, Claude, ChatGPT/Codex)."""

from __future__ import annotations

import unittest
from typing import Any

from codeleash import SERVER_NAME
from codeleash.cli import build_registry


def _audit_schema_node(tool_name: str, path: str, node: Any, errors: list[str]) -> None:
    if not isinstance(node, dict):
        return

    # 1. Gemini API ignores allOf and fails when anyOf/oneOf has sibling fields
    if "allOf" in node:
        errors.append(f"{tool_name}.{path}: 'allOf' is not supported reliably across Gemini/ChatGPT")

    for union_key in ("anyOf", "oneOf"):
        if union_key in node:
            siblings = sorted(k for k in node.keys() if k != union_key)
            if siblings:
                errors.append(
                    f"{tool_name}.{path}: '{union_key}' must not have sibling fields {siblings} (breaks Gemini API)"
                )
            variants = node.get(union_key)
            if isinstance(variants, list):
                for idx, variant in enumerate(variants):
                    _audit_schema_node(tool_name, f"{path}.{union_key}[{idx}]", variant, errors)

    # 2. Gemini API requires explicit type: "object" whenever properties or required are present
    if ("properties" in node or "required" in node) and node.get("type") != "object":
        errors.append(
            f"{tool_name}.{path}: schema node with properties/required must declare type='object' (got {node.get('type')!r})"
        )

    props = node.get("properties")
    if isinstance(props, dict):
        for prop_name, prop_schema in props.items():
            _audit_schema_node(tool_name, f"{path}.properties.{prop_name}", prop_schema, errors)

    items = node.get("items")
    if isinstance(items, dict):
        _audit_schema_node(tool_name, f"{path}.items", items, errors)
    elif isinstance(items, list):
        for idx, item_schema in enumerate(items):
            _audit_schema_node(tool_name, f"{path}.items[{idx}]", item_schema, errors)


class TestCrossClientSchemaCompatibility(unittest.TestCase):
    def test_server_name_has_no_underscores_for_gemini_cli(self) -> None:
        self.assertNotIn("_", SERVER_NAME)
        self.assertTrue(SERVER_NAME.islower())

    def test_all_tools_pass_gemini_claude_chatgpt_schema_and_annotations(self) -> None:
        registry = build_registry()
        tools = registry.list_tools()
        self.assertGreaterEqual(len(tools), 80)

        errors: list[str] = []
        for tool in tools:
            name = tool["name"]
            schema = tool.get("inputSchema")
            if not isinstance(schema, dict) or schema.get("type") != "object":
                errors.append(f"{name}: top-level inputSchema must have type='object'")
            else:
                _audit_schema_node(name, "inputSchema", schema, errors)

            desc = tool.get("description")
            if not isinstance(desc, str) or len(desc.strip()) < 10:
                errors.append(f"{name}: missing or overly short description")

            ann = tool.get("annotations")
            if not isinstance(ann, dict):
                errors.append(f"{name}: missing annotations dict")
                continue
            for hint in ("readOnlyHint", "destructiveHint", "openWorldHint"):
                if hint not in ann or not isinstance(ann[hint], bool):
                    errors.append(f"{name}: annotation '{hint}' must be a boolean")

        self.assertEqual(errors, [], "Schema/annotation compatibility issues:\n" + "\n".join(errors))


if __name__ == "__main__":
    unittest.main()

"""Tests for Tool Profiles, Dynamic Toolsets, MCP 2025-2026 Standards, and Actionable Errors."""

from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from codeleash.cli import build_registry, main
from codeleash.config import ServerConfig, load_config
from codeleash.profiles import (
    PROFILES,
    TOOL_TOOLSETS,
    VALID_PROFILES,
    VALID_TOOLSETS,
    resolve_active_tools,
    suggest_similar_tools,
    tool_category,
)
from codeleash.protocol import MCPServer
from codeleash.registry import default_tool_title


def _send_rpc(server: MCPServer, msg: dict) -> list[dict]:
    buf = io.StringIO()
    server.stdout = buf
    server.handle_message(msg, threaded=False)
    lines = [ln for ln in buf.getvalue().splitlines() if ln.strip()]
    return [json.loads(ln) for ln in lines]


class TestProfilesAndMCPStandards(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = os.path.realpath(self.tmp.name)
        self.registry = build_registry()

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _make_server(self, *, profile: str = "full", enabled_toolsets: list[str] | None = None) -> MCPServer:
        cfg = ServerConfig(
            allowed_roots=[self.root],
            audit_log_path=Path(self.root) / "audit.jsonl",
            tool_profile=profile,
            enabled_toolsets=list(enabled_toolsets or []),
        )
        return MCPServer(cfg, self.registry, stdout=io.StringIO())

    def test_every_registered_tool_has_canonical_toolset(self) -> None:
        names = self.registry.tool_names()
        self.assertIn("manage_toolsets", names)
        unmapped = [n for n in names if tool_category(n) not in VALID_TOOLSETS]
        self.assertEqual(unmapped, [], f"Unmapped tools found: {unmapped}")

    def test_profile_tool_counts_and_safety_boundaries(self) -> None:
        all_names = self.registry.tool_names()
        full_set = resolve_active_tools(all_names, profile="full")
        self.assertEqual(full_set, set(all_names))

        planner_set = resolve_active_tools(all_names, profile="planner")
        self.assertIn("plan_validate", planner_set)
        self.assertIn("plan_handoff_export", planner_set)
        self.assertIn("manage_toolsets", planner_set)
        for forbidden in ("apply_patch", "apply_batch_patch", "git_commit", "git_push", "docker_build", "xcode_build"):
            self.assertNotIn(forbidden, planner_set)

        reviewer_set = resolve_active_tools(all_names, profile="reviewer")
        self.assertIn("git_show", reviewer_set)
        self.assertIn("github_pr_diff", reviewer_set)
        self.assertIn("check_compliance", reviewer_set)
        for forbidden in ("apply_patch", "git_commit", "docker_compose_up"):
            self.assertNotIn(forbidden, reviewer_set)

        executor_set = resolve_active_tools(all_names, profile="executor")
        self.assertIn("apply_patch", executor_set)
        self.assertIn("run_verify", executor_set)
        self.assertIn("task_claim", executor_set)
        self.assertIn("task_handoff_submit", executor_set)
        self.assertNotIn("docker_build", executor_set)
        self.assertNotIn("xcode_build", executor_set)

        compact_set = resolve_active_tools(all_names, profile="compact")
        self.assertLessEqual(len(compact_set), 25)
        self.assertIn("read_file", compact_set)
        self.assertIn("apply_patch", compact_set)
        self.assertIn("manage_toolsets", compact_set)

    def test_dynamic_manage_toolsets_and_list_changed_notification(self) -> None:
        server = self._make_server(profile="compact")
        initial_resp = _send_rpc(server, {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        initial_names = {t["name"] for t in initial_resp[0]["result"]["tools"]}
        self.assertNotIn("docker_ps", initial_names)

        # Calling a disabled tool returns actionable isError=True with recovery_hint
        blocked = _send_rpc(
            server,
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "docker_ps", "arguments": {}},
            },
        )
        self.assertTrue(blocked[0]["result"]["isError"])
        sc = blocked[0]["result"]["structuredContent"]
        self.assertEqual(sc["toolset"], "docker")
        self.assertIn("manage_toolsets(action='enable', toolsets=['docker'])", sc["recovery_hint"])

        # Enable docker dynamically -> emits notifications/tools/list_changed
        en_msgs = _send_rpc(
            server,
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "manage_toolsets",
                    "arguments": {"action": "enable", "toolsets": ["docker"]},
                },
            },
        )
        methods = [m.get("method") for m in en_msgs if "method" in m]
        self.assertIn("notifications/tools/list_changed", methods)
        res_msg = next(m for m in en_msgs if m.get("id") == 3)
        self.assertFalse(res_msg["result"]["isError"])
        self.assertTrue(res_msg["result"]["structuredContent"]["notified"])

        # Verify docker_ps is now exposed in tools/list
        after_resp = _send_rpc(server, {"jsonrpc": "2.0", "id": 4, "method": "tools/list"})
        after_names = {t["name"] for t in after_resp[0]["result"]["tools"]}
        self.assertIn("docker_ps", after_names)

        # Switching to planner disables apply_patch and emits list_changed
        sw_msgs = _send_rpc(
            server,
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "manage_toolsets",
                    "arguments": {"action": "set_profile", "profile": "planner"},
                },
            },
        )
        self.assertIn("notifications/tools/list_changed", [m.get("method") for m in sw_msgs if "method" in m])
        planner_resp = _send_rpc(server, {"jsonrpc": "2.0", "id": 6, "method": "tools/list"})
        planner_names = {t["name"] for t in planner_resp[0]["result"]["tools"]}
        self.assertNotIn("apply_patch", planner_names)
        self.assertIn("plan_handoff_export", planner_names)

        # List action does NOT emit list_changed
        list_msgs = _send_rpc(
            server,
            {
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {"name": "manage_toolsets", "arguments": {"action": "list"}},
            },
        )
        self.assertEqual(len(list_msgs), 1)
        self.assertEqual(list_msgs[0]["result"]["structuredContent"]["profile"], "planner")

    def test_mcp_2025_2026_title_output_schema_and_error_hints(self) -> None:
        server = self._make_server(profile="full")
        tools = _send_rpc(server, {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})[0]["result"]["tools"]
        by_name = {t["name"]: t for t in tools}

        # Every tool has a non-empty human-readable title
        for name, tool in by_name.items():
            self.assertTrue(tool.get("title"), f"Missing title for {name}")
        self.assertEqual(default_tool_title("github_pr_diff"), "GitHub PR Diff")
        self.assertEqual(by_name["manage_toolsets"]["title"], "Manage Toolsets & Profile")

        # Key tools emit outputSchema
        for name in ("manage_toolsets", "run_verify", "job_start", "apply_patch", "apply_batch_patch", "git_inspect", "git_show"):
            self.assertIn("outputSchema", by_name[name], f"Missing outputSchema on {name}")

        # Unknown tool call returns actionable close-match suggestion
        unk = _send_rpc(
            server,
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "apply_patches", "arguments": {}},
            },
        )
        self.assertIn("error", unk[0])
        self.assertEqual(unk[0]["error"]["code"], -32602)
        self.assertIn("Did you mean:", unk[0]["error"]["message"])
        self.assertIn("apply_patch", unk[0]["error"]["message"])

        # ValueError during execution attaches recovery_hint with required fields
        bad_val = _send_rpc(
            server,
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "apply_patch", "arguments": {"project_dir": self.root}},
            },
        )
        self.assertTrue(bad_val[0]["result"]["isError"])
        self.assertIn("recovery_hint", bad_val[0]["result"]["structuredContent"])
        self.assertIn("file_path", bad_val[0]["result"]["structuredContent"]["recovery_hint"])

    def test_negative_boundaries_and_schema_examples(self) -> None:
        by_name = {t["name"]: t for t in self.registry.list_tools()}
        self.assertIn("Do NOT use", by_name["run_verify"]["description"])
        self.assertIn("job_start", by_name["run_verify"]["description"])
        self.assertIn("examples", by_name["run_verify"]["inputSchema"]["properties"]["args"])

        self.assertIn("Do NOT use", by_name["job_start"]["description"])
        self.assertIn("run_verify", by_name["job_start"]["description"])
        self.assertIn("examples", by_name["job_start"]["inputSchema"]["properties"]["args"])

        self.assertIn("apply_batch_patch", by_name["apply_patch"]["description"])
        self.assertIn("examples", by_name["apply_patch"]["inputSchema"]["properties"]["edits"])
        self.assertIn("apply_patch", by_name["apply_batch_patch"]["description"])

        self.assertIn("git_show", by_name["git_inspect"]["description"])
        self.assertIn("git_inspect", by_name["git_show"]["description"])
        self.assertIn("examples", by_name["git_show"]["inputSchema"]["properties"]["ref"])

        self.assertIn("task_claim", by_name["task_upsert"]["description"])
        self.assertIn("task_upsert", by_name["task_claim"]["description"])

    def test_config_and_cli_profile_precedence(self) -> None:
        cfg_file = Path(self.root) / "config.json"
        cfg_file.write_text(
            json.dumps({"allowed_roots": [self.root], "tool_profile": "reviewer", "enabled_toolsets": ["docker"]}),
            encoding="utf-8",
        )
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("CODELEASH_PROFILE", None)
            os.environ.pop("CODELEASH_TOOLSETS", None)
            cfg = load_config(config_path_override=str(cfg_file))
            self.assertEqual(cfg.tool_profile, "reviewer")
            self.assertEqual(cfg.enabled_toolsets, ["docker"])

            cfg_cli = load_config(
                config_path_override=str(cfg_file),
                cli_profile="planner",
                cli_toolsets=["github"],
            )
            self.assertEqual(cfg_cli.tool_profile, "planner")
            self.assertEqual(cfg_cli.enabled_toolsets, ["github"])

        # CLI --profile planner --list-tools filters stdout cleanly
        out = io.StringIO()
        with mock.patch("sys.stdout", out):
            rc = main(["--config", str(cfg_file), "--profile", "planner", "--list-tools"])
        self.assertEqual(rc, 0)
        listed = [ln.split(":", 1)[0] for ln in out.getvalue().splitlines() if ":" in ln]
        self.assertIn("plan_handoff_export", listed)
        self.assertNotIn("apply_patch", listed)

    def test_suggest_similar_tools_helper(self) -> None:
        matches = suggest_similar_tools("git_comit", sorted(TOOL_TOOLSETS.keys()))
        self.assertIn("git_commit", matches)
        self.assertEqual(VALID_PROFILES, frozenset(PROFILES.keys()))


if __name__ == "__main__":
    unittest.main()

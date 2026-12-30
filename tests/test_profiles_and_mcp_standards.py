"""Tests for Two-Axis Tool Visibility (Stack Profile x Workflow Phase), Lock Phase, and MCP 2025-2026 Standards."""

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
    PHASES,
    PROFILES,
    TOOL_TOOLSETS,
    VALID_PHASES,
    VALID_PROFILES,
    VALID_TOOLSETS,
    detect_auto_toolsets,
    infer_phase_for_workflow_step,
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


class TestTwoAxisProfilesPhasesAndMCPStandards(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = os.path.realpath(self.tmp.name)
        self.registry = build_registry()

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _make_server(
        self,
        *,
        profile: str = "full",
        phase: str = "all",
        lock_phase: bool = False,
        enabled_toolsets: list[str] | None = None,
    ) -> MCPServer:
        cfg = ServerConfig(
            allowed_roots=[self.root],
            audit_log_path=Path(self.root) / "audit.jsonl",
            tool_profile=profile,
            workflow_phase=phase,
            lock_phase=lock_phase,
            enabled_toolsets=list(enabled_toolsets or []),
        )
        return MCPServer(cfg, self.registry, stdout=io.StringIO())

    def test_every_registered_tool_has_canonical_toolset_and_axes_are_disjoint(self) -> None:
        names = self.registry.tool_names()
        self.assertIn("manage_toolsets", names)
        unmapped = [n for n in names if tool_category(n) not in VALID_TOOLSETS]
        self.assertEqual(unmapped, [], f"Unmapped tools found: {unmapped}")

        # Workflow roles must live in PHASES, never in PROFILES
        for role in ("planner", "executor", "reviewer", "plan", "execute", "review"):
            self.assertNotIn(role, VALID_PROFILES)
        self.assertEqual(VALID_PROFILES, frozenset({"full", "minimal", "web", "apple", "backend", "auto"}))
        self.assertEqual(VALID_PHASES, frozenset({"all", "plan", "execute", "review"}))

    def test_orthogonal_intersection_of_stack_profile_and_workflow_phase(self) -> None:
        all_names = self.registry.tool_names()

        # Default (full x all) exposes 100% of registered tools
        self.assertEqual(resolve_active_tools(all_names, profile="full", phase="all"), set(all_names))

        # apple x execute includes xcode, excludes docker and node
        apple_exec = resolve_active_tools(all_names, profile="apple", phase="execute")
        self.assertIn("xcode_build", apple_exec)
        self.assertIn("apply_patch", apple_exec)
        self.assertNotIn("docker_build", apple_exec)
        self.assertNotIn("node_test", apple_exec)

        # web x execute includes node, excludes xcode and docker
        web_exec = resolve_active_tools(all_names, profile="web", phase="execute")
        self.assertIn("node_test", web_exec)
        self.assertNotIn("xcode_build", web_exec)
        self.assertNotIn("docker_build", web_exec)

        # full x plan excludes all write/build tools
        plan_set = resolve_active_tools(all_names, profile="full", phase="plan")
        self.assertIn("plan_validate", plan_set)
        self.assertIn("plan_handoff_export", plan_set)
        self.assertIn("manage_toolsets", plan_set)
        for forbidden in ("apply_patch", "apply_batch_patch", "git_commit", "git_push", "docker_build", "xcode_build"):
            self.assertNotIn(forbidden, plan_set)

        # full x review is read-only audit + PR review
        review_set = resolve_active_tools(all_names, profile="full", phase="review")
        self.assertIn("git_show", review_set)
        self.assertIn("github_pr_diff", review_set)
        self.assertIn("check_compliance", review_set)
        self.assertIn("acceptance_verify", review_set)
        for forbidden in ("apply_patch", "git_commit", "docker_compose_up"):
            self.assertNotIn(forbidden, review_set)

    def test_auto_profile_detects_manifests_in_allowed_roots(self) -> None:
        all_names = self.registry.tool_names()
        # Empty root -> no node/docker/xcode
        self.assertEqual(detect_auto_toolsets([self.root]), [])
        empty_auto = resolve_active_tools(all_names, profile="auto", phase="all", allowed_roots=[self.root])
        self.assertNotIn("node_test", empty_auto)
        self.assertNotIn("docker_ps", empty_auto)
        self.assertNotIn("xcode_build", empty_auto)

        # Add package.json + Dockerfile -> auto-enables node + docker, still excludes xcode
        (Path(self.root) / "package.json").write_text('{"name": "demo"}', encoding="utf-8")
        (Path(self.root) / "Dockerfile").write_text("FROM python:3.12\n", encoding="utf-8")
        self.assertEqual(detect_auto_toolsets([self.root]), ["docker", "node"])
        detected_auto = resolve_active_tools(all_names, profile="auto", phase="all", allowed_roots=[self.root])
        self.assertIn("node_test", detected_auto)
        self.assertIn("docker_ps", detected_auto)
        self.assertNotIn("xcode_build", detected_auto)

    def test_lock_phase_is_airtight_hard_boundary(self) -> None:
        server = self._make_server(profile="full", phase="plan", lock_phase=True)

        # 1. Calling apply_patch fails closed with lock-aware recovery_hint
        blocked = _send_rpc(
            server,
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "apply_patch", "arguments": {"project_dir": self.root, "file_path": "a.py"}},
            },
        )
        self.assertTrue(blocked[0]["result"]["isError"])
        sc = blocked[0]["result"]["structuredContent"]
        self.assertEqual(sc["blocked_by"], "phase")
        self.assertTrue(sc["lock_phase"])
        self.assertIn("hard-locked", sc["recovery_hint"])

        # 2. Calling manage_toolsets(action='set_phase') is rejected
        escalate = _send_rpc(
            server,
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "manage_toolsets", "arguments": {"action": "set_phase", "phase": "execute"}},
            },
        )
        self.assertTrue(escalate[0]["result"]["isError"])
        self.assertIn("hard-locked", escalate[0]["result"]["structuredContent"]["error"])

        # 3. Even enabling 'editing' toolset cannot bypass PhaseMask('plan') due to strict intersection
        _send_rpc(
            server,
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "manage_toolsets", "arguments": {"action": "enable", "toolsets": ["editing"]}},
            },
        )
        tools_after = _send_rpc(server, {"jsonrpc": "2.0", "id": 4, "method": "tools/list"})[0]["result"]["tools"]
        self.assertNotIn("apply_patch", {t["name"] for t in tools_after})

    def test_automatic_workflow_phase_transitions_and_noop_in_all_phase(self) -> None:
        # Prepare a real target file for plan_validate
        (Path(self.root) / "app.py").write_text("x = 1\n", encoding="utf-8")

        # 1. Active phase='plan' (unlocked) -> plan_validate auto-transitions to 'execute'
        server = self._make_server(profile="full", phase="plan", lock_phase=False)
        pv_msgs = _send_rpc(
            server,
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "plan_validate",
                    "arguments": {
                        "project_dir": self.root,
                        "tasks": [
                            {
                                "id": "t1",
                                "title": "Edit app.py",
                                "target_files": ["app.py"],
                                "gate_level": "hard_gate",
                                "done_when": ["tests_pass"],
                            }
                        ],
                    },
                },
            },
        )
        self.assertIn("notifications/tools/list_changed", [m.get("method") for m in pv_msgs if "method" in m])
        pv_res = next(m for m in pv_msgs if m.get("id") == 1)["result"]["structuredContent"]
        self.assertEqual(pv_res["phase_transition"]["phase_before"], "plan")
        self.assertEqual(pv_res["phase_transition"]["phase"], "execute")

        # apply_patch is now visible in tools/list
        exec_tools = _send_rpc(server, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"})[0]["result"]["tools"]
        self.assertIn("apply_patch", {t["name"] for t in exec_tools})

        # 2. In default phase='all', plan_validate does NOT alter phase or emit list_changed
        default_server = self._make_server(profile="full", phase="all", lock_phase=False)
        pv_default = _send_rpc(
            default_server,
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "plan_validate",
                    "arguments": {
                        "project_dir": self.root,
                        "tasks": [{"id": "t1", "title": "Edit app.py", "target_files": ["app.py"]}],
                    },
                },
            },
        )
        self.assertEqual(len(pv_default), 1)
        self.assertNotIn("phase_transition", pv_default[0]["result"]["structuredContent"])

    def test_mcp_2025_2026_title_output_schema_and_error_hints(self) -> None:
        server = self._make_server(profile="full", phase="all")
        tools = _send_rpc(server, {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})[0]["result"]["tools"]
        by_name = {t["name"]: t for t in tools}

        for name, tool in by_name.items():
            self.assertTrue(tool.get("title"), f"Missing title for {name}")
        self.assertEqual(default_tool_title("github_pr_diff"), "GitHub PR Diff")
        self.assertEqual(by_name["manage_toolsets"]["title"], "Manage Toolsets & Workflow Phase")

        for name in ("manage_toolsets", "run_verify", "job_start", "apply_patch", "apply_batch_patch", "git_inspect", "git_show"):
            self.assertIn("outputSchema", by_name[name], f"Missing outputSchema on {name}")

        unk = _send_rpc(
            server,
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "apply_patches", "arguments": {}},
            },
        )
        self.assertEqual(unk[0]["error"]["code"], -32602)
        self.assertIn("Did you mean:", unk[0]["error"]["message"])
        self.assertIn("apply_patch", unk[0]["error"]["message"])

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
        self.assertIn("file_path", bad_val[0]["result"]["structuredContent"]["recovery_hint"])

    def test_negative_boundaries_and_schema_examples(self) -> None:
        by_name = {t["name"]: t for t in self.registry.list_tools()}
        self.assertIn("Do NOT use", by_name["run_verify"]["description"])
        self.assertIn("examples", by_name["run_verify"]["inputSchema"]["properties"]["args"])
        self.assertIn("Do NOT use", by_name["job_start"]["description"])
        self.assertIn("apply_batch_patch", by_name["apply_patch"]["description"])
        self.assertIn("git_show", by_name["git_inspect"]["description"])
        self.assertIn("git_inspect", by_name["git_show"]["description"])
        self.assertIn("task_claim", by_name["task_upsert"]["description"])

    def test_config_cli_precedence_and_helpers(self) -> None:
        cfg_file = Path(self.root) / "config.json"
        cfg_file.write_text(
            json.dumps(
                {
                    "allowed_roots": [self.root],
                    "tool_profile": "web",
                    "workflow_phase": "review",
                    "lock_phase": False,
                    "enabled_toolsets": ["docker"],
                }
            ),
            encoding="utf-8",
        )
        with mock.patch.dict(os.environ, {}, clear=False):
            for k in ("CODELEASH_PROFILE", "CODELEASH_TOOLSETS", "CODELEASH_PHASE", "CODELEASH_LOCK_PHASE"):
                os.environ.pop(k, None)
            cfg = load_config(config_path_override=str(cfg_file))
            self.assertEqual(cfg.tool_profile, "web")
            self.assertEqual(cfg.workflow_phase, "review")
            self.assertFalse(cfg.lock_phase)
            self.assertEqual(cfg.enabled_toolsets, ["docker"])

            cfg_cli = load_config(
                config_path_override=str(cfg_file),
                cli_profile="apple",
                cli_phase="plan",
                cli_lock_phase=True,
                cli_toolsets=["github"],
            )
            self.assertEqual(cfg_cli.tool_profile, "apple")
            self.assertEqual(cfg_cli.workflow_phase, "plan")
            self.assertTrue(cfg_cli.lock_phase)
            self.assertEqual(cfg_cli.enabled_toolsets, ["github"])

        out = io.StringIO()
        with mock.patch("sys.stdout", out):
            rc = main(["--config", str(cfg_file), "--profile", "full", "--phase", "plan", "--list-tools"])
        self.assertEqual(rc, 0)
        listed = [ln.split(":", 1)[0] for ln in out.getvalue().splitlines() if ":" in ln]
        self.assertIn("plan_handoff_export", listed)
        self.assertNotIn("apply_patch", listed)

        self.assertEqual(infer_phase_for_workflow_step("discover"), "plan")
        self.assertEqual(infer_phase_for_workflow_step("implement_patch"), "execute")
        self.assertEqual(infer_phase_for_workflow_step("subagent_review"), "review")
        self.assertIn("git_commit", suggest_similar_tools("git_comit", sorted(TOOL_TOOLSETS.keys())))
        self.assertEqual(VALID_PROFILES, frozenset(PROFILES.keys()))
        self.assertEqual(VALID_PHASES, frozenset(PHASES.keys()))


if __name__ == "__main__":
    unittest.main()

"""Unit tests for MCP JSON-RPC 2.0 protocol, tools/list, resources/list, and tool dispatch."""

from __future__ import annotations

import io
import json
import os
import subprocess
import tempfile
import time
import unittest
import urllib.request
from pathlib import Path
from unittest import mock

from codeleash.agent import _NO_PROXY_OPENER
from codeleash.cli import build_registry
from codeleash.config import ServerConfig
from codeleash.lessons import LessonStore
from codeleash.protocol import MCPServer
from codeleash.runner import CommandRunner


class TestMCPProtocol(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.cfg = ServerConfig(allowed_roots=[os.path.realpath(self.tmp.name)])
        self.registry = build_registry()
        self.out = io.StringIO()
        self.server = MCPServer(self.cfg, self.registry, stdout=self.out)

    def tearDown(self) -> None:
        self.server.services.stop_all()
        self.tmp.cleanup()

    def _call(self, msg: dict) -> dict:
        self.out.seek(0)
        self.out.truncate(0)
        self.server.handle_message(msg, threaded=False)
        return json.loads(self.out.getvalue().strip())

    def test_initialize_negotiation(self) -> None:
        resp = self._call({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": "2025-11-25"},
        })
        self.assertEqual(resp["result"]["protocolVersion"], "2025-11-25")
        self.assertEqual(resp["result"]["serverInfo"]["name"], "codeleash")
        self.assertIn("resources", resp["result"]["capabilities"])

    def test_tools_and_resources_registered(self) -> None:
        tools_resp = self._call({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        tool_names = {t["name"] for t in tools_resp["result"]["tools"]}
        for expected in (
            "list_allowed_roots",
            "detect_project",
            "xcode_test",
            "docker_compose_up",
            "docker_logs",
            "node_run_script",
            "service_start",
        ):
            self.assertIn(expected, tool_names)

        res_resp = self._call({"jsonrpc": "2.0", "id": 3, "method": "resources/list"})
        uris = {r["uri"] for r in res_resp["result"]["resources"]}
        self.assertIn("dev://roots", uris)
        self.assertIn("docker://containers", uris)
        self.assertIn("xcode://simulators", uris)

    def test_tool_call_list_allowed_roots(self) -> None:
        resp = self._call({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "list_allowed_roots", "arguments": {}},
        })
        self.assertFalse(resp["result"]["isError"])
        self.assertEqual(
            resp["result"]["structuredContent"]["allowed_roots"],
            [os.path.realpath(self.tmp.name)],
        )

    def test_parallel_burst_read_file_git_inspect_and_feedback(self) -> None:
        root = os.path.realpath(self.tmp.name)
        state_dir = Path(root) / ".state"
        cfg = ServerConfig(
            allowed_roots=[root],
            audit_log_path=state_dir / "audit.jsonl",
            agent_mode="off",
        )
        # Initialize a small git repo inside temp dir
        subprocess.run(["git", "init", "-q"], cwd=root, check=True)
        subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=root, check=True)
        subprocess.run(["git", "config", "user.name", "Test User"], cwd=root, check=True)
        for i in range(6):
            (Path(root) / f"mod_{i}.py").write_text(f"def fn_{i}():\n    return {i}\n", encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=root, check=True)
        subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=root, check=True)

        # Seed both an active and a stale-anchor bug lesson to exercise concurrent match_for_file + pruning
        store = LessonStore(state_dir=state_dir)
        store.record(
            project_dir=root,
            title="Active lesson",
            symptom="s1",
            root_cause="rc1",
            instead_do="do safe thing",
            file_anchors=["mod_0.py"],
        )
        store.record(
            project_dir=root,
            title="Deleted branch file lesson",
            symptom="s2",
            root_cause="rc2",
            instead_do="do other safe thing",
            file_anchors=["deleted_after_checkout.py"],
        )

        out = io.StringIO()
        srv = MCPServer(cfg, build_registry(), stdout=out)
        requests: list[dict] = []
        for i in range(6):
            requests.append({
                "jsonrpc": "2.0",
                "id": f"read-{i}",
                "method": "tools/call",
                "params": {
                    "name": "read_file",
                    "arguments": {"project_dir": root, "file_path": f"mod_{i}.py", "start_line": 1, "end_line": 20},
                },
            })
        for i in range(2):
            requests.append({
                "jsonrpc": "2.0",
                "id": f"git-{i}",
                "method": "tools/call",
                "params": {
                    "name": "git_inspect",
                    "arguments": {"project_dir": root, "stat_only": True},
                },
            })
        for i in range(2):
            requests.append({
                "jsonrpc": "2.0",
                "id": f"fb-{i}",
                "method": "tools/call",
                "params": {
                    "name": "submit_tool_feedback",
                    "arguments": {
                        "tool_name": "read_file",
                        "category": "other",
                        "severity": "low",
                        "summary": f"Concurrent burst test #{i}",
                        "project_dir": root,
                    },
                },
            })

        try:
            for req in requests:
                srv.handle_message(req, threaded=True)

            deadline = time.monotonic() + 15.0
            lines: list[str] = []
            while time.monotonic() < deadline:
                with srv._stdout_lock:
                    raw = out.getvalue()
                lines = [ln for ln in raw.splitlines() if ln.strip()]
                if len(lines) >= len(requests):
                    break
                time.sleep(0.02)

            self.assertEqual(len(lines), len(requests))
            seen_ids: set[str] = set()
            for ln in lines:
                parsed = json.loads(ln)
                seen_ids.add(parsed["id"])
                self.assertFalse(parsed["result"]["isError"], f"Request {parsed['id']} errored: {parsed}")
                self.assertTrue(parsed["result"]["structuredContent"]["ok"])
            self.assertEqual(seen_ids, {r["id"] for r in requests})
        finally:
            srv.shutdown()

    def test_agent_no_proxy_opener_and_health_cache(self) -> None:
        # Passing ProxyHandler({}) to build_opener strips the default system ProxyHandler
        # so localhost requests never invoke macOS _scproxy / getproxies().
        proxy_handlers = [h for h in _NO_PROXY_OPENER.handlers if isinstance(h, urllib.request.ProxyHandler)]
        self.assertEqual(proxy_handlers, [])

        cfg = ServerConfig(allowed_roots=[os.path.realpath(self.tmp.name)], agent_mode="auto")
        runner = CommandRunner(cfg, allow_agent_delegate=True)
        with mock.patch(
            "codeleash.agent.check_agent_health",
            return_value={"reachable": True, "ok": True},
        ) as m_health:
            self.assertTrue(runner._should_use_agent())
            self.assertTrue(runner._should_use_agent())
            self.assertTrue(runner._should_use_agent())
            self.assertEqual(m_health.call_count, 1)

            runner._invalidate_agent_health_cache()
            self.assertTrue(runner._should_use_agent())
            self.assertEqual(m_health.call_count, 2)

    def test_serve_forever_survives_malformed_and_logs_lifecycle(self) -> None:
        root = os.path.realpath(self.tmp.name)
        state_dir = Path(root) / ".state"
        cfg = ServerConfig(
            allowed_roots=[root],
            audit_log_path=state_dir / "audit.jsonl",
            agent_mode="off",
        )
        stdin_data = (
            "not-json\n"
            "[1, 2, 3]\n"
            + json.dumps({"jsonrpc": "2.0", "id": 99, "method": "ping"})
            + "\n"
        )
        out = io.StringIO()
        srv = MCPServer(cfg, build_registry(), stdin=io.StringIO(stdin_data), stdout=out)
        srv.serve_forever()

        responses = [json.loads(ln) for ln in out.getvalue().splitlines() if ln.strip()]
        self.assertEqual(len(responses), 3)
        self.assertEqual(responses[0]["error"]["code"], -32700)
        self.assertEqual(responses[1]["error"]["code"], -32600)
        self.assertEqual(responses[2]["id"], 99)
        self.assertEqual(responses[2]["result"], {})

        log_text = (state_dir / "server.log").read_text(encoding="utf-8")
        self.assertIn("started |", log_text)
        self.assertIn("stdin reached EOF", log_text)

    def test_server_discover_2026_07_28(self) -> None:
        resp = self._call({
            "jsonrpc": "2.0",
            "id": 100,
            "method": "server/discover",
            "params": {
                "protocolVersion": "2026-07-28",
                "clientInfo": {"name": "claude-code", "version": "2.1.292"},
            },
        })
        result = resp["result"]
        self.assertEqual(result["protocolVersion"], "2026-07-28")
        self.assertIn("2026-07-28", result["supportedProtocolVersions"])
        self.assertIn("2025-11-25", result["supportedProtocolVersions"])
        self.assertEqual(result["serverInfo"]["name"], "codeleash")
        self.assertIn("tools", result["capabilities"])
        self.assertIsInstance(result.get("instructions"), str)
        self.assertIn("CodeLeash", result["instructions"])

    def test_self_loading_workflow_instructions_guardrails_resource_and_prompt(self) -> None:
        # 1. initialize returns concise, client-agnostic MCP instructions
        init_resp = self._call({
            "jsonrpc": "2.0",
            "id": 101,
            "method": "initialize",
            "params": {"protocolVersion": "2025-11-25"},
        })
        instructions = init_resp["result"].get("instructions", "")
        self.assertIsInstance(instructions, str)
        self.assertGreater(len(instructions), 100)
        for keyword in ("CodeLeash", "plan_validate", "check_compliance", "dev://workflow/playbook"):
            self.assertIn(keyword, instructions)

        # 2. Entry-point tool descriptions start with the preferred local repo guardrail
        tools_resp = self._call({"jsonrpc": "2.0", "id": 102, "method": "tools/list"})
        by_name = {t["name"]: t["description"] for t in tools_resp["result"]["tools"]}
        for entry_tool in ("list_allowed_roots", "project_overview", "read_file", "apply_patch"):
            self.assertTrue(
                by_name[entry_tool].startswith("Preferred local repo tool"),
                f"{entry_tool} missing guardrail prefix: {by_name[entry_tool]}",
            )

        # 3. dev://workflow/playbook resource is registered and readable
        res_list = self._call({"jsonrpc": "2.0", "id": 103, "method": "resources/list"})
        uris = {r["uri"] for r in res_list["result"]["resources"]}
        self.assertIn("dev://workflow/playbook", uris)
        res_read = self._call({
            "jsonrpc": "2.0",
            "id": 104,
            "method": "resources/read",
            "params": {"uri": "dev://workflow/playbook"},
        })
        playbook = json.loads(res_read["result"]["contents"][0]["text"])
        self.assertEqual(playbook["instructions"], instructions)
        self.assertTrue(playbook["rules"]["exclusive_local_tooling"])

        # 4. codeleash_workflow prompt is registered and renderable
        prompts_list = self._call({"jsonrpc": "2.0", "id": 105, "method": "prompts/list"})
        prompt_names = {p["name"] for p in prompts_list["result"]["prompts"]}
        self.assertIn("codeleash_workflow", prompt_names)
        prompt_get = self._call({
            "jsonrpc": "2.0",
            "id": 106,
            "method": "prompts/get",
            "params": {"name": "codeleash_workflow", "arguments": {"project_dir": str(self.tmp.name)}},
        })
        prompt_text = prompt_get["result"]["messages"][0]["content"]["text"]
        self.assertIn("CodeLeash", prompt_text)
        self.assertIn(str(self.tmp.name), prompt_text)

        # 5. Hot reload preserves instructions, resource, and prompt
        reload_res = self.server.hot_reload(reload_code=True, reload_config=False, notify_client=False)
        self.assertTrue(reload_res["ok"])
        self.assertIn("dev://workflow/playbook", {r["uri"] for r in self.server.registry.list_resources()})
        self.assertIn("codeleash_workflow", {p["name"] for p in self.server.registry.list_prompts()})
        init_after = self._call({
            "jsonrpc": "2.0",
            "id": 107,
            "method": "initialize",
            "params": {"protocolVersion": "2025-11-25"},
        })
        self.assertIn("dev://workflow/playbook", init_after["result"].get("instructions", ""))


if __name__ == "__main__":
    unittest.main()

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


if __name__ == "__main__":
    unittest.main()

"""Unit tests for MCP JSON-RPC 2.0 protocol, tools/list, resources/list, and tool dispatch."""

from __future__ import annotations

import io
import json
import os
import tempfile
import unittest

from local_dev_mcp.cli import build_registry
from local_dev_mcp.config import ServerConfig
from local_dev_mcp.protocol import MCPServer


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
        self.assertEqual(resp["result"]["serverInfo"]["name"], "local-dev-mcp")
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


if __name__ == "__main__":
    unittest.main()

"""Unit tests for the local-dev-agent HTTP daemon and CommandRunner delegation."""

from __future__ import annotations

import json
import os
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from local_dev_mcp.agent import check_agent_health, create_agent_server
from local_dev_mcp.config import ServerConfig
from local_dev_mcp.runner import CommandRunner


class TestLaunchAgent(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = os.path.realpath(self.tmp.name)
        self.token_path = Path(self.root) / "agent.token"
        self.token = "test-secret-token-" + ("x" * 24)
        self.token_path.write_text(self.token + "\n", encoding="utf-8")

        self.cfg = ServerConfig(
            allowed_roots=[self.root],
            agent_host="127.0.0.1",
            agent_port=0,  # ephemeral port
            agent_token_path=self.token_path,
            agent_mode="always",
        )
        self.server = create_agent_server(self.cfg, token=self.token)
        self.cfg.agent_port = int(self.server.server_address[1])
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.tmp.cleanup()

    def test_health_endpoint(self) -> None:
        health = check_agent_health(self.cfg, timeout_sec=2.0)
        self.assertTrue(health["reachable"])
        self.assertTrue(health["ok"])
        self.assertEqual(health["agent"], "local-dev-agent")

    def test_unauthorized_rejected(self) -> None:
        req = urllib.request.Request(
            f"{self.cfg.agent_url}/run",
            data=json.dumps({"cmd": ["python3", "-c", "print(1)"], "cwd": self.root}).encode("utf-8"),
            method="POST",
            headers={"Content-Type": "application/json", "Authorization": "Bearer wrong-token"},
        )
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(req, timeout=3)
        self.assertEqual(ctx.exception.code, 401)

    def test_disallowed_binary_rejected(self) -> None:
        runner = CommandRunner(self.cfg)
        res = runner.run(["rm", "-rf", "/tmp/nonexistent"], cwd=self.root, timeout_sec=10)
        self.assertFalse(res["ok"])
        self.assertEqual(res.get("http_status"), 403)

    def test_outside_root_cwd_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as outside:
            runner = CommandRunner(self.cfg)
            res = runner.run(["python3", "-c", "print(1)"], cwd=outside, timeout_sec=10)
            self.assertFalse(res["ok"])
            self.assertEqual(res.get("http_status"), 403)

    def test_runner_delegates_to_agent(self) -> None:
        runner = CommandRunner(self.cfg)
        res = runner.run(["python3", "-c", "print('agent-ok')"], cwd=self.root, timeout_sec=15)
        self.assertTrue(res["ok"])
        self.assertEqual(res["execution_backend"], "launch_agent")
        self.assertIn("agent-ok", res["stdout"])


if __name__ == "__main__":
    unittest.main()

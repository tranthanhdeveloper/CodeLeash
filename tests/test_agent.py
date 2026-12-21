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
            audit_log_path=Path(self.root) / "_state" / "audit.jsonl",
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

    def test_persistent_agent_jobs_survive_client_restart(self) -> None:
        from local_dev_mcp.agent import call_agent_job_list, call_agent_job_start, call_agent_job_status
        from local_dev_mcp.jobs import JobManager

        started = call_agent_job_start(
            self.cfg,
            {
                "name": "agent-async-smoke",
                "cmd": ["python3", "-c", "import time; time.sleep(0.2); print('agent-job-ok')"],
                "cwd": self.root,
                "timeout_sec": 30,
                "initial_wait_sec": 0,
            },
            timeout_sec=15,
        )
        self.assertTrue(started["ok"])
        job_id = started["job_id"]
        self.assertTrue(job_id.startswith("job_"))

        # Poll via HTTP /jobs/status directly
        done = call_agent_job_status(self.cfg, job_id, wait_sec=5)
        self.assertTrue(done["ok"])
        self.assertEqual(done["status"], "done")
        self.assertEqual(done["exit_code"], 0)
        self.assertTrue(any("agent-job-ok" in ln for ln in done["tail_logs"]))

        # Verify /jobs/list exposes the job
        listed = call_agent_job_list(self.cfg)
        self.assertTrue(any(item.get("job_id") == job_id for item in listed))

        # Simulate brand-new MCP stdio process with empty in-memory JobManager & fresh state dir
        client_cfg = ServerConfig(
            allowed_roots=[self.root],
            audit_log_path=Path(self.root) / "_client_state" / "audit.jsonl",
            agent_host=self.cfg.agent_host,
            agent_port=self.cfg.agent_port,
            agent_token_path=self.token_path,
            agent_mode="always",
        )
        fresh_jm = JobManager(client_cfg)
        recovered = fresh_jm.status(job_id, wait_sec=2)
        self.assertTrue(recovered["ok"])
        self.assertEqual(recovered["status"], "done")
        self.assertEqual(recovered["execution_backend"], "launch_agent")
        self.assertEqual(recovered["exit_code"], 0)

    def test_cli_smoke_test_against_live_agent(self) -> None:
        from local_dev_mcp.cli import run_smoke_test

        client_cfg = ServerConfig(
            allowed_roots=[self.root],
            audit_log_path=Path(self.root) / "_smoke_state" / "audit.jsonl",
            agent_host=self.cfg.agent_host,
            agent_port=self.cfg.agent_port,
            agent_token_path=self.token_path,
            agent_mode="always",
        )
        rc = run_smoke_test(client_cfg, cwd_hint=self.root)
        self.assertEqual(rc, 0)


if __name__ == "__main__":
    unittest.main()

"""Unit tests for asynchronous long-running JobManager and job_* MCP tools."""

from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
from pathlib import Path

from local_dev_mcp.cli import build_registry
from local_dev_mcp.config import ServerConfig
from local_dev_mcp.protocol import MCPServer


class TestAsyncJobs(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(os.path.realpath(self.tmp.name))
        self.state_dir = self.root / "_state"
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.project = self.root / "repo"
        self.project.mkdir(parents=True, exist_ok=True)

        # Create a repo-local verification script simulating .agent/rules/run_checks.py
        rules_dir = self.project / ".agent" / "rules"
        rules_dir.mkdir(parents=True, exist_ok=True)
        (rules_dir / "run_checks.py").write_text(
            "import sys, time\n"
            "mode = sys.argv[1] if len(sys.argv) > 1 else 'fast'\n"
            "if mode == 'slow':\n"
            "    print('Stage 1: running tests...', flush=True)\n"
            "    time.sleep(0.4)\n"
            "    print('3000 passed (0 failed)', flush=True)\n"
            "elif mode == 'sleep':\n"
            "    print('Sleeping...', flush=True)\n"
            "    time.sleep(10)\n"
            "else:\n"
            "    print('PASS (0 errors)', flush=True)\n",
            encoding="utf-8",
        )

        self.cfg = ServerConfig(
            allowed_roots=[str(self.project)],
            audit_log_path=self.state_dir / "audit.jsonl",
        )
        self.registry = build_registry()
        self.out = io.StringIO()
        self.server = MCPServer(self.cfg, self.registry, stdout=self.out)

    def tearDown(self) -> None:
        self.server.shutdown()
        self.tmp.cleanup()

    def _call(self, name: str, arguments: dict) -> dict:
        self.out.seek(0)
        self.out.truncate(0)
        self.server.handle_message(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": arguments}},
            threaded=False,
        )
        return json.loads(self.out.getvalue().strip())["result"]["structuredContent"]

    def test_async_job_start_poll_and_log_file(self) -> None:
        # Start slow script without waiting so it returns status='running' immediately
        started = self._call(
            "job_start",
            {
                "project_dir": str(self.project),
                "binary": "python3",
                "args": [".agent/rules/run_checks.py", "slow"],
                "initial_wait_sec": 0,
            },
        )
        self.assertTrue(started["ok"])
        self.assertIn(started["status"], ("running", "done"))
        job_id = started["job_id"]

        # Poll with wait_sec=5 -> completes cleanly and captures full output
        done = self._call("job_status", {"job_id": job_id, "wait_sec": 5})
        self.assertTrue(done["ok"])
        self.assertEqual(done["status"], "done")
        self.assertEqual(done["exit_code"], 0)
        self.assertTrue(any("3000 passed" in ln for ln in done["tail_logs"]))
        self.assertTrue(Path(done["log_path"]).is_file())

        listed = self._call("job_list", {})
        self.assertTrue(listed["ok"])
        self.assertGreaterEqual(listed["count"], 1)

    def test_job_cancel_stops_running_process(self) -> None:
        started = self._call(
            "job_start",
            {
                "project_dir": str(self.project),
                "binary": "python3",
                "args": [".agent/rules/run_checks.py", "sleep"],
                "initial_wait_sec": 0,
            },
        )
        self.assertEqual(started["status"], "running")
        cancelled = self._call("job_cancel", {"job_id": started["job_id"]})
        self.assertEqual(cancelled["status"], "cancelled")

    def test_blocks_python_dash_c_injection(self) -> None:
        res = self._call(
            "job_start",
            {
                "project_dir": str(self.project),
                "binary": "python3",
                "args": ["-c", "print('hack')"],
            },
        )
        self.assertFalse(res["ok"])
        self.assertIn("blocked", res["error"])


if __name__ == "__main__":
    unittest.main()

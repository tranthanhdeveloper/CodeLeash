"""Unit tests for the local CodeLeash Mission Control Web Dashboard."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import urlopen

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from codeleash.config import ServerConfig
from codeleash.dashboard import DashboardServer, build_dashboard_snapshot
from codeleash.workflow import WorkflowStore


class TestDashboard(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="codeleash_dash_test_")
        self.root = Path(self._tmp.name).resolve()
        self.state_dir = self.root / "state"
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.repo = self.root / "repo"
        self.repo.mkdir(parents=True, exist_ok=True)
        self.cfg = ServerConfig(
            allowed_roots=[str(self.repo)],
            audit_log_path=self.state_dir / "audit.jsonl",
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_dashboard_http_endpoints_and_security(self) -> None:
        store = WorkflowStore(state_dir=self.state_dir)
        store.upsert_spec(
            project_dir=str(self.repo),
            conversation_id="conv_dash_1",
            problem_statement="Observe tasks visually",
            acceptance_criteria=[{"id": "AC-1", "title": "Shows lifecycle stepper"}],
            status="approved",
        )
        store.upsert_task(
            project_dir=str(self.repo),
            conversation_id="conv_dash_1",
            title="Build UI",
            status="in_progress",
            gate_level="hard_gate",
        )
        jobs_dir = self.state_dir / "jobs"
        jobs_dir.mkdir(parents=True, exist_ok=True)
        (jobs_dir / "job_12345_abc.json").write_text(
            json.dumps({"job_id": "job_12345_abc", "name": "unit-suite", "status": "done", "exit_code": 0, "started_at": 100.0, "finished_at": 105.0}),
            encoding="utf-8",
        )
        (jobs_dir / "job_12345_abc.log").write_text("line 1\nALL TESTS OK\n", encoding="utf-8")

        snap = build_dashboard_snapshot(self.cfg, include_agent_health=False)
        self.assertTrue(snap["ok"])
        self.assertEqual(snap["kpis"]["active_conversations"], 1)
        self.assertEqual(snap["kpis"]["open_tasks"], 1)
        self.assertEqual(snap["conversations"][0]["lifecycle_phase"], "critique")

        srv = DashboardServer(self.cfg, port=0)
        url, _port = srv.start_background()
        try:
            with urlopen(f"{url}/", timeout=5) as resp:
                html = resp.read().decode("utf-8")
                self.assertEqual(resp.status, 200)
                self.assertIn("CodeLeash Mission Control", html)

            with urlopen(f"{url}/api/snapshot", timeout=5) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                self.assertTrue(data["ok"])
                self.assertEqual(len(data["jobs"]), 1)

            with urlopen(f"{url}/api/conversations/conv_dash_1", timeout=5) as resp:
                conv_data = json.loads(resp.read().decode("utf-8"))
                self.assertTrue(conv_data["ok"])
                self.assertEqual(conv_data["lifecycle"]["phase"], "critique")

            with urlopen(f"{url}/api/jobs/job_12345_abc/logs", timeout=5) as resp:
                log_data = json.loads(resp.read().decode("utf-8"))
                self.assertTrue(log_data["ok"])
                self.assertIn("ALL TESTS OK", log_data["lines"])

            # Path traversal in job_id must be rejected (404)
            with self.assertRaises(HTTPError) as ctx:
                urlopen(f"{url}/api/jobs/..%2F..%2Fetc%2Fpasswd/logs", timeout=5)
            self.assertEqual(ctx.exception.code, 404)
        finally:
            srv.stop()


if __name__ == "__main__":
    unittest.main()

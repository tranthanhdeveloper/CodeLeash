"""Unit tests for asynchronous long-running JobManager and job_* MCP tools."""

from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
from pathlib import Path

from codeleash.cli import build_registry
from codeleash.config import ServerConfig
from codeleash.protocol import MCPServer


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
        self.assertEqual(started["next_action"]["args"]["wait_sec"], 12)
        cancelled = self._call("job_cancel", {"job_id": started["job_id"]})
        self.assertTrue(cancelled["ok"])
        self.assertTrue(cancelled["cancelled"])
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

    def test_docker_job_delegates_to_launch_agent_and_survives_restart(self) -> None:
        from unittest import mock
        from codeleash.jobs import JobManager

        cfg = ServerConfig(
            allowed_roots=[str(self.project)],
            audit_log_path=self.state_dir / "audit.jsonl",
            agent_mode="always",
        )
        jm1 = JobManager(cfg)
        captured_start: list[dict] = []
        captured_status: list[str] = []
        fake_log = self.state_dir / "jobs" / "job_1797856417_a751b8.log"
        fake_log.parent.mkdir(parents=True, exist_ok=True)
        fake_log.write_text("Step 1/2 : FROM python:3.12\nSuccessfully built abc123\n", encoding="utf-8")

        def _fake_agent_job_start(_cfg, payload, timeout_sec):
            captured_start.append(payload)
            return {
                "ok": True,
                "job_id": "job_1797856417_a751b8",
                "name": payload["name"],
                "status": "running",
                "execution_backend": "local",
                "exit_code": None,
                "duration_sec": 0.1,
                "cwd": payload["cwd"],
                "command": payload["cmd"],
                "total_log_lines": 1,
                "log_path": str(fake_log),
                "error_highlights": [],
                "tail_logs": ["Step 1/2 : FROM python:3.12"],
            }

        def _fake_agent_job_status(_cfg, job_id, *, wait_sec=25, tail_lines=80):
            captured_status.append(job_id)
            return {
                "ok": True,
                "job_id": job_id,
                "name": "docker build",
                "status": "done",
                "execution_backend": "local",
                "exit_code": 0,
                "duration_sec": 1.2,
                "cwd": str(self.project),
                "command": ["docker", "build", "-t", "demo:latest", "."],
                "total_log_lines": 2,
                "log_path": str(fake_log),
                "error_highlights": [],
                "tail_logs": ["Step 1/2 : FROM python:3.12", "Successfully built abc123"],
            }

        with mock.patch("codeleash.agent.call_agent_job_start", side_effect=_fake_agent_job_start):
            started = jm1.start(
                name="docker build",
                cmd=["docker", "build", "-t", "demo:latest", "."],
                cwd=str(self.project),
                initial_wait_sec=0,
            )
        self.assertTrue(started["ok"])
        self.assertEqual(started["execution_backend"], "launch_agent")
        self.assertEqual(started["status"], "running")
        self.assertEqual(started["job_id"], "job_1797856417_a751b8")
        self.assertEqual(len(captured_start), 1)
        self.assertEqual(captured_start[0]["cmd"][0], "docker")

        # Simulate MCP server restart / process recycling: poll from a brand-new JobManager instance!
        jm2 = JobManager(cfg)
        with mock.patch("codeleash.agent.call_agent_job_status", side_effect=_fake_agent_job_status):
            done = jm2.status("job_1797856417_a751b8", wait_sec=5)
        self.assertTrue(done["ok"])
        self.assertEqual(done["execution_backend"], "launch_agent")
        self.assertEqual(done["status"], "done")
        self.assertEqual(done["exit_code"], 0)
        self.assertTrue(any("Successfully built" in ln for ln in done["tail_logs"]))
        self.assertEqual(captured_status, ["job_1797856417_a751b8"])

    def test_job_status_survives_job_manager_restart_from_disk(self) -> None:
        from codeleash.jobs import JobManager

        jm1 = JobManager(self.cfg)
        started = jm1.start(
            name="fast check",
            cmd=["python3", ".agent/rules/run_checks.py", "fast"],
            cwd=str(self.project),
            initial_wait_sec=5,
        )
        self.assertEqual(started["status"], "done")
        job_id = started["job_id"]

        # Brand-new JobManager with empty in-memory dict recovers state from disk
        jm2 = JobManager(self.cfg)
        restored = jm2.status(job_id, wait_sec=0)
        self.assertTrue(restored["ok"])
        self.assertEqual(restored["status"], "done")
        self.assertEqual(restored["exit_code"], 0)
        self.assertTrue(restored.get("restored_from_disk"))
        self.assertTrue(any("PASS" in ln for ln in restored["tail_logs"]))

    def test_launch_agent_404_falls_back_to_legacy_run(self) -> None:
        from unittest import mock
        from codeleash.jobs import JobManager

        cfg = ServerConfig(
            allowed_roots=[str(self.project)],
            audit_log_path=self.state_dir / "audit.jsonl",
            agent_mode="always",
        )
        jm = JobManager(cfg)
        captured: list[dict] = []

        def _fake_404(_cfg, _payload, timeout_sec):
            return {"ok": False, "http_status": 404, "error": "not found"}

        def _fake_agent_run(_cfg, payload, timeout_sec):
            captured.append(payload)
            return {
                "ok": True,
                "exit_code": 0,
                "stdout": "Step 1/2 : FROM python:3.12\nSuccessfully built legacy123\n",
                "stderr": "",
            }

        with mock.patch("codeleash.agent.call_agent_job_start", side_effect=_fake_404), mock.patch(
            "codeleash.agent.call_agent_run", side_effect=_fake_agent_run
        ):
            res = jm.start(
                name="docker build legacy",
                cmd=["docker", "build", "-t", "demo:legacy", "."],
                cwd=str(self.project),
                initial_wait_sec=5,
            )
        self.assertTrue(res["ok"])
        self.assertEqual(res["execution_backend"], "launch_agent")
        self.assertEqual(res["status"], "done")
        self.assertEqual(res["exit_code"], 0)
        self.assertTrue(any("legacy123" in ln for ln in res["tail_logs"]))
        self.assertEqual(len(captured), 1)

    def test_poll_wait_default_is_12s_in_start_status_and_prompts(self) -> None:
        from unittest import mock
        from codeleash.jobs import DEFAULT_POLL_WAIT_SEC, JobManager, MAX_INITIAL_WAIT_SEC, MAX_POLL_WAIT_SEC

        self.assertEqual(DEFAULT_POLL_WAIT_SEC, 12)
        self.assertEqual(MAX_INITIAL_WAIT_SEC, 12)
        self.assertEqual(MAX_POLL_WAIT_SEC, 15)

        # Verify oversized initial_wait_sec (e.g. 30s) and wait_sec (e.g. 45s) are hard-clamped
        # before reaching LaunchAgent or blocking the MCP RPC connection.
        captured_start_waits: list[int] = []
        captured_poll_waits: list[int] = []

        def _fake_start(_cfg, payload, **_kwargs):
            captured_start_waits.append(int(payload.get("initial_wait_sec", -1)))
            return {
                "ok": True,
                "job_id": "job_clamp_test_01",
                "name": payload["name"],
                "cmd": payload["cmd"],
                "cwd": payload["cwd"],
                "status": "running",
                "pid": 12345,
                "duration_sec": 0.1,
                "tail_logs": [],
                "execution_backend": "launch_agent",
            }

        def _fake_status(_cfg, job_id, wait_sec=12, **_kwargs):
            captured_poll_waits.append(int(wait_sec))
            return {
                "ok": True,
                "job_id": job_id,
                "status": "done",
                "exit_code": 0,
                "duration_sec": 0.2,
                "tail_logs": [],
                "execution_backend": "launch_agent",
            }

        agent_cfg = ServerConfig(
            allowed_roots=[str(self.project)],
            audit_log_path=self.state_dir / "audit.jsonl",
            agent_mode="always",
        )
        jm = JobManager(agent_cfg)
        with mock.patch("codeleash.agent.call_agent_job_start", side_effect=_fake_start):
            jm.start(
                name="clamp-test",
                cmd=["docker", "build", "-t", "clamp:test", "."],
                cwd=str(self.project),
                initial_wait_sec=30,
            )
        with mock.patch("codeleash.agent.call_agent_job_status", side_effect=_fake_status):
            jm.status("job_clamp_test_01", wait_sec=45)

        self.assertEqual(captured_start_waits, [12])
        self.assertEqual(captured_poll_waits, [15])
        started = self._call(
            "job_start",
            {
                "project_dir": str(self.project),
                "binary": "python3",
                "args": [".agent/rules/run_checks.py", "sleep"],
                "initial_wait_sec": 0,
            },
        )
        try:
            self.assertEqual(started["status"], "running")
            self.assertIn("wait_sec=12", started.get("next_step", ""))
            self.assertNotIn("wait_sec=25", started.get("next_step", ""))
            self.assertEqual(started["next_action"]["args"]["wait_sec"], 12)

            polled = self._call("job_status", {"job_id": started["job_id"], "wait_sec": 0})
            self.assertEqual(polled["status"], "running")
            self.assertIn("wait_sec=12", polled.get("next_step", ""))
            self.assertEqual(polled["next_action"]["args"]["wait_sec"], 12)
        finally:
            self._call("job_cancel", {"job_id": started["job_id"]})

    def test_job_cancel_preserves_terminal_status_and_handles_launch_agent(self) -> None:
        from unittest import mock
        from codeleash.jobs import JobManager

        # 1. Cancelling an already-finished in-memory job returns ok=True, cancelled=False, status='done'
        fast = self._call(
            "job_start",
            {
                "project_dir": str(self.project),
                "binary": "python3",
                "args": [".agent/rules/run_checks.py", "fast"],
                "initial_wait_sec": 5,
            },
        )
        self.assertEqual(fast["status"], "done")
        cancel_done = self._call("job_cancel", {"job_id": fast["job_id"]})
        self.assertTrue(cancel_done["ok"])
        self.assertFalse(cancel_done["cancelled"])
        self.assertEqual(cancel_done["status"], "done")

        # 2. Cancelling an already-finished disk-restored job preserves status='done' (does not overwrite to 'cancelled')
        jm_disk = JobManager(self.cfg)
        cancel_disk_done = jm_disk.cancel(fast["job_id"])
        self.assertTrue(cancel_disk_done["ok"])
        self.assertFalse(cancel_disk_done["cancelled"])
        self.assertEqual(cancel_disk_done["status"], "done")

        # 3. Cancelling a LaunchAgent job returns ok=True and preserves agent's reported status
        cfg = ServerConfig(
            allowed_roots=[str(self.project)],
            audit_log_path=self.state_dir / "audit.jsonl",
            agent_mode="always",
        )
        jm_agent = JobManager(cfg)
        jm_agent._write_meta_dict(
            {
                "job_id": "job_agent_cancel_1",
                "name": "docker build",
                "cmd": ["docker", "build", "."],
                "cwd": str(self.project),
                "status": "running",
                "execution_backend": "launch_agent",
                "started_at": 100.0,
            }
        )
        with mock.patch(
            "codeleash.agent.call_agent_job_cancel",
            return_value={"ok": False, "job_id": "job_agent_cancel_1", "status": "cancelled"},
        ):
            cancelled = jm_agent.cancel("job_agent_cancel_1")
        self.assertTrue(cancelled["ok"])
        self.assertTrue(cancelled["cancelled"])
        self.assertEqual(cancelled["status"], "cancelled")

    def test_verify_pipeline_list_only_pass_stamps_gate_and_finally_runs_on_failure(self) -> None:
        import json
        from codeleash.quality_gate import QualityGateStore, compute_workspace_fingerprint
        from codeleash.runner import CommandRunner

        marker = self.project / "finally_ran.txt"
        helper_ok = self.project / "scripts" / "stage_ok.py"
        helper_fail = self.project / "scripts" / "stage_fail.py"
        helper_clean = self.project / "scripts" / "stage_cleanup.py"
        helper_ok.parent.mkdir(parents=True, exist_ok=True)
        helper_ok.write_text("print('STAGE_OK')\n", encoding="utf-8")
        helper_fail.write_text("import sys\nprint('STAGE_BOOM', file=sys.stderr)\nsys.exit(2)\n", encoding="utf-8")
        helper_clean.write_text(
            f"from pathlib import Path\nPath({str(marker)!r}).write_text('cleaned', encoding='utf-8')\nprint('CLEANED')\n",
            encoding="utf-8",
        )

        (self.project / ".mcp-policy.json").write_text(
            json.dumps(
                {
                    "version": "1.0",
                    "pipelines": {
                        "ship": {
                            "stages": [
                                {"name": "step1", "binary": "python3", "args": ["scripts/stage_ok.py"]},
                                {"name": "step2", "binary": "python3", "args": ["scripts/stage_ok.py"]},
                            ],
                            "finally": [
                                {"name": "cleanup", "binary": "python3", "args": ["scripts/stage_cleanup.py"]},
                            ],
                        },
                        "failing": {
                            "stages": [
                                {"name": "ok_first", "binary": "python3", "args": ["scripts/stage_ok.py"]},
                                {"name": "boom", "binary": "python3", "args": ["scripts/stage_fail.py"]},
                                {"name": "never_reached", "binary": "python3", "args": ["scripts/stage_ok.py"]},
                            ],
                            "finally": [
                                {"name": "cleanup", "binary": "python3", "args": ["scripts/stage_cleanup.py"]},
                            ],
                        },
                    },
                },
                indent=2,
            ),
            encoding="utf-8",
        )

        # 1. list_only returns configured pipelines without starting a job
        listed = self._call("verify_pipeline", {"project_dir": str(self.project), "list_only": True})
        self.assertTrue(listed["ok"])
        self.assertIn("ship", listed["pipelines"])
        self.assertIn("failing", listed["pipelines"])

        # 2. Passing pipeline runs all stages + finally and stamps Quality Gate
        passed = self._call(
            "verify_pipeline",
            {"project_dir": str(self.project), "pipeline": "ship", "initial_wait_sec": 10},
        )
        self.assertTrue(passed["ok"], passed)
        self.assertEqual(passed["status"], "done")
        self.assertEqual(passed["exit_code"], 0)
        summary = passed.get("pipeline_summary") or {}
        self.assertTrue(summary.get("ok"))
        self.assertEqual(len(summary.get("stages") or []), 2)
        self.assertEqual(len(summary.get("finally") or []), 1)
        self.assertTrue(marker.exists())
        fp = compute_workspace_fingerprint(str(self.project), CommandRunner(self.cfg))["fingerprint"]
        gate = QualityGateStore(state_dir=self.state_dir).check(str(self.project), fp)
        self.assertTrue(gate["tests_verified"])

        # 3. Failing stage stops subsequent stages but STILL executes finally cleanup
        marker.unlink()
        failed = self._call(
            "verify_pipeline",
            {"project_dir": str(self.project), "pipeline": "failing", "initial_wait_sec": 10},
        )
        self.assertEqual(failed["status"], "done")
        self.assertEqual(failed["exit_code"], 1)
        fail_summary = failed.get("pipeline_summary") or {}
        self.assertFalse(fail_summary.get("ok"))
        self.assertEqual(fail_summary.get("failed_stage"), "boom")
        ran_names = [s["name"] for s in fail_summary.get("stages") or []]
        self.assertEqual(ran_names, ["ok_first", "boom"])
        self.assertTrue(marker.exists(), "finally cleanup stage must execute even when a stage fails")

        # 4. Destructive docker compose down -v is rejected in finally_stages
        blocked = self._call(
            "verify_pipeline",
            {
                "project_dir": str(self.project),
                "stages": [{"name": "ok", "binary": "python3", "args": ["scripts/stage_ok.py"]}],
                "finally_stages": [{"name": "bad_clean", "binary": "docker", "args": ["compose", "down", "-v"]}],
            },
        )
        self.assertFalse(blocked["ok"])
        self.assertIn("blocked", blocked["error"].lower())


if __name__ == "__main__":
    unittest.main()
